package main

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/bytestats"
	"hnc.io/dpid/capture"
	"hnc.io/dpid/output"
)

type idleTestSampler struct{ sampled, closed chan struct{} }

func (s *idleTestSampler) Source() string { return "test" }
func (s *idleTestSampler) Close() error   { close(s.closed); return nil }
func (s *idleTestSampler) Sample() (map[int]bytestats.ByteCounts, error) {
	close(s.sampled)
	return nil, nil
}

func TestByteSamplerSleepsUntilExplicitlyEnabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var enabled atomic.Bool
	changed := make(chan struct{})
	probe := &idleTestSampler{make(chan struct{}), make(chan struct{})}
	agg := output.NewSelfAttribAggregator("")
	done := make(chan struct{})
	go func() {
		defer close(done)
		runByteSampler(ctx, agg, enabled.Load, changed, func(context.Context) bytestats.ByteSampler { return probe })
	}()
	select {
	case changed <- struct{}{}:
	case <-time.After(time.Second):
		t.Fatal("等待开关超时")
	}
	select {
	case <-probe.sampled:
		t.Fatal("关闭状态不能探测或采集")
	case <-time.After(10 * time.Millisecond):
	}
	enabled.Store(true)
	select {
	case changed <- struct{}{}:
	case <-time.After(time.Second):
		t.Fatal("等待启用超时")
	}
	select {
	case <-probe.sampled:
	case <-time.After(time.Second):
		t.Fatal("启用后未立即采样")
	}
	enabled.Store(false)
	select {
	case changed <- struct{}{}:
	case <-time.After(time.Second):
		t.Fatal("等待停止超时")
	}
	select {
	case <-probe.closed:
	case <-time.After(time.Second):
		t.Fatal("停止后没有回收采样器")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("未退出")
	}
}

func TestSelfFlagRemovalWithoutInotify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self_capture.enabled")
	if selfFlagChanged(path, false) || !selfFlagChanged(path, true) {
		t.Fatal("丢失停采事件后必须能撤销")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !selfFlagChanged(path, false) || selfFlagChanged(path, true) {
		t.Fatal("启用状态应准确")
	}
}

func TestSelfFlagRejectsNonRegular(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "original")
	if err := os.WriteFile(target, []byte("enabled\n"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "self_capture.enabled")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, link} {
		if selfFlagChanged(path, false) || !selfFlagChanged(path, true) {
			t.Errorf("%s was treated as capture consent", path)
		}
	}
}

func TestSelfCaptureReportsOpenedUntilShutdown(t *testing.T) {
	cfg := fakeLiveAP(t)
	flag := filepath.Join(cfg.RunDir, "self_capture.enabled")
	if err := os.WriteFile(flag, []byte("enabled\n"), 0644); err != nil {
		t.Fatal(err)
	}
	failed := &liveCap{iface: "synthetic", done: make(chan struct{})}
	openCaptureFn = func(capture.Options) (captureRunner, error) { return nil, syscall.EPERM }
	runOneSelfCapture(context.Background(), cfg, failed, nil, nil, nil)
	if failed.opened.Load() || failed.getErr() == "" {
		t.Fatal("failed Open published as open")
	}
	changed := make(chan struct{}, 1)
	live := &liveCap{iface: "synthetic", done: make(chan struct{}), changed: changed}
	openCaptureFn = func(capture.Options) (captureRunner, error) { return &fakeCaptureHandle{iface: "synthetic"}, nil }
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go runOneSelfCapture(ctx, cfg, live, nil, nil, nil)
	select {
	case <-changed:
		if !live.opened.Load() {
			t.Fatal("open was not published")
		}
	case <-ctx.Done():
		t.Fatal("missing open event")
	}
	cancel()
	select {
	case <-live.done:
	case <-time.After(time.Second):
		t.Fatal("self worker did not stop")
	}
	if live.opened.Load() {
		t.Fatal("closed handle retained")
	}
	if err := os.Remove(flag); err != nil {
		t.Fatal(err)
	}
	openCaptureFn = func(capture.Options) (captureRunner, error) {
		t.Fatal("opened after consent revoked")
		return nil, syscall.EPERM
	}
	runOneSelfCapture(context.Background(), cfg, &liveCap{iface: "synthetic", done: make(chan struct{})}, nil, nil, nil)
}

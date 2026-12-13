package main

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"hnc.io/dpid/bytestats"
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
		runByteSampler(ctx, agg, enabled.Load, changed, func() bytestats.ByteSampler { return probe })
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

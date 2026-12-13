package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSignalCloseCancelsInFlightAndPreventsLatePublication(t *testing.T) {
	m := newSignalMonitor(t.TempDir())
	started := make(chan struct{})
	var calls atomic.Int32
	m.sampleFn = func(*server) hostSignalStatus {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-m.stopCtx.Done()
		return hostSignalStatus{Available: true, Mode: "late"}
	}
	m.TriggerRefresh(nil, true)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no sample started")
	}
	var group sync.WaitGroup
	for i := 0; i < 32; i++ {
		group.Add(1)
		go func() { defer group.Done(); m.TriggerRefresh(nil, true) }()
	}
	if err := m.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	group.Wait()
	m.TriggerRefresh(nil, true)
	if m.inFlight.Load() || calls.Load() != 1 || m.PeekCached(nil).Available {
		t.Fatal("sampler persisted after close or published a canceled sample")
	}
	if err := m.Close(nil); err != nil {
		t.Fatal("non-idempotent close", err)
	}
}

func TestSignalCloseDeadlineOnUncooperativeDependency(t *testing.T) {
	m := newSignalMonitor(t.TempDir())
	started, release := make(chan struct{}), make(chan struct{})
	m.sampleFn = func(*server) hostSignalStatus {
		close(started)
		<-release
		return hostSignalStatus{Available: true, Mode: "late"}
	}
	m.TriggerRefresh(nil, true)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("no sample started")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	err := m.Close(ctx)
	close(release)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected bounded timeout, got %v", err)
	}
	if err := m.Close(context.Background()); err != nil || m.inFlight.Load() {
		t.Fatal("worker still running after release", err)
	}
	if m.PeekCached(nil).Available {
		t.Fatal("late result published after shutdown")
	}
}

func TestSignalCommandIgnoresFailedOutputAndHonorsCancel(t *testing.T) {
	if _, err := os.Stat("/system/bin/dumpsys"); !os.IsNotExist(err) {
		t.Skip("只在无 Android 系统命令的离线环境运行模拟脚本")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	path := filepath.Join(dir, "dumpsys")
	script := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+s+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	script("echo synthetic; exit 2")
	if out, err := dumpTelephonyRegistryHeadCtx(context.Background(), time.Second); err == nil || out != "" {
		t.Fatalf("accepted partial output %q %v", out, err)
	}
	script("echo synthetic")
	if out, err := dumpTelephonyRegistryHeadCtx(context.Background(), time.Second); err != nil || out != "synthetic\n" {
		t.Fatalf("good sample lost %q %v", out, err)
	}
	script("echo partial; exec /bin/sleep 4")
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	start := time.Now()
	if out, err := dumpTelephonyRegistryHeadCtx(ctx, 2*time.Second); err == nil || out != "" || time.Since(start) > time.Second {
		t.Fatalf("cancellation ignored %q %v elapsed %v", out, err, time.Since(start))
	}
}

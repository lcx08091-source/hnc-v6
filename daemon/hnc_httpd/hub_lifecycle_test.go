package main

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHubGlobalFirstUse(t *testing.T) {
	prev := defaultGlobalHub.Swap(nil)
	defer defaultGlobalHub.Store(prev)
	var fallback *server
	got := fallback.CoreHub()
	if got == nil || got.closed.Load() || got != defaultGlobalHub.Load() {
		t.Fatalf("first fallback hub was discarded: %p", got)
	}
	defer got.Close()
	if next := fallback.CoreHub(); next != got {
		t.Fatal("fallback hub duplicated")
	}
}

func TestHubFirstUsePublishWinner(t *testing.T) {
	prev := defaultGlobalHub.Swap(nil)
	defer defaultGlobalHub.Store(prev)
	s := newServer(t.TempDir())
	const n = 16
	all := make([]*CoreHub, n)
	now := make(chan struct{})
	var wg sync.WaitGroup
	for i := range all {
		wg.Add(1)
		go func() { defer wg.Done(); <-now; all[i] = s.CoreHub() }()
	}
	close(now)
	wg.Wait()
	winner := all[0]
	defer winner.Close()
	for _, hub := range all {
		if hub != winner || hub == nil || hub.closed.Load() {
			t.Fatalf("concurrent first use: %p / %p", hub, winner)
		}
	}
	if defaultGlobalHub.Load() != winner {
		t.Fatalf("published %p instead of %p", defaultGlobalHub.Load(), winner)
	}
}

func TestHubCloseCancelsRunningAndDiscardsQueued(t *testing.T) {
	b := NewBulkhead(BulkheadConfig{QueueSize: 8, DefaultTimeout: 4 * time.Second})
	entered, stopped, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(release)
	if err := b.TrySubmit(func(ctx context.Context) error {
		close(entered)
		select {
		case <-ctx.Done():
			close(stopped)
			return ctx.Err()
		case <-release:
			return nil
		}
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("did not start")
	}
	var writes atomic.Int32
	for i := 0; i < cap(b.queue); i++ {
		if err := b.TrySubmit(func(ctx context.Context) error { writes.Add(1); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	b.Close()
	b.Close()
	if err := b.TrySubmit(func(ctx context.Context) error { return nil }); !errors.Is(err, ErrBulkheadClosed) {
		t.Fatalf("submitted after close: %v", err)
	}
	select {
	case <-stopped:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("worker still running after close")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && (b.actorRunning.Load() || len(b.queue) != 0 || len(b.runawaySem) != 0) {
		runtime.Gosched()
	}
	if b.actorRunning.Load() || len(b.queue) != 0 || len(b.runawaySem) != 0 || writes.Load() != 0 {
		t.Fatalf("actor=%v pending=%d slots=%d stale writes=%d", b.actorRunning.Load(), len(b.queue), len(b.runawaySem), writes.Load())
	}
	if b.totalTimeouts.Load() != 0 || b.totalCircuitTrips.Load() != 0 {
		t.Fatal("graceful close tripped circuit")
	}
}

func TestHubCanceledBeforeSubmission(t *testing.T) {
	b := NewBulkhead(BulkheadConfig{QueueSize: 2, DefaultTimeout: time.Second})
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var writes atomic.Int32
	err := b.Execute(ctx, time.Second, func(context.Context) error { writes.Add(1); return nil })
	if !errors.Is(err, context.Canceled) || b.totalSubmitted.Load() != 0 || writes.Load() != 0 {
		t.Fatalf("cancelled task accepted, err=%v count=%d writes=%d", err, b.totalSubmitted.Load(), writes.Load())
	}
}

func TestHubOwnerStopDoesNotRestart(t *testing.T) {
	s := newServer(t.TempDir())
	h := s.CoreHub()
	h.Start(nil)
	s.closeCoreHub(h)
	seq := h.Snapshot().Seq
	if got := s.CoreHub(); got != h || !got.closed.Load() || got.RefreshSnapshotNow().Seq != seq {
		t.Fatal("new hub or new snapshot after server shutdown")
	}
	if _, ok := serverHubMap.Load(s); ok {
		t.Fatal("final hub leaked in registry")
	}
}

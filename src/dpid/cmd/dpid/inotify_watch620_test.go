package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/rebind"
)

// Keep older capture fixtures on the same watch and dispatch code as the daemon.
func startHotspotHintInotify(ctx context.Context, runDir string, onWake func()) {
	startHotspotHintInotifyFull(ctx, runDir, onWake, nil, nil)
}
func startHotspotHintInotifyFull(ctx context.Context, runDir string, onWake, onShm, onSelf func(), manual ...func()) bool {
	w := runDirWatch{dir: runDir, reader: actReader, onWake: onWake, onShm: onShm, onSelf: onSelf}
	if len(manual) > 0 {
		w.onManual = manual[0]
	}
	return w.start(ctx, new(sync.WaitGroup))
}

func putIdleActivity(t *testing.T, dir string, ui bool) {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ts": time.Now().Unix(), "known": true, "level": "hotspot_off",
		"hotspot_active": false, "clients_online": 0, "webui_active": ui,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = atomicWriteBytes(filepath.Join(dir, activity.FileName), b); err != nil {
		t.Fatal(err)
	}
}

// Synthetic time tests the full idle backoff without a real inotify watch.
// Only file reads, callbacks and the supervisor timers run in this test.
func TestRunWatchBackoff620(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		putIdleActivity(t, dir, false)
		ctx, cancel := context.WithCancel(context.Background())
		var workers sync.WaitGroup
		defer func() { cancel(); workers.Wait() }()
		start := time.Now()
		var attempts []time.Duration
		var all, shm, self []time.Duration
		events := make(chan string, 32)
		w := runDirWatch{
			dir: dir, reader: activity.NewReader(dir),
			onWake:     func() { all = append(all, time.Since(start)) },
			onShm:      func() { shm = append(shm, time.Since(start)) },
			onSelf:     func() { self = append(self, time.Since(start)) },
			selfEvents: events,
			open: func(string) (*os.File, error) {
				attempts = append(attempts, time.Since(start))
				return nil, syscall.ENOSPC
			},
		}
		if w.start(ctx, &workers) {
			t.Fatal("injected failure reported success")
		}
		time.Sleep(24 * time.Second)
		synctest.Wait()
		idleChecks := len(events)
		putIdleActivity(t, dir, true)
		time.Sleep(8 * time.Second)
		synctest.Wait()
		flag := filepath.Join(dir, "self_capture.enabled")
		if err := os.WriteFile(flag, nil, 0600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(8100 * time.Millisecond)
		synctest.Wait()
		if err := os.Remove(flag); err != nil {
			t.Fatal(err)
		}
		time.Sleep(watchMinDelay)
		synctest.Wait()
		at := time.Now()
		cancel()
		workers.Wait()
		expected := []time.Duration{0, 500 * time.Millisecond, 1500 * time.Millisecond, 3500 * time.Millisecond, 7500 * time.Millisecond, 15500 * time.Millisecond, 23500 * time.Millisecond, 31500 * time.Millisecond, 39500 * time.Millisecond}
		if !slices.Equal(attempts, expected) || idleChecks != 6 || len(all) != 0 {
			t.Fatalf("unexpected idle checks=%d attempts=%v full wakes=%v", idleChecks, attempts, all)
		}
		if len(shm) != 1 || shm[0] < 24*time.Second || shm[0] > 32*time.Second {
			t.Fatalf("missed or repeated SHM-only wake for UI at t=24s: %v", shm)
		}
		if len(self) != 2 || self[0] < 32*time.Second || self[0] > 40*time.Second || self[1] < 40100*time.Millisecond || self[1] > 40600*time.Millisecond {
			t.Fatalf("missed opt-in or delayed revocation at t=40.1s: %v", self)
		}
		if !time.Now().Equal(at) {
			t.Fatal("shutdown waited for fallback tick")
		}
	})
}

func waitWatchCondition(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("watch condition timeout")
		}
		time.Sleep(time.Millisecond)
	}
}

// First registration fails, then a live Linux watch is removed by the
// kernel. Reacquire exactly one descriptor, retire the old session, ignore
// stale requests, and immediately observe a flag deletion after recovery.
func TestRunWatchRecovery620(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	putIdleActivity(t, dir, false)
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	manual := newManualRebind(dir, "")
	opened := make(chan *os.File, 4)
	deleted := make(chan struct{}, 1)
	first := true
	flag := filepath.Join(dir, "self_capture.enabled")
	if err := os.WriteFile(flag, nil, 0600); err != nil {
		t.Fatal(err)
	}
	w := runDirWatch{
		dir: dir, reader: activity.NewReader(dir), manual: manual, onWake: func() {},
		onSelf: func() {
			if _, err := os.Lstat(flag); os.IsNotExist(err) {
				select {
				case deleted <- struct{}{}:
				default:
				}
			}
		},
		open: func(dir string) (*os.File, error) {
			if first {
				first = false
				return nil, syscall.ENOSPC
			}
			f, err := openRunWatch(dir)
			if err == nil {
				opened <- f
			}
			return f, err
		},
	}
	start := time.Now()
	if w.start(ctx, &workers) || manual.session.Load() != nil {
		t.Fatal("published a session without a listener")
	}
	waitWatchCondition(t, func() bool { return manual.session.Load() != nil })
	attached := time.Since(start)
	prior := *manual.session.Load()
	f := <-opened
	raw, err := f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var rmErr error
	lost := time.Now()
	err = raw.Control(func(fd uintptr) {
		var id int
		id, rmErr = syscall.InotifyAddWatch(int(fd), dir, syscall.IN_CREATE|syscall.IN_MASK_ADD)
		if rmErr == nil {
			_, rmErr = syscall.InotifyRmWatch(int(fd), uint32(id))
		}
	})
	if err != nil || rmErr != nil {
		t.Fatal(err, rmErr)
	}
	waitWatchCondition(t, func() bool { return manual.session.Load() == nil })
	if _, err = f.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("old watch leaked: %v", err)
	}
	waitWatchCondition(t, func() bool { return manual.session.Load() != nil })
	recovered := time.Since(lost)
	if *manual.session.Load() == prior {
		t.Fatal("reused old session")
	}
	f = <-opened
	stale := rebind.Ticket{Session: prior, Target: "auto", ID: rebind.NewID(), Created: time.Now().UnixMilli()}
	b, err := json.Marshal(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err = atomicWriteBytes(filepath.Join(dir, rebind.RequestFile), b); err != nil {
		t.Fatal(err)
	}
	select {
	case <-manual.events():
		if _, ok := manual.currentRequest(); ok {
			t.Fatal("stale request accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("watch did not return to event delivery")
	}
	if err = os.Remove(flag); err != nil {
		t.Fatal(err)
	}
	select {
	case <-deleted:
	case <-time.After(450 * time.Millisecond):
		t.Fatal("missed live flag deletion")
	}
	stop := time.Now()
	cancel()
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("live inotify read did not stop")
	}
	t.Logf("first attachment=%s re-attachment=%s shutdown=%s", attached, recovered, time.Since(stop))
	if _, err = f.Stat(); !errors.Is(err, os.ErrClosed) || manual.session.Load() != nil || len(opened) != 0 {
		t.Fatalf("shutdown leaked descriptor/session: stat=%v session=%v extra=%d", err, manual.session.Load(), len(opened))
	}
}

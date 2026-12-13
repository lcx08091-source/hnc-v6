//go:build linux || android

package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func tun0RetryFixture(t *testing.T) *tun0Fixture {
	t.Helper()
	k := newTun0Fixture(t)
	orig := v6LiveInterfacesFn
	t.Cleanup(func() { v6LiveInterfacesFn = orig })
	v6LiveInterfacesFn = func() ([]net.Interface, error) { return []net.Interface{{Name: "tun0", Flags: net.FlagUp}}, nil }
	if _, e := k.run(true); e != nil {
		t.Fatal(e)
	}
	k.writes = nil
	return k
}
func ageTun0Record(t *testing.T, path string, age time.Duration) {
	t.Helper()
	at := time.Now().Add(-age)
	if e := os.Chtimes(path, at, at); e != nil {
		t.Fatal(e)
	}
}
func TestTun0RetryQueueIdleAndSingleFlight(t *testing.T) {
	k := newTun0Fixture(t)
	orig := v6LiveInterfacesFn
	t.Cleanup(func() { v6LiveInterfacesFn = orig })
	entered := make(chan struct{}, 2)
	resume := make(chan struct{})
	stop := make(chan struct{})
	var q tun0CleanupQueue
	defer q.finish()
	defer func() {
		if !limitSyncStopped(stop) {
			close(stop)
			close(resume)
		}
	}()
	v6LiveInterfacesFn = func() ([]net.Interface, error) {
		entered <- struct{}{}
		<-resume
		return []net.Interface{{Name: "lo", Flags: net.FlagUp}}, nil
	}
	now := time.Now()
	for i := 0; i < 120; i++ {
		q.poll(k.dir, stop, now.Add(time.Duration(i)*time.Second))
		if q.done != nil {
			t.Fatal("idle device started a worker")
		}
	}
	if len(entered)+len(k.writes) != 0 {
		t.Fatal("idle device polled network")
	}
	if _, e := k.run(true); e != nil {
		t.Fatal(e)
	}
	k.writes = nil
	// 模拟内核观察阻塞。限速时钟仍能运行，且后续任何唤醒都不会堆积任务。
	q.poll(k.dir, stop, now.Add(2*time.Minute))
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not start")
	}
	first := q.done
	for i := 0; i < 100; i++ {
		q.poll(k.dir, stop, now.Add(time.Duration(i+3)*time.Minute))
	}
	if first == nil || q.done != first || len(entered) != 0 {
		t.Fatal("overlapping inspection workers")
	}
	close(stop)
	close(resume)
	q.finish()
	q.poll(k.dir, stop, now.Add(12*time.Hour))
	if len(k.writes) != 0 || q.done != nil {
		t.Fatalf("work after stop: %v", k.writes)
	}
}
func TestTun0RetryRequiresConfirmedExit(t *testing.T) {
	for _, mode := range []string{"pause", "cooldown", "unavailable", "missing-status", "reconnect", "vpn-off", "ap-off", "old-pending", "active", "handoff", "invalid-marker"} {
		t.Run(mode, func(t *testing.T) {
			k := tun0RetryFixture(t)
			run := filepath.Join(k.dir, "run")
			write := func(path, value string) {
				t.Helper()
				if e := os.WriteFile(path, []byte(value), 0600); e != nil {
					t.Fatal(e)
				}
			}
			vpnUp := v6LiveInterfacesFn
			vpnDown := func() ([]net.Interface, error) {
				return []net.Interface{{Name: "lo", Flags: net.FlagUp}, {Name: "tun0"}}, nil
			}
			switch mode {
			case "pause":
				write(filepath.Join(k.dir, "data", "hnc.paused"), "1")
				if e := markTun0Cleanup(k.dir); e != nil {
					t.Fatal(e)
				}
				ageTun0Record(t, filepath.Join(run, tun0CleanupName), time.Minute)
			case "cooldown":
				write(filepath.Join(run, "cleanup_rules.marker"), strconv.FormatInt(time.Now().Unix(), 10))
				v6LiveInterfacesFn = vpnDown
			case "unavailable":
				v6LiveInterfacesFn = func() ([]net.Interface, error) { return nil, syscall.EACCES }
			case "missing-status":
				v6LiveInterfacesFn = func() ([]net.Interface, error) { return nil, nil }
			case "reconnect":
				count := 0
				v6LiveInterfacesFn = func() ([]net.Interface, error) {
					count++
					if count == 1 {
						return vpnDown()
					}
					return vpnUp()
				}
			case "vpn-off":
				v6LiveInterfacesFn = vpnDown
			case "ap-off", "old-pending":
				if mode == "ap-off" {
					ageTun0Record(t, filepath.Join(run, tun0OwnershipName), 2*time.Minute)
				}
				path := filepath.Join(run, "hnc_state")
				write(path, "PENDING\n")
				ageTun0Record(t, path, time.Minute)
			case "handoff":
				if e := markTun0Cleanup(k.dir); e != nil {
					t.Fatal(e)
				}
			case "invalid-marker":
				path := filepath.Join(run, tun0CleanupName)
				if e := os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
				ageTun0Record(t, path, time.Minute)
			}
			err := retryTun0Cleanup(k.dir, nil)
			bad := mode == "unavailable" || mode == "missing-status" || mode == "invalid-marker"
			if (err != nil) != bad {
				t.Fatalf("unexpected result: %v", err)
			}
			if mode == "vpn-off" || mode == "ap-off" {
				if len(k.chains) != 0 || len(k.routes) != 2 || len(k.hooks) != 0 || tun0CleanupNeeded(k.dir) {
					t.Fatalf("retired state retained: %v %s %v", k.writes, k.snapshot(), k.routes)
				}
			} else if len(k.writes) != 0 || len(k.chains) != 2 || len(k.hooks) != 2 || len(k.routes) != 3 {
				t.Fatalf("unexpected removal: %v", k.writes)
			}
		})
	}
}
func TestTun0RetryBackoffAndRecovery(t *testing.T) {
	k := tun0RetryFixture(t)
	if e := markTun0Cleanup(k.dir); e != nil {
		t.Fatal(e)
	}
	marker := filepath.Join(k.dir, "run", tun0CleanupName)
	k.fault = func(line string) (bool, error) { return true, syscall.EPERM }
	var q tun0CleanupQueue
	defer q.finish()
	now := time.Now()
	for _, delay := range []time.Duration{15, 30, 60, 120, 240, 300, 300} {
		ageTun0Record(t, marker, time.Minute)
		q.poll(k.dir, nil, now)
		deadline := time.Now().Add(5 * time.Second)
		for len(q.done) == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if len(q.done) == 0 {
			t.Fatal("retry did not finish")
		}
		now = now.Add(15 * time.Second)
		q.poll(k.dir, nil, now)
		if !tun0Pending(k.dir) || q.done != nil {
			t.Fatal("lost pending marker or overlapped retries")
		}
		now = now.Add(delay * time.Second)
		q.poll(k.dir, nil, now.Add(-time.Second))
		if q.done != nil {
			t.Fatalf("retried before %ds delay", delay)
		}
	}
	k.fault = nil
	ageTun0Record(t, marker, time.Minute)
	q.poll(k.dir, nil, now)
	q.finish()
	if len(k.hooks) != 0 || len(k.chains) != 0 || len(k.routes) != 2 || tun0CleanupNeeded(k.dir) {
		t.Fatalf("did not recover: %v", k.writes)
	}
}
func TestTun0ManualRecoveryHonorsIntent(t *testing.T) {
	k := tun0RetryFixture(t)
	if err := markTun0Cleanup(k.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(k.dir, "run", "cleanup_rules.marker"), []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0600); err != nil {
		t.Fatal(err)
	}
	if p, e := k.run(true); e != nil || p.LoopRiskDetected || len(k.hooks) != 2 || len(k.chains) != 2 || len(k.routes) != 3 || tun0Pending(k.dir) {
		t.Fatalf("manual restore skipped: %v %v %v", p, e, k.writes)
	}
}

//go:build linux || android

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func setLimitCaps(t *testing.T, dir string, supported bool) {
	t.Helper()
	caps := `{"tc_htb":true,"ifb_supported":false,"uplink_supported":false,"uplink_police_supported":false}`
	if supported {
		caps = `{"tc_htb":true,"ifb_supported":true,"uplink_supported":true,"uplink_police_supported":false}`
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "capabilities.json"), []byte(caps), 0600); err != nil {
		t.Fatal(err)
	}
}

func checkSchedule(t *testing.T, dir string, pending bool, target string) {
	t.Helper()
	dm, ok, err := rulesStore.GetDeviceMap(dir, hnc08MAC)
	if !ok || err != nil {
		t.Fatalf("missing config: %v", err)
	}
	got := anyToRuleString(dm["limit_target_up_mbps"])
	if got == "0" {
		got = ""
	}
	if got != target || anyToRuleBool(dm["limit_pending_sync"]) != pending {
		t.Fatalf("stored state %+v, want pending=%v target=%s", dm, pending, target)
	}
}

func TestLimitManualTargetRecovery(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	setLimitCaps(t, dir, false)
	r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "10mbit", "rate_up": "2500kbit", "source": "policy"})
	if !r.OK || r.Status != actionStatusPartial || r.Steps["up"] != actionStepUnsupported {
		t.Fatalf("partial response: %+v", r)
	}
	if got, active := k.rate(hnc08Up, minor); active {
		t.Fatalf("old up survived: %d", got)
	}
	if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "0" {
		t.Fatalf("actual config %s/%s", dn, up)
	}
	checkSchedule(t, dir, false, "2.5")
	kBefore := k.countUpserts(0)
	if n := syncPendingOnlineDeviceLimits(dir); n != 0 || k.countUpserts(0) != kBefore {
		t.Fatal("reapplied while unsupported")
	}
	rulesStore.Invalidate(dir)
	setLimitCaps(t, dir, true)
	if n := syncPendingOnlineDeviceLimits(dir); n != 1 {
		t.Fatalf("did not recover after restart: %d", n)
	}
	checkSchedule(t, dir, false, "")
	if got, _ := k.rate(hnc08Up, minor); got != hnc08Bps(t, "2.5") {
		t.Fatalf("recovered wrong rate: %d", got)
	}
	if n := syncPendingOnlineDeviceLimits(dir); n != 0 {
		t.Fatalf("did not converge: %d", n)
	}
}

func TestLimitRejectsFakePendingCompletion(t *testing.T) {
	k, dir, _ := hnc08Env(t)
	if err := rulesStore.SetDeviceField(dir, hnc08MAC, "limit_pending_sync", true); err != nil {
		t.Fatal(err)
	}
	k.dumpErr[hnc08Down] = os.ErrPermission
	script := hnc08Script(t, dir, 0)
	if n := syncPendingOnlineDeviceLimits(dir); n != 0 || hnc08ScriptCalls(script) != "" {
		t.Fatalf("unreadable baseline triggered unsafe fallback: n=%d calls=%s", n, hnc08ScriptCalls(script))
	}
	checkSchedule(t, dir, true, "")
}

func syncPendingOnlineDeviceLimits(dir string) int {
	return (&limitCtl{hncDir: dir}).syncPendingLimits(nil, &pendingLimitQueue{}, time.Now())
}

func TestLimitManualPresetAndOverrides(t *testing.T) {
	for _, path := range []string{"offline", "manual", "policy", "clear"} {
		t.Run(path, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			setLimitCaps(t, dir, false)
			p := map[string]string{"mac": hnc08MAC, "rate_down": "10mbit", "rate_up": "3mbit"}
			if path == "offline" {
				if err := os.Remove(filepath.Join(dir, "run", "hnc_state")); err != nil {
					t.Fatal(err)
				}
			}
			if r := actionRuleSet(dir, p); !r.OK || r.Status != actionStatusPartial {
				t.Fatal(r)
			}
			checkSchedule(t, dir, path == "offline", "3")
			switch path {
			case "offline":
				if k.countUpserts(0) != 0 || k.countDeletes(0) != 0 {
					t.Fatal("offline mutated tc")
				}
				if err := os.WriteFile(filepath.Join(dir, "run", "hnc_state"), []byte("ACTIVE:wlan2\n"), 0600); err != nil {
					t.Fatal(err)
				}
				syncPendingOnlineDeviceLimits(dir)
				checkSchedule(t, dir, false, "3")
			case "manual":
				p["rate_up"] = "0"
				if r := actionRuleSet(dir, p); !r.OK {
					t.Fatal(r)
				}
			case "policy":
				if r := actionRuleSetForPolicy(dir, p); !r.OK || r.Status != actionStatusPartial {
					t.Fatal(r)
				}
			case "clear":
				if r := actionRuleClear(dir, p); !r.OK {
					t.Fatal(r)
				}
			}
			before := k.countUpserts(0)
			setLimitCaps(t, dir, true)
			n := syncPendingOnlineDeviceLimits(dir)
			if path == "offline" {
				if n != 1 {
					t.Fatalf("did not attach pending uplink: %d", n)
				}
			} else if n != 0 || k.countUpserts(0) != before {
				t.Fatalf("overridden target revived: %d", n)
			}
			checkSchedule(t, dir, false, "")
		})
	}
}

func TestLimitPendingRetryIsBoundedAndRechecksState(t *testing.T) {
	k, dir, _ := hnc08Env(t)
	if err := rulesStore.SetDeviceField(dir, hnc08MAC, "limit_pending_sync", true); err != nil {
		t.Fatal(err)
	}
	c := newLimitCtl(dir, &sync.Mutex{})
	now := time.Unix(1797000000, 0)
	var queue pendingLimitQueue
	k.upsertErr[hnc08Up] = os.ErrPermission
	log := hnc08Script(t, dir, 1)
	if n := c.syncPendingLimits(nil, &queue, now); n != 0 || hnc08ScriptCalls(log) == "" {
		t.Fatalf("expected a failed attempt %d", n)
	}
	first := k.countUpserts(0)
	for i := 1; i < 60; i++ {
		c.syncPendingLimits(nil, &queue, now.Add(time.Duration(i)*time.Second))
	}
	if k.countUpserts(0) != first {
		t.Fatal("poke burst bypassed one minute backoff")
	}
	delete(k.upsertErr, hnc08Up)
	if n := c.syncPendingLimits(nil, &queue, now.Add(time.Minute)); n != 1 {
		t.Fatalf("did not recheck at retry time: %d", n)
	}
	if len(queue.retries) != 0 {
		t.Fatalf("stale retry retained: %+v", queue.retries)
	}
	checkSchedule(t, dir, false, "")
}

type pendingBarrier struct {
	entered chan struct{}
	release chan struct{}
}

func (b pendingBarrier) Lock()   { close(b.entered); <-b.release }
func (b pendingBarrier) Unlock() {}

func TestLimitRespectsCancellationAndLaterEdits(t *testing.T) {
	for _, mode := range []string{"stop", "user-edit", "hotspot-off", "cleanup", "address-claimed"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			if err := rulesStore.SetDeviceField(dir, hnc08MAC, "limit_pending_sync", true); err != nil {
				t.Fatal(err)
			}
			b := pendingBarrier{make(chan struct{}), make(chan struct{})}
			stop := make(chan struct{})
			done := make(chan int, 1)
			c := &limitCtl{hncDir: dir, actionMu: b}
			go func() { done <- c.syncPendingLimits(stop, &pendingLimitQueue{}, time.Now()) }()
			select {
			case <-b.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("action lock was not acquired")
			}
			switch mode {
			case "stop":
				close(stop)
			case "user-edit":
				hnc08Seed(t, dir, "7", "1")
			case "cleanup":
				mockScriptExit(t, dir, "cleanup_rules.marker", strconv.FormatInt(time.Now().Unix(), 10))
			case "address-claimed":
				limitTestDevices(t, dir, fmt.Sprintf("{%q:{\"ip\":%q},\"02:5a:00:00:00:78\":{\"ip\":%q}}", hnc08MAC, hnc08IP, hnc08IP))
			case "hotspot-off":
				if err := os.Remove(filepath.Join(dir, "run", "hnc_state")); err != nil {
					t.Fatal(err)
				}
			}
			close(b.release)
			select {
			case n := <-done:
				if n != 0 || k.countUpserts(0) != 0 {
					t.Fatalf("stale action ran: %d", n)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("did not stop")
			}
			if mode == "user-edit" {
				if dn, up := hnc08Cfg(t, dir); dn != "7" || up != "1" {
					t.Fatalf("user intent lost: %s/%s", dn, up)
				}
			}
		})
	}
}

func TestLimitLoopAttachesWithoutWebUI(t *testing.T) {
	k, dir, _ := hnc08Env(t)
	if err := rulesStore.SetDeviceField(dir, hnc08MAC, "limit_pending_sync", true); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	k.upsertHook = func(_ int, c hnc08Call) error {
		if c.Ifidx == hnc08Up {
			close(ready)
		}
		return nil
	}
	c := newLimitCtl(dir, &sync.Mutex{})
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { c.Loop(stop); close(done) }()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		close(stop)
		<-done
		t.Fatal("no startup recovery")
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("loop not canceled")
	}
	checkSchedule(t, dir, false, "")
}

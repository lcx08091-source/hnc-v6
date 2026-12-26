package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	leaseMAC  = "aa:bb:cc:00:00:05"
	otherMAC  = "aa:bb:cc:00:00:06"
	leaseRule = `{"devices":{"` + leaseMAC + `":{"mark_id":5,"limit_enabled":true,"down_mbps":8,"up_mbps":2}}}`
)

type leaseWorld struct {
	t       *testing.T
	clk     *fakeClock
	rec     *actionRec
	ls      *loopState
	classes map[uint32]bool
	probes  int
}

func newLeaseWorld(t *testing.T) *leaseWorld {
	t.Helper()
	w := &leaseWorld{t: t, clk: &fakeClock{now: time.Unix(1800000000, 0)}, rec: newActionRec(), classes: map[uint32]bool{0x10001: true, 0x10005: true}}
	withFakeEnv(t, w.clk, w.rec)
	withNativeHealthy(t)
	checkHealthFn = checkHealth
	w.rec.probeOut = "wlan2 192.168.43.1"
	netInterfaceByNameFn = func(name string) (*net.Interface, error) {
		idx := 5
		if name == "ifb0" {
			idx = 6
		}
		return &net.Interface{Name: name, Index: idx, Flags: net.FlagUp}, nil
	}
	nlHTBClassesFn = func(index int) (map[uint32]bool, error) {
		if index == 6 {
			w.probes++
			return w.classes, nil
		}
		return map[uint32]bool{0x10001: true, 0x10005: true, 0x10006: true}, nil
	}
	nlIngressMirredFn = func(ap, ifb int) (bool, error) { return ap == 5 && ifb == 6, nil }
	w.ls = newLoopState()
	w.file(natRunDir, "tc_ifindex_wlan2", "5")
	w.file(natRunDir, "tc_ifb_root_ifb0", "6")
	w.file(natDataDir, "rules.json", leaseRule)
	w.file(natDataDir, "devices.json", "{}")
	stateFixture(t, "PENDING")
	if wait := w.ls.tick(readState()); wait != 15*time.Second || readState().kind != stateActive {
		t.Fatal("未安排首次租约刷新", wait, w.rec.counts)
	}
	return w
}

func (w *leaseWorld) file(dir, name, data string) {
	w.t.Helper()
	putWDTable620(w.t, filepath.Join(dir, name), w.clk.now, data)
}

func (w *leaseWorld) tick(after time.Duration, clients string, want int) {
	w.t.Helper()
	w.clk.now = w.clk.now.Add(after)
	w.file(natDataDir, "devices.json", "{"+strings.ReplaceAll(clients, "$now", strconv.FormatInt(w.clk.now.Unix(), 10))+"}")
	w.ls.tick(readState())
	if n := w.rec.counts["restore_rules"]; n != want || w.rec.counts["full_restore"] != 0 {
		w.t.Fatalf("设备 %s，期望累计局部重放 %d，实际 %v", clients, want, w.rec.counts)
	}
}

func liveLease(mac string, host int) string {
	return fmt.Sprintf(`"%s":{"iface":"wlan2","ip":"192.168.43.%d","last_seen":$now}`, mac, host)
}

func TestLimitLeaseLateAndTransfer(t *testing.T) {
	w := newLeaseWorld(t)
	w.rec.rc["restore_rules"] = 8
	w.tick(15*time.Second, liveLease(otherMAC, 9), 1)
	w.tick(time.Minute, liveLease(otherMAC, 7), 1)
	w.rec.rc["restore_rules"] = 0
	w.tick(time.Minute, liveLease(leaseMAC, 5), 2)
	w.tick(time.Minute, liveLease(leaseMAC, 9)+","+liveLease(otherMAC, 5), 3)
	for i := 0; i < 60; i++ {
		w.tick(time.Minute, liveLease(leaseMAC, 9)+","+liveLease(otherMAC, 5), 3)
	}
	w.tick(time.Minute, liveLease(otherMAC, 5), 3)
	w.tick(time.Minute, liveLease(otherMAC, 9), 4)
	w.tick(time.Minute, liveLease(otherMAC, 9), 4)
	w.tick(time.Minute, liveLease(leaseMAC, 9), 5)
	if w.rec.counts["tc_uplink_healthy"] != 0 || w.probes > 30 {
		t.Fatal("不应增加上行检查", w.probes, w.rec.counts)
	}
}

func TestLimitLeaseRetryAndConflict(t *testing.T) {
	w := newLeaseWorld(t)
	same := liveLease(leaseMAC, 5)
	w.tick(15*time.Second, same, 1)
	w.tick(time.Minute, same, 1)
	w.tick(time.Minute, same+","+liveLease(otherMAC, 5), 1)
	w.tick(time.Minute, `"`+leaseMAC+`":{"ip":"192.168.43.7","iface":"wlan2","online":false,"last_seen":$now}`, 1)
	w.tick(time.Minute, `"`+leaseMAC+`":{"ip":"192.168.43.7","iface":"wlan2","last_seen":1}`, 1)
	w.tick(time.Minute, liveLease(leaseMAC, 8)+","+liveLease(otherMAC, 8), 1)
	w.rec.rc["restore_rules"] = 14
	w.tick(time.Minute, liveLease(leaseMAC, 8), 2)
	w.rec.rc["restore_rules"] = 8
	w.tick(time.Minute, liveLease(leaseMAC, 8), 3)
	w.tick(time.Minute, liveLease(leaseMAC, 8), 3)
	w.file(natDataDir, "rules.json", `{"devices":{"`+leaseMAC+`":{"mark_id":5,"limit_enabled":true,"down_mbps":4,"up_mbps":6}}}`)
	w.tick(time.Minute, liveLease(leaseMAC, 8), 3)
}

func TestLimitLeaseOnlyTrustedUp(t *testing.T) {
	for _, mode := range []string{"lost", "foreign", "police", "cooling", "dump_error", "redirect_lost", "no_ap_owner"} {
		t.Run(mode, func(t *testing.T) {
			w := newLeaseWorld(t)
			w.file(natDataDir, "rules.json", `{"devices":{"`+leaseMAC+`":{"mark_id":5,"limit_enabled":true,"up_mbps":2}}}`)
			client := liveLease(leaseMAC, 5)
			w.tick(15*time.Second, client, 1)
			delete(w.classes, 0x10005)
			switch mode {
			case "foreign":
				w.file(natRunDir, "tc_ifb_root_ifb0", "7")
			case "police":
				w.file(natRunDir, "capabilities.json", capFixture("wlan2", 5, w.clk.now, true, false))
			case "cooling":
				w.file(natRunDir, "uplink_unsupported", fmt.Sprintf(`{"ifb_unsupported":true,"iface":"wlan2","ifindex":5,"since":%d}`, w.clk.now.Unix()))
			case "dump_error":
				nlHTBClassesFn = func(int) (map[uint32]bool, error) { return nil, os.ErrPermission }
			case "redirect_lost":
				nlIngressMirredFn = func(int, int) (bool, error) { return false, nil }
			case "no_ap_owner":
				if err := os.Remove(filepath.Join(natRunDir, "tc_ifindex_wlan2")); err != nil {
					t.Fatal(err)
				}
			}
			want := 1
			if mode == "lost" {
				want = 2
			}
			w.rec.rc["restore_rules"] = 8
			for range 4 {
				w.tick(tcUplinkEvery, client, want)
			}
			if mode == "lost" {
				w.classes[0x10005] = true
				w.tick(tcUplinkEvery, client, 2)
				delete(w.classes, 0x10005)
				w.tick(tcUplinkEvery, client, 3)
			}
		})
	}
}

func TestLimitLeaseNoUnrelatedReplay(t *testing.T) {
	w := newLeaseWorld(t)
	w.tick(15*time.Second, liveLease(leaseMAC, 5), 1)
	for _, rule := range []string{
		`{"devices":{}}`,
		`{"devices":{"` + leaseMAC + `":{"mark_id":5,"down_mbps":4,"limit_pending_sync":true}}}`,
		`{"devices":{"` + leaseMAC + `":{"mark_id":5,"up_mbps":3,"limit_enabled":false}}}`,
		`{"devices":{"` + leaseMAC + `":{"mark_id":5,"up_mbps":3},"` + otherMAC + `":{"mark_id":5}}}`,
		leaseRule,
	} {
		w.file(natDataDir, "rules.json", rule)
		w.tick(time.Minute, liveLease(leaseMAC, 9), 1)
		if rule != leaseRule {
			w.tick(time.Minute, liveLease(leaseMAC, 8), 1)
		}
	}
}

func TestLimitLeaseRecheck(t *testing.T) {
	for _, mode := range []string{"rules", "clients", "generation"} {
		t.Run(mode, func(t *testing.T) {
			w := newLeaseWorld(t)
			w.tick(15*time.Second, liveLease(leaseMAC, 5), 1)
			before := nlHTBClassesFn
			read := sysIfIndexFn
			nlHTBClassesFn = func(idx int) (map[uint32]bool, error) {
				switch mode {
				case "rules":
					w.file(natDataDir, "rules.json", leaseRule)
				case "clients":
					w.file(natDataDir, "devices.json", "{}")
				case "generation":
					sysIfIndexFn = func(string) (string, error) { return "7", nil }
				}
				return before(idx)
			}
			w.tick(time.Minute, liveLease(leaseMAC, 8), 1)
			nlHTBClassesFn = before
			sysIfIndexFn = read
			w.tick(time.Minute, liveLease(leaseMAC, 8), 2)
		})
	}
}

func TestLimitLeaseGraceAndBudget(t *testing.T) {
	w := newLeaseWorld(t)
	w.tick(5*time.Second, liveLease(leaseMAC, 5), 0)
	w.tick(10*time.Second, liveLease(leaseMAC, 5), 1)
	w.tick(time.Minute, liveLease(leaseMAC, 5), 1)
	for i := 0; i < restoreWindowMax+3; i++ {
		w.tick(time.Second, liveLease(leaseMAC, 10+i), 1+min(restoreWindowMax, i+1))
	}
	if !w.ls.throttle.passiveMode {
		t.Fatal("频繁换址应共用原有限频窗口")
	}
	w.tick(restoreWindowSec*time.Second, liveLease(leaseMAC, 10+restoreWindowMax+2), restoreWindowMax+2)
}

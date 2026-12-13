package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func dnsActive620(t *testing.T) *tkHarness {
	t.Helper()
	h := newTKHarness(t)
	h.tk.hotspotSharedTUNHook = func(string) bool { return false }
	h.conf("{\"enabled\":true}")
	h.tk.tick()
	if state, on := h.state(); !on || state != "active" {
		t.Fatalf("initial activation failed: %s", state)
	}
	h.takeCalls()
	return h
}

func dnsSnapshot620(t *testing.T, h *tkHarness) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	h.s.apiDNS(w, httptest.NewRequest("GET", "/api/dns", nil))
	var m map[string]any
	if e := json.Unmarshal(w.Body.Bytes(), &m); e != nil {
		t.Fatal(e)
	}
	return m
}

func TestDNSTKShutdownRetry620(t *testing.T) {
	h := dnsActive620(t)
	orig := h.tk.runScript
	n := 0
	h.tk.runScript = func(args ...string) (int, string) {
		if args[0] == "remove" {
			n++
			if n == 1 {
				return 1, "DNSTK=error synthetic"
			}
		}
		return orig(args...)
	}
	h.s.draining.Store(true)
	h.s.dnsTakeoverShutdown()
	if n != 2 || h.present || h.tk.fwd != nil {
		t.Fatalf("shutdown removals=%d redirected=%v listener=%v", n, h.present, h.tk.fwd != nil)
	}
	h.s.dnsTakeoverShutdown()
	if n != 2 {
		t.Fatalf("unnecessary repeat cleanup: %d", n)
	}
}

func TestDNSTKNoRearmAfterShutdown620(t *testing.T) {
	h := dnsActive620(t)
	h.s.dnsTakeoverShutdown()
	stop := make(chan struct{})
	close(stop)
	h.s.DNSTakeoverLoop(stop)
	h.tk.tick()
	r := actionDNSTakeoverSet(h.s, map[string]string{"enabled": "true"})
	if state, on := h.state(); state != "stopped" || on || h.tk.fwd != nil || r.OK || strings.Contains(strings.Join(h.takeCalls(), ";"), "apply") {
		t.Fatalf("late startup/setting rearmed DNS: state=%s active=%v action=%+v", state, on, r)
	}
}

func TestDNSTKDisableRetry620(t *testing.T) {
	for _, tc := range []struct {
		rc  int
		out string
	}{{1, "DNSTK=off"}, {0, ""}, {0, "DNSTK=error failed"}} {
		t.Run(strconv.Itoa(tc.rc)+tc.out, func(t *testing.T) {
			h := dnsActive620(t)
			orig := h.tk.runScript
			h.tk.runScript = func(args ...string) (int, string) {
				if args[0] == "remove" {
					return tc.rc, tc.out
				}
				return orig(args...)
			}
			r := actionDNSTakeoverSet(h.s, map[string]string{"enabled": "false"})
			if r.OK || r.Status != actionStatusPartial || r.Steps["config"] != actionStepVerified || r.Steps["runtime"] != actionStepPending {
				t.Errorf("unverified disable result=%+v", r)
			}
			m := dnsSnapshot620(t, h)
			if m["enabled"] != false || m["state"] != "error" || m["healthy"] != false || m["cleanup_pending"] != true || m["rules_verified"] != false || m["last_error"] == "" {
				t.Errorf("misleading removal status: %+v", m)
			}
			if h.tk.fwd == nil || !h.present || h.tk.shouldStandbySleep(Activity{Level: lvlHotspotOff}) {
				t.Errorf("pending removal must retain listener and wake for retry")
			}
			h.tk.runScript = orig
			h.tk.tick()
			if st, on := h.state(); on || st != "off" || h.tk.fwd != nil || h.present {
				t.Fatalf("retry did not withdraw: state=%s active=%v redirected=%v", st, on, h.present)
			}
			if dnsSnapshot620(t, h)["cleanup_pending"] != false {
				t.Fatal("cleanup pending remains")
			}
		})
	}
}

func TestDNSTKInactiveBootRecovery620(t *testing.T) {
	h := newTKHarness(t)
	h.tk.hotspotSharedTUNHook = func(string) bool { return false }
	h.conf("{\"enabled\":true}")
	h.upOK = false
	h.tk.tick()
	if st, on := h.state(); on || st != "failopen" || h.present {
		t.Fatalf("previous daemon's DNS remains despite no upstream: %s %v", st, h.present)
	}
}

func TestDNSTKHealthFailureCannotReapply620(t *testing.T) {
	h := dnsActive620(t)
	h.set(func() { h.present = false; h.selfOK = false })
	h.tk.tick()
	if calls := strings.Join(h.takeCalls(), ";"); strings.Contains(calls, "apply") || h.present {
		t.Fatalf("redirected to unresponsive resolver: %s", calls)
	}
}

func TestDNSTKUnverifiedCounters620(t *testing.T) {
	for _, tc := range []struct {
		rc  int
		out string
	}{{1, "{\"present\":true,\"pkts\":0}"}, {0, "{}"}, {0, "{\"present\":true}"}, {0, "{\"present\":true,\"pkts\":-1}"}, {0, "{\"present\":true,\"pkts\":9223372036854775807,\"pkts_v6\":1}"}} {
		t.Run(tc.out, func(t *testing.T) {
			h := dnsActive620(t)
			orig := h.tk.runScript
			h.tk.runScript = func(args ...string) (int, string) {
				if args[0] == "counters" {
					return tc.rc, tc.out
				}
				return orig(args...)
			}
			h.tk.tick()
			m := dnsSnapshot620(t, h)
			if m["healthy"] != false || m["rules_verified"] != false || m["last_error"] == "" || strings.Contains(strings.Join(h.takeCalls(), ";"), "apply") {
				t.Errorf("unverified counters accepted or caused reinstall: healthy=%v state=%v", m["healthy"], m["state"])
			}
			h.tk.runScript = orig
			h.tk.tick()
			if m = dnsSnapshot620(t, h); m["healthy"] != true || m["rules_verified"] != true {
				t.Fatal("did not recover after valid counters")
			}
		})
	}
}

func TestDNSTKBadApplyAck620(t *testing.T) {
	for _, tc := range []struct {
		rc  int
		out string
	}{{0, "DNSTK=on"}, {0, "DNSTK=on_bad"}, {0, "DNSTK=on iface=other port=15353 rules=2 v6=0"}, {1, "DNSTK=yield_tproxy"}} {
		t.Run(tc.out, func(t *testing.T) {
			h := newTKHarness(t)
			h.tk.hotspotSharedTUNHook = func(string) bool { return false }
			orig := h.tk.runScript
			h.tk.runScript = func(args ...string) (int, string) {
				if args[0] == "apply" {
					return tc.rc, tc.out
				}
				return orig(args...)
			}
			r := actionDNSTakeoverSet(h.s, map[string]string{"enabled": "true"})
			if st, on := h.state(); r.OK || r.Status != actionStatusPartial || on || st != "error" || h.present {
				t.Errorf("bad apply acknowledgment accepted: action=%+v state=%s active=%v redirected=%v", r, st, on, h.present)
			}
		})
	}
}

func TestDNSTKFailureAlertOnlyAfterRecovery620(t *testing.T) {
	h := dnsActive620(t)
	orig := h.tk.runScript
	h.tk.runScript = func(args ...string) (int, string) {
		if args[0] == "remove" {
			return 1, "blocked"
		}
		return orig(args...)
	}
	h.set(func() { h.selfOK = false })
	h.tk.tick()
	if st, _ := h.state(); st != "error" || !h.present || len(h.alerts) != 0 {
		t.Fatalf("claimed fail-open without cleanup: state=%s redirected=%v alerts=%d", st, h.present, len(h.alerts))
	}
	h.tk.runScript = orig
	h.tk.tick()
	if st, _ := h.state(); st != "failopen" || h.present || len(h.alerts) != 1 {
		t.Fatalf("recovery missing: state=%s redirected=%v alerts=%d", st, h.present, len(h.alerts))
	}
	h.advance(10 * time.Second)
	h.tk.tick()
	if len(h.alerts) != 1 {
		t.Fatal("duplicate fail-open alert")
	}
}

// 只执行合成脚本，检查实际命令上下文。未注册任何系统 DNS 规则。
func TestDNSTKShutdownDuringScript620(t *testing.T) {
	h := newTKHarness(t)
	h.tk.hotspotSharedTUNHook = func(string) bool { return false }
	h.conf(`{"enabled":true}`)
	script := `#!/bin/sh
case "$1" in
 apply) echo start > "$HNC_DIR/run/apply"; exec /bin/sleep 20 ;;
 remove) echo clean > "$HNC_DIR/run/remove"; echo DNSTK=off ;;
 *) exit 5 ;;
esac
`
	if err := os.WriteFile(h.dir+"/bin/dns_takeover.sh", []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	// 使用接入 runBinContext 的真实生产回调。
	h.tk.runScript = h.tk.runDNSScript
	done := make(chan struct{})
	go func() { defer close(done); h.tk.tick() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(h.dir + "/run/apply"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("test shell did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	h.tk.Shutdown()
	<-done
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("slow cancellation: %v", took)
	}
	if _, err := os.Stat(h.dir + "/run/remove"); err != nil {
		t.Error("cleanup script never ran on independent budget")
	}
	if st, on := h.state(); st != "stopped" || on || h.tk.fwd != nil {
		t.Errorf("state=%s active=%v", st, on)
	}
}

func TestDNSTKCleanupBackoff620(t *testing.T) {
	h := dnsActive620(t)
	orig := h.tk.runScript
	n := 0
	h.tk.runScript = func(args ...string) (int, string) {
		if args[0] == "remove" {
			n++
			return 1, "temporarily blocked"
		}
		return orig(args...)
	}
	h.conf(`{"enabled":false}`)
	for i := 0; i < 100; i++ {
		h.tk.tick()
	}
	if n != 2 {
		t.Errorf("expected one immediate retry, got %d attempts for the same instant", n)
	}
	h.advance(dnsTKTick)
	h.tk.tick()
	if n != 3 {
		t.Errorf("missed retry after first interval: %d", n)
	}
	if wait := h.tk.effectiveTickInterval(); wait != 2*dnsTKTick {
		t.Errorf("idle timer not backed off: %s", wait)
	}
	h.advance(dnsTKTick)
	h.tk.tick()
	if n != 3 {
		t.Errorf("backoff did not increase: %d", n)
	}
	h.tk.runScript = orig
	h.advance(dnsTKTick)
	h.tk.tick()
	if st, on := h.state(); on || st != "off" || h.present || h.tk.fwd != nil {
		t.Fatalf("did not recover: state=%s on=%v", st, on)
	}
}

//go:build linux || android

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func limitTestDevices(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "data", "devices.json"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestLimitSkipStaleOrAmbiguousWithoutTouchingTC(t *testing.T) {
	for _, mode := range []string{"offline", "expired", "future", "expired-file", "foreign-iface", "duplicate-ip", "bad-mac", "corrupt", "null", "legacy-grep", "cleanup"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			if err := rulesStore.SetDeviceField(dir, hnc08MAC, "limit_pending_sync", true); err != nil {
				t.Fatal(err)
			}
			now := time.Now().Unix()
			row := func(extra string) string { return fmt.Sprintf("{%q:{\"ip\":%q,%s}}", hnc08MAC, hnc08IP, extra) }
			flat := hnc08MAC + " " + hnc08IP + " " + hnc08Iface + "\n"
			switch mode {
			case "offline":
				limitTestDevices(t, dir, row("\"online\":false"))
			case "expired":
				limitTestDevices(t, dir, row(fmt.Sprintf("\"last_seen\":%d", now-91)))
			case "future":
				limitTestDevices(t, dir, row(fmt.Sprintf("\"last_seen\":%d", now+60)))
			case "expired-file":
				old := time.Now().Add(-2 * time.Minute)
				if err := os.Chtimes(filepath.Join(dir, "data", "devices.json"), old, old); err != nil {
					t.Fatal(err)
				}
			case "foreign-iface":
				limitTestDevices(t, dir, row("\"iface\":\"wlan99\""))
			case "duplicate-ip":
				limitTestDevices(t, dir, fmt.Sprintf("{%q:{\"ip\":%q,\"online\":true},\"02:5a:00:00:00:78\":{\"ip\":%q,\"online\":true}}", hnc08MAC, hnc08IP, hnc08IP))
			case "bad-mac":
				limitTestDevices(t, dir, row("\"mac\":\"02:5a:00:00:00:78\""))
			case "corrupt":
				limitTestDevices(t, dir, "{")
			case "null":
				limitTestDevices(t, dir, "null")
			case "legacy-grep":
				if err := os.Remove(filepath.Join(dir, "data", "devices.json")); err != nil {
					t.Fatal(err)
				}
				flat = "bad " + hnc08MAC + " extra\n"
			case "cleanup":
				mockScriptExit(t, dir, "cleanup_rules.marker", strconv.FormatInt(now, 10))
			}
			mockScriptExit(t, dir, "devices.flat", flat)
			if mode != "cleanup" {
				if got := readLiveDeviceIPv4Map(dir)[hnc08MAC]; got != "" {
					t.Errorf("unsafe full restore target %q", got)
				}
				if ip, on := isDeviceCurrentlyOnlineForLimit(dir, hnc08Iface, hnc08MAC); on || ip != "" {
					t.Errorf("accepted unconfirmed device %q on=%v", ip, on)
				}
			}
			if n := syncPendingOnlineDeviceLimits(dir); n != 0 || k.countUpserts(0)+k.countDeletes(0) != 0 {
				t.Errorf("replayed pending limit: n=%d", n)
			}
			checkSchedule(t, dir, true, "")
		})
	}
}

func TestLimitOfflineTargetNotReusedForIPv6Only(t *testing.T) {
	_, dir, _ := hnc08Env(t)
	limitTestDevices(t, dir, fmt.Sprintf("{%q:{\"online\":true},\"02:5a:00:00:00:78\":{\"ip\":%q,\"online\":true}}", hnc08MAC, hnc08IP))
	nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{"2001:db8::5"} }
	if ip, on := isDeviceCurrentlyOnlineForLimit(dir, hnc08Iface, hnc08MAC); !on || ip != "" {
		t.Fatalf("IPv6-only eligibility: %q %v", ip, on)
	}
	if got := readLiveDeviceIPv4Map(dir); got[hnc08MAC] != "" || got["02:5a:00:00:00:78"] != hnc08IP {
		t.Fatalf("address ownership %v", got)
	}
}

func TestLimitLiveSourceUnknownVersusEmpty(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"data", "run"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (map[string]limitLiveDevice, error) { return readLimitLiveDevices(dir, hnc08Iface, time.Now()) }
	if m, e := read(); !os.IsNotExist(e) || m != nil {
		t.Fatalf("missing source treated as empty: %v %v", m, e)
	}
	mockScriptExit(t, dir, "devices.flat", hnc08MAC+"\t"+hnc08IP+"\t"+hnc08Iface+"\n")
	if m, e := read(); e != nil || m[hnc08MAC] != (limitLiveDevice{IP: hnc08IP, Online: true}) {
		t.Fatalf("legacy source: %v %v", m, e)
	}
	limitTestDevices(t, dir, "{}")
	if m, e := read(); e != nil || m == nil || len(m) != 0 {
		t.Fatalf("empty source leaked stale values: %v %v", m, e)
	}
	limitTestDevices(t, dir, "{")
	if m, e := read(); e == nil || m != nil {
		t.Fatalf("broken source treated as current: %v %v", m, e)
	}
}

func TestLimitReceiptRequiresRealReadback(t *testing.T) {
	for _, op := range []string{"limit", "clear"} {
		for _, receipt := range []string{"ok", "ok limit_verified=10", "ok old_limit_verified=1", "ok limit_verified=0 limit_verified=1"} {
			t.Run(op+"_"+strings.ReplaceAll(receipt, " ", "_"), func(t *testing.T) {
				dir, _ := limitScriptEnv(t)
				if err := os.WriteFile(filepath.Join(dir, "bin", "apply_device_rule.sh"), []byte("echo '"+receipt+"'\n"), 0700); err != nil {
					t.Fatal(err)
				}
				p := map[string]string{"mac": hnc08MAC, "rate_down": "10mbit", "rate_up": "2mbit"}
				var r actionResp
				if op == "clear" {
					r = actionRuleClear(dir, p)
				} else {
					r = actionRuleSet(dir, p)
				}
				if r.OK || r.Status != actionStatusPartial {
					t.Fatalf("unverified %s acknowledged: %+v", op, r)
				}
				if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); err != nil {
					t.Fatalf("missing repair marker: %v", err)
				}
				if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
					t.Fatalf("lost state %s/%s", dn, up)
				}
			})
		}
	}
}

// 过期或破损与一份可信的空表含义不同。提交前拒绝，无须制造“回滚失败”。
func TestLimitClearIncompleteSnapshot620(t *testing.T) {
	for _, backend := range []string{"native", "script"} {
		for _, kind := range []string{"expired", "corrupt", "ahead", "empty"} {
			t.Run(backend+"/"+kind, func(t *testing.T) {
				var dir, trace string
				var k *hnc08Kernel
				calls := 0
				if backend == "native" {
					k, dir, _ = hnc08Env(t)
					trace = hnc08Script(t, dir, 1)
					nlPipeFirewallOnlyFn = func(_, _, _, _ string, _ int, _, _ bool) error { calls++; return nil }
				} else {
					dir, trace = limitScriptEnv(t)
				}
				path := filepath.Join(dir, "data", "devices.json")
				switch kind {
				case "corrupt":
					limitTestDevices(t, dir, "{")
				case "empty":
					limitTestDevices(t, dir, "{}")
				default:
					when := time.Now().Add(-2 * time.Minute)
					if kind == "ahead" {
						when = time.Now().Add(time.Minute)
					}
					if err := os.Chtimes(path, when, when); err != nil {
						t.Fatal(err)
					}
				}
				p := map[string]string{"mac": hnc08MAC}
				r := actionRuleClear(dir, p)
				if kind == "empty" {
					if !r.OK {
						t.Fatalf("有效空表应能撤销旧限速 %+v", r)
					}
					return
				}
				if r.OK || r.Error != "conflict" || r.Status != actionStatusFailed || actionHTTPStatus(r) != 409 ||
					calls != 0 || (k != nil && k.countUpserts(0)+k.countDeletes(0) != 0) || hnc08ScriptCalls(trace) != "" {
					t.Fatalf("设备快照无效时进入写路径或伪报部分结果 %+v fw=%d trace=%q", r, calls, hnc08ScriptCalls(trace))
				}
				if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); !os.IsNotExist(err) {
					t.Fatal("未改动不应生成恢复标记", err)
				}
				if down, up := hnc08Cfg(t, dir); down != "10" || up != "2" {
					t.Fatalf("破坏原策略 %s/%s", down, up)
				}
				hnc08Online(t, dir)
				if again := actionRuleClear(dir, p); !again.OK {
					t.Fatalf("刷新设备清单后不能撤销 %+v", again)
				}
			})
		}
	}
}

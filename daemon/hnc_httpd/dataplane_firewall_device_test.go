//go:build linux || android

package main

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func deviceTableLab(t *testing.T) (string, *fwLab) {
	t.Helper()
	dir := setupNativeTierTestEnv(t, "wlan2")
	w := installFWLab(t)
	resolver, has, stack, collect := nlResolveRestoreBinFn, ifaceHasIPv6AddrFn, ipv6StackStateFn, nativeCollectDevIPv6Fn
	resolveIdx, dump, delay, commit := v6ResolveIfaceIndexFn, nativeDumpIPv6NeighFn, fwCompensateDelayFn, nlFirewallCommitFn
	t.Cleanup(func() {
		waitFirewallCompensationIdle()
		nlResolveRestoreBinFn, ifaceHasIPv6AddrFn, ipv6StackStateFn, nativeCollectDevIPv6Fn = resolver, has, stack, collect
		v6ResolveIfaceIndexFn, nativeDumpIPv6NeighFn, fwCompensateDelayFn, nlFirewallCommitFn = resolveIdx, dump, delay, commit
	})
	nlResolveRestoreBinFn = v6ResolveRestoreBinFn
	ipv6StackStateFn = func() string { return fwStackEnabled }
	ifaceHasIPv6AddrFn = func(string) (bool, bool) { return true, true }
	nativeCollectDevIPv6Fn = func(_, _, _ string) []string { return []string{"2001:db8::5"} }
	fwCompensateDelayFn = func(int) time.Duration { return 0 }
	return dir, w
}

func TestDeviceFW620CommitNeedsReadback(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{{"", ""}, {"silent", "v4_mangle"}, {"lost-hook", "v6_filter"}, {"v4-filter", "v4_filter"}, {"unreadable", "v4_filter"}} {
		t.Run(tc.mode, func(t *testing.T) {
			dir, w := deviceTableLab(t)
			w.mode = tc.mode
			r := commitDeviceFirewallNative(dir, "wlan2", hnc01MAC, "192.168.43.55", 5, true, true)
			if got := strings.Join(r.missingRequired(true, true), ","); got != tc.want {
				t.Fatalf("missing=%q want=%q commit=%+v", got, tc.want, r)
			}
			if tc.mode == "unreadable" && strings.Contains(w.tables["iptables filter"], " -j DROP") {
				t.Fatal("rewrote unreadable table")
			}
		})
	}
}

func TestDeviceFW620NoForeignChain(t *testing.T) {
	for _, tc := range []string{"suffix", "reference", "duplicate"} {
		t.Run(tc, func(t *testing.T) {
			dir, w := deviceTableLab(t)
			before := w.tables["iptables filter"]
			switch tc {
			case "suffix":
				before = strings.ReplaceAll(before, "HNC_CTRL", "HNC_CTRL_EXTERNAL")
			case "reference":
				before += "-N OTHER\n-A OTHER -j HNC_CTRL\n"
			case "duplicate":
				before += "-A FORWARD -j HNC_CTRL\n"
			}
			w.tables["iptables filter"] = before
			if ensureFirewallBaseHooksLinked() {
				t.Error("unsafe hook accepted")
			}
			r := commitDeviceFirewallNative(dir, "wlan2", hnc01MAC, "", 5, false, true)
			if r.requiredOK(false, true) || w.tables["iptables filter"] != before {
				t.Fatalf("modified or accepted unsafe hook: %+v", r)
			}
		})
	}
}

func TestDeviceFW620BrokenIPv6PreservesPrevious(t *testing.T) {
	for _, mode := range []string{"denied", "recreated", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			dir, w := deviceTableLab(t)
			before := w.tables["ip6tables filter"] + "-A HNC_CTRL -s 2001:db8::19/128 -j DROP\n"
			w.tables["ip6tables filter"] = before
			nativeCollectDevIPv6Fn = nil
			idx := 42
			v6ResolveIfaceIndexFn = func(string) (int, error) { return idx, nil }
			nativeDumpIPv6NeighFn = func(map[int]bool) (map[string][]net.IP, error) {
				if mode == "disabled" {
					t.Fatal("unnecessary IPv6 dump")
				}
				if mode == "denied" {
					return nil, errors.New("permission denied")
				}
				idx++
				return map[string][]net.IP{}, nil
			}
			if mode == "disabled" {
				ipv6StackStateFn = func() string { return fwStackDisabled }
			}
			r := commitDeviceFirewallNative(dir, "wlan2", hnc01MAC, "", 5, true, true)
			if r.requiredOK(true, true) != (mode == "disabled") || r.V4Filter.State != actionStepApplied || w.tables["ip6tables filter"] != before {
				t.Fatalf("unconfirmed IPv6 must preserve prior rules while applying v4: %+v", r)
			}
		})
	}
}

func TestDeviceFW620ClearMissingWrite(t *testing.T) {
	dir, w := deviceTableLab(t)
	w.tables["iptables mangle"] += "-A HNC_MARK -s 192.168.43.55/32 -j MARK --set-xmark 0x850000/0xff0000\n"
	w.mode = "silent"
	if err := pipeFirewallOnly(dir, "wlan2", hnc01MAC, "", 5, false, false); err == nil {
		t.Fatal("old marking rule still present after successful clear")
	}
}

func TestDeviceFW620NoStaleIP(t *testing.T) {
	dir, w := deviceTableLab(t)
	const old = "192.168.43.55"
	if err := rulesStore.SetDeviceField(dir, hnc01MAC, "ip", old); err != nil {
		t.Fatal(err)
	}
	if r := tryNativeBlacklistSetEx(dir, hnc01MAC, true); !r.OK {
		t.Fatalf("MAC-only block failed %+v", r)
	}
	check := func() {
		t.Helper()
		ip, _ := rulesStore.GetDeviceField(dir, hnc01MAC, "blocked_ip")
		table := w.tables["iptables filter"]
		if ip != "" || strings.Contains(table, old) || !strings.Contains(strings.ToLower(table), hnc01MAC) {
			t.Fatalf("old address reused blocked_ip=%q table=%q", ip, table)
		}
	}
	check()
	scheduleFirewallCompensation(dir, hnc01MAC, true)
	waitFirewallCompensationIdle()
	check()
}

// 进程间 JSON 锁只在读改写期间持有。执行命令的间隙可能有其他配置写者。
func TestDeviceFW620ConflictCannotRollBackNewerIntent(t *testing.T) {
	dir, _ := deviceTableLab(t)
	nlFirewallCommitFn = func(dir, iface, mac, ip string, mid int, mark, block bool) fwCommitResult {
		if err := rulesStore.SetDeviceField(dir, mac, "blocked_ip", "192.168.43.41"); err != nil {
			t.Fatal(err)
		}
		return synthesizeFirewallResult(errors.New("filter commit failed"), mark, block)
	}
	res := tryNativeBlacklistSetEx(dir, hnc01MAC, true)
	ip, _ := rulesStore.GetDeviceField(dir, hnc01MAC, "blocked_ip")
	if res.OK || !res.Partial || res.RolledBack || ip != "192.168.43.41" || !rulesStore.IsBlacklisted(dir, hnc01MAC) {
		t.Fatalf("overwrote a newer update or claimed rollback: %+v ip=%q", res, ip)
	}
}

func TestDeviceFW620ShellNeedsStoredAndKernelProof(t *testing.T) {
	for _, mode := range []string{"missing-file", "silent", "wrong-action", "v6-missing", "unreadable", "ok", "clear"} {
		t.Run(mode, func(t *testing.T) {
			dir, w := deviceTableLab(t)
			ensure := nlEnsureFWBaseHooksFn
			nlEnsureFWBaseHooksFn = func() bool { return false }
			t.Cleanup(func() { nlEnsureFWBaseHooksFn = ensure })
			block := mode != "clear"
			if mode != "missing-file" {
				if err := rulesStore.SetBlacklist(dir, hnc01MAC, block); err != nil {
					t.Fatal(err)
				}
			}
			if block {
				for _, bin := range []string{"iptables", "ip6tables"} {
					w.tables[bin+" filter"] += "-A HNC_CTRL -m mac --mac-source " + hnc01MAC + " -j DROP\n"
				}
			}
			if mode == "unreadable" {
				w.mode = "unreadable"
			}
			out := "BLOCKLIST=applied action=bl_add v6=1"
			if mode == "silent" {
				out = ""
			}
			if mode == "wrong-action" || mode == "clear" {
				out = "BLOCKLIST=applied action=bl_del v6=1"
			}
			if mode == "v6-missing" {
				out = "BLOCKLIST=applied action=bl_add v6=0"
			}
			writeFileT(t, dir+"/bin/apply_device_rule.sh", "#!/bin/sh\necho '"+out+"'\nexit 0\n")
			r := applyBlacklistAction(dir, hnc01MAC, block)
			success := mode == "ok" || mode == "clear"
			if r.OK != success || (r.Status == actionStatusVerified) != success {
				t.Fatalf("shell action missing a required result: %+v", r)
			}
		})
	}
}

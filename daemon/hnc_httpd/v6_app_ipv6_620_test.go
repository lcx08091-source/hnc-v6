//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	app6MarkPath620 = "app_limits.ip6"
	app6Mangle620   = "ip6tables mangle"
	app6Filter620   = "ip6tables filter"
)

func app6RestoreLab620(t *testing.T) (*server, *fwLab, string) {
	t.Helper()
	s, _, _ := nativeCapacityTestEnv(t)
	dir := s.hncDir
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"aa:bb:cc:dd:ee:11":{"mark_id":2,"limit_enabled":true,"down_mbps":20}}}`)
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"aa:bb:cc:dd:ee:11":{"ip":"192.168.43.21","online":true}}`)
	return s, installFWLab(t), filepath.Join(dir, "run", app6MarkPath620)
}

func app6Marker620(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
}

func app6ExpectRetry620(t *testing.T, dir string, r V6NativeRestoreReport, err error) {
	t.Helper()
	if err == nil || r.Complete || r.FirewallUpdated || r.DevicesRestored != 0 || len(r.Warnings) == 0 {
		t.Fatalf("unverified IPv6 application cleanup reported as complete: %+v err=%v", r, err)
	}
	for _, name := range []string{app6MarkPath620, "tc_restore_pending", "app_limit.dirty"} {
		if _, e := os.Lstat(filepath.Join(dir, "run", name)); e != nil {
			t.Errorf("missing %s: %v", name, e)
		}
	}
}

// 双栈切回纯 IPv4 后，应用清理不再以设备链完整或 ip6tables-restore 可用为前提。
func TestNativeAppIPv6Restore620(t *testing.T) {
	for _, mode := range []string{"v4-only", "stack-disabled", "already-clean", "missing-v6", "external-reference", "silent-delete", "partial-cleanup", "short-table", "replaced"} {
		t.Run(mode, func(t *testing.T) {
			s, w, path := app6RestoreLab620(t)
			app6Marker620(t, path)
			dir := filepath.Dir(path)
			qos := filepath.Join(dir, "app_qos.ip6")
			app6Marker620(t, qos)
			for _, n := range []string{"app_limits.full_state.sig", "app_limits.applied.sig"} {
				writeFileT(t, filepath.Join(dir, n), "old\n")
			}
			if mode == "stack-disabled" {
				ipv6StackStateFn = func() string { return fwStackDisabled }
			} else {
				ifaceHasIPv6AddrFn = func(string) (bool, bool) { return false, true }
			}
			resolve := v6ResolveRestoreBinFn
			v6ResolveRestoreBinFn = func(bin string) string {
				if bin == "ip6tables-restore" {
					t.Fatal("unexpected IPv6 restore on a disabled family")
				}
				return resolve(bin)
			}
			if mode == "missing-v6" {
				w.mode = "missing-v6"
			}
			// 保留设备规则、其他组件及相似名字；栈关闭时也允许不存在设备挂点。
			w.tables[app6Mangle620] += "-N HNC_AL_C100\n-N HNC_APP_QOS\n-A HNC_MARK -j RETURN\n"
			w.tables[app6Filter620] += "-A HNC_CTRL -j RETURN\n"
			if mode == "stack-disabled" {
				w.tables[app6Mangle620] = "-P FORWARD ACCEPT\n-P POSTROUTING ACCEPT\n"
				w.tables[app6Filter620] = "-P FORWARD ACCEPT\n"
			}
			cleanMangle, cleanFilter := w.tables[app6Mangle620], w.tables[app6Filter620]
			if mode != "already-clean" {
				w.tables[app6Mangle620] += "-N HNC_APP_LIMIT_UP\n-N HNC_APP_LIMIT_DOWN\n-N HNC_AL_C1\n-A FORWARD -j HNC_APP_LIMIT_UP\n-A POSTROUTING -j HNC_APP_LIMIT_DOWN\n-A HNC_APP_LIMIT_UP -j HNC_AL_C1\n"
				w.tables[app6Filter620] += "-N HNC_QUIC_APPLIM\n-A FORWARD -j HNC_QUIC_APPLIM\n-A HNC_QUIC_APPLIM -j DROP\n"
			}
			const external = "-A HNC_CTRL -j HNC_QUIC_APPLIM\n"
			if mode == "external-reference" {
				w.tables[app6Filter620] += external
			}
			if mode == "partial-cleanup" {
				w.mode = "failed-cleanup"
			}
			beforeMangle, beforeFilter := w.tables[app6Mangle620], w.tables[app6Filter620]
			replaced := false
			readCount := 0
			nativeIptCmdRunner = func(bin string, args ...string) (string, error) {
				cmd := strings.Join(args, " ")
				if filepath.Base(bin) == "ip6tables" {
					if mode == "short-table" && strings.HasSuffix(cmd, "-t filter -S") {
						readCount++
						if readCount == 2 {
							return "-N HNC_CTRL\n", nil
						}
					}
					if mode == "silent-delete" && strings.HasSuffix(cmd, "-X HNC_QUIC_APPLIM") {
						return "", nil
					}
					if mode == "replaced" && !replaced && strings.Contains(cmd, " -D ") {
						replaced = true
						app6Marker620(t, path+".new")
						if err := os.Rename(path+".new", path); err != nil {
							t.Fatal(err)
						}
					}
				}
				return w.run(bin, args...)
			}
			rep, err := s.NativeFullRestoreV6()
			switch mode {
			case "v4-only", "stack-disabled", "already-clean":
			default:
				app6ExpectRetry620(t, s.hncDir, rep, err)
				if (mode == "external-reference" || mode == "missing-v6") && (beforeMangle != w.tables[app6Mangle620] || beforeFilter != w.tables[app6Filter620]) {
					t.Fatal("modified IPv6 before both table preflights succeeded")
				}
				if mode == "replaced" && (!replaced || !strings.Contains(w.tables[app6Mangle620], "-N HNC_AL_C1\n")) {
					t.Fatal("lost receipt did not stop subsequent writes")
				}
				// 恢复依赖并在原状态重试，即使第一轮只成功摘除了部分链也必须收尾。
				w.mode = ""
				w.tables[app6Filter620] = strings.TrimSuffix(w.tables[app6Filter620], external)
				nativeIptCmdRunner = w.run
				rep, err = s.NativeFullRestoreV6()
			}
			if err != nil || !rep.Complete || !rep.FirewallUpdated || rep.IPv6Skipped == "" || rep.DevicesRestored != 1 {
				t.Fatalf("unverified retry: %+v err=%v calls=%v", rep, err, w.calls)
			}
			for _, n := range []string{app6MarkPath620, "app_limits.full_state.sig", "app_limits.applied.sig"} {
				if _, e := os.Lstat(filepath.Join(dir, n)); !os.IsNotExist(e) {
					t.Errorf("stale %s: %v", n, e)
				}
			}
			if b, e := os.ReadFile(qos); e != nil || string(b) != "1\n" {
				t.Errorf("independent app QoS marker modified: %v", e)
			}
			if w.tables[app6Mangle620] != cleanMangle || w.tables[app6Filter620] != cleanFilter {
				t.Fatalf("unrelated rules changed or old app chains retained:\n%s\n%s", w.tables[app6Mangle620], w.tables[app6Filter620])
			}
			if strings.Contains(strings.Join(w.calls, "\n"), "ip6tables restore") {
				t.Fatal("unexpected IPv6 payload")
			}
		})
	}
}

func TestNativeAppIPv6NoReceipt620(t *testing.T) {
	s, w, _ := app6RestoreLab620(t)
	ipv6StackStateFn = func() string { return fwStackDisabled }
	resolve := v6ResolveRestoreBinFn
	v6ResolveRestoreBinFn = func(name string) string {
		if strings.HasPrefix(name, "ip6tables") {
			t.Fatal("IPv4-only device must not need IPv6 tools")
		}
		return resolve(name)
	}
	w.tables[app6Mangle620] += "-N HNC_APP_LIMIT_UP\n"
	before := w.tables[app6Mangle620]
	rep, err := s.NativeFullRestoreV6()
	if err != nil || !rep.Complete || rep.IPv6Skipped == "" || w.tables[app6Mangle620] != before {
		t.Fatalf("unexpected inactive-family access: %+v %v", rep, err)
	}
}

func TestNativeAppIPv6InvalidReceipt620(t *testing.T) {
	for _, mode := range []string{"missing-newline", "extra-byte", "wrong-value", "mode", "symlink", "hardlink", "directory"} {
		t.Run(mode, func(t *testing.T) {
			s, w, path := app6RestoreLab620(t)
			ipv6StackStateFn = func() string { return fwStackDisabled }
			app6Marker620(t, path+".target")
			var e error
			switch mode {
			case "symlink":
				e = os.Symlink(path+".target", path)
			case "hardlink":
				e = os.Link(path+".target", path)
			case "directory":
				e = os.Mkdir(path, 0700)
			case "mode":
				app6Marker620(t, path)
				e = os.Chmod(path, 0644)
			default:
				text := map[string]string{"missing-newline": "1", "extra-byte": "1\n\n", "wrong-value": "0\n"}[mode]
				e = os.WriteFile(path, []byte(text), 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			rep, err := s.NativeFullRestoreV6()
			app6ExpectRetry620(t, s.hncDir, rep, err)
			for _, cmd := range w.calls {
				if !strings.HasSuffix(cmd, " -S") {
					t.Fatalf("invalid marker allowed %s", cmd)
				}
			}
			if b, e := os.ReadFile(path + ".target"); e != nil || string(b) != "1\n" {
				t.Fatal("changed marker link target")
			}
		})
	}
}

// 仅应用 IPv4 目标也会安装 IPv6 应用入口。提交中断时不能等到成功回执才登记。
func TestNativeAppIPv6Publication620(t *testing.T) {
	for _, mode := range []string{"interrupted", "verified", "legacy-interrupted"} {
		t.Run(mode, func(t *testing.T) {
			s, w, path := app6RestoreLab620(t)
			const mac = "aa:bb:cc:dd:ee:11"
			if mode == "legacy-interrupted" {
				w.tables[app6Mangle620] += "-N HNC_AL_C1\n"
				w.mode = "failed-cleanup"
			} else {
				holdDPISession620(t, s.hncDir)("ready", time.Now().Add(-2*time.Second).UnixNano())
				writeFileT(t, filepath.Join(s.hncDir, "run", "ip_app_map.flat"), "203.0.113.88\tvideo\t"+mac+"\n")
				writeFileT(t, filepath.Join(s.hncDir, "data", "app_limits.flat"), mac+" video 2\n")
			}
			reached := false
			nativePipeRestoreExecFn = func(bin string, args []string, payload []byte, budget time.Duration) error {
				if filepath.Base(bin) == "ip6tables-restore" && bytes.Contains(payload, []byte(":HNC_APP_LIMIT_UP ")) {
					reached = true
					st, e := os.Lstat(path)
					b, readErr := os.ReadFile(path)
					if e != nil || readErr != nil || st.Mode() != 0600 || string(b) != "1\n" {
						t.Fatal("missing canonical receipt before IPv6 application submit")
					}
					if mode == "interrupted" {
						return errors.New("fixture rejected application payload")
					}
				}
				return w.apply(bin, args, payload, budget)
			}
			// 防火墙核验完成后主动停止，不向宿主发任何子树变更。
			stop := errors.New("fixture stop before kernel subtree")
			v6CleanupOwnedHTBFn = func(_, _ string, _, _ int, _ bool, _ map[uint16]bool, _ map[uint16]uint16) (int, error) {
				return 0, stop
			}
			rep, err := s.NativeFullRestoreV6()
			if reached != (mode != "legacy-interrupted") {
				t.Fatalf("unexpected IPv6 application path: %+v %v", rep, err)
			}
			if mode == "verified" {
				if !errors.Is(err, stop) || !rep.FirewallUpdated || rep.Complete {
					t.Fatalf("firewall expected before fixture stop: %+v %v", rep, err)
				}
				if b, e := os.ReadFile(path); e != nil || string(b) != "1\n" {
					t.Fatal("active receipt discarded after verification")
				}
			} else {
				app6ExpectRetry620(t, s.hncDir, rep, err)
			}
		})
	}
}

// 第一条命令已被内核接收，在下一条命令之前另一个事务取得锁。
func TestNativeAppIPv6Lease620(t *testing.T) {
	s, w, path := app6RestoreLab620(t)
	ipv6StackStateFn = func() string { return fwStackDisabled }
	app6Marker620(t, path)
	w.tables[app6Mangle620] += "-N HNC_APP_LIMIT_UP\n-A FORWARD -j HNC_APP_LIMIT_UP\n"
	owner := filepath.Join(s.hncDir, "run", "tc_action.lock", "owner")
	const replacement = "1 replacement 1\n"
	switched := false
	nativeIptCmdRunner = func(bin string, args ...string) (string, error) {
		cmd := strings.Join(args, " ")
		out, err := w.run(bin, args...)
		if !switched && err == nil && filepath.Base(bin) == "ip6tables" && strings.Contains(cmd, " -D ") {
			writeFileT(t, owner+".next", replacement)
			if e := os.Rename(owner+".next", owner); e != nil {
				t.Fatal(e)
			}
			switched = true
		}
		return out, err
	}
	rep, err := s.NativeFullRestoreV6()
	app6ExpectRetry620(t, s.hncDir, rep, err)
	if b, e := os.ReadFile(owner); !switched || e != nil || string(b) != replacement {
		t.Fatalf("new owner lost: switched=%t err=%v", switched, e)
	}
	for _, cmd := range w.calls {
		if !strings.HasSuffix(cmd, " -S") && cmd != "ip6tables mangle -D FORWARD -j HNC_APP_LIMIT_UP" {
			t.Fatalf("write after lease loss: %s", cmd)
		}
	}
}

// 两族均启用的删除也要等待原有全量 verify，不能因 -X 返回 0 直接清记录。
func TestNativeAppIPv6ActiveCleanup620(t *testing.T) {
	s, w, path := app6RestoreLab620(t)
	app6Marker620(t, path)
	w.tables[app6Filter620] += "-N HNC_QUIC_APPLIM\n-A FORWARD -j HNC_QUIC_APPLIM\n"
	ignored := false
	nativeIptCmdRunner = func(bin string, args ...string) (string, error) {
		if filepath.Base(bin) == "ip6tables" && strings.HasSuffix(strings.Join(args, " "), "-X HNC_QUIC_APPLIM") {
			ignored = true
			return "", nil
		}
		return w.run(bin, args...)
	}
	rep, err := s.NativeFullRestoreV6()
	app6ExpectRetry620(t, s.hncDir, rep, err)
	if !ignored || !strings.Contains(w.tables[app6Filter620], "-N HNC_QUIC_APPLIM\n") {
		t.Fatal("missing simulated IPv6 delete failure")
	}
	nativeIptCmdRunner = w.run
	rep, err = s.NativeFullRestoreV6()
	if err != nil || !rep.Complete || !rep.FirewallUpdated || rep.IPv6Skipped != "" || strings.Contains(w.tables[app6Filter620], "HNC_QUIC_APPLIM") {
		t.Fatalf("active-family retry failed: %+v err=%v", rep, err)
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		t.Fatalf("receipt retained after verified cleanup: %v", e)
	}
}

// 禁用协议族不能把空白、截断、冲突或非法内置策略视作已证明没有残留。
func TestNativeAppIPv6Policy620(t *testing.T) {
	const normal = "-P FORWARD ACCEPT\n"
	for _, tc := range []struct{ name, key, raw string }{
		{"empty", app6Filter620, ""},
		{"comments-only", app6Filter620, " \n# partial\n"},
		{"missing-forward", app6Filter620, "-P INPUT ACCEPT\n"},
		{"missing-postrouting", app6Mangle620, normal},
		{"truncated", app6Filter620, "-P FORWARD\n"},
		{"invalid-value", app6Filter620, "-P FORWARD REJECT\n"},
		{"invalid-extra", app6Filter620, normal + "-P INPUT QUEUE\n"},
		{"duplicate", app6Filter620, normal + normal},
		{"conflict", app6Mangle620, normal + "-P POSTROUTING ACCEPT\n-P POSTROUTING DROP\n"},
		{"unknown-policy", app6Filter620, normal + "-P HNC_CTRL ACCEPT\n"},
		{"redeclared-policy", app6Filter620, normal + "-N FORWARD\n"},
		{"undeclared-chain", app6Filter620, normal + "-A HNC_QUIC_APPLIM -j DROP\n"},
		{"valid-drop", app6Filter620, "-P FORWARD DROP\n-P INPUT ACCEPT\n-P OUTPUT DROP\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, w, path := app6RestoreLab620(t)
			ipv6StackStateFn = func() string { return fwStackDisabled }
			app6Marker620(t, path)
			w.tables[app6Mangle620] += "-N HNC_APP_LIMIT_UP\n-A FORWARD -j HNC_APP_LIMIT_UP\n"
			w.tables[tc.key] = tc.raw
			rep, err := s.NativeFullRestoreV6()
			if tc.name == "valid-drop" {
				if err != nil || !rep.Complete || !rep.FirewallUpdated || w.tables[tc.key] != tc.raw {
					t.Fatalf("valid DROP policy: %+v %v", rep, err)
				}
				if _, e := os.Lstat(path); !os.IsNotExist(e) {
					t.Fatalf("receipt not consumed: %v", e)
				}
				return
			}
			app6ExpectRetry620(t, s.hncDir, rep, err)
			for _, cmd := range w.calls {
				if !strings.HasSuffix(cmd, " -S") {
					t.Fatalf("mutation despite invalid policy image: %s", cmd)
				}
			}
		})
	}
}

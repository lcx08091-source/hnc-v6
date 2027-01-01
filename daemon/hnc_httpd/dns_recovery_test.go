package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func dnsTickAfter(h *tkHarness, d time.Duration) {
	h.advance(d)
	h.tk.tick()
}

func TestDNSRetrySelectsAvailableResolver(t *testing.T) {
	for _, mode := range []string{"auto", "custom"} {
		t.Run(mode, func(t *testing.T) {
			h := dnsActive620(t)
			if mode == "custom" {
				if r := actionDNSTakeoverSet(h.s, map[string]string{"upstream": "127.0.0.1"}); !r.OK {
					t.Fatal(r)
				}
			}
			gatewayDown := true
			var gateway, system int
			h.tk.systemDNS = func() []string { return []string{"192.0.2.2"} }
			h.tk.probe = func(addr string, _ time.Duration) (time.Duration, int, error) {
				switch addr {
				case "127.0.0.1:53":
					gateway++
				case "192.0.2.2:53":
					system++
				}
				if gatewayDown && (addr == "127.0.0.1:53" || (!strings.HasSuffix(addr, ":53") && h.tk.fwd.Upstream() == "127.0.0.1:53")) {
					return time.Millisecond, dnsRcodeServFail, nil
				}
				return time.Millisecond, dnsRcodeNXDomain, nil
			}
			dnsTickAfter(h, 10*time.Second)
			dnsTickAfter(h, 59*time.Second)
			if s, active := h.state(); s != "failopen" || active || gateway+system != 0 {
				t.Fatalf("冷却中探测或提前恢复 state=%s gateway=%d system=%d", s, gateway, system)
			}
			dnsTickAfter(h, time.Second)
			m := dnsSnapshot620(t, h)
			if mode == "custom" {
				if m["active"] != false || system != 0 || gateway != 1 {
					t.Fatalf("手动上游故障时不得改用其他上游，gateway=%d system=%d status=%v", gateway, system, m)
				}
				gatewayDown = false
				dnsTickAfter(h, 2*time.Minute)
				if m = dnsSnapshot620(t, h); m["healthy"] != true || m["upstream_kind"] != "custom" || system != 0 {
					t.Fatalf("自定义上游恢复异常 %v", m)
				}
				return
			}
			if m["healthy"] != true || m["upstream_kind"] != "system" || gateway != 1 || system != 1 {
				t.Fatalf("冷却结束后未重选备用上游 gateway=%d system=%d status=%v", gateway, system, m)
			}
			gatewayDown = false
			dnsTickAfter(h, 61*time.Second)
			if m = dnsSnapshot620(t, h); m["healthy"] != true || m["upstream_kind"] != "tether" {
				t.Fatalf("网关恢复后未切回 %v", m)
			}
		})
	}
}

func TestDNSSameEndpointSelectionMode(t *testing.T) {
	h := dnsActive620(t)
	for _, mode := range []string{"127.0.0.1:53", "auto"} {
		want := "custom"
		if mode == "auto" {
			want = "tether"
		}
		if r := actionDNSTakeoverSet(h.s, map[string]string{"upstream": mode}); !r.OK || r.Status != actionStatusVerified {
			t.Fatal(r)
		}
		for _, step := range []string{"immediate", "later", "restart"} {
			switch step {
			case "later":
				dnsTickAfter(h, 2*time.Minute)
			case "restart":
				for _, enabled := range []string{"false", "true"} {
					if r := actionDNSTakeoverSet(h.s, map[string]string{"enabled": enabled}); !r.OK {
						t.Fatal(r)
					}
				}
			}
			if m := dnsSnapshot620(t, h); m["upstream"] != "127.0.0.1:53" || m["upstream_kind"] != want || m["healthy"] != true {
				t.Fatalf("%s %s 读回上游来源有误 %v", mode, step, m)
			}
		}
	}
}

func TestDNSForceSettingRoundTrip(t *testing.T) {
	h := newTKHarness(t)
	h.conf(`{"enabled":false,"future":{"retain":17},"upstream":"127.0.0.1"}`)
	for _, force := range []bool{false, true, false, false} {
		r := dispatchAction(h.s, "dns_takeover_set", map[string]string{"force_takeover": strconv.FormatBool(force), "upstream": "auto"}, true)
		cfg, raw, err := readDNSTKConf(h.dir)
		m := dnsSnapshot620(t, h)
		if !r.OK || r.Status != actionStatusVerified || err != nil || cfg.ForceTakeover != force || cfg.Upstream != "" ||
			cfg.Enabled || string(raw["future"]) != `{"retain":17}` || m["force_takeover"] != force {
			t.Fatalf("force=%v 回执=%+v 磁盘=%v err=%v 状态=%v", force, r, raw, err, m)
		}
	}
}

// 自检和手工探测均通过转发器的真实回环监听端口。
func TestDNSYieldRestoresListener(t *testing.T) {
	u := startControllableUpstream(t)
	h := newTKHarness(t)
	h.tk.probe = dnsProbe
	script := h.tk.runScript
	proxy := true
	h.tk.runScript = func(args ...string) (int, string) {
		if args[0] == "apply" && proxy {
			if args[1] != "--force" {
				return 0, "DNSTK=yield_tproxy chain=BOX_EXTERNAL"
			}
			args = append([]string{"apply"}, args[2:]...)
		}
		return script(args...)
	}
	r := actionDNSTakeoverSet(h.s, map[string]string{"enabled": "true", "upstream": u.addr})
	if !r.OK || r.Status != actionStatusPendingSync {
		t.Fatal(r)
	}
	dnsTickAfter(h, time.Minute)
	if m := dnsSnapshot620(t, h); m["state"] != "yield_tproxy" || h.tk.fwd != nil {
		t.Fatalf("代理仍在时应继续礼让 %v", m)
	}
	proxy = false
	dnsTickAfter(h, 59*time.Second)
	if s, _ := h.state(); s != "yield_tproxy" || h.tk.fwd != nil {
		t.Fatal("礼让期内提前重新监听")
	}
	dnsTickAfter(h, time.Second)
	m := dnsSnapshot620(t, h)
	if h.tk.fwd == nil || m["healthy"] != true || m["upstream"] != u.addr || h.tk.fwd.Upstream() != u.addr {
		t.Fatalf("同地址重新监听失败 %v", m)
	}
	if _, rc, err := dnsProbe(h.tk.fwd.ListenAddrs()[0], time.Second); err != nil || rc != dnsRcodeNoError {
		t.Fatalf("监听器未正确转发 rc=%d err=%v", rc, err)
	}
	proxy = true
	if r = actionDNSTakeoverSet(h.s, map[string]string{"force_takeover": "true"}); !r.OK || r.Status != actionStatusVerified {
		t.Fatal(r)
	}
	r = actionDNSTakeoverSet(h.s, map[string]string{"force_takeover": "false"})
	if m = dnsSnapshot620(t, h); !r.OK || r.Status != actionStatusPendingSync || m["state"] != "yield_tproxy" || m["force_takeover"] != false || m["upstream"] != "" {
		t.Fatalf("关闭强制接管后应重新礼让 %+v %v", r, m)
	}
}

func TestDNSDefaultNetworkCandidates(t *testing.T) {
	h := newTKHarness(t)
	d := t.TempDir()
	t.Setenv("PATH", d)
	other := "NetworkAgentInfo{ network{101} LinkProperties: {InterfaceName: wlan0 DnsAddresses: [ /192.0.2.11,/192.0.2.12,/192.0.2.13,/192.0.2.14 ]}}\n"
	active := "NetworkAgentInfo{ network{102} LinkProperties: {InterfaceName: rmnet_data0\n DnsAddresses: [ /192.0.2.21,/192.0.2.21,/2001:db8::1,/192.0.2.22,/192.0.2.23,/192.0.2.24 ]}}\n"
	for _, records := range []string{other + active, active + other, other + strings.Replace(active, "{ network{102}", " [MOBILE (LTE) - 102]", 1)} {
		script := "#!/bin/sh\n[ \"$1\" = connectivity ] || exit 1\nprintf '%s' 'Active default network: 102\n" + records + "'\n"
		if err := os.WriteFile(filepath.Join(d, "dumpsys"), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(dnsSystemServers(h.tk.ctx), ","); got != "192.0.2.21,2001:db8::1,192.0.2.22,192.0.2.23" {
			t.Errorf("默认网络地址去重限数失败 %q", got)
		}
	}
	for _, marker := range []string{"none", "102"} {
		if got := parseDumpsysDNS("Active default network: " + marker + "\n" + other); len(got) != 0 {
			t.Errorf("默认网络缺失时串入非默认地址 %v", got)
		}
	}
}

func TestDNSFallbackKeepsRejectedResolverOut(t *testing.T) {
	for _, switched := range []bool{false, true} {
		t.Run("switch="+strconv.FormatBool(switched), func(t *testing.T) {
			h := dnsActive620(t)
			h.tk.systemDNS = func() []string { return []string{"192.0.2.2"} }
			expect := func(kind string) {
				t.Helper()
				got := dnsSnapshot620(t, h)
				if got["healthy"] != true || got["upstream_kind"] != kind {
					t.Fatalf("上游来源=%v，预期 %s，状态=%v", got["upstream_kind"], kind, got["state"])
				}
			}
			expect("tether")
			h.tk.onFakeIPRejected()
			h.tk.tick()
			expect("system")
			if switched {
				h.set(func() { h.netSig = "192.0.2.28|new-uplink" })
				dnsTickAfter(h, 10*time.Second)
			} else {
				dnsTickAfter(h, 61*time.Second)
				expect("system")
				dnsTickAfter(h, 239*time.Second)
			}
			expect("tether")
		})
	}
}

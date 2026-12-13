package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDNSTKNameScope620(t *testing.T) {
	h := newTKHarness(t)
	a, b := "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
	remote := "8.8.4.4"
	observe := func(owner, q string, ttl uint32) {
		h.tk.names.record(dnsAnswerEvent{MAC: owner, QName: q, Ts: h.now, IPs: []dnsRR{{Type: dnsTypeA, Value: remote, TTL: ttl}}})
	}
	observe(a, "one.example.org", 7200)
	m := h.s.loadIPNames()
	if n := m[remote]; n.Name != "one.example.org" || n.Client != a {
		t.Errorf("owner discarded: %+v", n)
	}
	if _, foreign := dpiFlowEvidence(b, "192.0.2.4", remote, nil, m); foreign != nil {
		t.Error("another device consumed the answer")
	}
	h.advance(time.Minute)
	observe(b, "two.example.org", 600)
	if n := dnsSnapshot620(t, h)["ip_names"]; n != float64(0) {
		t.Errorf("count includes an ambiguous mapping: %v", n)
	}
	if n, ok := h.s.loadIPNames()[remote]; ok {
		t.Errorf("ambiguous answer published: %+v", n)
	}
	h.advance(11 * time.Minute)
	if n, ok := h.s.loadIPNames()[remote]; ok {
		t.Errorf("later query inherited older lease: %+v", n)
	}
	h.advance(2 * time.Hour)
	observe(b, "two.example.org", 600)
	if n := h.s.loadIPNames()[remote]; n.Name != "two.example.org" || n.Client != b {
		t.Errorf("lease did not recover: %+v", n)
	}
}

func TestDNSTKMissingMAC620(t *testing.T) {
	h := dnsActive620(t)
	ev := dnsAnswerEvent{QName: "example.org", Ts: h.now, IPs: []dnsRR{{Type: dnsTypeA, Value: "8.8.4.4", TTL: 60}}}
	for _, bad := range []string{"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "ab:00:11:22:33:44", "02:5e:00:01:02:03"} {
		ev.MAC = bad
		h.tk.fwd.onAnswer(ev)
	}
	if h.tk.names.size() != 0 {
		t.Error("unresolved, multicast or synthetic origin became unscoped DNS evidence")
	}
	ev.MAC = "aa:00:11:22:33:44"
	h.tk.fwd.onAnswer(ev)
	if n := h.s.loadIPNames()["8.8.4.4"]; n.Client != ev.MAC {
		t.Errorf("valid owner missing: %+v", n)
	}
}

func TestDNSTKInterfaceOwnership620(t *testing.T) {
	h := dnsActive620(t)
	old := neighArpPath
	defer func() { neighArpPath = old }()
	neighArpPath = filepath.Join(h.dir, "arp")
	table := "IP address HW type Flags HW address Mask Device\n" +
		"192.0.2.11 0x1 0x2 aa:00:11:22:33:01 * wlan2\n" +
		"192.0.2.11 0x1 0x2 aa:00:11:22:33:02 * wlan3\n" +
		"192.0.2.12 0x1 0x2 aa:00:11:22:33:03 * wlan2\n" +
		"192.0.2.12 0x1 0x2 aa:00:11:22:33:04 * wlan2\n" +
		"192.0.2.13 0x1 0x4 aa:00:11:22:33:05 * wlan2\n"
	if err := os.WriteFile(neighArpPath, []byte(table), 0600); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{"192.0.2.11": "aa:00:11:22:33:01", "192.0.2.12": "", "192.0.2.13": ""} {
		if got := h.tk.macOf(net.ParseIP(ip)); got != want {
			t.Errorf("wlan2 %s: got=%q want=%q", ip, got, want)
		}
	}
	h.tk.hotspotIface = func() string { return "wlan3" }
	h.tk.tick()
	if got := h.tk.macOf(net.ParseIP("192.0.2.11")); got != "aa:00:11:22:33:02" {
		t.Errorf("wlan3 kept previous ownership: %q", got)
	}
}

func TestDNSTKRejectResolverLoop620(t *testing.T) {
	h := dnsActive620(t)
	r := actionDNSTakeoverSet(h.s, map[string]string{"upstream": net.JoinHostPort("127.0.0.1", strconv.Itoa(h.tk.port))})
	if r.OK || loadDNSTKConf(h.dir).Upstream != "" {
		t.Errorf("resolver accepted itself as its upstream: %+v", r)
	}
	h.conf("{\"enabled\":true,\"upstream\":\"127.0.0.1:" + strconv.Itoa(h.tk.port) + "\"}")
	h.tk.tick()
	if _, on := h.state(); on || h.present {
		t.Errorf("persisted self-reference applied after reload")
	}
}

func TestDNSTKRecoverV6Listener620(t *testing.T) {
	h := newTKHarness(t)
	h.tk.hotspotSharedTUNHook = func(string) bool { return false }
	h.tk.ifaceAddrs = func(string) ([]string, []string) { return []string{"127.0.0.1"}, []string{"::1"} }
	addr := net.JoinHostPort("::1", strconv.Itoa(h.tk.port))
	busy, err := net.Listen("tcp6", addr)
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer busy.Close()
	h.conf("{\"enabled\":true}")
	h.tk.tick()
	f := h.tk.fwd
	if f == nil || len(f.ListenAddrs()) != 1 || !h.present {
		t.Fatal("expected IPv4-only fallback")
	}
	m := dnsSnapshot620(t, h)
	if a, ok := m["listen"].([]any); !ok || len(a) != 1 {
		t.Fatalf("API claimed unavailable listener: %v", m["listen"])
	}
	busy.Close()
	h.advance(2 * time.Minute)
	h.v6res = "2"
	h.takeCalls()
	h.tk.tick()
	if h.tk.fwd != f || len(f.ListenAddrs()) != 2 || !strings.Contains(strings.Join(h.takeCalls(), ";"), "apply ") {
		t.Errorf("did not promote to dual-stack without dropping IPv4: %v", f.ListenAddrs())
	}
}

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 运行真实脚本和 Go 入口。PATH 只允许文本工具和本测试的模拟命令，
// 不安装 iptables 或 ip6tables，任何未替换的网络命令都无法执行。
func TestDNSTKScriptIntegration620(t *testing.T) {
	h := newTKHarness(t)
	h.tk.hotspotSharedTUNHook = func(string) bool { return false }
	bin := filepath.Join(h.dir, "bin")
	for _, name := range []string{"env", "sh", "awk", "mkdir", "rmdir", "rm", "mv", "cat", "tr", "date", "grep"} {
		path, e := exec.LookPath(name)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.Symlink(path, filepath.Join(bin, name)); e != nil {
			t.Fatal(e)
		}
	}
	install := func(name string, b []byte) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(bin, name), b, 0700); e != nil {
			t.Fatal(e)
		}
	}
	body, e := os.ReadFile("../../bin/dns_takeover.sh")
	if e != nil {
		t.Fatal(e)
	}
	install("dns_takeover.sh", body)
	fake, e := os.ReadFile("../../test/fixtures/dns_takeover_iptables.sh")
	if e != nil {
		t.Fatal(e)
	}
	install("stub.sh", fake)
	install("hnc_env.sh", []byte(`export PATH="$HNC_DIR/bin"
export STUB_DIR="$HNC_DIR/run" IPT_LOG="$HNC_DIR/run/dns-trace"
HNC_IPT="env FAM=4 sh $HNC_DIR/bin/stub.sh"
HNC_IP6T="env FAM=6 sh $HNC_DIR/bin/stub.sh"
`))
	h.tk.runScript = h.tk.runDNSScript
	if r := actionDNSTakeoverSet(h.s, map[string]string{"enabled": "true"}); !r.OK || r.Status != actionStatusVerified {
		t.Fatalf("apply failed: %+v", r)
	}
	readRules := func(tbl string) string {
		t.Helper()
		b, e := os.ReadFile(h.dir + "/run/rules.4." + tbl)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	for _, tbl := range []string{"nat", "filter"} {
		b := strings.ReplaceAll(readRules(tbl), "wlan2", "wlan3")
		if e := os.WriteFile(h.dir+"/run/rules.4."+tbl, []byte(b), 0600); e != nil {
			t.Fatal(e)
		}
	}
	h.tk.tick()
	if nat, filter := readRules("nat"), readRules("filter"); strings.Count(nat, "-i wlan2") != 2 || strings.Count(filter, "-i wlan2") != 2 {
		t.Errorf("stale interface not repaired: %s %s", nat, filter)
	}
	fail := h.dir + "/run/fail.4"
	if e := os.WriteFile(fail, []byte("-D PREROUTING\n"), 0600); e != nil {
		t.Fatal(e)
	}
	r := actionDNSTakeoverSet(h.s, map[string]string{"enabled": "false"})
	if r.OK || r.Status != actionStatusPartial || h.tk.fwd == nil {
		t.Errorf("cleanup incorrectly confirmed: %+v", r)
	}
	if e := os.Remove(fail); e != nil {
		t.Fatal(e)
	}
	h.tk.tick()
	if st, on := h.state(); st != "off" || on || h.tk.fwd != nil || readRules("nat") != "" || readRules("filter") != "" {
		t.Fatalf("retry not verified: state=%s active=%v", st, on)
	}
}

func TestDNSTKRetryV6Rules620(t *testing.T) {
	h := newTKHarness(t)
	h.tk.hotspotSharedTUNHook = func(string) bool { return false }
	h.tk.ifaceAddrs = func(string) ([]string, []string) { return []string{"127.0.0.1"}, []string{"::1"} }
	h.conf("{\"enabled\":true}")
	h.v6res = "unsupported"
	h.tk.tick()
	if h.tk.fwd == nil || len(h.tk.fwd.ListenAddrs()) != 2 {
		t.Skip("IPv6 loopback listener unavailable")
	}
	h.takeCalls()
	h.advance(10 * time.Second)
	h.tk.tick()
	if calls := strings.Join(h.takeCalls(), ";"); strings.Contains(calls, "apply ") {
		t.Error("unsupported IPv6 retried too soon")
	}
	h.v6res = "2"
	h.advance(time.Minute)
	h.tk.tick()
	if h.tk.v6Status != "active" || !strings.Contains(strings.Join(h.takeCalls(), ";"), "apply ") {
		t.Errorf("IPv6 was not promoted: %s", h.tk.v6Status)
	}
}

func TestDNSTKIncompleteV6Counters620(t *testing.T) {
	for _, out := range []string{
		`{"present":true,"pkts":0,"v6_present":true}`,
		`{"present":true,"pkts":0,"v6_present":true,"pkts_v6":null}`,
	} {
		if _, _, ok := parseDNSTKCounters(out); ok {
			t.Errorf("accepted invalid IPv6 counters: %s", out)
		}
	}
	h := dnsActive620(t)
	orig := h.tk.runScript
	h.tk.runScript = func(args ...string) (int, string) {
		if args[0] == "counters" {
			return 0, `{"present":true,"pkts":0,"v6_present":true,"pkts_v6":4}`
		}
		return orig(args...)
	}
	h.tk.tick()
	if calls := strings.Join(h.takeCalls(), ";"); !strings.Contains(calls, "apply ") {
		t.Error("unexpected IPv6 rules were left in place")
	}
}

func TestDNSTKLoopShutdown620(t *testing.T) {
	h := dnsActive620(t)
	h.tk.tickInterval = time.Hour
	stop, done := make(chan struct{}), make(chan struct{})
	defer close(stop)
	go func() { defer close(done); h.s.DNSTakeoverLoop(stop) }()
	deadline := time.Now().Add(2 * time.Second)
	for !h.tk.IsTickerActive() {
		if time.Now().After(deadline) {
			t.Fatal("loop never started")
		}
		time.Sleep(time.Millisecond)
	}
	h.tk.Shutdown()
	select {
	case <-done:
		if h.tk.IsTickerActive() {
			t.Fatal("ticker alive after shutdown")
		}
	case <-time.After(time.Second):
		t.Fatal("loop did not stop when controller shut down")
	}
}

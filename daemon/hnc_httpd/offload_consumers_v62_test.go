package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Read-only host identity for a synthetic hotspot.
func testGuardSnapshot(t *testing.T, dir string, now time.Time) map[string]any {
	t.Helper()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:lo")
	g := map[string]any{
		"boot_id": strings.TrimSpace(string(boot)), "iface": "lo", "ifindex": sysIfindex("lo"), "mode": "auto",
		"last_check": now.Unix(), "sample_available": true, "sample_reason": "tether_bpf_active",
		"offload_state": "ACTIVE", "fallback_active": true, "slowpath": "ok", "tether_offload_disabled": true,
	}
	writeFileT(t, offloadGuardPath(dir), clsactReportText(g))
	return g
}
func TestCurrentOffloadConsumers(t *testing.T) {
	dir := t.TempDir()
	g := testGuardSnapshot(t, dir, time.Now())
	probe := func() map[string]any {
		m := map[string]any{"offload_hint": true, "offload_evidence": []any{"tethering"}}
		return normalizeDPIProbeOffloadHint(dir, m).(map[string]any)
	}
	if got := probe(); got["offload_hint"] != true || got["offload_sample_available"] != true {
		t.Errorf("active traffic hidden by settings: %+v", got)
	}
	for k, v := range map[string]any{"boot_id": "bad", "iface": "wlan2", "ifindex": 0, "sample_available": false, "last_check": 1} {
		prev := g[k]
		g[k] = v
		writeFileT(t, offloadGuardPath(dir), clsactReportText(g))
		got := probe()
		if got["offload_hint"] != false || got["offload_sample_available"] != false || got["offload_static_hint"] != true {
			t.Errorf("%s=%v accepted as current evidence: %+v", k, v, got)
		}
		g[k] = prev
	}
}

func TestQUICRequiresForwardAndScopedRule(t *testing.T) {
	const chain = "-N HNC_QUIC\n"
	const jump = "-A FORWARD -j HNC_QUIC\n"
	const reject = "-A HNC_QUIC -i wlan2 -p udp -m udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable\n"
	const drop = "-A HNC_QUIC -i wlan2 -p udp --dport 443 -j DROP\n"
	for _, table := range []string{
		"", chain + jump, chain + reject, chain + jump + "-A OTHER -p udp --dport 443 -j DROP",
		chain + jump + strings.Replace(drop, "443", "1443", 1),
		chain + jump + strings.Replace(drop, "udp", "tcp", 1),
		chain + jump + strings.Replace(drop, "--dport", "--sport", 1),
		chain + jump + strings.Replace(drop, "DROP", "ACCEPT", 1),
		chain + jump + strings.Replace(drop, "wlan2", "wlan3", 1),
		chain + jump + strings.Replace(drop, "-p udp", "-s fd00::1 -p udp", 1),
		chain + jump + "-A HNC_QUIC -j RETURN\n" + drop,
		chain + "-A FORWARD -j ACCEPT\n" + jump + drop,
	} {
		if dpCheckIPv6QUICControlled(true, table, "wlan2") {
			t.Errorf("false QUIC claim for %q", table)
		}
	}
	for _, table := range []string{chain + jump + reject, chain + jump + drop} {
		if !dpCheckIPv6QUICControlled(true, table, "wlan2") {
			t.Errorf("valid rule rejected: %s", table)
		}
	}
}

func TestGuardWindowSameNameRestart(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	testGuardSnapshot(t, dir, now)
	env := realDPVerifyEnv(&server{hncDir: dir})
	if g, state := dpGuardForWindow(env, "lo", true); g.Stale || !g.SlowpathActive || g.TetherOffloadDisabled || state != "ACTIVE" {
		t.Fatalf("unexpected live window %s %+v", state, g)
	}
	// The interface can retain its ifindex across a stop/start event.
	path := offloadGuardPath(dir)
	if err := os.Chtimes(path, now.Add(-time.Second), now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if g, state := dpGuardForWindow(env, "lo", true); !g.Stale || g.SlowpathActive || g.TetherOffloadDisabled || state != "UNKNOWN" {
		t.Errorf("earlier generation accepted %s %+v", state, g)
	}
	testGuardSnapshot(t, dir, time.Now())
	writeFileT(t, filepath.Join(dir, "data", "hnc.paused"), "1")
	if g, _ := dpGuardForWindow(env, "lo", true); !g.Stale || g.SlowpathActive {
		t.Errorf("paused guard accepted %+v", g)
	}
}

func TestTetherQuotaDumpParse(t *testing.T) {
	for _, v := range []string{"20: {0}\n21: 0", "[{\"key\":1,\"value\":0}]", "[{\"key\":[1,0,0,0],\"value\":[0,0,0,0,0,0,0,0]}]"} {
		if n, zero, ok := parseTetherLimitMapZeroed(v); !ok || !zero || n == 0 {
			t.Errorf("rejected valid zero map %s", v)
		}
	}
	for _, v := range []string{"20: 0\n20: 0", "[{\"value\":0}]", "[{\"key\":1,\"value\":[0]}]", "[{\"key\":1,\"value\":false}]", "[{\"key\":1,\"value\":-1}]"} {
		if _, zero, ok := parseTetherLimitMapZeroed(v); ok || zero {
			t.Errorf("accepted invalid map %s", v)
		}
	}
	if n, zero, ok := parseTetherLimitMapZeroed("[{\"key\":1,\"value\":18446744073709551615}]"); !ok || zero || n != 1 {
		t.Error("lost U64_MAX")
	}
}

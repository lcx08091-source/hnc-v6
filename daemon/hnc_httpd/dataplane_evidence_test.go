package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 使用真实业务入口和受控的只读依赖。两个方向的统计分别来自 TC 和客户端计数器。
type evidenceFixture struct {
	env                                                                   *dpVerifyEnv
	now                                                                   time.Time
	down, up                                                              map[string]TCClassStats
	rules, devices, downFilters, upFilters, ingress, downLeaves, upLeaves string
	idx                                                                   int
	deny                                                                  string
}

const evidenceMAC = "aa:bb:cc:dd:ee:01"

func newEvidenceFixture() *evidenceFixture {
	f := &evidenceFixture{now: time.Unix(1780000000, 0), idx: 8,
		rules:       `{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":16,"limit_enabled":true,"down_mbps":5}}}`,
		down:        map[string]TCClassStats{"1:16": {ClassID: "1:16", ParentID: "1:1", SentBytes: 4096, CeilKbps: 5000}},
		up:          map[string]TCClassStats{},
		downFilters: "filter protocol all pref 1 fw chain 0 handle 0x900000/0xff0000 classid 1:16",
		upFilters:   "filter protocol all pref 1 fw chain 0 handle 0x900000/0xff0000 classid 1:16",
		ingress:     "filter protocol all pref 2 matchall action mirred (Egress Redirect to device ifb0)",
	}
	f.setBytes(1000000, 1000000)
	f.env = &dpVerifyEnv{HNCDir: "/test", Snaps: newDPVerifySnapshotStore(), Now: func() time.Time { return f.now },

		ReadFile: func(p string) ([]byte, error) {
			switch filepath.Base(p) {
			case "hnc_state":
				return []byte("ACTIVE:wlan2"), nil
			case "devices.json":
				return []byte(f.devices), nil
			case "rules.json":
				return []byte(f.rules), nil
			}
			return nil, os.ErrNotExist
		},
		Ifindex: func(iface string) int {
			if iface == "wlan2" {
				return f.idx
			}
			return 19
		},
		DumpHTBNetlink: func(idx int) (map[string]TCClassStats, error) {
			if idx == f.idx {
				return f.down, nil
			}
			return f.up, nil
		},
		RunCmd: func(ctx context.Context, n string, args ...string) (string, error) {
			if n != "tc" {
				return "", nil
			}
			cmd := strings.Join(args, " ")
			if f.deny != "" && strings.Contains(cmd, f.deny) {
				return "", os.ErrPermission
			}
			if strings.Contains(cmd, "ingress") || strings.Contains(cmd, "ffff:") {
				return f.ingress, nil
			}
			if strings.Contains(cmd, "filter show dev wlan2") {
				return f.downFilters, nil
			}
			if strings.Contains(cmd, "filter show dev ifb0") {
				return f.upFilters, nil
			}
			if strings.Contains(cmd, "qdisc show dev wlan2") {
				return f.downLeaves, nil
			}
			if strings.Contains(cmd, "qdisc show dev ifb0") {
				return f.upLeaves, nil
			}
			return "", nil
		},
	}
	dpUseSynchronousCounters(f.env)
	return f
}
func (f *evidenceFixture) setBytes(d, u int) {
	f.devices = fmt.Sprintf(`{"aa:bb:cc:dd:ee:01":{"ip":"192.168.43.5","online":true,"rx_bytes":%d,"tx_bytes":%d}}`, d, u)
}
func (f *evidenceFixture) sample(t *testing.T, verdict, code string) DataplaneDeviceEntry {
	t.Helper()
	f.now = f.now.Add(2 * time.Second)
	r := runDataplaneVerify(f.env, dpVerifyOptions{})
	if len(r.Devices) != 1 {
		t.Fatalf("missing device, %v", r.Summary)
	}
	d := r.Devices[0]
	if d.Verdict != verdict || d.ReasonCode != code {
		t.Fatalf("got %s/%s (%s), want %s/%s", d.Verdict, d.ReasonCode, d.Reason, verdict, code)
	}
	return d
}
func TestEvidenceWindowIdentityAndDirection(t *testing.T) {
	f := newEvidenceFixture()
	f.sample(t, "idle", "baseline")
	// 只有上行流量，下行计数为零，不应报旁路。
	f.setBytes(1000000, 2000000)
	f.sample(t, "idle", "")
	s := f.down["1:16"]
	s.SentBytes += 72000
	f.down["1:16"] = s
	f.setBytes(1072000, 2000000)
	d := f.sample(t, "hit", "")
	if !d.DownObservedKbpsReady || d.DownDeltaBytes != 72000 || d.DownObservedKbps != 288 {
		t.Fatalf("bad delta %+v", d)
	}
	f.setBytes(2072000, 2000000)
	f.sample(t, "bypass", "hw_offload_bypass")
	f.idx++
	s.SentBytes += 72000
	f.down["1:16"] = s
	if d = f.sample(t, "idle", "baseline"); d.DownObservedKbpsReady {
		t.Fatal("recreated interface carried counters")
	}
	f.now = f.now.Add(time.Hour)
	s.SentBytes += 72000
	f.down["1:16"] = s
	f.sample(t, "idle", "baseline")
	f.setBytes(3072000, 2000000)
	s.SentBytes = 1
	f.down["1:16"] = s
	f.sample(t, "idle", "baseline")
	f.devices = strings.Replace(f.devices, evidenceMAC, "aa:bb:cc:dd:ee:02", 1)
	f.rules = strings.Replace(f.rules, evidenceMAC, "aa:bb:cc:dd:ee:02", 1)
	s.SentBytes = 200000
	f.down["1:16"] = s
	f.sample(t, "idle", "baseline")
}
func TestEvidenceBadDependencies(t *testing.T) {
	for _, tc := range []struct {
		name, want, code string
		change           func(*evidenceFixture)
	}{
		{"hex_alias", "missing_class", "htb_down_class_missing", func(f *evidenceFixture) { f.down["1:10"] = f.down["1:16"]; delete(f.down, "1:16") }},
		{"empty_filter", "missing_rule", "tc_down_filter_missing", func(f *evidenceFixture) { f.downFilters = "" }},
		{"foreign_mark", "missing_rule", "tc_down_filter_missing", func(f *evidenceFixture) { f.downFilters = strings.Replace(f.downFilters, "900000", "810000", 1) }},
		{"unreadable_filter", "unavailable", "tc_read_failed", func(f *evidenceFixture) { f.deny = "filter show dev wlan2" }},
		{"wrong_rate", "missing_rule", "htb_down_rate_mismatch", func(f *evidenceFixture) { s := f.down["1:16"]; s.CeilKbps = 1000000; f.down["1:16"] = s }},
		{"unreadable_rate", "unavailable", "tc_rate_unavailable", func(f *evidenceFixture) { s := f.down["1:16"]; s.CeilKbps = 0; f.down["1:16"] = s }},
		{"unreadable_counter", "unavailable", "tc_counter_unavailable", func(f *evidenceFixture) { s := f.down["1:16"]; s.BytesUnavailable = true; f.down["1:16"] = s }},
		{"other_police", "missing_class", "htb_up_class_missing", func(f *evidenceFixture) {
			f.rules = strings.Replace(f.rules, `"down_mbps":5`, `"down_mbps":5,"up_mbps":1`, 1)
			f.ingress = "filter protocol ip pref 11009 u32 police rate 1000kbit"
		}},
		{"no_ifb_redirect", "missing_rule", "tc_up_redirect_missing", func(f *evidenceFixture) {
			f.rules = strings.Replace(f.rules, `"down_mbps":5`, `"up_mbps":1`, 1)
			f.up["1:16"] = TCClassStats{ClassID: "1:16", ParentID: "1:1", CeilKbps: 1000}
			f.ingress = strings.Replace(f.ingress, "ifb0", "ifb01", 1)
		}},
		{"denied_up_filter", "unavailable", "tc_up_read_failed", func(f *evidenceFixture) {
			f.rules = strings.Replace(f.rules, `"down_mbps":5`, `"up_mbps":1`, 1)
			f.up["1:16"] = TCClassStats{ClassID: "1:16", ParentID: "1:1", CeilKbps: 1000}
			f.deny = "filter show dev ifb0"
		}},
		{"offline", "idle", "pending_sync", func(f *evidenceFixture) {
			f.rules = strings.Replace(f.rules, `"down_mbps":5`, `"down_mbps":5,"limit_pending_sync":true`, 1)
			f.devices = "{}"
			f.down = nil
		}},
		{"pending_uplink", "unavailable", "uplink_pending", func(f *evidenceFixture) {
			f.rules = strings.Replace(f.rules, `"down_mbps":5`, `"down_mbps":5,"limit_target_up_mbps":1`, 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { f := newEvidenceFixture(); tc.change(f); f.sample(t, tc.want, tc.code) })
	}
}
func TestEvidenceLeafVerification(t *testing.T) {
	f := newEvidenceFixture()
	f.rules = `{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":16,"delay_enabled":true,"delay_ms":41,"jitter_ms":10,"loss_pct":2.5}}}`
	f.sample(t, "missing_rule", "netem_missing")
	f.downLeaves = "qdisc netem 1016: parent 1:16 limit 100"
	f.sample(t, "missing_rule", "netem_mismatch")
	f.downLeaves += " delay 21ms 10ms 25% loss random 2.5%"
	f.upLeaves = "qdisc netem 2016: parent 1:16 limit 100 delay 20000us 10ms loss 2.5%"
	f.up["1:16"] = TCClassStats{ClassID: "1:16", ParentID: "1:1", CeilKbps: 1000000}
	f.env.Snaps.reset()
	f.sample(t, "idle", "baseline")
	f.deny = "qdisc show dev wlan2"
	f.sample(t, "unavailable", "qdisc_read_failed")
	f.deny = ""
	f.rules = `{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":16,"delay_enabled":true,"jitter_ms":5}}}`
	f.downLeaves = "qdisc netem 1016: parent 1:16 limit 100"
	f.upLeaves = "qdisc netem 2016: parent 1:16 limit 100"
	f.sample(t, "unavailable", "netem_unconfirmed")
	f.rules = `{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":16,"sqm_enabled":true}}}`
	f.sample(t, "missing_rule", "sqm_missing")
}
func TestEvidenceRejectUnknownAndForeign(t *testing.T) {
	for _, line := range []string{"filter protocol all pref 1 bpf chain 0 handle 1 some_bpf", "filter protocol all pref 2 matchall action mirred (Egress Mirror to device ifb0)", "filter protocol all pref 2 matchall action mirred (Egress Redirect to device ifb1)", "filter protocol all pref 2 matchall action mirred (Egress Redirect to device ifb01)"} {
		if b, i := parseIngressPrioLayout(line); b || i {
			t.Errorf("foreign ingress accepted %q", line)
		}
	}
	for _, txt := range []string{"", "opaque", "20: 0\nunknown", "[{\"key\":1}]", "20: 0 garbage"} {
		env := newEvidenceFixture().env
		env.BPFTetherLimitPin = "pin"
		env.Exists = func(string) bool { return true }
		env.ReadFile = func(string) ([]byte, error) {
			if txt == "" {
				return nil, errors.New("denied")
			}
			return []byte(txt), nil
		}
		b := dpInspectBPFMaps(env, "wlan2", true, "", DataplaneOffloadGuard{SlowpathActive: true})
		if b.TetherLimitZeroed {
			t.Errorf("%q classified cleared", txt)
		}
	}
	for _, bad := range []string{"{?", "null", `{"devices":[]}`} {
		f := newEvidenceFixture()
		f.rules = bad
		r := runDataplaneVerify(f.env, dpVerifyOptions{})
		if r.Summary.OverallStatus != "unavailable" || r.ReasonCode != "rules_unavailable" {
			t.Errorf("rules %q: %+v", bad, r.Summary)
		}
	}
	if dpInferDeviceOnline(map[string]any{"ip": "192.168.43.5", "last_seen": float64(1880), "online": true}, 2000) {
		t.Error("stale device marked online")
	}
}

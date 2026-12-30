package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppSlotAttribution650(t *testing.T) {
	const mac = "02:11:22:33:44:05"
	const valid = "wlan2 12\nwlan2 12 5 " + mac + " active 1 8000\n"
	dev := dpControlledSpec{mac: mac, markID: 5, online: true, appLimits: []dpIndexedAppLimit{
		{item: AppLimitItem{MAC: mac, AppID: "waiting", DownMbps: 8}},
		{item: AppLimitItem{MAC: mac, AppID: "active", DownMbps: 8}},
	}}
	specs := []dpControlledSpec{dev}
	dpBindAppSlots(specs, "wlan2", 12, []byte(valid), false)
	h := dpReadHealth{downHTBReadOK: true, tcFilterReadOK: true}
	h.downIndex = 12
	snap := newDPVerifySnapshotStore()
	now := time.Unix(1763520000, 0)
	stats := map[string]TCClassStats{"1:5": {ClassID: "1:5", ParentID: "1:1", CeilKbps: 5000}}
	sample := func(p string, kbps, bytes uint64) DataplaneDeviceEntry {
		if p != "" {
			stats["1:9001"] = TCClassStats{ClassID: "1:9001", ParentID: p, CeilKbps: kbps, SentBytes: bytes, Drops: 3}
		} else {
			delete(stats, "1:9001")
		}
		now = now.Add(time.Second)
		frame := snap.startFrame(now, false)
		got := dpEvaluateDevice(&dpVerifyEnv{}, frame, now, "wlan2", "ifb0", true, specs[0], h, stats, nil, nil, nil, nil, false, "", "", DataplaneBPFMaps{}, DataplaneOffloadGuard{}, "IDLE")
		snap.commitFrame(frame)
		return got
	}
	if got := sample("1:5", 5000, 1000); got.AppClasses[0].ClassID != "" || got.AppClasses[0].SentBytes != 0 || got.AppClasses[1].ClassID != "1:9001" || got.AppClasses[1].Verdict != "idle" {
		t.Fatalf("first frame %+v", got)
	}
	if got := sample("1:5", 5000, 3300); got.Verdict != "hit" || got.AppClasses[1].DeltaBytes != 2300 || got.AppClasses[0].Verdict != "idle" {
		t.Fatalf("clipped 8 -> 5 Mbps %+v", got)
	}
	for _, p := range []string{"1:1", "1:6"} {
		if got := sample(p, 5000, 99999); got.ReasonCode != "htb_app_mismatch" || got.AppClasses[1].SentBytes != 0 || got.AppClasses[1].Drops != 0 || got.AppClasses[1].ClassPresent {
			t.Fatalf("foreign parent %+v", got)
		}
	}
	if got := sample("1:5", 4000, 30000); got.ReasonCode != "htb_app_mismatch" || got.AppClasses[1].SentBytes != 0 {
		t.Fatalf("wrong rate %+v", got)
	}
	if got := sample("", 0, 0); got.ReasonCode != "htb_app_class_missing" {
		t.Fatalf("missing assigned class %+v", got)
	}
	for _, b := range []string{"", "wlan2 99\n", valid + "wlan2 12 5 " + mac + " waiting 1 8000\n", "wlan2 12\nwlan2 12 6 " + mac + " active 1 8000\n", "wlan2 12\nwlan2 12 5 " + mac + " active 1 1000\n"} {
		dpBindAppSlots(specs, "wlan2", 12, []byte(b), b == "")
		if got := sample("1:5", 5000, 9999); got.ReasonCode != "tc_app_unavailable" || got.AppClasses[0].SentBytes != 0 || got.AppClasses[1].SentBytes != 0 {
			t.Fatalf("ambiguous %q: %+v", b, got)
		}
	}
	dpBindAppSlots(specs, "wlan2", 12, []byte("wlan2 12\n"), false)
	if got := sample("1:5", 5000, 9999); got.ReasonCode != "pending_sync" || got.AppClasses[1].ClassPresent {
		t.Fatalf("inactive %+v", got)
	}
	specs[0].markID = 0
	dpBindAppSlots(specs, "wlan2", 12, []byte(valid), false)
	if got := sample("1:5", 5000, 9999); !got.AppClasses[1].ClassPresent || got.AppClasses[1].SentBytes != 9999 {
		t.Fatalf("ephemeral parent %+v", got)
	}
}

func TestAppSlotLegacyFlat650(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	env := realDPVerifyEnv(&server{hncDir: dir})
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("data/rules.json", "{\"devices\":{}}")
	write("data/devices.json", "{}")
	write(appLimitsFlatRelPath, "02:11:22:33:44:05 douyin 2\n")
	specs, _ := dpLoadControlledSpecs(env)
	if len(specs) != 1 || len(specs[0].appLimits) != 1 || specs[0].appLimits[0].item.DownMbps != 2 {
		t.Fatalf("legacy apps %+v", specs)
	}
	write("run/app_limit.dirty", "")
	if b, err := dpAppSlots(env, specs); err == nil || os.IsNotExist(err) || b != nil {
		t.Fatalf("uncommitted slots %q %v", b, err)
	}
	write(appLimitsJSONRelPath, "{\"items\":[]}")
	if got, _ := dpLoadControlledSpecs(env); len(got) > 0 {
		t.Fatalf("stale apps %+v", got)
	}
}

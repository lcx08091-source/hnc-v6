package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestDeviceQueueOwnerContract(t *testing.T) {
	for _, tc := range []struct {
		fields string
		active bool
	}{
		{`"delay_enabled":false,"delay_ms":50`, false},
		{`"delay_enabled":true,"delay_ms":0,"jitter_ms":0,"loss_pct":0`, false},
		{`"delay_enabled":true`, false},
		{`"loss_pct":0.5`, true},
		{`"delay_enabled":true,"jitter_ms":"2"`, true},
	} {
		dir := aqFake(t, `{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5,`+tc.fields+`}}}`)
		const mac = "aa:bb:cc:00:00:05"
		dm, _, err := rulesStore.GetDeviceMap(dir, mac)
		if err != nil || deviceHasDelayOwner(dm) != tc.active || deviceDelayOn(dir, mac) != tc.active {
			t.Fatalf("delay mismatch %s %+v %v", tc.fields, dm, err)
		}
	}
}

func TestDeviceQueueSQMProtectsApps(t *testing.T) {
	dir := aqFake(t, `{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5,"sqm_enabled":true}}}`)
	const mac = "aa:bb:cc:00:00:05"
	p := map[string]string{"mac": mac, "enabled": "true", "app_id": "video", "down_mbps": "2"}
	for _, apply := range []func(string, map[string]string) actionResp{actionAppLimitSet, actionAppQosSet} {
		if r := apply(dir, p); r.OK || r.Error != "conflict" || aqCalls(t, dir) != "" {
			t.Fatalf("SQM conflict must not modify rules %+v", r)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, appLimitsJSONRelPath)); !os.IsNotExist(err) {
		t.Fatal("app limit unexpectedly saved")
	}
	p["enabled"], p["down_mbps"] = "false", "0"
	mustOK(t, actionAppLimitSet(dir, p), "clear app limit")
	mustOK(t, actionAppQosSet(dir, p), "clear app qos")
}

func TestLimitOwnerExplicitDelaySwitch(t *testing.T) {
	for _, field := range []string{"delay_ms", "jitter_ms", "loss_pct"} {
		dm := map[string]any{field: 2}
		if !deviceHasDelayOwner(dm) || !deviceHasSecondaryQdiscOwner("", "", "", 1, dm) {
			t.Errorf("旧版 %s 丢失叶子保护", field)
		}
		dm["delay_enabled"] = false
		if deviceHasDelayOwner(dm) || deviceHasSecondaryQdiscOwner("", "", "", 1, dm) {
			t.Errorf("关闭后仍按 %s 持有叶子", field)
		}
		dm["sqm_enabled"] = true
		if deviceHasDelayOwner(dm) || !deviceHasSecondaryQdiscOwner("", "", "", 1, dm) {
			t.Errorf("关闭 %s 影响了 SQM", field)
		}
	}
}

func TestAppLimitSlotExhaustionPreservesSettings(t *testing.T) {
	const mac = "aa:bb:cc:00:00:05"
	dir := aqFake(t, `{"devices":{}}`)
	f := AppLimitFile{Version: 1}
	for i := 0; i < 63; i++ {
		f.Items = append(f.Items, AppLimitItem{MAC: mac, AppID: fmt.Sprintf("a%d", i), DownMbps: 3})
	}
	if err := saveAppLimits(dir, f); err != nil {
		t.Fatal(err)
	}
	p := map[string]string{"mac": mac, "app_id": "extra", "down_mbps": "2"}
	if r := actionAppLimitSet(dir, p); r.OK || r.Error != "conflict" {
		t.Fatalf("slot 64 accepted %+v", r)
	}
	if got := loadAppLimits(dir); len(got.Items) != 63 || got.Items[62].AppID != "a62" {
		t.Fatalf("existing rules lost %+v", got)
	}
	p["app_id"] = "a62"
	mustOK(t, actionAppLimitSet(dir, p), "allow edit at capacity")
	if got := loadAppLimits(dir); len(got.Items) != 63 || got.Items[62].DownMbps != 2 {
		t.Fatalf("edit failed %+v", got)
	}
}

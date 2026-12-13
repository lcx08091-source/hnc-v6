package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQuickHealthDoesNotInferShaping(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	w := func(path, data string) { writeFileT(t, filepath.Join(dir, path), data) }
	w("run/hnc_state", "ACTIVE:wlan2")
	w("run/tc_qos_fallback", "1")
	w("data/rules.json", `{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":15,"limit_enabled":true,"down_mbps":5}}}`)
	check := func(active bool, n int, code string) {
		t.Helper()
		g := (&server{}).evalShapingOffloadCard(dir, active)
		if g.Metrics["total_policies"] != n || g.ReasonCode != code || strings.Contains(g.Verdict+g.Detail, "稳定生效") || strings.Contains(g.Verdict+g.Detail, "满速") {
			t.Errorf("got %+v want %d/%s", g, n, code)
		}
	}
	check(false, 1, "hotspot_inactive")
	w("run/offload_guard.json", `{"last_check":1,"iface":"wlan2","offload_state":"ACTIVE"}`)
	check(true, 1, "offload_guard_stale")
	w("run/offload_guard.json", fmt.Sprintf(`{"last_check":%d,"iface":"wlan2","offload_state":"UNKNOWN","sample_available":false}`, time.Now().Unix()))
	check(true, 1, "offload_unavailable")
	w("run/offload_guard.json", fmt.Sprintf(`{"last_check":%d,"iface":"wlan2","offload_state":"IDLE","sample_available":true}`, time.Now().Unix()))
	check(true, 1, "tc_qos_fallback")
	w("data/rules.json", `{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":15,"limit_enabled":false,"down_mbps":5}}}`)
	w("run/capabilities.json", `{"tc_htb":false}`)
	check(true, 0, "")
	w("data/rules.json", `{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":15,"app_qos":true}}}`)
	check(true, 1, "tc_htb_unsupported")
	w("data/rules.json", "{?")
	check(true, 0, "rules_unavailable")
}

func TestDeviceSnapshotAvailabilityAcrossReaders(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	w := func(path, data string) { writeFileT(t, filepath.Join(dir, path), data) }
	w("run/hnc_state", "ACTIVE:wlan2")
	w("data/devices.json", `{"aa:bb:cc:dd:ee:01":{"ip":"192.168.43.5","online":true,"down_mbps":42,"delay_apply_mode":"full","limit_enabled":true,"delay_enabled":true}}`)
	s := newServer(dir)
	s.signalCtl = nil
	check := func(d, r bool) {
		t.Helper()
		v := buildVectorLiveSummary(s, time.Now())
		b, _ := json.Marshal(v)
		var vm map[string]any
		_ = json.Unmarshal(b, &vm)
		reader := func(fn http.HandlerFunc, path string) map[string]any {
			rec := httptest.NewRecorder()
			fn(rec, httptest.NewRequest(http.MethodGet, path, nil))
			var got map[string]any
			if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
				t.Fatal(path, rec.Body.String())
			}
			return got
		}
		for name, m := range map[string]map[string]any{"vector": vm, "live": reader(s.apiLive, "/api/live?devices=1"), "devices": reader(s.apiDevices, "/api/devices")} {
			if m["devices_available"] != d || m["rules_available"] != r {
				t.Errorf("%s got devices=%v rules=%v, want %v/%v", name, m["devices_available"], m["rules_available"], d, r)
			}
			list, _ := m["devices"].([]any)
			if len(list) > 0 {
				row, _ := list[0].(map[string]any)
				if row["delay_apply_mode"] == "full" || row["limit_enabled"] == true || row["delay_enabled"] == true {
					t.Errorf("%s trusted stale device intent", name)
				}
			}
		}
	}
	check(true, true)
	w("data/rules.json", `{"devices":[]}`)
	check(true, false)
	w("data/rules.json", "{")
	check(true, false)
	w("data/devices.json", "bad")
	check(false, false)
	w("data/rules.json", `{"devices":{}}`)
	w("data/devices.json", "{}")
	check(true, true)
}
func TestSimWeaknetEffectsAndDeferredSQM(t *testing.T) {
	d := simDevice{MAC: "02:5e:00:00:00:01", RxBps: 1200000, TxBps: 800000}
	for _, pct := range []int{100, 25, 0} {
		r := simDeviceAction(&d, "delay_set", map[string]string{"delay_ms": "10000", "jitter_ms": "25", "loss_pct": fmt.Sprint(pct)})
		rx, tx := simRate(&d, 0, 1.7e9)
		if !r.OK || rx != d.RxBps*int64(100-pct)/100 || tx != d.TxBps*int64(100-pct)/100 {
			t.Errorf("loss=%v rx/tx=%d/%d result=%+v", pct, rx, tx, r)
		}
	}
	r := simDeviceAction(&d, "rule_sqm", map[string]string{"enabled": "true"})
	if !r.OK || r.Status != actionStatusPendingSync || !d.SQM {
		t.Error("weaknet did not defer SQM", r)
	}
	if !simDeviceAction(&d, "delay_clear", nil).OK {
		t.Fatal("clear failed")
	}
	for _, a := range []string{"app_qos_set", "app_limit_set"} {
		if got := simDeviceAction(&d, a, map[string]string{"enabled": "true", "app_id": "video", "down_mbps": "1"}); got.OK || got.Error != "conflict" {
			t.Errorf("missed SQM conflict %s: %+v", a, got)
		}
	}
	// HNC-03 显式双零等同清除，空请求仍须拒绝。
	if r := simDeviceAction(&d, "rule_set", nil); r.OK {
		t.Error("missing parameters accepted")
	}
	for _, zero := range []string{"0", "0kbit", "0mbit"} {
		d.LimitDownMbps, d.LimitUpMbps = 5, 2
		if r := simDeviceAction(&d, "rule_set", map[string]string{"rate_down": zero, "rate_up": zero}); !r.OK || d.LimitDownMbps != 0 || d.LimitUpMbps != 0 {
			t.Errorf("double zero did not clear %s: %+v", zero, r)
		}
	}
}

func TestQuickHealthInterruptedLimit620(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2")
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"aa:bb:cc:dd:ee:08":{"mark_id":9}}}`)
	ticket := filepath.Join(dir, "run", "tc_limit_repair_9")
	writeFileT(t, ticket, "aa:bb:cc:dd:ee:08 9\n")
	card := (&server{}).evalShapingOffloadCard(dir, true)
	if card.Metrics["restore_pending"] != true || card.ReasonCode != "tc_restore_pending" || card.Status != qhStatusWarn {
		t.Fatal(card)
	}
	if err := os.Remove(ticket); err != nil {
		t.Fatal(err)
	}
	if card = (&server{}).evalShapingOffloadCard(dir, true); card.Metrics["restore_pending"] != false || card.ReasonCode == "tc_restore_pending" {
		t.Fatal(card)
	}
}

func TestQuickHealthRestoreInterrupted620(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	writeFileT(t, filepath.Join(dir, "run", "tc_restore_pending.working"), "limit\n")
	c := (&server{}).evalShapingOffloadCard(dir, true)
	if c.Metrics["restore_pending"] != true || c.ReasonCode != "tc_restore_pending" {
		t.Fatal(c)
	}
}

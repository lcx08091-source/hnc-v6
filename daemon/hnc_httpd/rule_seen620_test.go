package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestRuleSeen620OfflineAPI(t *testing.T) {
	dir := t.TempDir()
	const mac = "02:5a:00:00:00:01"
	now := time.Now().Unix()
	old := now - 40*86400
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "OFF\n")
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), "{}")
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), fmt.Sprintf(`{"devices":{"%s":{"mark_id":1,"last_seen_persist":%d}}}`, mac, old))
	p := filepath.Join(dir, "data", "rule_seen.v1")
	s := newServer(dir)
	check := func(want int64) {
		t.Helper()
		r := httptest.NewRecorder()
		s.apiDevices(r, httptest.NewRequest(http.MethodGet, "/api/devices", nil))
		var body struct {
			Devices []struct {
				MAC    string `json:"mac"`
				Last   int64  `json:"last_seen"`
				Online bool   `json:"online"`
			} `json:"devices"`
		}
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &body) != nil || len(body.Devices) != 1 ||
			body.Devices[0].MAC != mac || body.Devices[0].Online || body.Devices[0].Last != want {
			t.Fatalf("期待离线观测 %d，实际 %d %+v", want, r.Code, body)
		}
	}
	check(old)
	writeFileT(t, p, fmt.Sprintf("v1\t%d\t%d\t1\n%s\t%d\n", now-200, now-20, mac, now-55))
	check(now - 55)
	writeFileT(t, p, fmt.Sprintf("v1\t%d\t%d\t1\n%s\t%d\n", now-200, now+30, mac, now+30))
	check(old)
	writeFileT(t, p, "v1\t1735689600\t1800000000\t4\n")
	check(old)
}

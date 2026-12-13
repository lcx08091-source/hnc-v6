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

func TestRuleSeen620RejectInvalidRuleTimes(t *testing.T) {
	dir := t.TempDir()
	const mac = "02:5a:00:00:00:01"
	now := time.Now().Unix()
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "OFF\n")
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), "{}")
	for _, sample := range []struct {
		value string
		want  int64
	}{
		{fmt.Sprint(now + 3600), 0}, {"-7", 0}, {"0", 0}, {`"猫"`, 0}, {`true`, 0},
		{fmt.Sprintf("%d.75", now-5), 0}, {fmt.Sprintf(`"%d"`, now-5), now - 5},
	} {
		t.Run(sample.value, func(t *testing.T) {
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), fmt.Sprintf(`{"devices":{"%s":{"mark_id":1,"last_seen_persist":%s}}}`, mac, sample.value))
			r := httptest.NewRecorder()
			newServer(dir).apiDevices(r, httptest.NewRequest(http.MethodGet, "/api/devices", nil))
			var body struct {
				Devices []struct {
					Last   int64  `json:"last_seen"`
					Source string `json:"last_seen_source"`
				} `json:"devices"`
			}
			source := ""
			if sample.want != 0 {
				source = "rule"
			}
			if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &body) != nil || len(body.Devices) != 1 || body.Devices[0].Last != sample.want || body.Devices[0].Source != source {
				t.Errorf("离线时间 %s 应返回 %d，得到 %+v", sample.value, sample.want, body)
			}
		})
	}
}

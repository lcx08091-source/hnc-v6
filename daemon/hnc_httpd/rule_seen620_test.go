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

// 关热点与清空设备表可能不在同一秒完成。残留行和规则补行共用同一份已核实观测。
func TestRuleSeen620ResidualRow(t *testing.T) {
	const mac = "02:5a:00:00:00:01"
	now := time.Now().Unix()
	for _, tc := range []struct {
		label, stamp string
		want         int64
	}{
		{"真实时间更新", fmt.Sprint(now - 17), now - 17},
		{"残留行更早", fmt.Sprint(now - 25), now - 23},
		{"错误后缀", `"1799999999x"`, now - 23},
		{"错误类型", "true", now - 23},
		{"未来时间", fmt.Sprint(now + 86400), now - 23},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dir := t.TempDir()
			writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "OFF\n")
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), fmt.Sprintf(`{"%s":{"mac":"%s","ip":"192.168.43.101","last_seen":%s,"last_seen_source":"rule"}}`, mac, mac, tc.stamp))
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), fmt.Sprintf(`{"devices":{"%s":{"mark_id":1,"last_seen_persist":%d}}}`, mac, now-10))
			writeFileT(t, filepath.Join(dir, "data", "rule_seen.v1"), fmt.Sprintf("v1\t%d\t%d\t1\n%s\t%d\n", now-60, now-20, mac, now-23))
			rec := httptest.NewRecorder()
			newServer(dir).apiDevices(rec, httptest.NewRequest(http.MethodGet, "/api/devices", nil))
			var result struct {
				Devices []struct {
					Last   int64  `json:"last_seen"`
					Source string `json:"last_seen_source"`
					Online bool   `json:"online"`
				} `json:"devices"`
			}
			if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &result) != nil || len(result.Devices) != 1 || result.Devices[0].Last != tc.want || result.Devices[0].Source != "observed" || result.Devices[0].Online {
				t.Errorf("残留行应离线且最近观测为 %d，实际 %+v", tc.want, result)
			}
		})
	}
}

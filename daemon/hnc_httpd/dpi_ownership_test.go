package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDPIOwnersAreExclusiveAndFresh(t *testing.T) {
	dir := t.TempDir()
	const a, b, c = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"
	n := time.Now().Unix()
	writeFile(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{
        "%s":{"ip":"192.168.43.2","last_seen":%d,"online":false},
        "%s":{"ip":"192.168.43.2","last_seen":%d,"online":true},
        "%s":{"ip":"192.168.43.3","last_seen":%d}
    }`, a, n-1, b, n, c, n-600))
	writeFile(t, filepath.Join(dir, "run/dpi_state.json"), fmt.Sprintf(`{"mode":"ok","generated_at":%d,"clients":{
        "old":{"client_mac":"%s","client_ip":"192.168.43.2","last_seen":%d,"client_ips":["2001:db8::1"]},
        "new":{"client_mac":"%s","client_ip":"192.168.43.2","last_seen":%d,"client_ips":["2001:db8::2","2001:0db8::2"]},
        "expired":{"client_mac":"%s","client_ip":"192.168.43.3","last_seen":%d}
    }}`, n, a, n-1, b, n, c, n-600))
	srv := newServer(dir)
	got := srv.deviceIPsByMAC()
	if len(got[a]) != 0 || len(got[c]) != 0 || len(got[b]) != 2 {
		t.Fatalf("重复或过期 IP 归属 %+v", got)
	}
}

func TestDPIExpiredNameAndAppAreNotCurrent(t *testing.T) {
	dir := t.TempDir()
	n := time.Now().Unix()
	writeFile(t, filepath.Join(dir, "run/dpi_ipname.json"), fmt.Sprintf(`{"generated_at":%d,"entries":{
      "192.0.2.1":{"name":"expired.example","exp":%d},
      "192.0.2.2":{"name":"active.example","exp":%d},
      "192.0.2.3":{"name":"broken.example","exp":"oops"},
      "192.0.2.4":{"name":"shared.example","exp":%d,"ambiguous":true}
    }}`, n, n-1, n+300, n+300))
	writeFile(t, filepath.Join(dir, "run/ip_app_map.json"), fmt.Sprintf(`{"generated_ts":%d,"entries":[
      {"ip":"192.0.2.1","app_id":"old","last_seen":%d},
      {"ip":"192.0.2.2","app_id":"fresh","last_seen":%d},
      {"ip":"192.0.2.3","app_id":"future","last_seen":%d},
      {"ip":"192.0.2.4","app_id":"shared","last_seen":%d,"ambiguous":true},
      {"ip":"192.0.2.5","app_id":"guess","last_seen":%d,"inferred":true}
    ]}`, n, n-301, n, n+300, n, n))
	srv := newServer(dir)
	if m := srv.loadIPNames(); len(m) != 1 || m["192.0.2.2"].Name != "active.example" {
		t.Errorf("域名快照失效或有歧义 %+v", m)
	}
	if m := srv.loadIPApps(); len(m) != 1 || m["192.0.2.2"].ID != "fresh" {
		t.Errorf("错误的规则归属 %+v", m)
	}
}

func TestDPIAppLimitCandidatesAreNotApplied(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run/ip_app_map.flat")
	writeFile(t, path, "192.0.2.2 app_one aa:bb:cc:dd:ee:01\n")
	writeFile(t, filepath.Join(dir, "data/app_limits.json"), `{"items":[{"mac":"aa:bb:cc:dd:ee:01","app_id":"app_one","down_mbps":2}]}`)
	srv := newServer(dir)
	for _, tc := range []struct {
		delta time.Duration
		want  float64
	}{
		{0, 1}, {-301 * time.Second, 0}, {time.Minute, 0},
	} {
		ts := time.Now().Add(tc.delta)
		if err := os.Chtimes(path, ts, ts); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.apiAppLimits(rec, httptest.NewRequest(http.MethodGet, "/api/app_limits", nil))
		var resp struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || len(resp.Items) != 1 {
			t.Fatalf("响应异常 %s", rec.Body.String())
		}
		row := resp.Items[0]
		if row["ips_candidates"] != tc.want || row["ip_effect_verified"] != false || row["ips_limited"] != tc.want {
			t.Errorf("候选与真实下发状态混淆 age=%s: %+v", tc.delta, row)
		}
	}
}

func TestDPIConsistencyRequiresIndependentSamples(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	n := now.Unix()
	ipFile := filepath.Join(dir, "run/ip_app_map.json")
	nameFile := filepath.Join(dir, "run/dpi_ipname.json")
	writeFile(t, ipFile, fmt.Sprintf(`{"generated_ts":%d,"entries":[
		{"ip":"192.0.2.1","app_id":"chat","last_seen":%d},
		{"ip":"192.0.2.2","app_id":"chat","last_seen":%d,"src":"ipname"},
		{"ip":"192.0.2.3","app_id":"chat","last_seen":%d,"inferred":true},
		{"ip":"192.0.2.4","app_id":"chat","last_seen":%d},
		{"ip":"2001:db8::4","app_id":"chat","last_seen":%d}
	]}`, n, n-301, n, n, n, n))
	read := func() map[string]interface{} {
		t.Helper()
		b, err := json.Marshal(evalLANSelfConsistency(dir, now))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]interface{}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	checkEmpty := func() {
		t.Helper()
		m := read()
		if m["checked_ips"] != float64(0) || m["paired_dual_stack"] != float64(0) || m["cm_conflict_rate"] != nil || m["he_v4v6_parity"] != nil {
			t.Fatalf("无有效样本却给出了自检数值 %+v", m)
		}
	}
	checkEmpty()
	writeFile(t, nameFile, fmt.Sprintf(`{"entries":{
		"192.0.2.1":{"name":"stale.example","app":"chat","exp":%d},
		"192.0.2.2":{"name":"echo.example","app":"chat","exp":%d},
		"192.0.2.3":{"name":"guessed.example","app":"chat","exp":%d},
		"192.0.2.4":{"name":"example.org","app":"chat","exp":%d}
	}}`, n+100, n+100, n+100, n-100))
	checkEmpty()
	writeFile(t, nameFile, fmt.Sprintf(`{"entries":{
		"192.0.2.4":{"name":"paired.example.org","app":"chat","exp":%d},
		"2001:db8::4":{"name":"paired.example.org","app":"chat","exp":%d}
	}}`, n+100, n+100))
	m := read()
	if m["checked_ips"] != float64(2) || m["paired_dual_stack"] != float64(1) || m["cm_conflict_rate"] != float64(0) || m["he_v4v6_parity"] != float64(1) {
		t.Fatalf("真实 0 或 100%% 样本被误判为缺失 %+v", m)
	}
}

func TestDPIEvalNoPredictionAccuracyUnavailable(t *testing.T) {
	dir := evalDir(t)
	now := time.Now()
	writePkgMap(t, dir, map[string]string{"com.x": "appx"})
	appendSample(t, dir, now, evalSample{Ts: now.Unix(), Pkg: "com.x", UID: 10100, QUIC: true})
	res := evalDPI(dir, 1, now)
	if res.Samples != 1 || len(res.ByApp) != 1 || res.ByApp[0].Judged != 0 || !res.ByApp[0].AccuracyNA {
		t.Fatalf("无预测的应用未标出缺少分母 %+v", res.ByApp)
	}
	for method, stat := range res.Methods {
		if stat.Judged == 0 && !stat.AccuracyNA {
			t.Errorf("%s 无评判样本却给出准确率", method)
		}
	}
	if !res.QUIC.JA4Only.AccuracyNA || !res.QUIC.WithQTP.AccuracyNA {
		t.Errorf("QUIC 无需推算准确率 %+v", res.QUIC)
	}
}

func TestDPIConnectionsRejectsUnownedIP(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "data/devices.json"), `{
		"aa:bb:cc:dd:ee:01":{"ip":"192.168.43.10","online":true},
		"aa:bb:cc:dd:ee:02":{"ip":"192.168.43.11","online":true},
		"aa:bb:cc:dd:ee:03":{"ip":"192.168.43.12","online":true},
		"aa:bb:cc:dd:ee:04":{"ip":"192.168.43.12","online":true}
	}`)
	writeFile(t, filepath.Join(dir, "run/ct"), "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.43.11 dst=192.0.2.10 sport=40000 dport=443 packets=1 bytes=110 src=192.0.2.10 dst=10.1.1.1 sport=443 dport=40000 packets=1 bytes=220 [ASSURED] mark=0 use=1\n")
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "run/ct"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "run/acct"))
	writeFile(t, filepath.Join(dir, "run/acct"), "1\n")
	resetConnState()
	t.Cleanup(resetConnState)
	srv := newServer(dir)
	m := srv.deviceIPsByMAC()
	if len(m) != 2 || len(m["aa:bb:cc:dd:ee:03"]) != 0 || len(m["aa:bb:cc:dd:ee:04"]) != 0 {
		t.Fatalf("未阻止并列地址冲突 %+v", m)
	}
	for _, tc := range []struct {
		mac  string
		code int
	}{
		{"aa:bb:cc:dd:ee:01", http.StatusBadRequest},
		{"aa:bb:cc:dd:ee:02", http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		srv.apiConnections(rec, httptest.NewRequest("GET", "/api/connections?mac="+tc.mac+"&ip=192.168.43.11", nil))
		if rec.Code != tc.code {
			t.Fatalf("设备 %s 得到 %d: %s", tc.mac, rec.Code, rec.Body.String())
		}
	}
}

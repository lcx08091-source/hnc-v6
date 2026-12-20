//go:build linux

package main

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/shm"
)

func TestDPIRuntimeInterfaceChange630(t *testing.T) {
	dir := fptDir(t)
	s := newServer(dir)
	defer simStores.Delete(dir)
	now := time.Now()
	n, id := now.Unix(), now.Add(-time.Second).UnixNano()
	set := holdDPISession620(t, dir)
	set("ready", id)
	const old, cur, observed = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"
	run := filepath.Join(dir, "run")
	writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{
		"%s":{"ip":"192.0.2.11","online":true,"iface":"wlan2","last_seen":%d},
		"%s":{"ip":"192.0.2.12","online":true,"iface":"ap0","last_seen":%d}}`, old, n, cur, n))
	path := filepath.Join(run, "dpi_state.json")
	writeFileT(t, path, fmt.Sprintf(`{"mode":"ok","interface":"wlan2","hotspot_session_ns":"%d","generated_at":%d,
		"stats_sampled_at":%d,"last_capture_event_at":%d,"stats":{"packets":2},"self":{"enabled":true},
		"conntrack_readable":true,"conntrack_flows":8,
		"clients":{"c":{"client_mac":"%s","client_ip":"192.0.2.13","last_seen":%d}}}`, id, n, n, n, observed, n))
	writeTestShmFrame(t, run, []shm.DeviceSlot{{MAC: mustParseMAC6(t, old), IPv4: mustParseIPv4Bytes(t, "192.0.2.11"), Flags: shm.FlagIPv4 | shm.FlagOnline}}, 8, 0)
	raw, err := s.jsonCache.read(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		state  string
		active bool
		want   int
	}{
		{"ACTIVE:wlan2", true, 2}, {"ACTIVE:ap0", false, 1}, {"OFF", false, 0}, {"ACTIVE:wlan2", true, 2},
	} {
		writeFileT(t, filepath.Join(run, "hnc_state"), tc.state)
		got := s.observeDPI(raw, now)
		owners := s.currentDeviceIPs(now)
		if got["capture_available"] != tc.active || got["conntrack_readable"] != tc.active || got["self"] == nil {
			t.Errorf("%s 错用采集会话，采集 %v，连接表 %v，本机 %v", tc.state, got["capture_available"], got["conntrack_readable"], got["self"])
		}
		if len(owners) != tc.want || tc.active && (len(owners[old]) == 0 || len(owners[observed]) == 0) || tc.want == 1 && len(owners[cur]) != 1 {
			t.Errorf("%s 地址归属跨接口 %+v", tc.state, owners)
		}
	}
	set("reset", id+1)
	if got := s.observeDPI(raw, now); got["capture_available"] != false || got["conntrack_readable"] != false {
		t.Errorf("未核验的旧会话仍可用 %v", got)
	}
	if got := raw.(map[string]any); got["conntrack_readable"] != true || got["conntrack_flows"] != float64(8) {
		t.Fatal("读取端污染了源缓存")
	}
}

func TestDPIClientEvidence630(t *testing.T) {
	dir := fptDir(t)
	s := newServer(dir)
	defer simStores.Delete(dir)
	now := time.Now()
	n := now.Unix()
	writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{
		"aa:bb:cc:dd:ee:04":{"online":0,"ip":"192.0.2.4","last_seen":%d},
		"aa:bb:cc:dd:ee:05":{"online":"false","ip":"192.0.2.5","last_seen":%d}}`, n, n))
	writeFileT(t, filepath.Join(dir, "run/dpi_state.json"), fmt.Sprintf(`{"mode":"ok","generated_at":%d,"clients":{
		"bad":{"client_mac":"aa:bb:cc:dd:ee:01","client_ip":"192.0.2.1","last_seen":"bad"},
		"zero":{"client_mac":"aa:bb:cc:dd:ee:02","client_ip":"192.0.2.2","last_seen":0},
		"fraction":{"client_mac":"aa:bb:cc:dd:ee:03","client_ip":"192.0.2.3","last_seen":%d.5},
		"off":{"client_mac":"aa:bb:cc:dd:ee:04","client_ip":"192.0.2.4","last_seen":%d},
		"offline":{"client_mac":"aa:bb:cc:dd:ee:05","client_ip":"192.0.2.5","last_seen":%d},
		"good":{"client_mac":"aa:bb:cc:dd:ee:06","client_ip":"192.0.2.6","last_seen":%d},
		"legacy":{"client_mac":"aa:bb:cc:dd:ee:07","client_ip":"192.0.2.7"}}}`, n, n, n, n, n))
	if got := s.currentDeviceIPs(now); len(got) != 2 || len(got["aa:bb:cc:dd:ee:06"]) != 1 || len(got["aa:bb:cc:dd:ee:07"]) != 1 {
		t.Errorf("畸形时间或显式离线地址仍参与归属 %+v", got)
	}
}

func TestDPILANConsistencyClientScope630(t *testing.T) {
	dir := evalDir(t)
	now := time.Now()
	n := now.Unix()
	writeFileT(t, filepath.Join(dir, "run/ip_app_map.json"), fmt.Sprintf(`{"generated_ts":%d,"entries":[
		{"ip":"192.0.2.1","app_id":"chat","client":"aa:bb:cc:dd:ee:01","last_seen":%d},
		{"ip":"192.0.2.2","app_id":"chat","client":"aa:bb:cc:dd:ee:01","last_seen":%d},
		{"ip":"2001:db8::2","app_id":"chat","client":"aa:bb:cc:dd:ee:02","last_seen":%d},
		{"ip":"192.0.2.3","app_id":"chat","client":"self","last_seen":%d},
		{"ip":"192.0.2.4","app_id":"chat","client":"aa:bb:cc:dd:ee:01","last_seen":%d},
		{"ip":"2001:db8::4","app_id":"chat","client":"aa:bb:cc:dd:ee:01","last_seen":%d}]}`, n, n, n, n, n, n, n))
	writeFileT(t, filepath.Join(dir, "run/dpi_ipname.json"), fmt.Sprintf(`{"entries":{
		"192.0.2.1":{"name":"wrong.example","app":"movie","client":"aa:bb:cc:dd:ee:02","exp":%d},
		"192.0.2.2":{"name":"cross.example","app":"chat","client":"aa:bb:cc:dd:ee:01","exp":%d},
		"2001:db8::2":{"name":"cross.example","app":"chat","client":"aa:bb:cc:dd:ee:02","exp":%d},
		"192.0.2.3":{"name":"local.example","app":"chat","client":"self","exp":%d},
		"192.0.2.4":{"name":"paired.example","app":"chat","client":"aa:bb:cc:dd:ee:01","exp":%d},
		"2001:db8::4":{"name":"paired.example","app":"chat","client":"AA:BB:CC:DD:EE:01","exp":%d}}}`, n+60, n+60, n+60, n+60, n+60, n+60))
	v := evalLANSelfConsistency(dir, now)
	if v == nil || v.CheckedIPs != 4 || v.PairedDualStack != 1 || v.CMConflictRate == nil || *v.CMConflictRate != 0 || len(v.TopConflicts) != 0 {
		t.Errorf("热点自检串用设备、本机或地址族 %+v", v)
	}
}

func TestDPIEvalCacheRechecksLAN630(t *testing.T) {
	dir := evalDir(t)
	defer dpiEvalCache.Store(dpiEvalResult{})
	now := time.Date(2026, 6, 1, 14, 30, 0, 0, time.Local)
	n, id := now.Unix(), now.Add(-time.Second).UnixNano()
	set := holdDPISession620(t, dir)
	set("ready", id)
	eval620Seed(t, dir, now)
	writeFileT(t, filepath.Join(dir, "run/ip_app_map.json"), fmt.Sprintf(`{"generated_ts":%d,"entries":[{"ip":"192.0.2.4","app_id":"chat","last_seen":%d}]}`, n, n))
	writeFileT(t, filepath.Join(dir, "run/dpi_ipname.json"), fmt.Sprintf(`{"entries":{"192.0.2.4":{"name":"paired.example","app":"chat","exp":%d}}}`, n+10))
	first := evalGet(dir, 1, true, now)
	if first.LANSelfConsistency == nil || first.LANSelfConsistency.CheckedIPs != 1 || first.Samples != 1 || !first.ready(1, now) {
		t.Fatalf("测试缓存未建立 %+v", first)
	}
	for _, disk := range []bool{false, true} {
		if disk {
			dpiEvalCache.Store(dpiEvalResult{})
		}
		set("reset", id+1)
		got := evalGet(dir, 1, false, now.Add(time.Second))
		if got.GeneratedAt != n || got.Samples != 1 || got.LANSelfConsistency != nil {
			t.Errorf("换代期间复用了旧热点自检，磁盘缓存 %v，自检 %+v", disk, got.LANSelfConsistency)
		}
		set("ready", id)
		got = evalGet(dir, 1, false, now.Add(time.Minute))
		if got.GeneratedAt != n || got.LANSelfConsistency == nil || got.LANSelfConsistency.CheckedIPs != 0 || got.LANSelfConsistency.CMConflictRate != nil {
			t.Errorf("热点证据过期后仍复用旧分母，磁盘缓存 %v，自检 %+v", disk, got.LANSelfConsistency)
		}
	}
}

func TestDPIConntrackFreshness630(t *testing.T) {
	dir := fptDir(t)
	s := newServer(dir)
	defer simStores.Delete(dir)
	now := time.Now()
	n := now.Unix()
	for _, tc := range []struct {
		generated any
		count     any
		readable  any
		want      bool
	}{
		{n, 0, true, true}, {n - 90, 3, true, true}, {n + 5, 1, true, true},
		{n - 91, 3, true, false}, {n + 6, 4, true, false}, {nil, 4, true, false}, {float64(n) + 0.1, 4, true, false},
		{n, 2, false, false}, {n, 3, "false", false}, {n, -1, true, false}, {n, 0.3, true, false}, {n, nil, true, false},
	} {
		raw := map[string]any{"mode": "ok", "generated_at": tc.generated, "stats_sampled_at": n - 100,
			"stats": map[string]any{"packets": 2}, "conntrack_readable": tc.readable, "conntrack_flows": tc.count}
		got := s.observeDPI(raw, now)
		count, ok := evidenceInteger(got["conntrack_flows"])
		if got["capture_available"] != false || got["conntrack_readable"] != tc.want || !ok || !tc.want && count != 0 ||
			tc.want && got["conntrack_flows"] != tc.count {
			t.Errorf("样本 %+v 返回采集状态 %v，连接表 %v，计数 %v", tc, got["capture_status"], got["conntrack_readable"], got["conntrack_flows"])
		}
	}
}

func TestDPIRowTimes630(t *testing.T) {
	n := time.Now().Unix()
	for _, ts := range []any{0, -1, n - 301, n + 6, "bad", nil, float64(n) + 0.5} {
		if currentDPIName(map[string]any{"ts": ts}, n, true) || currentDPIApp(map[string]any{"last_seen": ts}, n, true, false) {
			t.Errorf("文件写入时间掩盖无效行时间 %v", ts)
		}
	}
	for _, ts := range []any{0, -1, n + 6, "bad", nil, float64(n) + 0.5} {
		if currentDPIName(map[string]any{"ts": ts, "exp": n + 60}, n, true) || currentDPIApp(map[string]any{"last_seen": ts}, n, true, true) {
			t.Errorf("新格式接受无效行时间 %v", ts)
		}
	}
	if !currentDPIName(map[string]any{"ts": n - 301, "exp": n + 60}, n, false) || !currentDPIApp(map[string]any{"last_seen": n}, n, true, false) ||
		!currentDPIName(map[string]any{"name": "legacy.example"}, n, true) || !currentDPIApp(map[string]any{"app_id": "legacy"}, n, true, false) {
		t.Fatal("仍有效的域名续期或兼容旧格式被拒绝")
	}
}

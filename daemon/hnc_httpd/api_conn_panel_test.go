package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const panelMAC = "aa:bb:cc:dd:ee:88"

func connectionPanelFixture(t *testing.T, snap *ctSnapshot) *server {
	t.Helper()
	dir := t.TempDir()
	hostConnSetupFakeHostEnv(t, dir)
	writeFile(t, filepath.Join(dir, "run/hnc_state"), "ACTIVE:wlan2\n")
	writeFile(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{
        "%s":{"ip":"192.168.43.88","last_seen":%[2]d},
        "aa:bb:cc:dd:ee:99":{"ip":"192.168.43.99","last_seen":%[2]d}
    }`, panelMAC, time.Now().Unix()))
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "ct"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "acct"))
	touch := ctPanelTouchMonoNs.Load()
	ctState.mu.Lock()
	old, prev, tried := ctState.snap, ctState.prev, ctState.acctTried
	snap.at = time.Now()
	ctState.snap, ctState.prev, ctState.acctTried = snap, nil, true
	ctState.mu.Unlock()
	t.Cleanup(func() {
		ctState.mu.Lock()
		ctState.snap, ctState.prev, ctState.acctTried = old, prev, tried
		ctState.mu.Unlock()
		ctPanelTouchMonoNs.Store(touch)
		simStores.Delete(dir)
		clearSampleStores(dir)
	})
	return newServer(dir)
}

func TestConnectionPanelCutoff(t *testing.T) {
	snap := &ctSnapshot{readable: true, acct: true, upBps: map[string]float64{}, dnBps: map[string]float64{}}
	for i := 1; i <= 151; i++ {
		e := ctEntry{Proto: "tcp", Src: "192.168.43.88", Sport: 40000 + i, Dst: "203.0.113.13", Dport: 443, UpB: uint64(i), DnB: 1, Acct: true}
		snap.entries = append(snap.entries, e)
		snap.upBps[e.key()], snap.dnBps[e.key()] = 15, 8
	}
	// 最后一行字节最多，但速率只有 2.375 B/s，其余均为 2.875 B/s。
	snap.upBps[snap.entries[150].key()] = 11
	srv := connectionPanelFixture(t, snap)
	for _, q := range []string{"?mac=" + panelMAC, "?scope=all"} {
		r := getJSON(t, srv.apiConnections, "/api/connections"+q)
		rows := r["conns"].([]any)
		if len(rows) != 150 || r["total"] != 151.0 || r["up_bytes"] != 11476.0 || r["down_bytes"] != 151.0 || r["bps"] != 433.0 {
			t.Fatalf("%s 截断影响合计 len=%d total=%v up=%v down=%v bps=%v", q, len(rows), r["total"], r["up_bytes"], r["down_bytes"], r["bps"])
		}
		for i, row := range rows {
			m := row.(map[string]any)
			if m["sport"] != float64(40150-i) || m["up_bps"] != 1.0 || m["down_bps"] != 1.0 {
				t.Fatalf("%s 第 %d 行排序或单位错误 %v", q, i, m)
			}
		}
		gs := r["groups"].([]any)
		if len(gs) != 1 {
			t.Fatalf("%s 分组数错误 %v", q, gs)
		}
		g := gs[0].(map[string]any)
		if g["n"] != 151.0 || g["bytes"] != 11627.0 || g["bps"] != 433.0 || g["label"] != "HTTPS" {
			t.Fatalf("%s 分组遗漏截断行或提前取整 %v", q, gs)
		}
	}
	summary := getJSON(t, srv.apiConnections, "/api/connections")
	count := summary["counts"].(map[string]any)[panelMAC].(map[string]any)
	if count["n"] != 151.0 || count["bps"] != 433.625 || summary["conns"] != nil {
		t.Fatalf("设备角标需保留小数且只返回汇总 %v", summary)
	}
}

func TestConnectionPanelTiedGroups(t *testing.T) {
	snap := &ctSnapshot{readable: true, acct: true}
	for i, port := range []int{53, 853, 123, 80, 443, 443, 5228, 5223, 3478, 8000, 1935, 22, 25} {
		proto := "tcp"
		if i == 5 || port == 8000 {
			proto = "udp"
		}
		snap.entries = append(snap.entries, ctEntry{Proto: proto, Src: "192.168.43.88", Sport: 40000 + i, Dst: "203.0.113.13", Dport: port, UpB: 1, DnB: 2, Acct: true})
	}
	srv := connectionPanelFixture(t, snap)
	// 13 组同速同字节，刷新时“最多”和第 12 个名额都应固定。
	want := []string{"Apple 推送", "DNS", "DNS over TLS", "Google 推送", "HTTP", "HTTPS", "NTP 对时", "QQ / 微信 语音", "QUIC / HTTP3", "RTMP 直播", "SSH", "STUN / 语音通话"}
	for _, q := range []string{"?mac=" + panelMAC, "?scope=all"} {
		for i := 0; i < 3; i++ {
			r := getJSON(t, srv.apiConnections, "/api/connections"+q)
			var labels []string
			for _, g := range r["groups"].([]any) {
				labels = append(labels, g.(map[string]any)["label"].(string))
			}
			if !slices.Equal(labels, want) || r["total"] != 13.0 || r["down_bytes"] != 26.0 {
				t.Errorf("%s 第 %d 次刷新分组 %q total=%v down=%v", q, i+1, labels, r["total"], r["down_bytes"])
			}
		}
	}
}

func TestConnectionPanelScopes(t *testing.T) {
	snap := &ctSnapshot{readable: true, acct: true, partial: true, entries: []ctEntry{
		{Proto: "tcp", Src: "192.168.43.88", Sport: 51000, Dst: "203.0.113.4", Dport: 443, UpB: 10, DnB: 1},
		{Proto: "tcp", Src: "192.168.43.99", Sport: 51001, Dst: "203.0.113.5", Dport: 80, UpB: 20, DnB: 2},
		{Proto: "tcp", Src: "198.51.100.23", Sport: 51002, Dst: "203.0.113.6", Dport: 22, UpB: 30, DnB: 3},
	}}
	srv := connectionPanelFixture(t, snap)
	for _, tc := range []struct {
		query     string
		total, up float64
		first     string
	}{
		{"?scope=all", 3, 60, "host"},
		{"?scope=host", 1, 30, "host"},
		{"?scope=host&mac=" + panelMAC, 0, 0, ""},
		{"?scope=all&mac=" + panelMAC + "&ip=::ffff:192.168.43.88", 1, 10, ""},
	} {
		r := getJSON(t, srv.apiConnections, "/api/connections"+tc.query)
		rows, rowsOK := r["conns"].([]any)
		_, groupsOK := r["groups"].([]any)
		if !rowsOK || !groupsOK || float64(len(rows)) != tc.total || r["total"] != tc.total || r["up_bytes"] != tc.up || r["hotspot_flows"] != 2.0 || r["host_flows"] != 1.0 || r["count_partial"] != true {
			t.Fatalf("%s 连接范围或缺测标记错误 %v", tc.query, r)
		}
		if tc.first != "" {
			counts := r["counts"].(map[string]any)
			if len(counts) != 2 || counts[panelMAC].(map[string]any)["n"] != 1.0 || rows[0].(map[string]any)["scope"] != tc.first {
				t.Fatalf("%s 本机不能计入设备角标 %v", tc.query, r)
			}
		} else if r["counts"] != nil || r["mac"] != panelMAC {
			t.Fatalf("%s 指定设备不应混入角标 %v", tc.query, r)
		}
	}
}

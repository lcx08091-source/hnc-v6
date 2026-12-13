package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 同一 MAC 重新接入后仍保留累计画像，当前采集即使活跃也不能用榜首解释正在发生的突刺。
func TestBlackboxCurrentApp620(t *testing.T) {
	const mac, ip = "02:5a:00:00:00:05", "192.168.43.5"
	now := time.Now()
	n := now.Unix()
	globalJitterBlackbox.Clear()
	t.Cleanup(globalJitterBlackbox.Clear)
	dir := t.TempDir()
	s := &server{
		hncDir: dir, jsonCache: newJSONFileCache(),
		lastSamples: map[string]rateSample{mac: {ts: now}},
		rates:       map[string]rateOut{mac: {rxBps: 12_000_000}},
		blackboxActivityHook: func() (<-chan struct{}, Activity) {
			return nil, Activity{Known: true, Level: lvlActive, HotspotActive: true, ClientsOnline: 1}
		},
		blackboxAutorateHook: func() (blackboxAutorateReading, bool) {
			return blackboxAutorateReading{CapacityBps: 12_500_000, UpCapacityBps: 5_000_000}, true
		},
	}
	writeFile(t, filepath.Join(dir, "run/hnc_state"), "ACTIVE:ap-br0")
	writeFile(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","online":true,"last_seen":%d}}`, mac, ip, n))
	dpi := fmt.Sprintf(`{"mode":"ok","health":"ok","interface":"ap-br0","rebind_count":1,"uptime_s":100,"hotspot_session_ns":"%d",
		"generated_at":%d,"stats_sampled_at":%d,"last_capture_event_at":%d,"stats":{"packets":5},
		"clients":{"%s":{"client_mac":"%s","client_ip":"%s","last_seen":%d,
		"top_apps":[{"id":"old","name":"旧应用","category":"video","count":1000,"last_seen":%d}]}}}`, now.Add(-5*time.Second).UnixNano(), n, n, n, mac, mac, ip, n, n-10)
	e := ctEntry{Proto: "tcp", Src: ip, Dst: "203.0.113.44", Sport: 40122, Dport: 443, Acct: true}
	rec := fpFlowRec{Seq: 1, Ts: n - 2, MAC: mac, CIP: ip, Sport: e.Sport, DIP: e.Dst, Dport: e.Dport, Proto: e.Proto,
		JA4: "t13d_abc_def", SNI: "new.example", App: "new", AppName: "当前应用", Category: "video"}
	ctState.mu.Lock()
	old := ctState.snap
	ctState.mu.Unlock()
	t.Cleanup(func() {
		ctState.mu.Lock()
		ctState.snap = old
		ctState.mu.Unlock()
	})
	type fixture struct {
		log   fpFlowFile
		snap  ctSnapshot
		state string
	}
	for _, tc := range []struct {
		label  string
		change func(*fixture)
	}{
		{"仅留历史榜", func(f *fixture) { f.log.Flows = nil }},
		{"当前同五元组", nil},
		{"其他端口", func(f *fixture) { f.log.Flows[0].Sport++ }},
		{"其他MAC", func(f *fixture) { f.log.Flows[0].MAC = "02:5a:00:00:00:06" }},
		{"新代无地址", func(f *fixture) { f.state = strings.ReplaceAll(f.state, ip, "") }},
		{"旧进程", func(f *fixture) { f.log.Boot -= 100; f.log.Session -= 1 }},
		{"旧会话握手", func(f *fixture) { f.log.Flows[0].Ts = n - 8 }},
		{"明文缺失", func(f *fixture) { f.log.Flows[0].SNI = "" }},
		{"ECH外层", func(f *fixture) { f.log.Flows[0].ECHOuter = true }},
		{"共享CDN", func(f *fixture) { f.log.Flows[0].Category = "cdn" }},
		{"冲突的握手", func(f *fixture) { other := rec; other.App = "other"; f.log.Flows = append(f.log.Flows, other) }},
		{"同一五元组复用后无应用", func(f *fixture) {
			other := rec
			other.App, other.SNI, other.Seq = "", "", 2
			f.log.Seq = 2
			f.log.Flows = append(f.log.Flows, other)
		}},
		{"连接表不完整", func(f *fixture) { f.snap.partial = true }},
		{"采样早于重绑", func(f *fixture) { f.log.Session = now.Add(-time.Millisecond).UnixNano() }},
		{"连接表过期", func(f *fixture) { f.snap.at = now.Add(-ctBackgroundTTL) }},
		{"无计数", func(f *fixture) { f.snap.acct = false }},
		{"无速率", func(f *fixture) { f.snap.dnBps = nil }},
		{"只有心跳", func(f *fixture) { f.snap.dnBps[e.key()] = 500 }},
		{"切换接口", func(f *fixture) { f.state = strings.ReplaceAll(f.state, "ap-br0", "wlan2") }},
		{"当前代次不明", func(f *fixture) { f.log.Session = 0 }},
		{"采集关闭", func(f *fixture) { f.state = strings.ReplaceAll(f.state, `"mode":"ok"`, `"mode":"disabled"`) }},
	} {
		t.Run(tc.label, func(t *testing.T) {
			globalJitterBlackbox.Clear()
			f := fixture{
				state: dpi,
				snap:  ctSnapshot{deltaStart: now.Add(-3 * time.Second), at: now.Add(-time.Second), readable: true, acct: true, entries: []ctEntry{e}, dnBps: map[string]float64{e.key(): 96_000_000}},
				log:   fpFlowFile{Boot: n - 100, Session: now.Add(-5 * time.Second).UnixNano(), GeneratedAt: n, Seq: 1, Flows: []fpFlowRec{rec}},
			}
			id, name := rec.App, rec.AppName
			if tc.change != nil {
				tc.change(&f)
				id, name = "", ""
			}
			ctState.mu.Lock()
			ctState.snap = &f.snap
			ctState.mu.Unlock()
			writeFile(t, filepath.Join(dir, "run/dpi_state.json"), f.state)
			writeFlows := func() {
				t.Helper()
				data, err := json.Marshal(struct {
					Schema int `json:"schema"`
					fpFlowFile
				}{1, f.log})
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(dir, "run/dpi_flows.json"), string(data))
			}
			writeFlows()
			frame, inc := s.SampleBlackboxOnce(now)
			if inc == nil || !frame.CulpritIsHog || frame.CulpritMAC != mac {
				t.Fatalf("未检出设备突刺 frame=%+v incident=%+v", frame, inc)
			}
			if frame.ActiveAppID != id || frame.ActiveAppName != name || inc.ActiveAppID != id || inc.ActiveAppName != name || strings.Contains(inc.RootCauseZh, "旧应用") {
				t.Fatalf("应归于 %q，帧=%q 事件=%q 原因=%s", id, frame.ActiveAppID, inc.ActiveAppID, inc.RootCauseZh)
			}
			if id != "" {
				// 即使握手文件尚未改变，进入换代也不能复用上一帧的缓存。
				set := holdDPISession620(t, dir)
				set("reset", f.log.Session)
				if blocked, _ := s.SampleBlackboxOnce(now.Add(100 * time.Millisecond)); blocked.ActiveAppID != "" || blocked.CulpritMAC != mac {
					t.Fatalf("换代仍用缓存应用或丢失设备 %+v", blocked)
				}
				set("ready", f.log.Session)
				// 连接表尚未刷新时重绑，清空过的握手文件必须立即使上一帧的应用失效。
				f.log.Session = now.UnixNano()
				f.log.Flows = nil
				writeFlows()
				again, _ := s.SampleBlackboxOnce(now.Add(200 * time.Millisecond))
				if again.CulpritMAC != mac || again.ActiveAppID != "" || again.ActiveAppName != "" {
					t.Fatalf("旧应用跨过重绑：%+v", again)
				}
			}
		})
	}
}

func TestBlackboxAppShare620(t *testing.T) {
	const mac, ip = "02:5a:00:00:00:05", "2001:db8::5"
	now := time.Now()
	n := now.Unix()
	log := fpFlowFile{Session: now.Add(-10 * time.Second).UnixNano(), GeneratedAt: n, Seq: 3}
	sn := &ctSnapshot{at: now, upBps: map[string]float64{}}
	owners := map[string]string{ip: mac}
	for i, id := range []string{"video", "video", "other"} {
		e := ctEntry{Proto: "udp", Src: ip, Dst: "2001:db8::22", Sport: 40122 + i, Dport: 443, Acct: true}
		sn.entries = append(sn.entries, e)
		sn.upBps[e.key()] = 8_000_000
		log.Flows = append(log.Flows, fpFlowRec{Seq: int64(i + 1), Ts: n - 3, MAC: mac, CIP: ip, Sport: e.Sport, DIP: e.Dst, Dport: e.Dport, Proto: e.Proto, JA4: "q13d_abc_def", SNI: "video.example", App: id, AppName: id, Category: "video"})
	}
	got := blackboxFlowApps(sn, log, owners, now)[mac].up
	if got.id != "video" || !got.covers(rateOut{txBps: 3_000_000}, now) || got.covers(rateOut{rxBps: 3_000_000}, now) {
		t.Fatalf("同一应用的 IPv6 上行应合并，不能冒充下行：%+v", got)
	}
	log.Flows = log.Flows[:2]
	sn.upBps[sn.entries[2].key()] = 16_000_000
	if a := blackboxFlowApps(sn, log, owners, now)[mac].up; a.id != "" {
		t.Fatalf("未知流量占一半仍归属：%+v", a)
	}
}

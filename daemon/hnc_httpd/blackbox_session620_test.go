package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 使用临时连接表文件跑两轮真实差分，不依赖宿主机连接表或计数开关。
func TestBlackboxSession620(t *testing.T) {
	const mac, ip, dst = "02:5a:00:00:00:05", "192.168.43.5", "203.0.113.55"
	const mb = 1_000_000
	for _, tc := range []struct{ label, want string }{
		{"上行占满", "upload"}, {"下行占满", "download"}, {"时钟漂移", "download"},
		{"跨代差分", ""}, {"设备速率过早", ""}, {"计数回退", ""}, {"同一地址两台设备", ""}, {"相邻纳秒", ""}, {"缺失代次", ""}, {"旧握手复用", ""}, {"断开后重新握手", "download"},
		{"过期负缓存", ""}, {"无效负缓存", ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dir := t.TempDir()
			ct := filepath.Join(dir, "ct")
			t.Setenv("HNC_CONNTRACK_PATH", ct)
			t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "acct"))
			ctState.mu.Lock()
			oldSnap, oldPrev, oldTried := ctState.snap, ctState.prev, ctState.acctTried
			ctState.snap, ctState.prev, ctState.acctTried = nil, nil, true
			ctState.mu.Unlock()
			t.Cleanup(func() {
				ctState.mu.Lock()
				ctState.snap, ctState.prev, ctState.acctTried = oldSnap, oldPrev, oldTried
				ctState.mu.Unlock()
			})
			globalJitterBlackbox.Clear()
			t.Cleanup(globalJitterBlackbox.Clear)
			base := time.Now()
			n := base.Unix()
			age := func(seconds int) {
				at := base.Add(-time.Duration(seconds) * time.Second)
				ctState.mu.Lock()
				ctState.snap.at = at
				for key, p := range ctState.prev {
					p.at = at
					ctState.prev[key] = p
				}
				ctState.mu.Unlock()
			}
			sample := func(up, down int) {
				var body strings.Builder
				for i := range 2 {
					u, d := 100, 100
					if i == 0 {
						d += down
					} else {
						u += up
					}
					fmt.Fprintf(&body, "ipv4 2 udp 17 100 src=%s dst=%s sport=%d dport=443 packets=3 bytes=%d src=%s dst=10.0.0.1 sport=443 dport=%d packets=4 bytes=%d mark=0 use=1\n", ip, dst, 5000+i, u, dst, 5000+i, d)
				}
				writeFile(t, ct, body.String())
				if sn := conntrackSnapshot(); !sn.acct || len(sn.entries) != 2 {
					t.Fatalf("连接表未生效 %+v", sn)
				}
			}
			up, down, upCap, downCap := 0, 9, 20, 10
			interval := 8
			session := base.Add(-30 * time.Second).UnixNano()
			handshake := n - 12
			if tc.label == "计数回退" {
				sample(0, 40*mb)
				age(6)
				interval = 2
			}
			sample(0, 0)
			switch tc.label {
			case "上行占满":
				up, upCap, downCap = 1, 1, 20
			case "下行占满":
				down, up, downCap = 1, 9, 1
			case "跨代差分":
				session = base.Add(-5 * time.Second).UnixNano()
				handshake = n - 4
			case "旧握手复用", "断开后重新握手":
				age(10)
				writeFile(t, ct, "")
				if sn := conntrackSnapshot(); !sn.readable || sn.partial || len(sn.entries) != 0 {
					t.Fatal("预期完整空表")
				}
				age(6)
				sample(0, 0)
				interval = 2
				if tc.label == "断开后重新握手" {
					handshake = n - 4
				}
			}
			age(interval)
			sample(up*mb*interval, down*mb*interval)
			s := &server{
				hncDir: dir, jsonCache: newJSONFileCache(),
				lastSamples: map[string]rateSample{mac: {ts: base}},
				rates:       map[string]rateOut{mac: {rxBps: int64(down * mb), txBps: int64(up * mb)}},
				blackboxActivityHook: func() (<-chan struct{}, Activity) {
					return nil, Activity{Known: true, Level: lvlActive, HotspotActive: true, ClientsOnline: 1}
				},
				blackboxAutorateHook: func() (blackboxAutorateReading, bool) {
					return blackboxAutorateReading{CapacityBps: int64(downCap * mb), UpCapacityBps: int64(upCap * mb)}, true
				},
			}
			if tc.label == "设备速率过早" {
				s.lastSamples[mac] = rateSample{ts: base.Add(-20 * time.Second)}
			}
			writeFile(t, filepath.Join(dir, "run/hnc_state"), "ACTIVE:ap-br0")
			writeFile(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","online":true,"last_seen":%d}}`, mac, ip, n))
			if tc.label == "同一地址两台设备" {
				writeFile(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","online":true,"last_seen":%d},"02:5a:00:00:00:06":{"ip":"%s","online":true,"last_seen":%d}}`, mac, ip, n, ip, n))
			}
			uptime := 100
			if tc.label == "时钟漂移" {
				uptime = 90
			}
			sessionID := strconv.FormatInt(session, 10)
			if tc.label == "缺失代次" {
				sessionID = ""
			}
			if tc.label == "相邻纳秒" {
				sessionID = strconv.FormatInt(session+1, 10)
			}
			writeFile(t, filepath.Join(dir, "run/dpi_state.json"), fmt.Sprintf(`{"mode":"ok","interface":"ap-br0","uptime_s":%d,"hotspot_session_ns":"%s",
			"generated_at":%d,"stats_sampled_at":%d,"last_capture_event_at":%d,"stats":{"packets":5},
			"clients":{"%s":{"client_mac":"%s","client_ip":"%s","last_seen":%d}}}`, uptime, sessionID, n, n, n, mac, mac, ip, n))
			log := fpFlowFile{Boot: n - 100, Session: session, GeneratedAt: n, Seq: 2}
			for i, id := range []string{"download", "upload"} {
				log.Flows = append(log.Flows, fpFlowRec{Seq: int64(i + 1), Ts: handshake, MAC: mac, CIP: ip, Sport: 5000 + i, DIP: dst, Dport: 443, Proto: "udp", JA4: "q13d_abc_def", SNI: id + ".example", App: id, AppName: id, Category: "video"})
			}
			schema := 1
			if tc.label == "过期负缓存" {
				log.GeneratedAt = n - 700
			}
			if tc.label == "无效负缓存" {
				schema = 9
			}
			b, err := json.Marshal(struct {
				Schema int `json:"schema"`
				fpFlowFile
			}{schema, log})
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "run/dpi_flows.json"), string(b))
			now := time.Now()
			frame, inc := s.SampleBlackboxOnce(now)
			if inc == nil || !frame.CulpritIsHog || frame.CulpritMAC != mac {
				t.Fatalf("未记录设备突刺：%+v", frame)
			}
			if frame.ActiveAppID != tc.want || inc.ActiveAppID != tc.want || !strings.Contains(inc.VerdictZh, tc.want) {
				t.Fatalf("预期 %q，帧=%q，事件=%q，原因=%s", tc.want, frame.ActiveAppID, inc.ActiveAppID, inc.VerdictZh)
			}
			if strings.Contains(tc.label, "负缓存") {
				prev := globalJitterBlackbox.appSnapshot.Load()
				s.SampleBlackboxOnce(now.Add(200 * time.Millisecond))
				if prev == nil || prev != globalJitterBlackbox.appSnapshot.Load() {
					t.Fatal("未缓存同一份失效记录")
				}
				// 连接表未更新，握手文件原子替换后也要在下一帧重新判断。
				log.GeneratedAt = n
				recovered, err := json.Marshal(struct {
					Schema int `json:"schema"`
					fpFlowFile
				}{1, log})
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, "run/dpi_flows.json")
				writeFile(t, path+".tmp", string(recovered))
				if err := os.Rename(path+".tmp", path); err != nil {
					t.Fatal(err)
				}
				got, _ := s.SampleBlackboxOnce(now.Add(400 * time.Millisecond))
				if got.ActiveAppID != "download" {
					t.Fatalf("新文件生效后未恢复: %+v", got)
				}
			}
		})
	}
}

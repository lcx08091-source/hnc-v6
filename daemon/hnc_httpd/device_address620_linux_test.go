//go:build linux

package main

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/shm"
)

// A 的旧条目可能仍在 90 秒窗口内。独立观测显示 A 换址、B 接手了旧地址。
// 设备页、快速刷新与连接归属应给出同一对绑定。
func TestListing620ReassignedAddress(t *testing.T) {
	const a, b = listingMAC620, "02:5a:00:00:00:22"
	const oldIP, newIP = "192.168.43.5", "192.168.43.6"
	for _, source := range []string{"json", "shm"} {
		for _, age := range []int64{1, 120} {
			t.Run(fmt.Sprintf("%s/%ds", source, age), func(t *testing.T) {
				now := time.Now()
				rows := fmt.Sprintf(`{"%s":{"ip":"%s","last_seen":%d}}`, a, oldIP, now.Unix()-age)
				s := listingServer620(t, rows, now)
				run := filepath.Join(s.hncDir, "run")
				id := now.Add(-time.Second).UnixNano()
				holdDPISession620(t, s.hncDir)("ready", id)
				if source == "shm" {
					writeTestShmFrame(t, run, []shm.DeviceSlot{
						{MAC: mustParseMAC6(t, a), IPv4: mustParseIPv4Bytes(t, newIP), Flags: shm.FlagIPv4 | shm.FlagOnline},
						{MAC: mustParseMAC6(t, b), IPv4: mustParseIPv4Bytes(t, oldIP), Flags: shm.FlagIPv4, ActiveFlows: 1},
					}, 1, 0)
				} else {
					writeFileT(t, filepath.Join(run, "dpi_state.json"), fmt.Sprintf(`{"hotspot_session_ns":"%d","mode":"ok","generated_at":%d,"clients":{
					"a":{"client_mac":"%s","client_ip":"%s","last_seen":%d},
					"b":{"client_mac":"%s","client_ip":"%s","last_seen":%d}}}`, id, now.Unix(), a, newIP, now.Unix(), b, oldIP, now.Unix()))
				}
				want := map[string]string{a: newIP, b: oldIP}
				owners := s.currentDeviceIPs(now)
				for mac, ip := range want {
					if ips := owners[mac]; len(ips) != 1 || ips[0] != ip {
						t.Fatalf("连接归属异常 %v", owners)
					}
				}
				frame := s.readDpiShmSnapshotReadonly(now)
				v := buildVectorLiveSummaryWithShm(s, now, frame)
				if v.Online != 2 || len(v.Devices) != 2 || v.Devices[0].IP != newIP || v.Devices[1].IP != oldIP {
					t.Errorf("向量地址不符 %+v", v.Devices)
				}
				for path, body := range map[string]map[string]any{
					"devices": captureGETHandlerJSON(s.apiDevices, "/api/devices"),
					"live":    captureGETHandlerJSON(s.apiLive, "/api/live?devices=1"),
				} {
					devs, _ := body["devices"].([]any)
					got := map[string]string{}
					for _, raw := range devs {
						d, _ := raw.(map[string]any)
						if d["online"] == true {
							got[asString(d["mac"])] = asString(d["ip"])
						}
					}
					if len(got) != 2 || got[a] != newIP || got[b] != oldIP {
						t.Errorf("%s 在线地址不符 %v", path, got)
					}
				}
			})
		}
	}
}

func TestListing620LiveAddressPriority(t *testing.T) {
	now := time.Now()
	const listed, observed = "192.168.43.8", "192.168.43.9"
	for _, tc := range []struct {
		name, flags           string
		seen                  int64
		jsonOnline, shmOnline bool
		jsonIP, shmIP         string
	}{
		{"保留新鲜主地址", "", now.Unix() - 1, true, true, listed, listed},
		{"明确离线仅允许实时共享内存恢复", `"online":false,`, now.Unix() - 1, false, true, listed, observed},
		{"远期时间失效", "", now.Unix() + 600, true, true, observed, observed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"%s":{%s"ip":"%s","last_seen":%d}}`, listingMAC620, tc.flags, listed, tc.seen)
			s := listingServer620(t, body, now)
			writeFileT(t, filepath.Join(s.hncDir, "run", "dpi_state.json"), fmt.Sprintf(`{"mode":"ok","generated_at":%d,"clients":{"a":{"client_mac":"%s","client_ip":"%s","last_seen":%d}}}`, now.Unix(), listingMAC620, observed, now.Unix()))
			if v := buildVectorLiveSummary(s, now); len(v.Devices) != 1 || v.Devices[0].Online != tc.jsonOnline || v.Devices[0].IP != tc.jsonIP {
				t.Errorf("JSON 回退 %+v", v.Devices)
			}
			frame := dpiShmReadResult{Valid: true, ByMAC: map[string]dpiShmDeviceLive{listingMAC620: {IPv4: observed, ActiveFlows: 1}}}
			if v := buildVectorLiveSummaryWithShm(s, now, frame); len(v.Devices) != 1 || v.Devices[0].Online != tc.shmOnline || v.Devices[0].IP != tc.shmIP {
				t.Errorf("共享内存 %+v", v.Devices)
			}
		})
	}
}

// 换主需要两条相互印证的活动记录，不能仅凭同一设备出现第二个地址。
func TestListing620ReassignmentNeedsUniqueEvidence(t *testing.T) {
	const a, b, c = listingMAC620, "02:5a:00:00:00:22", "02:5a:00:00:00:33"
	const oldIP, newIP = "192.168.43.5", "192.168.43.6"
	now := time.Now().Unix()
	for _, tc := range []struct {
		name               string
		offline, ambiguous bool
		offset             int64
	}{
		{"第二台明确离线", true, false, 0},
		{"同帧两个新持有者", false, true, 0},
		{"第二台观测早于原地址", false, false, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := map[string]any{"ip": oldIP, "last_seen": float64(now - 1)}
			rows := map[string]any{a: row}
			clients := map[string]any{
				a: map[string]any{"client_mac": a, "client_ip": newIP, "last_seen": now},
				b: map[string]any{"client_mac": b, "client_ip": oldIP, "last_seen": now - tc.offset},
			}
			if tc.offline {
				rows[b] = map[string]any{"ip": oldIP, "online": false}
			}
			if tc.ambiguous {
				clients[c] = map[string]any{"client_mac": c, "client_ip": oldIP, "last_seen": now}
			}
			got := mergeDpiStateFallbackDevices(rows, map[string]any{"clients": clients}, now, nil)
			if got[a].(map[string]any)["ip"] != oldIP || row["last_seen"] != float64(now-1) {
				t.Fatalf("unexpected address change or source mutation %+v %v", got, row)
			}
		})
	}
}

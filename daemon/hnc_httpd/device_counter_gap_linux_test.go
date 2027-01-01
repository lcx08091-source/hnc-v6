//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/shm"
)

func TestDeviceCounterGapIPv6(t *testing.T) {
	const ip = "2001:db8::5"
	for _, source := range []string{"dpi", "shm"} {
		t.Run(source, func(t *testing.T) {
			now := time.Now()
			s := listingServer620(t, "{}", now)
			run := filepath.Join(s.hncDir, "run")
			path := filepath.Join(s.hncDir, "data", "devices.json")
			writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:wlan2")
			id := now.Add(-time.Second).UnixNano()
			set := holdDPISession620(t, s.hncDir)
			set("ready", id)
			if source == "shm" {
				writeTestShmFrame(t, run, []shm.DeviceSlot{{
					MAC: mustParseMAC6(t, listingMAC620), IPv6: netip.MustParseAddr(ip).As16(),
					Flags: shm.FlagIPv6 | shm.FlagOnline, RxBytes: 888, TxBytes: 999,
				}}, 1, 0)
			} else {
				writeFileT(t, filepath.Join(run, "dpi_state.json"), fmt.Sprintf(`{"hotspot_session_ns":"%d","mode":"ok","interface":"wlan2","generated_at":%d,"clients":{"a":{"client_mac":"%s","client_ip":"%s","last_seen":%d}}}`, id, now.Unix(), listingMAC620, ip, now.Unix()))
			}

			check := func(wantIP, gap string) {
				t.Helper()
				vector := buildVectorLiveSummaryWithShm(s, now, s.readDpiShmSnapshotReadonly(now))
				data, err := json.Marshal(vector)
				if err != nil {
					t.Fatal(err)
				}
				var summary map[string]any
				if err = json.Unmarshal(data, &summary); err != nil {
					t.Fatal(err)
				}
				for api, body := range map[string]map[string]any{
					"devices": captureGETHandlerJSON(s.apiDevices, "/api/devices"),
					"live":    captureGETHandlerJSON(s.apiLive, "/api/live?devices=1"),
					"vector":  summary,
				} {
					rows, _ := body["devices"].([]any)
					if len(rows) != 1 || body["devices_available"] != true {
						t.Fatalf("%s 名册不可用 %+v", api, body)
					}
					row := rows[0].(map[string]any)
					if row["ip"] != wantIP || row["online"] != true || asString(row["counter_gap"]) != gap {
						t.Errorf("%s ip=%v online=%v counter_gap=%v", api, row["ip"], row["online"], row["counter_gap"])
					}
					if gap != "" {
						if _, exists := row["rx_bytes"]; exists {
							t.Errorf("%s 缺测时伪造下载量", api)
						}
						if _, exists := row["tx_bytes"]; exists {
							t.Errorf("%s 缺测时伪造上传量", api)
						}
					} else if api != "vector" && (row["rx_bytes"] != float64(0) || row["tx_bytes"] != float64(0)) {
						t.Errorf("%s 实测零值丢失 %+v", api, row)
					}
				}
			}
			check(ip, "ipv6_without_ipv4")
			if got, err := os.ReadFile(path); err != nil || string(got) != "{}" {
				t.Fatalf("改写名册 %s %v", got, err)
			}
			if devs, ok := s.limitCtl.readDevices(false, now); !ok || len(devs) != 0 {
				t.Fatal("只读设备行进入计费")
			}
			set("ready", id+1)
			stale := captureGETHandlerJSON(s.apiDevices, "/api/devices")["devices"].([]any)[0].(map[string]any)
			if stale["counter_gap"] != nil || stale["online"] != false {
				t.Fatalf("沿用上次会话的状态 %+v", stale)
			}
			set("ready", id)
			writeFileT(t, path, fmt.Sprintf(`{"%s":{"ip":"","ipv4_withdrawn":true,"ipv4_generation":2,"last_seen":%d}}`, listingMAC620, now.Unix()))
			check(ip, "ipv6_without_ipv4")
			writeFileT(t, path, fmt.Sprintf(`{"%s":{"ip":"192.0.2.5","last_seen":%d,"rx_bytes":0,"tx_bytes":0,"counter_gap":"ipv6_without_ipv4"}}`, listingMAC620, now.Unix()))
			check("192.0.2.5", "")
		})
	}
}

func TestDeviceCounterGapEvidence(t *testing.T) {
	now := time.Now()
	client := func(mac, ip string, age int64, others ...string) map[string]any {
		return map[string]any{"client_mac": mac, "client_ip": ip, "client_ips": others, "last_seen": now.Unix() - age}
	}
	v6 := client(listingMAC620, "fd00::5", 0)
	for _, tc := range []struct {
		name, state      string
		client, conflict map[string]any
		want             bool
	}{
		{"ULA", "ACTIVE:wlan2", v6, nil, true},
		{"其他地址仍含IPv4", "ACTIVE:wlan2", client(listingMAC620, "fd00::5", 0, "192.0.2.5"), nil, false},
		{"链路本地", "ACTIVE:wlan2", client(listingMAC620, "fe80::5", 0), nil, false},
		{"组播MAC", "ACTIVE:wlan2", client("33:33:00:00:00:05", "fd00::5", 0), nil, false},
		{"占位MAC", "ACTIVE:wlan2", client("02:00:00:00:00:00", "fd00::5", 0), nil, false},
		{"模拟MAC", "ACTIVE:wlan2", client("02:5e:00:00:00:05", "fd00::5", 0), nil, false},
		{"同址冲突", "ACTIVE:wlan2", v6, client("02:5a:00:00:00:22", "fd00::5", 0), false},
		{"错口", "ACTIVE:wlan3", v6, nil, false},
		{"已停用", "INACTIVE", v6, nil, false},
		{"旧证据", "ACTIVE:wlan2", client(listingMAC620, "fd00::5", 120), nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := listingServer620(t, "{}", now)
			run := filepath.Join(s.hncDir, "run")
			writeFileT(t, filepath.Join(run, "hnc_state"), tc.state)
			clients := map[string]any{"a": tc.client}
			if tc.conflict != nil {
				clients["b"] = tc.conflict
			}
			writeFileT(t, filepath.Join(run, "dpi_state.json"), mustJSON(map[string]any{"mode": "ok", "interface": "wlan2", "generated_at": now.Unix(), "clients": clients}))
			body := captureGETHandlerJSON(s.apiDevices, "/api/devices")
			rows, _ := body["devices"].([]any)
			marked := false
			for _, raw := range rows {
				d := raw.(map[string]any)
				if _, ok := d["counter_gap"]; ok {
					marked = true
				}
			}
			if len(rows) == 0 || marked != tc.want {
				t.Fatalf("标记与证据不符 %+v", rows)
			}
		})
	}
}

func TestDeviceCounterGapCached(t *testing.T) {
	now := time.Now()
	s := listingServer620(t, "{}", now)
	writeFileT(t, filepath.Join(s.hncDir, "run", "hnc_state"), "ACTIVE:wlan2")
	read := func(cached bool) string {
		t.Helper()
		writeFileT(t, filepath.Join(s.hncDir, "data", "devices.json"), fmt.Sprintf(`{"%s":{"ip":"fd00::5","last_seen":%d,"rx_bytes":0,"tx_bytes":0,"stats_cached":%t}}`, listingMAC620, now.Unix(), cached))
		payload := captureGETHandlerJSON(s.apiLive, "/api/live?devices=1")
		row := payload["devices"].([]any)[0].(map[string]any)
		if (row["counter_gap"] == "ipv6_without_ipv4") != cached {
			t.Fatalf("旧缓存与实测零未区分 %+v", row)
		}
		return asString(payload["devices_sig"])
	}
	if read(true) == read(false) {
		t.Fatal("仅计量状态变化时设备卡不会更新")
	}
}

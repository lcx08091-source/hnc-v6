//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/shm"
)

// 同时验证三个用户可见接口、地址归属和限速计划的输入，不通过清空持久名册消除旧观测。
func TestDPIFrameHotspotBinding(t *testing.T) {
	const mac, ip = "02:7a:00:00:00:17", "192.0.2.17"
	now := time.Now()
	for _, mode := range []string{"roster", "switch", "rollback", "rollback-switch", "same-session-conflict"} {
		t.Run(mode, func(t *testing.T) {
			roster := "{}"
			if mode == "roster" {
				roster = fmt.Sprintf(`{"%s":{"mac":"%s","iface":"wlan2","online":true,"ip":"%s","last_seen":%d}}`, mac, mac, ip, now.Unix())
			}
			s := listingServer620(t, roster, now)
			run := filepath.Join(s.hncDir, "run")
			writeFileT(t, filepath.Join(run, "native_dp.disabled"), "1")
			state := func(st string) { writeFileT(t, filepath.Join(run, "hnc_state"), st) }
			state("ACTIVE:wlan2")
			hub := s.CoreHub()
			defer s.closeCoreHub(hub)
			defer simStores.Delete(s.hncDir)
			check := func(stage, wantIP string, hotspot, host float64) {
				t.Helper()
				hub.RefreshSnapshotNow()
				rows := captureGETHandlerJSON(s.apiDevices, "/api/devices")["devices"].([]any)
				var online float64
				var addr string
				for _, raw := range rows {
					row := raw.(map[string]any)
					if row["online"] == true {
						online++
						if row["mac"] == mac {
							addr = asString(row["ip"])
						}
					}
				}
				live := captureGETHandlerJSON(s.apiLive, "/api/live?devices=1")["online"]
				vector := hnc06VectorSync(t, s)["live"].(map[string]any)
				owners, qos := s.currentDeviceIPs(now)[mac], s.currentAppQoSIPv4()[mac]
				var count float64
				if wantIP != "" {
					count = 1
				}
				if online != count || addr != wantIP || live != count || vector["online"] != count || vector["hotspot_flows"] != hotspot || vector["host_flows"] != host || len(owners) != int(count) || len(owners) > 0 && owners[0] != wantIP || qos != wantIP {
					t.Errorf("%s 期望地址=%q 热点/本机流=%.0f/%.0f，实际 devices=%v(%s) live=%v vector=%v 流=%v/%v 归属=%v 限速=%s", stage, wantIP, hotspot, host, online, addr, live, vector["online"], vector["hotspot_flows"], vector["host_flows"], owners, qos)
				}
				b, err := os.ReadFile(filepath.Join(s.hncDir, "data/devices.json"))
				if err != nil || string(b) != roster {
					t.Fatalf("%s 持久名册发生变化 %s %v", stage, b, err)
				}
			}
			slots := []shm.DeviceSlot{{MAC: mustParseMAC6(t, mac), IPv4: mustParseIPv4Bytes(t, ip), Flags: shm.FlagOnline | shm.FlagIPv4}}
			if mode == "roster" {
				check("同口", ip, 0, 0)
				for _, st := range []string{"ACTIVE:ap0", "PENDING", "invalid"} {
					state(st)
					check(st, "", 0, 0)
				}
				state("ACTIVE:wlan2")
				check("名册缓存未变", ip, 0, 0)
				state("ACTIVE:ap0")
				slots[0].IPv4 = mustParseIPv4Bytes(t, "192.0.2.18")
				writeTestShmFrameWithHost(t, run, slots, 2, 4, 0)
				check("同设备新地址", "192.0.2.18", 2, 4)
				return
			}
			id := now.Add(-time.Second).UnixNano()
			set := holdDPISession620(t, s.hncDir)
			set("ready", id)
			writeState := func(iface string) {
				writeFileT(t, filepath.Join(run, "dpi_state.json"), fmt.Sprintf(`{"hotspot_session_ns":"%d","interface":"%s","mode":"ok","generated_at":%d}`, id, iface, now.Unix()))
			}
			writeState("wlan2")
			writeTestShmFrameWithHost(t, run, slots, 9, 4, 0)
			check("初始", ip, 9, 4)
			if mode == "same-session-conflict" {
				writeState("ap0")
				check("同代 JSON 与帧接口冲突", "", 0, 4)
				id -= int64(time.Second)
				writeState("ap0")
				check("前代 JSON 不能阻挡新帧", ip, 9, 4)
				return
			}
			iface := "wlan2"
			if mode != "rollback" {
				iface = "ap0"
				state("ACTIVE:" + iface)
				check("切口", "", 0, 4)
			}
			if mode != "switch" {
				id -= int64(6 * time.Second)
				set("reset", id)
				check("重置", "", 0, 4)
				set("ready", id)
				check("新会话尚未发布", "", 0, 4)
			}
			writeState(iface)
			check("新 JSON 旧帧", "", 0, 4)
			writeTestShmFrameWithHost(t, run, nil, 0, 5, 0)
			check("新空帧", "", 0, 5)
			slots[0].IPv4 = mustParseIPv4Bytes(t, "192.0.2.18")
			writeTestShmFrameWithHost(t, run, slots, 3, 6, 0)
			check("首条新观测", "192.0.2.18", 3, 6)
		})
	}
}

func TestDPIFrameActiveReaderReplacement(t *testing.T) {
	s := listingServer620(t, "{}", time.Now())
	run := filepath.Join(s.hncDir, "run")
	writeFileT(t, filepath.Join(run, "native_dp.disabled"), "1")
	writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:wlan2")
	holdDPISession620(t, s.hncDir)("ready", time.Now().Add(-time.Second).UnixNano())
	put := func(mac, ip string) {
		writeTestShmFrame(t, run, []shm.DeviceSlot{{MAC: mustParseMAC6(t, mac), IPv4: mustParseIPv4Bytes(t, ip), Flags: shm.FlagOnline | shm.FlagIPv4}}, 1, 0)
	}
	put("02:7a:00:00:00:17", "192.0.2.17")
	h := s.CoreHub()
	defer s.closeCoreHub(h)
	defer simStores.Delete(s.hncDir)
	h.Start(nil)
	if got := s.currentAppQoSIPv4(); len(got) != 1 || got["02:7a:00:00:00:17"] != "192.0.2.17" {
		t.Fatalf("初始地址 %v", got)
	}
	path := shm.FilePath(run)
	if err := os.Rename(path, path+".previous"); err != nil {
		t.Fatal(err)
	}
	put("02:7a:00:00:00:18", "192.0.2.18")
	h.RefreshSnapshotNow()
	for _, reader := range []*server{s, {hncDir: s.hncDir, jsonCache: newJSONFileCache()}} {
		got, qos := reader.currentDeviceIPs(time.Now()), reader.currentAppQoSIPv4()
		const mac = "02:7a:00:00:00:18"
		if len(got) != 1 || len(got[mac]) != 1 || got[mac][0] != "192.0.2.18" || len(qos) != 1 || qos[mac] != "192.0.2.18" {
			t.Errorf("读者应立即使用新帧，归属=%v 限速=%v", got, qos)
		}
	}
}

func TestDPIFrameTornSlot(t *testing.T) {
	s := listingServer620(t, "{}", time.Now())
	defer simStores.Delete(s.hncDir)
	run := filepath.Join(s.hncDir, "run")
	writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:wlan2")
	set := holdDPISession620(t, s.hncDir)
	id := time.Now().Add(-time.Second).UnixNano()
	set("ready", id)
	const mac = "02:7a:00:00:00:17"
	old := []shm.DeviceSlot{{MAC: mustParseMAC6(t, mac), IPv4: mustParseIPv4Bytes(t, "192.0.2.17"), Flags: shm.FlagOnline | shm.FlagIPv4}}
	w, err := shm.OpenWriter(run)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err = w.WriteSession(shm.MonotonicNs(), 9, 4, 0, 0, old, id, "wlan2"); err != nil {
		t.Fatal(err)
	}
	newID := id - int64(6*time.Second)
	set("ready", newID)
	check := func(stage string) {
		t.Helper()
		r := s.readDpiShmSnapshotReadonly(time.Now())
		if r.Valid || r.DeviceCount != 0 || r.HotspotFlows != 0 || r.HostFlows != 4 || len(s.currentAppQoSIPv4()) != 0 {
			t.Fatalf("%s 旧槽越代 %+v", stage, r)
		}
	}
	if err = w.WriteSession(shm.MonotonicNs(), 0, 5, 0, 0, nil, newID, "invalid\x00iface"); err == nil {
		t.Fatal("错误接口写入成功")
	}
	check("首帧发布失败")
	if err = w.WriteSession(shm.MonotonicNs(), 0, 5, 0, 0, nil, newID, "wlan2"); err != nil {
		t.Fatal(err)
	}
	// 主槽尚未封口。读者必须沿用备用槽自己的会话，不能借用主槽的绑定。
	f, err := os.OpenFile(shm.FilePath(run), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	var odd [8]byte
	binary.LittleEndian.PutUint64(odd[:], w.Seq()<<1|1)
	_, err = f.WriteAt(odd[:], int64(shm.HeaderSize+int(w.Seq()&1)*shm.SlotSize))
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	check("备用槽")
	if err = w.WriteSession(shm.MonotonicNs(), 1, 6, 0, 0, old, newID, "wlan2"); err != nil {
		t.Fatal(err)
	}
	if got := s.currentAppQoSIPv4(); got[mac] != "192.0.2.17" {
		t.Fatalf("补写的首帧没有生效 %v", got)
	}
}

func TestDPIFrameSummaryReuse(t *testing.T) {
	for _, mode := range []string{"switch", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			// 这台独立在线的设备在切换后仍有新证据，不能以在线数为零掩盖旧连接数。
			const mac = "02:7a:00:00:00:18"
			s := listingServer620(t, fmt.Sprintf(`{"%s":{"online":true,"ip":"192.0.2.18","last_seen":%d}}`, mac, now.Unix()), now)
			run := filepath.Join(s.hncDir, "run")
			writeFileT(t, filepath.Join(run, "native_dp.disabled"), "1")
			writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:wlan2")
			set := holdDPISession620(t, s.hncDir)
			id := now.Add(-time.Second).UnixNano()
			set("ready", id)
			writeTestShmFrameWithHost(t, run, nil, 9, 4, 0)
			h := s.CoreHub()
			defer s.closeCoreHub(h)
			defer simStores.Delete(s.hncDir)
			h.RefreshSnapshotNow()
			check := func(want float64) {
				t.Helper()
				live := captureGETHandlerJSON(s.apiLive, "/api/live?devices=1")
				if live["online"] != float64(1) || live["hotspot_flows"] != want || live["host_flows"] != float64(4) {
					t.Errorf("目标热点流=%.0f 实际在线=%v 热点流=%v 本机流=%v", want, live["online"], live["hotspot_flows"], live["host_flows"])
				}
			}
			check(9)
			if mode == "switch" {
				writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:ap0")
			} else {
				set("ready", id-int64(6*time.Second))
			}
			check(0)
		})
	}
}

// 热点换口期间设备表仍然新鲜，后台档位不能由另一接口的设备维持。
func TestActivitySkipsPreviousHotspot(t *testing.T) {
	now := time.Now()
	for _, iface := range []string{"wlan2", ""} {
		roster := fmt.Sprintf(`{"%s":{"mac":"%s","iface":"%s","online":true,"ip":"192.0.2.17","last_seen":%d}}`, listingMAC620, listingMAC620, iface, now.Unix())
		s := listingServer620(t, roster, now)
		defer simStores.Delete(s.hncDir)
		for _, state := range []string{"ACTIVE:wlan2", "ACTIVE:ap0", "PENDING", "invalid", "", "ACTIVE:wlan2"} {
			writeFileT(t, filepath.Join(s.hncDir, "run", "hnc_state"), state)
			want, level := 1, lvlBackground
			if state == "PENDING" || state == "invalid" || (state == "ACTIVE:ap0" && iface != "") {
				want, level = 0, lvlNoClients
			}
			v := buildVectorLiveSummary(s, now)
			a := Activity{Known: true, HotspotActive: true, ScreenKnown: true, ClientsOnline: s.activityClients(now, readLiveHotspotState(s.hncDir))}
			if v.Online != want || a.ClientsOnline != want || a.computeLevel() != level {
				t.Errorf("设备口=%q 状态=%q 应在线=%d，向量=%d 后台=%d 档位=%s", iface, state, want, v.Online, a.ClientsOnline, a.computeLevel())
			}
		}
	}
}

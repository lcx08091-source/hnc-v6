package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/shm"
)

func secondaryListingServer(t *testing.T) (*server, *hnc08Kernel, func(string, string)) {
	t.Helper()
	k, dir, _ := secondaryLimitEnv(t)
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "nf_conntrack"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "nf_conntrack_acct"))
	t.Setenv("HNC_PROC_NET_DIR", filepath.Join(dir, "proc"))
	mockScriptExit(t, dir, "neigh_fallback.disabled", "1")
	set := holdUsageLease(t, dir)
	set("ready", usageSessionA)
	s := &server{hncDir: dir, jsonCache: newJSONFileCache()}
	s.limitCtl = newLimitCtl(dir, &s.actionMu)
	return s, k, set
}

func secondaryListingRow(now time.Time, ip string) map[string]any {
	return map[string]any{
		"iface": "wlan3", "ip": ip, "last_seen": now.Unix(), "hostname": "Tablet",
		"ipv4_ifindex": 15, "ipv4_session": usageSessionA, "ipv4_generation": 1, "ipv4_confirmed": now.Unix(),
	}
}

func checkSecondaryListing(t *testing.T, s *server, now time.Time, rows map[string]any, want int) {
	t.Helper()
	b, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	limitTestDevices(t, s.hncDir, string(b))
	live := captureGETHandlerJSON(s.apiLive, "/api/live?devices=1")
	if live["online"] != float64(want) {
		t.Errorf("/api/live online=%v，期望 %d", live["online"], want)
	}
	v := buildVectorLiveSummary(s, now)
	if v.Online != want {
		t.Errorf("向量在线 %d，期望 %d", v.Online, want)
	}
	if got := s.currentDeviceIPs(now); len(got) != want || want > 0 && (len(got[hnc08MAC]) != 1 || got[hnc08MAC][0] != secondaryLimitIP) {
		t.Errorf("地址归属 %v，期望 %d 台", got, want)
	}
	if n := s.activityClients(now, readLiveHotspotState(s.hncDir)); n != want {
		t.Errorf("后台在线 %d，期望 %d", n, want)
	}
	env := quickHealthEnv{IfaceIPv4: func(string) string { return "192.168.43.1" }}
	card, _ := s.evalHotspotForwardCard(s.hncDir, now, env)
	if n := card.Metrics["online_devices"]; n != want {
		t.Errorf("体检在线 %v，期望 %d", n, want)
	}
}

func TestManagedSecondaryListing(t *testing.T) {
	s, _, _ := secondaryListingServer(t)
	now := time.Now()
	rows := map[string]any{
		hnc08MAC:      secondaryListingRow(now, secondaryLimitIP),
		listingMAC620: secondaryListingRow(now, "192.168.44.23"),
		slotMAC2:      map[string]any{"iface": "wlan2", "online": true, "ip": hnc08IP},
	}
	checkSecondaryListing(t, s, now, rows, 3)
	probe := v6CollectProbeInputsFn
	calls := 0
	v6CollectProbeInputsFn = func(dir string) []V6IfaceProbeInput {
		calls++
		return probe(dir)
	}
	payload := captureGETHandlerJSON(s.apiDevices, "/api/devices")
	if calls > 1 {
		t.Errorf("一次请求为两条次口记录重复探测 %d 次", calls)
	}
	// 连接差分与列表共用同一轮归属。未抓到握手也可以从连接表确定热点连接数。
	resetConnState()
	t.Cleanup(resetConnState)
	for _, bytes := range []int{100, 15000} {
		writeFileT(t, filepath.Join(s.hncDir, "nf_conntrack"), strings.Replace(expressVoiceLine620(bytes), "192.168.43.12", secondaryLimitIP, 1))
		if bytes == 100 {
			_ = conntrackSnapshot()
			ageConnState(2 * time.Second)
		}
	}
	calls = 0
	live := captureGETHandlerJSON(s.apiLive, "/api/live?devices=1")
	if calls > 1 || live["online"] != float64(3) || live["hotspot_flows"] != float64(1) {
		t.Errorf("/api/live 请求探测 %d 次，在线 %v，热点连接 %v", calls, live["online"], live["hotspot_flows"])
	}
	list, _ := payload["devices"].([]any)
	var device map[string]any
	for _, raw := range list {
		d := raw.(map[string]any)
		if d["mac"] == hnc08MAC {
			device = d
		}
	}
	if payload["hotspot_iface"] != "wlan2" || device["iface"] != "wlan3" || device["ip"] != secondaryLimitIP || device["online"] != true {
		t.Errorf("/api/devices 主口=%v，次口设备 iface=%v ip=%v online=%v", payload["hotspot_iface"], device["iface"], device["ip"], device["online"])
	}
	if dpi := captureGETHandlerJSON(s.apiDPIState, "/api/dpi_state"); dpi["capture_available"] != false {
		t.Errorf("名册不能证明已抓包 %v", dpi)
	}
	mockScriptExit(t, s.hncDir, "dpi_state.json", fmt.Sprintf(`{"hotspot_session_ns":%q,"mode":"ok","interface":"wlan2","generated_at":%d,"clients":{"old":{"client_mac":%q,"client_ip":%q,"last_seen":%d,"top_apps":[{"name":"old"}]}}}`, usageSessionA, now.Unix(), hnc08MAC, "192.168.43.25", now.Unix()))
	if got := s.currentDeviceIPs(now)[hnc08MAC]; len(got) != 1 || got[0] != secondaryLimitIP {
		t.Errorf("次口设备继承了主口观测的旧地址 %v", got)
	}
	_, merged := s.buildDevicesPayload()
	for _, d := range merged["devices"].([]map[string]any) {
		if d["mac"] == hnc08MAC && d["dpi_apps"] != nil {
			t.Errorf("次口设备继承了主口应用 %v", d["dpi_apps"])
		}
	}
}

func TestManagedSecondaryIsolation(t *testing.T) {
	for _, mode := range []string{"primary-replaced", "secondary-replaced", "owner", "wan", "wrong-index", "missing-index", "session", "missing-session", "reset", "generation", "expired", "withdrawn", "offline", "stale", "sim", "pending", "mac-mismatch", "foreign"} {
		t.Run(mode, func(t *testing.T) {
			s, k, set := secondaryListingServer(t)
			now := time.Now()
			row := secondaryListingRow(now, secondaryLimitIP)
			switch mode {
			case "primary-replaced":
				k.idx["wlan2"]++
			case "secondary-replaced":
				k.idx["wlan3"]++
			case "owner":
				mockScriptExit(t, s.hncDir, "tc_ifindex_wlan3", "16")
			case "wan":
				inputs := v6CollectProbeInputsFn(s.hncDir)
				inputs[1].IsDefaultWAN = true
				v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput { return inputs }
			case "wrong-index":
				row["ipv4_ifindex"] = 16
			case "missing-index":
				delete(row, "ipv4_ifindex")
			case "session":
				set("ready", usageSessionB)
			case "missing-session":
				delete(row, "ipv4_session")
			case "mac-mismatch":
				row["mac"] = listingMAC620
			case "foreign":
				row["iface"] = "wlan5"
			case "reset":
				set("reset", usageSessionB)
			case "generation":
				row["ipv4_generation"] = 0
			case "expired":
				row["ipv4_confirmed"] = now.Unix() - 120
			case "withdrawn":
				row["ipv4_withdrawn"] = true
			case "offline":
				row["online"] = false
			case "stale":
				row["last_seen"] = now.Unix() - 120
			case "sim":
				row["sim"] = true
			case "pending":
				mockScriptExit(t, s.hncDir, "hnc_state", "PENDING")
			}
			checkSecondaryListing(t, s, now, map[string]any{hnc08MAC: row}, 0)
		})
	}
}

func TestManagedSecondaryDPIBinding(t *testing.T) {
	s, _, _ := secondaryListingServer(t)
	now := time.Now()
	for _, iface := range []string{"wlan2", "wlan3"} {
		mockScriptExit(t, s.hncDir, "dpi_state.json", fmt.Sprintf(`{"hotspot_session_ns":%q,"mode":"ok","interface":%q,"generated_at":%d,"stats_sampled_at":%d,"last_capture_event_at":%d,"stats":{"packets":5}}`, usageSessionA, iface, now.Unix(), now.Unix(), now.Unix()))
		dpi := captureGETHandlerJSON(s.apiDPIState, "/api/dpi_state")
		if dpi["capture_available"] != (iface == "wlan2") {
			t.Errorf("主口 wlan2 不能以 %s 的采集状态代替 %v", iface, dpi)
		}
	}
}

func TestManagedSecondarySwitch(t *testing.T) {
	s, k, _ := secondaryListingServer(t)
	now := time.Now()
	row := secondaryListingRow(now, secondaryLimitIP)
	checkSecondaryListing(t, s, now, map[string]any{hnc08MAC: row}, 1)
	probe := v6CollectProbeInputsFn
	calls := 0
	v6CollectProbeInputsFn = func(dir string) []V6IfaceProbeInput {
		calls++
		return probe(dir)
	}
	k.idx["wlan3"]++
	live := captureGETHandlerJSON(s.apiLive, "/api/live?devices=1")
	if calls > 1 || live["online"] != float64(0) {
		t.Errorf("次口换代后 /api/live 探测 %d 次，在线 %v", calls, live["online"])
	}
	k.idx["wlan3"]--
	writeTestShmFrame(t, filepath.Join(s.hncDir, "run"), []shm.DeviceSlot{{MAC: mustParseMAC6(t, hnc08MAC), IPv4: mustParseIPv4Bytes(t, hnc08IP), Flags: shm.FlagIPv4 | shm.FlagOnline}}, 1, 0)
	checkSecondaryListing(t, s, now, map[string]any{hnc08MAC: row}, 1)
	row["online"] = false
	checkSecondaryListing(t, s, now, map[string]any{hnc08MAC: row}, 0)
}

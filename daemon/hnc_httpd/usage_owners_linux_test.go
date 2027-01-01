//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
	"hnc.io/dpid/output"
	"hnc.io/dpid/shm"
)

func testFlowStoredBytes(t *testing.T, dir, date, mac string) uint64 {
	t.Helper()
	d, err := readAppUsageDay(dir, date)
	if err != nil {
		t.Fatal(err)
	}
	var total uint64
	if d != nil {
		for _, h := range d.Hours {
			for mk, n := range h {
				if strings.HasPrefix(mk, mac+"|") {
					total += n[0] + n[1]
				}
			}
		}
	}
	return total
}

func TestFlowHandoff(t *testing.T) {
	for _, p := range []struct {
		name                      string
		age                       int
		stamped, newDNS, oldFrame bool
	}{
		{"young", 24, false, false, false},
		{"roster_only_B", 148, false, false, false},
		{"expired", 310, false, false, false},
		{"explicit_online", 24, true, false, false},
		{"fresh_DNS", 24, false, true, false},
		{"frame_over_explicit_and_fresh", 24, true, true, true},
	} {
		t.Run(p.name, func(t *testing.T) {
			dir, s := period620Setup(t)
			identReset()
			t.Cleanup(identReset)
			t.Cleanup(dpiUserRulesReset)
			a, b := period620Dev, period620Old
			now := time.Now()
			at := now.Truncate(time.Hour)
			earlier := now.Add(-time.Duration(p.age) * time.Second)
			run := filepath.Join(dir, "run")
			writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:wlan2")
			writeFileT(t, filepath.Join(dir, "data/rules.json"), `{"devices":{},"blacklist":[]}`)
			tab := devscan.NewTable("wlan2", 7)
			tab.Fast = func(string) (string, string) { return "sample", "mac" }
			claim := func(mac string, stamp time.Time) {
				tab.Apply(neigh.Entry{MAC: mac, IP: net.ParseIP(usageIP).To4(), IfIndex: 7, State: neigh.NUDReachable, HasCacheInfo: true}, stamp)
			}
			claim(a, earlier)
			claim(b, now)
			tab.EvictOffline(now)
			if out := tab.SnapshotStatsMACIP(); len(out) != 1 || out[b] != usageIP {
				t.Fatalf("roster %v", out)
			}
			fl := output.NewFlowLog()
			fl.SetPath(filepath.Join(run, "dpi_flows.json"))
			if err := fl.ResetSession(now.Add(-10 * time.Minute)); err != nil {
				t.Fatal(err)
			}
			w := output.NewWriter(filepath.Join(run, "dpi_state.json"), "review")
			w.SetMode("ok", "", "wlan2", false, false, true)
			session := w.BindFlowSession(fl)
			holdUsageLease(t, dir)("ready", session)
			tab.SetAddressSession(session)
			body := tab.RenderObservedJSON(nil, nil, nil)
			if p.stamped { // 对照组显式标记 B 在线
				var d map[string]map[string]any
				if err := json.Unmarshal(body, &d); err != nil {
					t.Fatal(err)
				}
				d[b]["online"] = true
				var err error
				body, err = json.Marshal(d)
				if err != nil {
					t.Fatal(err)
				}
			}
			writeFileT(t, filepath.Join(dir, "data/devices.json"), string(body))
			w.RecordDNS(a, usageIP, "192.0.2.1", "one.invalid", earlier)
			if p.newDNS {
				w.RecordDNS(b, usageIP, "192.0.2.1", "two.invalid", now)
			}
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
			if p.oldFrame {
				writeTestShmFrame(t, run, []shm.DeviceSlot{{MAC: mustParseMAC6(t, a), IPv4: mustParseIPv4Bytes(t, usageIP), Flags: shm.FlagOnline | shm.FlagIPv4}}, 0, 0)
				if !s.readDpiShmSnapshotReadonly(time.Now()).Valid {
					t.Fatal("bad frame")
				}
			}
			owner := s.deviceIPsByMAC()
			holders := 0
			for _, item := range captureGETHandlerJSON(s.apiDevices, "/api/devices")["devices"].([]any) {
				row := item.(map[string]any)
				if row["online"] == true && row["ip"] == usageIP {
					holders++
				}
			}
			usageFeed620(t, dir, s, at, "")
			lines := usageCT620("192.168.100.33", 1654, 3000) + usageCT620(usageTarget, 2233, 7000)
			usageFeed620(t, dir, s, at.Add(10*time.Second), lines)
			usageFeed620(t, dir, s, at.Add(20*time.Second), lines)
			s.appUsageFlush(at.Add(20 * time.Second))
			av, bv := testFlowStoredBytes(t, dir, at.Format("20060102"), a), testFlowStoredBytes(t, dir, at.Format("20060102"), b)
			t.Logf("028 case=%s age=%ds explicit=%v new_DNS=%v old_frame=%v roster=B HTTP_A=%v online_holders=%d disk_A=%d disk_B=%d", p.name, p.age, p.stamped, p.newDNS, p.oldFrame, len(owner[a]) > 0, holders, av, bv)
			if av != 0 || bv != 10000 || len(owner[a]) != 0 || len(owner[b]) != 1 || owner[b][0] != usageIP || holders != 1 {
				t.Fatal("应用用量与预期不符")
			}
		})
	}
}

func TestFlowPreviewLabel(t *testing.T) {
	for _, id := range []string{"douyin", "kuaishou"} {
		t.Run(id, func(t *testing.T) {
			dir, s := period620Setup(t)
			now := time.Now()
			day := period620Day(now, period620Dev)
			day.Apps["douyin"] = appUsageMeta{Name: "旧标签", Category: "social"}
			if err := saveAppUsageDay(dir, day); err != nil {
				t.Fatal(err)
			}
			path := appUsagePath(dir, day.Date)
			before := readFileStr(path)
			sim := simAddOne(t, s, map[string]string{"type": "phone", "app": id, "rx": "2097152", "tx": "262144"})
			mustOK(t, dispatchAction(s, "sim_set", map[string]string{"enabled": "true"}, false), "on")
			st := simFor(dir)
			st.mu.Lock()
			st.advanceLocked(now)
			if now.Add(30*time.Second).Day() == now.Day() {
				st.advanceLocked(now.Add(30 * time.Second))
			}
			st.mu.Unlock()
			query := func(path, mac string) map[string]any { return period620Get(t, s, path+"?days=1&mac="+mac) }
			app := func(j map[string]any, key string) map[string]any { return j[key].([]any)[0].(map[string]any) }
			all, only, preview, clock := query("app_usage", ""), query("app_usage", period620Dev), query("app_usage", sim), query("app_time", period620Dev)
			simTime := query("app_time", "")
			mixed := all["total_up"].(float64) > 100
			if all["sim_up"] != all["total_up"].(float64)-100 || all["sim_down"] != all["total_down"].(float64)-200 || all["sim"] == true {
				t.Errorf("合并口径的模拟贡献量不符 %v/%v", all["sim_up"], all["total_up"])
			}
			if id == "douyin" {
				merged := app(all, "by_app")
				if merged["name"] != "旧标签" || merged["sim"] == true || merged["sim_included"] != true || merged["sim_up"] != merged["up"].(float64)-100 || merged["sim_down"] != merged["down"].(float64)-200 {
					t.Errorf("同 ID 标签或模拟贡献量错误 %+v", merged)
				}
			}
			previewBytes := preview["total_down"].(float64) > 0
			row, appRow := app(preview, "by_device"), app(preview, "by_app")
			during, clockRow := app(only, "by_app"), app(clock, "apps")
			mustOK(t, dispatchAction(s, "sim_set", map[string]string{"enabled": "false"}, false), "off")
			after := query("app_usage", period620Dev)
			off := app(after, "by_app")
			unchanged := readFileStr(path) == before
			t.Logf("060 preview=%s real_up=%.0f mixed=%v sim_bytes=%v usage_flag=%v row_flags=%v/%v time_flag=%v real_name=%v/%v time_name=%v after=%v disk_unchanged=%v", id, only["total_up"], mixed, previewBytes, all["sim_included"], row["sim"], appRow["sim"], simTime["sim_included"], during["name"], during["category"], clockRow["name"], off["name"], unchanged)
			if !mixed || !previewBytes || !unchanged || only["total_up"] != float64(100) || after["total_up"] != float64(100) || off["name"] != "旧标签" || during["name"] != "旧标签" || during["category"] != "social" || clockRow["name"] != during["name"] || all["sim_included"] != true || only["sim_included"] == true || preview["sim_included"] != true || row["sim"] != true || appRow["sim"] != true {
				t.Fatal("应用用量与预期不符")
			}
		})
	}
}

// 合成连接表输入真实计数，禁止将其归给模拟设备。
func TestFlowSimOwner(t *testing.T) {
	for _, mode := range []string{"enabled_gap", "enabled_real", "enabled_other_ip", "disabled_gap", "generated_ip", "local_gap"} {
		t.Run(mode, func(t *testing.T) {
			dir, s := period620Setup(t)
			now := time.Now()
			at := now.Truncate(time.Hour)
			ip := usageIP
			if mode == "enabled_other_ip" {
				ip = "192.168.43.100"
			}
			p := map[string]string{"type": "phone", "app": "douyin", "ip": ip}
			if mode == "generated_ip" {
				delete(p, "ip")
			}
			m := simAddOne(t, s, p)
			mustOK(t, dispatchAction(s, "sim_set", map[string]string{"enabled": fmt.Sprint(mode != "disabled_gap")}, false), "set")
			writeFileT(t, filepath.Join(dir, "run/hnc_state"), "ACTIVE:wlan2")
			holdUsageLease(t, dir)("ready", usageSessionA)
			identReset()
			t.Cleanup(identReset)
			t.Cleanup(dpiUserRulesReset)
			roster := "{}"
			if mode == "enabled_real" {
				roster = fmt.Sprintf(`{"%s":{"last_seen":%d,"ip":"%s","iface":"wlan2"}}`, period620Dev, now.Unix(), usageIP)
			}
			writeFileT(t, filepath.Join(dir, "data/devices.json"), roster)
			usageFeed620(t, dir, s, at, "")
			line := usageCT620(usageTarget, 1301, 31337)
			if mode == "local_gap" {
				line = usageCT620("192.168.43.21", 1301, 31337)
			}
			if mode == "generated_ip" {
				v, _ := s.simViews(time.Now())
				if len(v) != 1 || !strings.HasPrefix(v[0].D.IP, "192.168.43.") {
					t.Fatal("no generated IP")
				}
				line = strings.ReplaceAll(line, usageIP, v[0].D.IP)
			}
			first := usageFeed620(t, dir, s, at.Add(10*time.Second), line)
			pending := len(identSt.pending)
			second := usageFeed620(t, dir, s, at.Add(20*time.Second), line)
			added := first + second
			s.appUsageFlush(at.Add(22 * time.Second))
			simBytes, realBytes := testFlowStoredBytes(t, dir, at.Format("20060102"), m), testFlowStoredBytes(t, dir, at.Format("20060102"), period620Dev)
			mustOK(t, dispatchAction(s, "sim_set", map[string]string{"enabled": "false"}, false), "off")
			// 关闭预览，清除日表缓存后重新从磁盘读取。
			appUsage.mu.Lock()
			appUsage.day = nil
			appUsage.mu.Unlock()
			disabled := newServer(dir)
			resp := period620Get(t, disabled, "app_usage?days=1&mac="+m)
			all := period620Get(t, disabled, "app_usage?days=1")
			t.Logf("N008 mode=%s client_input=31337 first=%d held=%d second=%d added=%d stored_sim=%d stored_real=%d after_off_sim=%.0f after_off_all=%.0f", mode, first, pending, second, added, simBytes, realBytes, resp["total_up"], all["total_up"])
			if simBytes+realBytes != added || float64(simBytes) != resp["total_up"] || float64(added) != all["total_up"] || simBytes != 0 || (realBytes == 31337) != (mode == "enabled_real") {
				t.Fatal("应用用量与预期不符")
			}
		})
	}
}

func TestFlowAddressRecovery(t *testing.T) {
	for _, mode := range []string{"unowned", "conflict", "changed_session", "later_claim", "counter_reset"} {
		t.Run(mode, func(t *testing.T) {
			dir, s := period620Setup(t)
			now := time.Now()
			at := now.Truncate(time.Hour)
			holdUsageLease(t, dir)("ready", usageSessionA)
			roster := filepath.Join(dir, "data/devices.json")
			row := func(mac, session string, confirmed int64) string {
				return fmt.Sprintf(`"%s":{"ip":"%s","iface":"wlan2","last_seen":%d,"ipv4_generation":1,"ipv4_session":"%s","ipv4_confirmed":%d}`, mac, usageIP, now.Unix(), session, confirmed)
			}
			old := row(period620Dev, usageSessionA, now.Unix()-1)
			current := row(period620Old, usageSessionA, now.Unix()-1)
			body := "{}"
			if mode == "conflict" {
				body = "{" + old + "," + current + "}"
			}
			writeFileT(t, roster, body)
			usageFeed620(t, dir, s, at, "")
			line := usageCT620("192.168.43.1", 1144, 31337)
			if n := usageFeed620(t, dir, s, at.Add(10*time.Second), line); n != 0 {
				t.Fatalf("待确认时提前计入 %d", n)
			}
			if a := period620Get(t, s, "app_usage?days=1"); a["pending_owner_flows"] != float64(1) || a["total_up"] != float64(0) {
				t.Fatalf("未提示待确认来源 %+v", a)
			}
			want := uint64(31337)
			switch mode {
			case "changed_session":
				current = row(period620Old, usageSessionB, now.Unix()-1)
				want = 0
			case "later_claim":
				current = row(period620Old, usageSessionA, time.Now().Unix()+3)
				want = 0
			case "counter_reset":
				line = usageCT620("192.168.43.1", 1144, 17)
				want = 0
			}
			writeFileT(t, roster, "{"+current+"}")
			if got := usageFeed620(t, dir, s, at.Add(20*time.Second), line); got != want {
				t.Errorf("恢复时计入 %d，期望 %d", got, want)
			}
			if got := usageFeed620(t, dir, s, at.Add(30*time.Second), line); got != 0 {
				t.Errorf("重复计入 %d", got)
			}
			s.appUsageFlush(at.Add(31 * time.Second))
			if testFlowStoredBytes(t, dir, at.Format("20060102"), period620Old) != want || testFlowStoredBytes(t, dir, at.Format("20060102"), period620Dev) != 0 {
				t.Error("未唯一归属")
			}
		})
	}
}

// 相同 MAC 在两次采样间经过 A → B → A 或接口重建。累计读数只重建
// 原元组的基线，另一条新连接及下一轮的新增量仍应完整保留。
func TestFlowBindingGeneration(t *testing.T) {
	for _, mode := range []string{"transfer_back", "new_interface", "watchdog_restart", "steady"} {
		t.Run(mode, func(t *testing.T) {
			dir, s := period620Setup(t)
			now := time.Now()
			at := now.Truncate(time.Hour)
			holdUsageLease(t, dir)("ready", usageSessionA)
			identity := "current"
			set := func(generation, index int) {
				writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","iface":"wlan2","last_seen":%d,"ipv4_generation":%d,"ipv4_ifindex":%d,"ipv4_session":"%s","ipv4_confirmed":%d,"stats_binding":"%s"}}`, period620Dev, usageIP, now.Unix(), generation, index, usageSessionA, now.Unix(), identity))
			}
			set(1, 7)
			local := "192.168.43.1"
			usageFeed620(t, dir, s, at, usageCT620(local, 1000, 500))
			want := uint64(30)
			switch mode {
			case "transfer_back":
				set(3, 7)
			case "watchdog_restart":
				identity = "recreated"
				set(1, 7)
			case "new_interface":
				set(1, 9)
			case "steady":
				want += 100
			}
			if got := usageFeed620(t, dir, s, at.Add(10*time.Second), usageCT620(local, 1000, 600)+usageCT620(local, 1001, 30)); got != want {
				t.Errorf("跨代次增量 %d，期望 %d", got, want)
			}
			if got := usageFeed620(t, dir, s, at.Add(20*time.Second), usageCT620(local, 1000, 610)+usageCT620(local, 1001, 30)); got != 10 {
				t.Errorf("稳定后未恢复正常差分 %d", got)
			}
		})
	}
}

// 共享帧同时包含两台设备换主前的地址。当前确认不能因合并中的候选替换而消失，
// 上一会话的名册也不能封死同 MAC 的新共享帧。
func TestFlowAddressFrame(t *testing.T) {
	dir, s := period620Setup(t)
	holdUsageLease(t, dir)("ready", usageSessionA)
	now := time.Now()
	const nextIP = "192.168.43.31"
	a, b := period620Dev, period620Old
	frame := dpiShmReadResult{Valid: true, ByMAC: map[string]dpiShmDeviceLive{a: {IPv4: nextIP, ActiveFlows: 1}, b: {IPv4: usageIP, ActiveFlows: 1}}}
	for _, session := range []string{usageSessionA, usageSessionB} {
		row := map[string]any{"ip": usageIP, "last_seen": now.Unix() - 1, "ipv4_session": session, "ipv4_confirmed": now.Unix() - 1, "ipv4_generation": 1}
		rows := map[string]any{a: row}
		book, _, shared := s.resolveDeviceAddresses(now, rows, frame, deviceListingScope{})
		if !shared {
			t.Fatal("共享帧不可用")
		}
		live := map[string]liveDeviceAddress{a: {nextIP, now.Unix()}, b: {usageIP, now.Unix()}}
		got := book.filterDisplay(mergeLiveDeviceAddresses(rows, live, now.Unix(), true))
		owner, ipA, ipB := a, usageIP, ""
		if session == usageSessionB {
			owner, ipA, ipB = b, nextIP, usageIP
		}
		if book.claims[usageIP].mac != owner || got[a].(map[string]any)["ip"] != ipA || got[b].(map[string]any)["ip"] != ipB || row["ip"] != usageIP {
			t.Errorf("会话 %s 计量与页面地址不一致 %+v %+v", session, book.claims, got)
		}
	}
}

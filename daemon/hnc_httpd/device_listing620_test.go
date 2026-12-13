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

const listingMAC620 = "02:5a:00:00:00:11"

func listingServer620(t *testing.T, body string, at time.Time) *server {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "nf_conntrack"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "nf_conntrack_acct"))
	t.Setenv("HNC_PROC_NET_DIR", filepath.Join(dir, "proc"))
	writeFileT(t, filepath.Join(dir, "run", "neigh_fallback.disabled"), "1")
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), fmt.Sprintf(`{"devices":{"%s":{"mark_id":16,"limit_enabled":true,"down_mbps":5}}}`, listingMAC620))
	if body != "" {
		path := filepath.Join(dir, "data", "devices.json")
		writeFileT(t, path, body)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	s := &server{hncDir: dir, jsonCache: newJSONFileCache()}
	s.limitCtl = newLimitCtl(dir, &s.actionMu)
	return s
}

func TestListing620LegacyPresence(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		label, flags              string
		offset                    time.Duration
		online, available, active bool
	}{
		{"新鲜旧版", `"online":true,`, -time.Second, true, true, true},
		{"旧版超时", `"online":true,`, -2 * time.Minute, false, false, false},
		{"旧版时钟超前", `"online":true,`, time.Hour, false, false, false},
		{"新鲜仅地址", "", -time.Second, true, true, false},
		{"过期仅地址", "", -2 * time.Minute, false, false, false},
		{"明确离线", `"online":false,`, -2 * time.Minute, false, true, false},
		{"有单独时间", fmt.Sprintf(`"last_seen":%d,`, now.Unix()), -2 * time.Minute, true, true, true},
		{"单独时间过期", fmt.Sprintf(`"last_seen":%d,"online":true,`, now.Unix()-120), 0, false, true, false},
		{"单独时间损坏", `"online":true,"last_seen":null,`, 0, false, true, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			body := fmt.Sprintf(`{"%s":{%s"ip":"192.0.2.10","hostname":"Tablet","rx_bytes":9007199254740993,"tx_bytes":123}}`, listingMAC620, tc.flags)
			s := listingServer620(t, body, now.Add(tc.offset))
			want := 0
			if tc.online {
				want = 1
			}
			for _, endpoint := range []struct {
				path  string
				serve http.HandlerFunc
			}{{"/api/devices", s.apiDevices}, {"/api/live?devices=1", s.apiLive}} {
				r := httptest.NewRecorder()
				endpoint.serve(r, httptest.NewRequest(http.MethodGet, endpoint.path, nil))
				var result struct {
					DevicesAvailable bool `json:"devices_available"`
					HotspotActive    bool `json:"hotspot_active"`
					Online           int
					Devices          []struct {
						Online   bool
						Hostname string
					}
				}
				if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &result) != nil || len(result.Devices) != 1 {
					t.Fatalf("%s: %d %s", endpoint.path, r.Code, r.Body.String())
				}
				d := result.Devices[0]
				if d.Online != tc.online || result.DevicesAvailable != tc.available || d.Hostname != "Tablet" || result.HotspotActive != tc.online ||
					(endpoint.path != "/api/devices" && result.Online != want) {
					t.Errorf("%s: %+v", endpoint.path, result)
				}
			}
			v := buildVectorLiveSummaryWithShm(s, now, dpiShmReadResult{})
			if v.Online != want || v.DevicesAvailable != tc.available || len(v.Devices) != 1 || v.Devices[0].Online != tc.online || v.HotspotActive != tc.online {
				t.Errorf("向量: online=%d available=%v active=%v devices=%+v", v.Online, v.DevicesAvailable, v.HotspotActive, v.Devices)
			}
			if live, n, _, _ := scalpelHotspotOnlineState(s); n != want || live != tc.online {
				t.Errorf("连接范围: active=%v online=%d", live, n)
			}
			if n := s.activityClients(now); (n > 0) != tc.active {
				t.Errorf("后台活动设备: %d", n)
			}
			for _, cached := range []bool{false, true} {
				obs, ok := s.limitCtl.readDevices(cached, now)
				d := obs[listingMAC620]
				if !ok || d.online != tc.online || !d.hasCnt || d.rx != 9007199254740993 || d.tx != 123 {
					t.Errorf("限速和计量: cache=%v ok=%v device=%+v", cached, ok, d)
				}
			}
			var h dpReadHealth
			specs, _ := dpLoadSpecsWithHealth(realDPVerifyEnv(s), &h)
			if h.devicesUnavailable == tc.available || len(specs) != 1 || specs[0].online != tc.online || specs[0].upBytes != 123 {
				t.Errorf("执行诊断: unavailable=%v specs=%+v", h.devicesUnavailable, specs)
			}
		})
	}
}

func TestListing620MissingVsEmpty(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		label, body string
		ok          bool
	}{
		{"空表", "{}", true},
		{"缺失", "", false},
		{"只有仿真", `{"02:5e:00:00:00:01":{"ip":"192.0.2.3","sim":true,"online":true}}`, true},
		{"仅仿真前缀", `{"02:5E:00:00:00:01":{"ip":"192.0.2.3","online":true}}`, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			s := listingServer620(t, tc.body, now.Add(-time.Hour))
			_, body := s.buildDevicesPayload()
			v := buildVectorLiveSummary(s, now)
			_, ok := s.limitCtl.readDevices(true, now)
			active := s.activityClients(now)
			if body["devices_available"] != tc.ok || v.DevicesAvailable != tc.ok || ok != tc.ok || v.Online != 0 || active != 0 {
				t.Errorf("可用性: 设备=%v 向量=%v 计量=%v 在线=%d 后台=%d", body["devices_available"], v.DevicesAvailable, ok, v.Online, active)
			}
		})
	}
}

func TestListing620LiveOverlayAndCleanup(t *testing.T) {
	now := time.Now()
	body := fmt.Sprintf(`{"%s":{"online":true,"ip":"192.0.2.10"},"02:5a:00:00:00:22":{"last_seen":%d,"ip":"192.0.2.11"}}`, listingMAC620, now.Unix())
	s := listingServer620(t, body, now.Add(-time.Hour))
	path := filepath.Join(s.hncDir, "data", "devices.json")
	raw, err := s.jsonCache.read(path)
	if err != nil {
		t.Fatal(err)
	}
	row := raw.(map[string]any)[listingMAC620].(map[string]any)
	v := buildVectorLiveSummary(s, now)
	if v.Online != 1 || v.DevicesAvailable || len(v.Devices) != 2 {
		t.Errorf("过时旧记录与当前记录不能互相覆盖: %+v", v)
	}
	shm := dpiShmReadResult{Valid: true, ByMAC: map[string]dpiShmDeviceLive{listingMAC620: {IPv4: "192.0.2.99", ActiveFlows: 1}}}
	v = buildVectorLiveSummaryWithShm(s, now, shm)
	if v.Online != 2 || len(v.Devices) != 2 || v.Devices[0].MAC != listingMAC620 || v.Devices[0].IP != "192.0.2.99" {
		t.Errorf("共享内存独立恢复在线和当前地址: %+v", v.Devices)
	}
	_, view := s.buildDevicesPayload()
	result := s.actionCleanupOfflineDevices(map[string]string{"targets": listingMAC620, "revision": asString(view["cleanup_revision"])})
	if result.Error != "conflict" || result.OK {
		t.Errorf("过时名单不能确认清理: %+v", result)
	}
	if _, seen := row["last_seen"]; seen || row["ip"] != "192.0.2.10" || row["online"] != true {
		t.Errorf("污染快照缓存: %+v", row)
	}
}

func TestListing620CachedWindowAndIndependentSources(t *testing.T) {
	stamp := time.Now().Truncate(time.Second)
	const oldIP, newIP = "192.0.2.10", "192.0.2.9"
	body := fmt.Sprintf(`{"%s":{"online":true,"ip":"%s"}}`, listingMAC620, oldIP)
	s := listingServer620(t, body, stamp)
	path := filepath.Join(s.hncDir, "data", "devices.json")
	// 同一缓存条目必须随时钟老化，也不能被过期读取改写。
	for _, tc := range []struct {
		age   int
		fresh bool
	}{{-6, false}, {-5, true}, {90, true}, {91, false}, {0, true}} {
		now := stamp.Add(time.Duration(tc.age) * time.Second)
		rows, ok, err := s.jsonCache.readDeviceListing(path, now.Unix())
		d, _ := rows[listingMAC620].(map[string]any)
		a := Activity{Known: true, HotspotActive: true, ScreenKnown: true, ClientsOnline: s.activityClients(now)}
		level := lvlNoClients
		if tc.fresh {
			level = lvlBackground
		}
		if err != nil || d == nil || ok != tc.fresh || isDeviceEntryOnline(d, asString(d["ip"]), now.Unix(), false) != tc.fresh || a.computeLevel() != level {
			t.Errorf("文件年龄 %ds: usable=%v err=%v row=%+v level=%s", tc.age, ok, err, d, a.computeLevel())
		}
		const neighborMAC = "02:5a:00:00:00:22"
		neighbor := neighSnapshot{{mac: neighborMAC, ip: oldIP}: {at: now, confirmed: true, rank: 3}}
		found := selectUsableNeighByMAC(neighbor, rows, now, now.Unix())
		if (found[neighborMAC].bestIP == oldIP) == tc.fresh {
			t.Errorf("文件年龄 %ds: 旧地址不能挡住邻居的新归属，仍在线的归属不能被顶替: %+v", tc.age, found)
		}
	}
	now := stamp.Add(91 * time.Second)
	shm := dpiShmReadResult{Valid: true, ByMAC: map[string]dpiShmDeviceLive{listingMAC620: {IPv4: newIP}}}
	if v := buildVectorLiveSummaryWithShm(s, now, shm); v.Online != 0 {
		t.Fatalf("无活动的共享内存地址不能恢复在线: %+v", v.Devices)
	}
	writeFileT(t, filepath.Join(s.hncDir, "run", "dpi_state.json"), fmt.Sprintf(`{"mode":"ok","generated_at":%d,"clients":{"test":{"client_mac":"%s","client_ip":"%s","last_seen":%d}}}`, now.Unix(), listingMAC620, newIP, now.Unix()))
	if v := buildVectorLiveSummary(s, now); v.Online != 1 || len(v.Devices) != 1 || v.Devices[0].IP != newIP {
		t.Fatalf("独立 DPI 观测无法更新旧表: %+v", v.Devices)
	}
	writeFileT(t, path, fmt.Sprintf(`{"%s":{"online":false,"ip":"%s"}}`, listingMAC620, oldIP))
	if v := buildVectorLiveSummary(s, now); v.Online != 0 || !v.DevicesAvailable {
		t.Fatalf("DPI 复活了明确离线设备: %+v", v.Devices)
	}
}

func TestListing620PolicyWaitAndCounters(t *testing.T) {
	// 控制器的 apply 仅在临时目录里写入规则夹具。
	f := newFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000, UpKbit: 5000}
	f.writeRules()
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"22:00","end":"07:00","down_mbps":2,"up_mbps":1}]`}); !r.OK {
		t.Fatal(r)
	}
	f.writeDevices(map[string][2]int64{tMAC: {10, 20}})
	start := at(28, 21, 59)
	f.tickExpect(start, 0, "计量基线")
	f.writeDevices(map[string][2]int64{tMAC: {111, 222}})
	p := filepath.Join(f.dir, "data", "devices.json")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	f.tickExpect(start.Add(time.Minute), 0, "旧名单不能触发上下行限速")
	d := f.c.st.Devices[tMAC]
	if d == nil || d.LastSeen != start.Unix() || d.Usage.MonthRx != 101 || d.Usage.MonthTx != 202 || d.Usage.DayBytes != 303 {
		t.Fatalf("最后在线时间和历史用量必须分开判断: %+v", d)
	}
	if eff, _ := hnc04View(t, f.c, tMAC); eff["pending_sync"] != true || eff["applied"] != false {
		t.Fatalf("未上线时只应等待同步: %+v", eff)
	}
	f.writeDevices(map[string][2]int64{tMAC: {111, 222}})
	f.tickExpect(start.Add(2*time.Minute), 1, "新名单应一次补挂双向限速")
	f.tickExpect(start.Add(3*time.Minute), 0, "同一目标不应多次补挂")
	if f.rules[tMAC] != (limitRule{DownKbit: 2000, UpKbit: 1000}) || f.c.st.Devices[tMAC].Usage.DayBytes != 303 {
		t.Fatalf("新名单恢复后限速错误或用量重复: %+v %+v", f.rules[tMAC], f.c.st.Devices[tMAC].Usage)
	}
}

func TestListing620InjectedEvidence(t *testing.T) {
	s := listingServer620(t, "{}", time.Now())
	env := &dpVerifyEnv{HNCDir: s.hncDir, Now: time.Now, ReadFile: func(path string) ([]byte, error) {
		if filepath.Base(path) == "devices.json" {
			return []byte(fmt.Sprintf(`{"%s":{"online":true}}`, listingMAC620)), nil
		}
		return nil, os.ErrNotExist
	}}
	var h dpReadHealth
	_, rows, _ := dpReadRules(env, &h)
	if h.devicesUnavailable || rows[listingMAC620] == nil {
		t.Fatalf("注入读取不应回退到磁盘: %+v", rows)
	}
}

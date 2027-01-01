//go:build linux

package main

import (
	"fmt"
	"testing"
	"time"
)

// 旧版本可能把连接表中的流量记给了预览地址。升级后只读查询不能把这些行混入真实历史。
func TestUsageLegacySimulationRows(t *testing.T) {
	const sim = "02:5e:00:12:34:56"
	const key = sim + "|douyin"
	dir, s := period620Setup(t)
	day := period620Day(time.Now(), period620Dev)
	day.Hours["8"][key] = [2]uint64{8000, 9000}
	day.Active["8"][key] = 840
	day.Inferred[key] = [2]uint64{1000, 2000}
	day.User = map[string][2]uint64{key: {500, 500}}
	day.FP = map[string][2]uint64{key: {1000, 1000}}
	day.Seen = map[string][2]int64{key: {123, 456}}
	day.Hours["8"][sim+"|"+appUnknownID] = [2]uint64{45, 0}
	day.Hours["8"][period620Dev+"|"+appUnknownID] = [2]uint64{9, 0}
	appUnknownAdd(day, "192.0.2.3", "", sim, 30)
	appUnknownAdd(day, "192.0.2.4", "", period620Dev, 6)
	appUnknownAdd(day, "192.0.2.5", "", period620Dev, 3)
	appUnknownAdd(day, "192.0.2.5", "", sim, 15)
	if err := saveAppUsageDay(dir, day); err != nil {
		t.Fatal(err)
	}
	path := appUsagePath(dir, day.Date)
	before := readFileStr(path)
	usage := period620Get(t, s, "app_usage?days=1")
	if usage["total_up"] != float64(109) || usage["total_down"] != float64(200) ||
		usage["sim_included"] == true || usage["inferred_bytes"] != float64(70) ||
		usage["fp_bytes"] != float64(0) || usage["user_bytes"] != float64(0) {
		t.Errorf("关闭模拟后仍混入旧日表中的模拟流量。上行 %v，下行 %v，推测 %v，指纹 %v，纠正 %v", usage["total_up"], usage["total_down"], usage["inferred_bytes"], usage["fp_bytes"], usage["user_bytes"])
	}
	clock := period620Get(t, s, "app_time?days=1")
	if clock["total_active_sec"] != float64(120) || clock["sim_included"] == true ||
		clock["apps"].([]any)[0].(map[string]any)["first_seen"] != float64(0) {
		t.Errorf("真实时长应为 120 秒，实际 %v", clock["total_active_sec"])
	}
	timeline := getJSON(t, s.apiFgTimeline, "/api/fg_timeline?days=1")
	var active float64
	for _, row := range timeline["by_app"].([]any) {
		item := row.(map[string]any)
		if item["app_id"] == "douyin" {
			active = item["active_sec"].(float64)
		}
	}
	if active != 120 {
		t.Errorf("时间线对照时长应为 120 秒，实际 %.0f", active)
	}
	unknown := period620Get(t, s, "dpi_unknown?days=1")
	if unknown["total_unknown_bytes"] != float64(9) || len(unknown["items"].([]any)) != 1 ||
		unknown["items"].([]any)[0].(map[string]any)["bytes"] != float64(6) ||
		unknown["sim_included"] == true || unknown["inferred_bytes"] != float64(70) {
		t.Errorf("真实未识别流量应为 9 字节，实际 %v", unknown["total_unknown_bytes"])
	}
	if got := period620Get(t, s, "app_usage?days=1&mac="+sim); got["total_up"] != float64(0) {
		t.Errorf("关闭模拟后仍显示历史模拟设备 %v 字节", got["total_up"])
	}
	if r := actionAppTimeLimitSet(s, map[string]string{"mac": sim, "app_id": "douyin", "minutes": "1"}); !r.OK {
		t.Fatal(r)
	}
	preview := period620Get(t, s, "app_time?days=1&mac="+sim)
	limits := preview["app_time_limits"].([]any)
	if len(limits) != 1 || limits[0].(map[string]any)["used_sec"] != float64(0) || limits[0].(map[string]any)["exhausted"] != false {
		t.Errorf("关闭模拟后仍混入旧模拟时长 %v", limits)
	}
	if readFileStr(path) != before {
		t.Fatal("只读查询改写了历史文件")
	}
}

// 去向只列前 100 条，模拟流量即使没上榜也计入合计，必须标出预览。
func TestUsageSimulationOutsideTopDestinations(t *testing.T) {
	s, _ := simTestEnv(t)
	const size = 1 << 40
	const realBytes = 101 * size
	day := period620Day(time.Now(), period620Dev)
	day.Hours["8"][period620Dev+"|"+appUnknownID] = [2]uint64{realBytes, 0}
	for i := 1; i <= 101; i++ {
		appUnknownAdd(day, fmt.Sprintf("192.0.2.%d", i), "", period620Dev, size)
	}
	if err := saveAppUsageDay(s.hncDir, day); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]any {
		t.Helper()
		out := period620Get(t, s, "dpi_unknown?days=1")
		items := out["items"].([]any)
		if len(items) != 100 {
			t.Fatalf("去向应限制在 100 条，实际 %d", len(items))
		}
		for _, item := range items {
			v := item.(map[string]any)
			if v["sim"] == true || v["bytes"] != float64(size) {
				t.Fatalf("上榜去向应只含真实记录 %v", v)
			}
		}
		return out
	}
	if before := read(); before["sim_included"] == true || before["total_unknown_bytes"] != float64(realBytes) {
		t.Fatal("真实合计有误")
	}
	simPresetAndWarm(t, s)
	after := read()
	if extra := after["total_unknown_bytes"].(float64) - realBytes; extra <= 0 || after["sim_included"] != true {
		t.Fatalf("榜外模拟流量为 %.0f 字节，合计 sim_included=%v", extra, after["sim_included"])
	}
}

// 日表按去向保留前八台设备，排在第九的模拟设备仍会计入旧表字节。
func usageNinthDestination(now time.Time, prefix, ninth string) *appUsageDay {
	d := newDay(now.Format("20060102"))
	d.Hours["8"] = map[string][2]uint64{}
	for i := 1; i <= 8; i++ {
		mac := fmt.Sprintf("%s:00:00:%02x", prefix, i)
		d.Hours["8"][mac+"|"+appUnknownID] = [2]uint64{1, 0}
		appUnknownAdd(d, "192.0.2.1", "", mac, 1)
	}
	d.Hours["8"][ninth+"|"+appUnknownID] = [2]uint64{0, 100}
	appUnknownAdd(d, "192.0.2.1", "", ninth, 100)
	return d
}

func TestUsageLegacySimulationAfterMACCap(t *testing.T) {
	const sim = "02:5e:00:12:34:56"
	for _, tc := range []struct {
		name, prefix, ninth string
		total               float64
		status, reason      string
	}{
		{"模拟设备在末尾", "aa:bb:cc", sim, 8, "partial", "unknown_destinations_incomplete"},
		{"普通设备在末尾", "02:5e:00", period620Dev, 100, "partial", "unknown_destinations_incomplete"},
		{"只有模拟设备", "02:5e:00", sim, 0, "empty", "no_samples"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s := period620Setup(t)
			d := usageNinthDestination(time.Now(), tc.prefix, tc.ninth)
			if err := saveAppUsageDay(dir, d); err != nil {
				t.Fatal(err)
			}
			r := period620Get(t, s, "dpi_unknown?days=1")
			if r["total_unknown_bytes"] != tc.total || len(r["items"].([]any)) != 0 || r["sim_included"] == true ||
				r["history_status"] != tc.status || r["history_reason"] != tc.reason {
				t.Fatalf("旧聚合无法拆分，应保留真实账本 %v 字节，实际 %v", tc.total, r)
			}
		})
	}
}

// 昨天的模拟去向不能影响今天同名的正常去向，叠加预览也不能让旧字节重新出现。
func TestUsageLegacySimulationAcrossDays(t *testing.T) {
	const sim = "02:5e:00:12:34:56"
	dir, s := period620Setup(t)
	now := time.Now()
	old := usageNinthDestination(now.AddDate(0, 0, -1), "aa:bb:cc", sim)
	old.Hours["9"] = map[string][2]uint64{period620Dev + "|" + appUnknownID: {200, 0}}
	appUnknownAdd(old, "192.0.2.2", "", period620Dev, 200)
	if err := saveAppUsageDay(dir, old); err != nil {
		t.Fatal(err)
	}
	path := appUsagePath(dir, old.Date)
	before := readFileStr(path)
	today := usageNinthDestination(now, "aa:bb:cc", "aa:bb:cc:00:00:09")
	installAppDayFixture(t, today, false)
	for _, separate := range []bool{false, true} {
		if separate {
			appUsage.mu.Lock()
			today.Hours["9"] = map[string][2]uint64{sim + "|" + appUnknownID: {5, 10}}
			appUnknownAdd(today, "192.0.2.3", "", sim, 15)
			appUsage.mu.Unlock()
		}
		r := period620Get(t, s, "dpi_unknown?days=1")
		items := r["items"].([]any)
		if r["total_unknown_bytes"] != float64(108) || r["history_status"] != "available" || len(items) != 1 ||
			items[0].(map[string]any)["bytes"] != float64(108) || items[0].(map[string]any)["devices"] != float64(8) {
			t.Fatalf("应保留第九台普通设备的字节，另有独立模拟去向=%t，实际 %v", separate, r)
		}
	}
	usage := period620Get(t, s, "app_usage?days=2")
	if usage["history_status"] != "available" || usage["total_up"] != float64(216) || usage["total_down"] != float64(100) {
		t.Fatalf("去向缺口影响真实应用账本 %v", usage)
	}
	check := func(enabled bool) {
		t.Helper()
		r := period620Get(t, s, "dpi_unknown?days=2")
		var preview float64
		real := map[string]float64{}
		for _, row := range r["items"].([]any) {
			item := row.(map[string]any)
			if item["sim"] == true {
				preview += item["bytes"].(float64)
			} else {
				real[item["name_or_ip"].(string)] = item["bytes"].(float64)
			}
		}
		if len(real) != 2 || real["192.0.2.1"] != 108 || real["192.0.2.2"] != 200 || (r["sim_included"] == true) != enabled ||
			(preview > 0) != enabled || r["total_unknown_bytes"] != 316+preview || r["history_status"] != "partial" {
			t.Fatalf("模拟开关=%t 时真实去向或预览有误 %v", enabled, r)
		}
	}
	check(false)
	simPresetAndWarm(t, s)
	check(true)
	mustOK(t, dispatchAction(s, "sim_set", map[string]string{"enabled": "false"}, false), "off")
	check(false)
	if readFileStr(path) != before {
		t.Fatal("查询改写了旧日表")
	}
}

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const scheduleSeed620 = `{"hotspot_auto":true,"hotspot_iface":"ap1","hotspot_time_start":"08:00","hotspot_time_end":"23:00","hotspot_time_enable":false,"hotspot_charging_only":false,"devices":{},"keep":true}`

func TestHotspotScheduleAndIfaceCommit620(t *testing.T) {
	dir := t.TempDir()
	writeFileT(t, filepath.Join(dir, "data/rules.json"), scheduleSeed620)
	writeFileT(t, filepath.Join(dir, "run/native_dp.disabled"), "")
	writeFileT(t, filepath.Join(dir, "run/hotspot_schedule.last"), "on")
	// 模拟旧版多次写入。第一次更改开始时间，第二次失败，接口保存返回空成功。
	writeFileT(t, filepath.Join(dir, "bin/json_set.sh"), `
echo "$2" >> "$HNC_DIR/run/delegated"
case "$2" in
  hotspot_time_start) echo '{"hotspot_time_start":"23:30","hotspot_time_end":"23:00","hotspot_iface":"ap1"}' > "$HNC_DIR/data/rules.json" ;;
  hotspot_iface) exit 0 ;;
  *) exit 7 ;;
esac`)
	s := newServer(dir)
	start := configHTTP(t, s.apiConfig, "/api/config", 200)
	if start["hotspot_iface"] != "ap1" {
		t.Fatal("初始接口异常")
	}
	res := actionHotspotScheduleSet(dir, map[string]string{
		"start": "23:30", "end": "06:15", "time_enable": "true", "charging_only": "true",
	})
	if !res.OK || res.Status != "saved" || res.Steps["config"] != "verified" {
		t.Errorf("定时写入未核验 %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(dir, "run/hotspot_schedule.last")); !os.IsNotExist(err) {
		t.Error("未重置上一次定时判定")
	}
	res = actionHotspotIfaceSet(dir, map[string]string{"iface": "ap_br_wlan2"})
	if !res.OK || res.Status != "saved" || res.Steps["config"] != "verified" {
		t.Errorf("接口写入未核验 %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(dir, "run/delegated")); !os.IsNotExist(err) {
		t.Error("保存配置仍委托会部分写入的逐键脚本")
	}
	saved := configHTTP(t, newServer(dir).apiConfig, "/api/config", 200)
	if saved["hotspot_time_start"] != "23:30" || saved["hotspot_time_end"] != "06:15" ||
		saved["hotspot_time_enable"] != true || saved["hotspot_charging_only"] != true ||
		saved["hotspot_iface"] != "ap_br_wlan2" || saved["hotspot_autostart"] != true {
		t.Error("重启后接口和时段必须同时可见")
	}
	if r := actionHotspotScheduleSet(dir, map[string]string{"charging_only": "false"}); !r.OK {
		t.Fatal("部分参数修改应可用")
	}
	if r := actionHotspotIfaceSet(dir, map[string]string{"iface": "auto"}); !r.OK {
		t.Fatal("切换自动识别失败")
	}
	m, err := readControlRules(dir, nil)
	if err != nil || m["hotspot_iface"] != "" || m["hotspot_charging_only"] != false ||
		m["hotspot_time_enable"] != true || m["hotspot_time_start"] != "23:30" || m["keep"] != true {
		t.Error("字段类型、其他开关或原有配置不符")
	}
}

func TestHotspotScheduleInputAndRecovery620(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data/rules.json")
	writeFileT(t, path, scheduleSeed620)
	for _, req := range []map[string]string{nil, {"time_enable": "yes"}, {"end": "24:00"}, {"time_enable": "true", "start": "00:00"}} {
		if actionHotspotScheduleSet(dir, req).OK {
			t.Errorf("无效定时输入已接受 %v", req)
		}
	}
	for _, req := range []map[string]string{nil, {"iface": "ap/1"}, {"iface": "-ap0"}, {"iface": "ap..2"}, {"iface": "1234567890123456"}} {
		if actionHotspotIfaceSet(dir, req).OK {
			t.Errorf("无效接口输入已接受 %v", req)
		}
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != scheduleSeed620 {
		t.Fatal("无效请求修改了原始文件")
	}
	writeFileT(t, path, `{"broken":`)
	if actionHotspotScheduleSet(dir, map[string]string{"time_enable": "false"}).OK ||
		actionHotspotIfaceSet(dir, map[string]string{"iface": "ap0"}).OK {
		t.Error("损坏文件被覆盖")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != `{"broken":` {
		t.Error("未保留损坏的原文件")
	}
}

func TestHotspotScheduleMarker620(t *testing.T) {
	dir := t.TempDir()
	writeFileT(t, filepath.Join(dir, "data/rules.json"), scheduleSeed620)
	old := filepath.Join(dir, "run/other")
	writeFileT(t, old, "old")
	marker := filepath.Join(dir, "run/hotspot_schedule.last")
	if err := os.Symlink(old, marker); err != nil {
		t.Fatal(err)
	}
	r := actionHotspotScheduleSet(dir, map[string]string{"charging_only": "true"})
	if r.Status != "partial" || r.Steps["config"] != "verified" || r.Steps["schedule"] != "failed" {
		t.Errorf("标记异常时应明确配置已保存、重置失败 %+v", r)
	}
	if _, err := os.Readlink(marker); err != nil {
		t.Error("不应删除异常标记")
	}
	if b, err := os.ReadFile(old); err != nil || string(b) != "old" {
		t.Error("不应修改链接目标")
	}
	m, err := readControlRules(dir, nil)
	if err != nil || m["hotspot_charging_only"] != true {
		t.Error("配置应已保存")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if !actionHotspotScheduleSet(dir, map[string]string{"charging_only": "true"}).OK {
		t.Error("清理后可再次核对")
	}
}

func TestHotspotScheduleConcurrentSnapshots620(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data/rules.json")
	writeFileT(t, path, scheduleSeed620)
	stop, done := make(chan struct{}), make(chan int, 1)
	go func() {
		n := 0
		defer func() { done <- n }()
		for {
			select {
			case <-stop:
				return
			default:
			}
			raw, err := os.ReadFile(path)
			var m map[string]any
			if err != nil || json.Unmarshal(raw, &m) != nil {
				t.Error("定时快照不可读")
				return
			}
			a := m["hotspot_time_start"] == "08:00" && m["hotspot_time_end"] == "23:00" && m["hotspot_time_enable"] == false && m["hotspot_charging_only"] == false
			b := m["hotspot_time_start"] == "23:30" && m["hotspot_time_end"] == "06:15" && m["hotspot_time_enable"] == true && m["hotspot_charging_only"] == true
			if !a && !b {
				t.Error("读取到新旧时段混合的中间状态")
				return
			}
			n++
			runtime.Gosched()
		}
	}()
	for i := 0; i < 48; i++ {
		input := map[string]string{"start": "23:30", "end": "06:15", "time_enable": "true", "charging_only": "true"}
		if i%2 == 1 {
			input = map[string]string{"start": "08:00", "end": "23:00", "time_enable": "false", "charging_only": "false"}
		}
		if r := actionHotspotScheduleSet(dir, input); !r.OK {
			t.Errorf("第 %d 次保存失败 %+v", i, r)
			break
		}
		runtime.Gosched()
	}
	close(stop)
	if n := <-done; n < 1 {
		t.Error("未取得并发快照")
	} else {
		t.Logf("读取了 %d 份完整快照", n)
	}
}

func TestHotspotScheduleResaveKeepsEdge(t *testing.T) {
	for _, tc := range []struct {
		name, original, edge string
		params               map[string]string
	}{
		{"night", `{"hotspot_time_enable":true,"hotspot_time_start":"22:00","hotspot_time_end":"06:00"}`, "on", map[string]string{"time_enable": "true", "start": "22:00", "end": "06:00", "charging_only": "false"}},
		{"day", `{"hotspot_time_enable":"true","hotspot_time_start":"8:00","hotspot_time_end":"23:00"}`, "off", map[string]string{"time_enable": "true", "start": "08:00", "end": "23:00"}},
		{"charge_only", `{"hotspot_charging_only":true}`, "on", map[string]string{"time_enable": "false", "start": "08:00", "end": "23:00", "charging_only": "true"}},
		{"retry", `{"hotspot_charging_only":true}`, "off pending 1 none", map[string]string{"charging_only": "true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "run/hotspot_schedule.last")
			writeFileT(t, filepath.Join(dir, "data/rules.json"), tc.original)
			writeFileT(t, path, tc.edge+"\n")
			got := actionHotspotScheduleSet(dir, tc.params)
			if b, err := os.ReadFile(path); !got.OK || got.Steps["schedule"] != "verified" || err != nil || string(b) != tc.edge+"\n" {
				t.Fatalf("保存同一计划覆盖了原判定，操作=%+v 记录=%q 错误=%v", got, b, err)
			}
		})
	}
}

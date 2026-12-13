package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func scOffloadItems620(t *testing.T, env *scEnv) map[string]scItem {
	t.Helper()
	items := map[string]scItem{}
	for _, it := range scSectionOffload(&scCtx{ctx: context.Background(), env: env}) {
		items[it.ID] = it
	}
	if _, ok := items["offload_guard"]; !ok {
		t.Fatal("缺少卸载守护自检项")
	}
	return items
}

// 保留旧版原始夹具。缺少启动和接口标识时仅供诊断，不能报告当前状态良好。
func TestSelfcheckOffload620Legacy(t *testing.T) {
	for _, f := range []*fakeSys{fixtureColorOSQualcomm(t.TempDir()), fixtureMediaTek(t.TempDir())} {
		color := strings.Contains(f.files[f.h("run", "hnc_state")], "wlan2")
		if color {
			f.files[f.h("run", "offload_guard.json")] = fmt.Sprintf(`{"mode":"auto","offload_state":"CAPABLE","fallback_active":false,"since":0,"detail":"tether offload 程序已就位, 当前窗口无流量","last_check":%d,"slowpath":"n/a","clsact":"skip","iface":"wlan2"}`, f.now.Add(-30*time.Second).Unix())
		} else {
			f.files[f.h("run", "offload_guard.json")] = fmt.Sprintf(`{"mode":"auto","offload_state":"ACTIVE","fallback_active":false,"detail":"hotspotd 不可达, 未能施加兜底","last_check":%d}`, f.now.Add(-20*time.Second).Unix())
			f.files[f.h("run", "mtk_hwnat.json")] = `{"experimental":true,"detected":true,"paths":["/proc/hnat"],"action":"disabled","detail":"hook_toggle=0"}`
		}
		got := scOffloadItems620(t, f.scEnv())
		g := got["offload_guard"]
		if g.Status == scOK || color && g.Status != scInfo || !strings.Contains(g.Value, "auto") || strings.Contains(g.Value, "ACTIVE") || strings.Contains(g.Value, "CAPABLE") {
			t.Errorf("旧记录冒充当前样本或丢失配置 %+v", g)
		}
		if m := got["mtk_hwnat"]; !color && (m.Status == scOK || strings.Contains(m.Value, "已由") || strings.Contains(m.Detail, "hook_toggle=0")) {
			t.Errorf("旧开关状态冒充本次读回 %+v", m)
		}
	}
}

// 真实快照读取与代次校验。运行文件均在临时目录，只有启动标识来自宿主。
// 用固定接口索引替代内核查询，所有外部命令及厂商节点均走隔离夹具。
func TestSelfcheckOffload620Snapshot(t *testing.T) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	old := nlResolveIfaceIndexFn
	nlResolveIfaceIndexFn = func(iface string) (int, error) {
		if iface != "wlan2" {
			t.Fatalf("错误的探测接口 %s", iface)
		}
		return 5, nil
	}
	t.Cleanup(func() { nlResolveIfaceIndexFn = old })
	now := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name   string
		fields map[string]any
		status string
	}{
		{"current", nil, scOK},
		{"newer_hwnat_restore", map[string]any{"slowpath": "unsupported"}, scWarn},
		{"partial_hwnat", map[string]any{"hwnat": "failed"}, scWarn},
		{"unconfirmed_notify", map[string]any{"hwnat": "skipped_not_mtk", "fallback_active": false, "slowpath": "accepted", "reason_code": "slowpath_accepted"}, scWarn},
		{"unconfirmed_override", map[string]any{"hwnat": "n/a", "slowpath": "n/a", "mode": "on", "fallback_active": false}, scWarn},
		{"hook_unconfirmed", map[string]any{"clsact": "failed"}, scWarn},
		{"no_active_policy", map[string]any{"hwnat": "n/a", "slowpath": "n/a", "fallback_active": false}, scOK},
		{"no_hotspot", map[string]any{"hwnat": "n/a", "slowpath": "n/a", "fallback_active": false, "offload_state": "NOHOTSPOT", "sample_available": false, "ifindex": 0, "iface": ""}, scInfo},
		{"expired", map[string]any{"last_check": now.Unix() - 91}, scInfo},
		{"deadline", map[string]any{"last_check": now.Unix() - 90}, scInfo},
		{"future", map[string]any{"last_check": now.Unix() + 6}, scInfo},
		{"different_boot", map[string]any{"boot_id": "11111111-1111-1111-1111-111111111111", "generation_current": true}, scInfo},
		{"different_iface", map[string]any{"iface": "wlan3"}, scInfo},
		{"different_index", map[string]any{"ifindex": 6}, scInfo},
		{"same_name_restart", nil, scInfo},
		{"paused", nil, scInfo},
		{"duplicate_field", nil, scInfo},
		{"missing_available", nil, scInfo},
		{"invalid_sample", map[string]any{"sample_available": false, "sample_reason": "empty_map"}, scInfo},
		{"restore_with_off", map[string]any{"mode": "off", "offload_state": "SKIPPED", "fallback_active": false, "reason_code": "restore_failed"}, scWarn},
		{"restore_without_hotspot", map[string]any{"offload_state": "NOHOTSPOT", "iface": "", "ifindex": 0, "fallback_active": false, "reason_code": "restore_failed"}, scWarn},
		{"setting_failed", map[string]any{"reason_code": "tether_setting_failed"}, scWarn},
		{"accepted_only", map[string]any{"hwnat": "skipped_not_mtk", "slowpath": "accepted", "reason_code": "slowpath_accepted"}, scWarn},
		{"active_during_intervention", map[string]any{"offload_state": "ACTIVE", "sample_reason": "tether_bpf_active", "reason_code": "tether_bpf_active"}, scWarn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			f := newFakeSys(d)
			f.now = now
			f.exists["/dev/mddp"] = true
			f.exists[f.h("bin", "check_offload.sh")] = true
			env := f.scEnv()
			env.RealSystem = true
			env.ReadFile = func(path string) ([]byte, error) {
				if strings.HasPrefix(path, d+"/") {
					return os.ReadFile(path)
				}
				return nil, os.ErrNotExist
			}
			env.Exists = func(path string) bool {
				if strings.HasPrefix(path, d+"/") {
					_, err := os.Lstat(path)
					return err == nil || f.exists[path]
				}
				return f.exists[path]
			}
			put := func(path, content string) {
				t.Helper()
				p := filepath.Join(d, path)
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			state := "ACTIVE:wlan2"
			if tc.name == "restore_without_hotspot" || tc.name == "no_hotspot" {
				state = "PENDING"
			}
			put("run/hnc_state", state)
			put("run/mtk_hwnat.json", fmt.Sprintf(`{"ts":%d,"action":"disabled","reason_code":"ok","detected":true,"detail":"hook_toggle=0"}`, now.Unix()-3))
			g := map[string]any{"mode": "auto", "offload_state": "CAPABLE", "fallback_active": true, "hwnat": "disabled", "slowpath": "ok", "reason_code": "ok",
				"tether_setting_known": true, "tether_offload_disabled": true, "sample_available": true, "sample_reason": "ok", "iface": "wlan2", "ifindex": 5,
				"boot_id": strings.TrimSpace(string(boot)), "last_check": now.Unix() - 2}
			for k, v := range tc.fields {
				g[k] = v
			}
			if tc.name == "missing_available" {
				delete(g, "sample_available")
			}
			raw, err := json.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "duplicate_field" {
				raw = append([]byte(`{"ifindex":4,`), raw[1:]...)
			}
			put("run/offload_guard.json", string(raw))
			if tc.name == "same_name_restart" {
				if err := os.Chtimes(f.h("run", "offload_guard.json"), now.Add(-time.Minute), now.Add(-time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "paused" {
				put("data/hnc.paused", "1")
			}
			if tc.name == "newer_hwnat_restore" {
				put("run/mtk_hwnat.json", fmt.Sprintf(`{"ts":%d,"action":"restored","detected":true,"reason_code":"ok"}`, now.Unix()-1))
			}
			got := scOffloadItems620(t, env)
			item := got["offload_guard"]
			if item.Status != tc.status || strings.Contains(item.Value, "兜底生效") || tc.status == scWarn && item.Fix == "" {
				t.Errorf("期望 %s，实际 %+v", tc.status, item)
			}
			if tc.name == "current" && (!strings.Contains(item.Value, "守护已介入") || got["mtk_hwnat"].Status != scOK) {
				t.Errorf("本次已核验的守护动作丢失 %+v %+v", item, got["mtk_hwnat"])
			}
			if tc.name == "no_active_policy" && strings.Contains(item.Value, "已介入") {
				t.Errorf("无策略误报介入 %+v", item)
			}
			if (tc.status == scInfo || strings.HasPrefix(tc.name, "restore_") || tc.name == "newer_hwnat_restore") && (got["mtk_hwnat"].Status == scOK || strings.Contains(item.Value, "已介入")) {
				t.Errorf("未知或回撤失败时误报介入 %+v %+v", item, got["mtk_hwnat"])
			}
			for _, call := range f.calls {
				if strings.Contains(call, "offload") || strings.Contains(call, "clsact") {
					t.Errorf("额外命令 %s", call)
				}
			}
		})
	}
}

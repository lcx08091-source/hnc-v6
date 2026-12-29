package main

import (
	"fmt"
	"strings"
	"testing"
)

// 只运行网络分区。所有读数和命令都由夹具提供，既不打开套接字也不修改网络。
func networkReport650(t *testing.T, f *fakeSys) *scReport {
	t.Helper()
	env := f.scEnv()
	env.VersionCode = "650"
	r := runSelfcheckDefs(env, scOptions{}, []scSectionDef{{"network", "热点与网络", scSectionNetwork}})
	seen := map[string]bool{}
	for _, cmd := range f.calls {
		switch cmd {
		case "ip route get 1.1.1.1", "dumpsys tethering", "getprop", "settings get global multi_sim_data_call", "ip -6 addr show dev wlan2", "cmd wifi help":
		default:
			t.Errorf("非预期命令 %q", cmd)
		}
		if seen[cmd] {
			t.Errorf("重复查询 %q", cmd)
		}
		seen[cmd] = true
	}
	if !seen["dumpsys tethering"] || !seen["ip route get 1.1.1.1"] {
		t.Errorf("缺少路由或共享查询 %v", f.calls)
	}
	// WebUI 用四种状态重新计数，原有条目也必须仍然可查。
	var sum scSummary
	ids := map[string]bool{}
	for _, it := range r.Sections[0].Items {
		if ids[it.ID] {
			t.Errorf("重复自检项 %s", it.ID)
		}
		ids[it.ID] = true
		switch it.Status {
		case scOK:
			sum.OK++
		case scWarn:
			sum.Warn++
		case scFail:
			sum.Fail++
		case scInfo:
			sum.Info++
		default:
			t.Errorf("未知状态 %+v", it)
		}
	}
	if r.Summary != sum {
		t.Errorf("摘要与条目不符 %+v，期望 %+v", r.Summary, sum)
	}
	for _, id := range []string{"hotspot_iface", "iface_candidates", "upstream", "tethering", "cellular", "dual_sim", "hotspot_ipv6", "softap_cmd"} {
		if !ids[id] {
			t.Errorf("缺少旧自检项 %s", id)
		}
	}
	return r
}

func TestSelfcheckNetwork650Independent(t *testing.T) {
	f := fixtureRMX5010VPN("/x")
	r := networkReport650(t, f)
	local := expectStatus(t, r, "network", "local_route", scOK)
	mustContain(t, "本机路由", local.Value, "tun0")
	mustContain(t, "本机路由", local.Value, "VPN")
	mustContain(t, "热点接口", expectStatus(t, r, "network", "hotspot_iface", scOK).Value, "wlan2")
	share := expectStatus(t, r, "network", "tethering", scOK)
	mustContain(t, "共享接口", share.Value, "wlan2")
	mustContain(t, "系统上游", share.Detail, "rmnet_data3")
	up := expectStatus(t, r, "network", "upstream", scOK)
	mustContain(t, "客户端未实测", up.Detail, "未验证")
	mustContain(t, "下一步", up.Fix, "客户端")

	// 查不到本机路由时也不能反推共享未开启。
	for _, route := range []string{"", "1.1.1.1 dev lo", "1.1.1.1 dev (unknown)"} {
		f = fixtureColorOSQualcomm("/x")
		f.cmds["ip route get 1.1.1.1"] = route
		r = networkReport650(t, f)
		local = expectStatus(t, r, "network", "local_route", scInfo)
		mustContain(t, "路由缺证", local.Value, "未知")
		mustContain(t, "本机建议", local.Fix, "移动数据")
		expectStatus(t, r, "network", "tethering", scOK)
		expectStatus(t, r, "network", "upstream", scOK)
	}
}

func TestSelfcheckNetwork650Tethering(t *testing.T) {
	const head = "Tether state:\n  "
	const row = "wlan2 - TetheredState - lastError = 0\n"
	const end = "Upstream wanted: true\nCurrent upstream interface(s): [rmnet_data1]"
	for _, tc := range []struct{ name, dump, want, status string }{
		{"不可用", "", "未知", scInfo},
		{"权限不足", "Permission Denial: dumpsys tethering", "未知", scInfo},
		{"末尾报错", head + row + end + "\nDUMP TIMEOUT", "未知", scInfo},
		{"历史日志", "Log:\n" + head + row + end, "未知", scInfo},
		{"仅有上游", head + end, "未知", scInfo},
		{"接口不符", head + "rndis0 - TetheredState - lastError = 0\n" + end, "未知", scInfo},
		{"仅本地", head + "wlan2 - LocalHotspotState - lastError = 0\n  rndis0 - TetheredState - lastError = 0\n" + end, "仅本地", scInfo},
		{"未共享", head + "wlan2 - AvailableState - lastError = 0\nUpstream wanted: false", "未共享", scInfo},
		{"错误", head + "wlan2 - TetheredState - lastError = 5\n" + end, "5", scWarn},
		{"重复", head + row + "  wlan2 - AvailableState - lastError = 0\n" + end, "未知", scInfo},
		{"截断", head + row, "未知", scInfo},
		{"冲突", head + row + "Upstream wanted: false\nCurrent upstream interface(s): [rmnet_data1]", "未知", scInfo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixtureColorOSQualcomm("/x")
			f.cmds["dumpsys tethering"] = tc.dump
			r := networkReport650(t, f)
			share := expectStatus(t, r, "network", "tethering", tc.status)
			mustContain(t, "共享状态", share.Value, tc.want)
			if share.Fix == "" {
				t.Error("共享缺少下一步建议")
			}
			expectStatus(t, r, "network", "local_route", scOK)
			up := expectStatus(t, r, "network", "upstream", scInfo)
			mustContain(t, "热点上游缺证", up.Detail, "未知")
			if up.Value != "rmnet_data1" || up.Fix == "" || !strings.Contains(up.Label, "本机") {
				t.Errorf("仅本机出口须明确标注 %+v", up)
			}
		})
	}
}

func TestSelfcheckNetwork650Hotspot(t *testing.T) {
	for _, tc := range []struct{ name, state, oper, want string }{
		{"关闭时有旧缓存", "INACTIVE", "up", "未知"},
		{"只有缓存", "", "up", "未知"},
		{"接口不可读", "ACTIVE:wlan2", "", "未知"},
		{"接口未确认", "ACTIVE:wlan2", "unknown", "未知"},
		{"接口已停用", "ACTIVE:wlan2", "down", "down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixtureColorOSQualcomm("/x")
			f.files[f.h("run", "hnc_state")] = tc.state
			f.files[f.h("run", "iface.cache")] = "wlan2"
			f.files["/sys/class/net/wlan2/operstate"] = tc.oper
			r := networkReport650(t, f)
			it := expectStatus(t, r, "network", "hotspot_iface", scInfo)
			mustContain(t, "接口", it.Value, tc.want)
			mustContain(t, "接口建议", it.Fix, "热点")
			expectStatus(t, r, "network", "local_route", scOK)
			if up := findItem(t, r, "network", "upstream"); up.Status == scOK {
				t.Errorf("接口缺证却确认了热点上游 %+v", up)
			}
		})
	}
}

func TestSelfcheckNetwork650Upstream(t *testing.T) {
	const head = "Tether state:\n  wlan2 - TetheredState - lastError = 0\nUpstream wanted: true\nCurrent upstream interface(s): "
	for _, desc := range []string{"null", "[]", "[v4-rmnet_data1]", "[rmnet_data2", "[wlan2]", "[tun0]", "[rmnet_data1, wlan0]", "null\nLog:\nCurrent upstream interface(s): [rmnet_data1]"} {
		t.Run(desc, func(t *testing.T) {
			f := fixtureColorOSQualcomm("/x")
			f.cmds["dumpsys tethering"] = head + desc
			f.files[f.h("run", "iface_detect.json")] = fmt.Sprintf(`{"ts":%d,"iface":"wlan2","tether_upstream":"rmnet_data3","upstream_source":"tethering"}`, f.now.Unix())
			r := networkReport650(t, f)
			expectStatus(t, r, "network", "tethering", scOK)
			up := findItem(t, r, "network", "upstream")
			if up.Status == scOK || up.Fix == "" || strings.Contains(up.Value, "热点上游") || strings.Contains(up.Value, "rmnet_data3") {
				t.Errorf("热点上游证据不充分 %+v", up)
			}
		})
	}
}

func TestSelfcheckNetwork650Cache(t *testing.T) {
	for _, tc := range []struct {
		name, iface string
		age         int64
		hint        bool
	}{
		{"同接口近况", "wlan2", 1, true},
		{"不同接口", "ap0", 1, false},
		{"过期", "wlan2", 3600, false},
		{"未来", "wlan2", -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixtureColorOSQualcomm("/x")
			delete(f.cmds, "dumpsys tethering")
			f.files[f.h("run", "iface_detect.json")] = fmt.Sprintf(`{"ts":%d,"iface":%q,"upstream_source":"tethering","tether_upstream":"rmnet_data3"}`, f.now.Unix()-tc.age, tc.iface)
			r := networkReport650(t, f)
			share := expectStatus(t, r, "network", "tethering", scInfo)
			mustContain(t, "共享状态", share.Value, "未知")
			up := expectStatus(t, r, "network", "upstream", scInfo)
			mustContain(t, "上游缺证", up.Detail, "未知")
			if strings.Contains(up.Value+up.Detail, "rmnet_data3") != tc.hint {
				t.Errorf("缓存接口提示不符 %+v", up)
			}
			if tc.hint {
				mustContain(t, "标注缓存", up.Detail, "上次")
			}
		})
	}
}

func TestSelfcheckNetwork650NoEvidence(t *testing.T) {
	r := networkReport650(t, newFakeSys("/x"))
	for _, id := range []string{"local_route", "hotspot_iface", "tethering", "upstream"} {
		it := findItem(t, r, "network", id)
		if it.Status == scOK || !strings.Contains(it.Value, "未知") || it.Fix == "" {
			t.Errorf("缺证时应提示未知并给出建议 %+v", it)
		}
	}
}

func TestSelfcheckNetwork650Changed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fakeSys)
	}{
		{"查询期间关闭", func(f *fakeSys) { f.files[f.h("run", "hnc_state")] = "PENDING" }},
		{"接口消失", func(f *fakeSys) { delete(f.dirs, "/sys/class/net/wlan2") }},
		{"接口停用", func(f *fakeSys) { f.files["/sys/class/net/wlan2/operstate"] = "down" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixtureColorOSQualcomm("/x")
			f.hooks["dumpsys tethering"] = tc.change
			r := networkReport650(t, f)
			for _, id := range []string{"hotspot_iface", "tethering", "upstream", "hotspot_ipv6"} {
				if it := findItem(t, r, "network", id); it.Status == scOK {
					t.Errorf("接口已变更，不能沿用先前状态 %+v", it)
				}
			}
		})
	}
}

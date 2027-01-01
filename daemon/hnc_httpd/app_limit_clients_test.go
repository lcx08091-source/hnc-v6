package main

import (
	"encoding/json"
	"fmt"
	"hnc.io/dpid/output"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 同址只在同一客户端内互斥。按真实发布文件核对 API 候选、活动槽和各自速率。
func TestAppLimitClientsShareRemote(t *testing.T) {
	const a, b = "02:12:20:30:40:50", "02:12:20:30:40:52"
	macs := []string{a, b}
	v4 := map[string]string{a: "192.168.43.55", b: "192.168.43.56"}
	v6 := map[string][]string{a: {"2001:db8:2::55"}, b: {"2001:db8:2::56"}}
	f := AppLimitFile{Version: 1, Items: []AppLimitItem{{MAC: a, AppID: "alpha", DownMbps: 3}, {MAC: b, AppID: "alpha", DownMbps: 8}}}
	for _, ip := range []string{"203.0.113.17", "2001:db8:9::17"} {
		for _, order := range []string{"AB", "BA", "ABA"} {
			t.Run(ip+"/"+order, func(t *testing.T) {
				dir := t.TempDir()
				s := newServer(dir)
				m := output.NewIPAppMap()
				m.SetPath(filepath.Join(dir, "run", "ip_app_map.json"))
				now := time.Now()
				for _, id := range order {
					m.Record(ip, "alpha", "Alpha", "game", now.Unix(), "tls", macs[id-'A'])
				}
				check := func(n time.Time, want string) {
					t.Helper()
					if err := m.Flush(n); err != nil {
						t.Fatal(err)
					}
					got, pending, err := s.restoreActiveAppLimits(f, map[string]int{a: 5, b: 6}, v4, v6)
					views := appLimitViews(f.Items, 2, loadIPAppFlat(dir), nil, false)
					if err != nil || len(got) != len(want) || pending != 2-len(want) {
						t.Fatalf("期望 %s，活动 %+v，等待 %d，候选 %+v，错误 %v", want, got, pending, views, err)
					}
					for i, id := range "AB" {
						if (views[i].IPsCandidates == 1) != strings.ContainsRune(want, id) {
							t.Fatal(views)
						}
					}
					for i, id := range want {
						item := f.Items[id-'A']
						if got[i].MAC != item.MAC || got[i].Slot != i+1 || got[i].CeilBps != uint64(item.DownMbps*125000) {
							t.Fatal(got)
						}
					}
				}
				check(now, "AB")
				m.Record(ip, "other", "", "game", now.Unix()-1, "tls", a)
				m.Record(ip, "guess", "", "game", now.Unix()+1, "splt", b)
				check(now.Add(time.Second), "AB")
				m.Record(ip, "alpha", "", "game", now.Unix()+30, "tls", b)
				check(now.Add(301*time.Second), "B")
				m.Record(ip, "alpha", "", "game", now.Unix()+301, "tls", a)
				m.Record(ip, "other", "", "game", now.Unix()+302, "tls", b)
				check(now.Add(302*time.Second), "A")
			})
		}
	}
}

func TestAppLimitMatchingAddressFamilies(t *testing.T) {
	const mac = "02:12:20:30:40:50"
	dir := t.TempDir()
	s := newServer(dir)
	writeFileT(t, filepath.Join(dir, "run", "ip_app_map.flat"), "2001:db8:9::17 alpha "+mac+"\n203.0.113.18 beta "+mac+"\n")
	f := AppLimitFile{Version: 1, Items: []AppLimitItem{{MAC: mac, AppID: "alpha", DownMbps: 3}, {MAC: mac, AppID: "beta", DownMbps: 8}}}
	for _, tc := range []struct{ v4, v6, want string }{
		{"192.168.43.55", "", "beta"}, {"", "2001:db8:2::55", "alpha"}, {"", "", ""}, {"192.168.43.55", "2001:db8:2::55", "alpha beta"}, {"192.168.43.55", "fe80::1", "beta"},
	} {
		v4, v6 := map[string]string{mac: tc.v4}, map[string][]string{mac: {tc.v6}}
		got, pending, err := s.restoreActiveAppLimits(f, map[string]int{mac: 5}, v4, v6)
		if err != nil || pending != 2-len(strings.Fields(tc.want)) {
			t.Errorf("%+v 活动 %+v 等待 %d 错误 %v", tc, got, pending, err)
			continue
		}
		var ids []string
		for i, slot := range got {
			ids = append(ids, slot.AppID)
			if slot.Slot != i+1 || slot.MarkVal != uint32(i+1)<<26 {
				t.Fatal(got)
			}
		}
		if strings.Join(ids, " ") != tc.want {
			t.Fatal(tc, got)
		}
		fw4, fw6 := BuildAppLimitFirewallPayloads(got, v4, v6)
		for ip, fw := range map[string]string{"203.0.113.18": string(fw4), "2001:db8:9::17": string(fw6)} {
			id := "alpha"
			if strings.Contains(ip, ".") {
				id = "beta"
			}
			if (strings.Count(fw, ip) == 3) != strings.Contains(tc.want, id) {
				t.Fatal(tc, fw)
			}
		}
	}
}

func TestQoSLegacyFlagImportAndAPI(t *testing.T) {
	const mac = "02:12:20:30:40:50"
	for _, flag := range []string{"true", `"true"`, `" YES "`, `"on"`, "1", `"1"`, "false", `"off"`, `"no"`, "0"} {
		t.Run(flag, func(t *testing.T) {
			dir := t.TempDir()
			old := v6BackupSysNetRoot
			v6BackupSysNetRoot = filepath.Join(dir, "sys")
			t.Cleanup(func() { v6BackupSysNetRoot = old })
			writeFileT(t, filepath.Join(v6BackupSysNetRoot, "ap0", "address"), "02:12:20:30:40:aa\n")
			rules := fmt.Sprintf(`{"devices":{"%s":{"mark_id":5,"app_qos":%s,"limit_enabled":true,"down_mbps":20}}}`, mac, flag)
			checked, err := validateBackupBundleWithDir(dir, backupRuleBundle(t, rules, ""))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restoreBackupFiles(dir, checked, false); err != nil {
				t.Fatal(err)
			}
			want := flag != "false" && flag != `"off"` && flag != `"no"` && flag != "0"
			get := func(obj map[string]any) map[string]any { return obj["devices"].(map[string]any)[mac].(map[string]any) }
			raw, err := os.ReadFile(filepath.Join(dir, "data", "rules.json"))
			if err != nil {
				t.Fatal(err)
			}
			var obj map[string]any
			if err := json.Unmarshal(raw, &obj); err != nil {
				t.Fatal(err)
			}
			if get(obj)["app_qos"] != want {
				t.Errorf("导入后未归一化 %s", raw)
			}
			if err := json.Unmarshal([]byte(rules), &obj); err != nil {
				t.Fatal(err)
			}
			row := map[string]any{}
			mergeDeviceRule(dir, mac, row, get(obj), true)
			if row["app_qos"] != want {
				t.Errorf("设备接口未归一化 %#v", row)
			}
			if err := writeNativeRestoreAppQoSPlan(dir, "wlan2", obj, map[string]string{mac: "192.168.43.55"}); err != nil {
				t.Fatal(err)
			}
			p, err := os.ReadFile(filepath.Join(dir, "run", "app_qos.plan"))
			if err != nil || strings.Contains(string(p), "dev 5 ") != want {
				t.Fatal(string(p), err)
			}
		})
	}
}

// 旧连接即使恢复了已经改归其他应用的槽号，也只能按当前设备和地址重新匹配。
func TestAppLimitReclassifyHeldFlows(t *testing.T) {
	const mac = "02:12:20:30:40:50"
	for _, drop := range []int{0, 1, 2} {
		var slots []V6AppLimitSlotAssignment
		for j := 0; j < 3; j++ {
			if j == drop {
				continue
			}
			slots = append(slots, V6AppLimitSlotAssignment{Slot: len(slots) + 1, MAC: mac, IPv4Targets: []string{fmt.Sprintf("203.0.113.%d", 17+j)}, IPv6Targets: []string{fmt.Sprintf("2001:db8:9::%d", 17+j)}})
		}
		f4, f6 := BuildAppLimitFirewallPayloads(slots, map[string]string{mac: "192.168.43.55"}, map[string][]string{mac: {"2001:db8:2::55"}})
		for i, payload := range [][]byte{f4, f6} {
			fw := string(payload)
			local := []string{"192.168.43.55/32", "2001:db8:2::55/128"}[i]
			old := fmt.Sprintf([]string{"203.0.113.%d/32", "2001:db8:9::%d/128"}[i], 17+drop)
			if strings.Contains(fw, old) || strings.Contains(fw, "--restore-mark") {
				t.Fatal(fw)
			}
			for _, guard := range []string{"-A HNC_APP_LIMIT_UP -m mac --mac-source " + mac, "-A HNC_APP_LIMIT_DOWN -d " + local} {
				reset := strings.Index(fw, guard+" -j MARK --set-xmark 0x0/0xfc000000")
				save := strings.Index(fw, guard+" -j CONNMARK --save-mark --nfmask 0xfc000000 --ctmask 0xfc000000")
				first, last := strings.Index(fw, "--set-xmark 0x04000000/0xfc000000"), strings.LastIndex(fw, "--set-xmark 0x08000000/0xfc000000")
				if reset < 0 || reset > first || first > last || last > save {
					t.Fatal(fw)
				}
			}
		}
	}
}

func TestNativeRestoreAppQoSProfile(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"run", "data"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	const a, b = "02:12:20:30:40:50", "02:12:20:30:40:52"
	root := map[string]any{"devices": map[string]any{
		a: map[string]any{"mark_id": 5, "app_qos": true},
		b: map[string]any{"mark_id": 6, "app_qos": true},
	}}
	devs := fmt.Sprintf("{%q:{\"iface\":\"wlan2\",\"ip\":\"192.168.43.55\",\"online\":true},%q:{\"iface\":\"wlan3\",\"ip\":\"192.168.44.56\",\"online\":true}}", a, b)
	if err := os.WriteFile(filepath.Join(dir, "data", "devices.json"), []byte(devs), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		jitter float64
		want   string
	}{{0, "50 35 15"}, {23.5, "60 28 12"}, {35, "70 20 10"}} {
		rep := V6NativeRestoreReport{DownstreamIfaces: []string{"wlan2", "wlan3"}, QoSRatios: ComputeDynamicQoSRatios(tc.jitter, 0)}
		if err := publishAppQoSProfile(dir, rep, []int{5, 6}); err != nil {
			t.Fatal(err)
		}
		if err := writeNativeRestoreAppQoSPlan(dir, "wlan2", root, nil); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "run", "app_qos.plan"))
		want := "iface wlan2 5\ndev 5 " + a + " 192.168.43.55\ndev 6 " + b + "\niface wlan3 6\ndev 5 " + a + "\ndev 6 " + b + " 192.168.44.56\nratios " + tc.want + "\n"
		if err != nil || string(got) != want {
			t.Fatalf("配比 %s, 计划 %q, 错误 %v", tc.want, got, err)
		}
	}
}

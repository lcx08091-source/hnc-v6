package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

const (
	correctionClient = "192.168.43.11"
	correctionIP     = "203.0.113.117"
)

func correctionServer(t *testing.T) *server {
	t.Helper()
	dir := fptDir(t)
	rpFactory(t, dir)
	t.Setenv("HNC_TEST_MODE", "1")
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "run", "ct"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "run", "acct"))
	writeFile(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{}}`)
	return newServer(dir)
}

func correctForTest(t *testing.T, s *server, p map[string]string) actionResp {
	t.Helper()
	r := actionDPICorrect(s, p)
	if !r.OK {
		t.Fatalf("纠正失败 %+v", r)
	}
	return r
}

func TestCorrectionDiscoveryIdentity(t *testing.T) {
	for _, pair := range [][2]string{
		{"cloud-backup.test", "cloud--backup.test"},
		{strings.Repeat("w", 42) + "a.test", strings.Repeat("w", 42) + "b.test"},
		{strings.Repeat("w", 43) + "a.test", strings.Repeat("w", 43) + "b.test"},
	} {
		t.Run(pair[0], func(t *testing.T) {
			s := correctionServer(t)
			confirm := func(domain, name, category string) {
				t.Helper()
				r := actionDiscoverConfirm(s, map[string]string{"id": "group_" + name, "suffixes": domain, "name": name, "category": category})
				if !r.OK {
					t.Fatalf("%s 确认失败 %+v", domain, r)
				}
			}
			confirm(pair[0], "A", "video")
			confirm(pair[1], "B", "social")
			if len(s.userRules()) != 2 {
				t.Fatalf("不同主域被合并 %+v", s.userRules())
			}
			confirm(strings.ToUpper(pair[1])+".", "B2", "game")
			plan, err := output.PreviewRuleDir(rpRulesDir(s.hncDir), "", nil)
			if err != nil {
				t.Fatal(err)
			}
			owners := map[string]output.RulePreviewEntry{}
			for _, r := range plan.Active {
				for _, suffix := range r.Suffixes {
					owners[suffix] = r
				}
			}
			a, b := owners[pair[0]], owners[pair[1]]
			if len(s.userRules()) != 2 || a.ID == b.ID || a.Name != "A" || a.Category != "video" || b.Name != "B2" || b.Category != "game" {
				t.Fatalf("重载后归属错误，A=%+v，B=%+v", a, b)
			}
		})
	}
}

func TestCorrectionReadErrors(t *testing.T) {
	for _, source := range []string{"corrections", "discovery"} {
		for _, mode := range []string{"denied", "truncated", "null", "missing-array", "limit", "oversized"} {
			t.Run(source+"/"+mode, func(t *testing.T) {
				s := correctionServer(t)
				path, limit, want := dpiUserRulesPath(s.hncDir), 1<<20, 4
				discovery := source == "discovery"
				add := func(id string) actionResp {
					host := id + ".example"
					if discovery {
						return actionDiscoverConfirm(s, map[string]string{"id": id, "suffixes": host, "name": id, "category": "video"})
					}
					p := map[string]string{"app_id": "douyin", "name": host}
					if id == "first" {
						p["dst_ip"], p["ja4"] = correctionIP, fptJA4A
					}
					return actionDPICorrect(s, p)
				}
				if discovery {
					path, limit, want = userRulesPath(s.hncDir), output.RuleSubsetMaxBytes, 2
				}
				if r := add("first"); !r.OK {
					t.Fatal(r)
				}
				old, err := os.ReadFile(path)
				if err != nil || !json.Valid(old) {
					t.Fatal(err)
				}
				raw := old
				switch mode {
				case "denied":
					if err := os.Chmod(path, 0); err != nil {
						t.Fatal(err)
					}
					if _, err := os.ReadFile(path); !os.IsPermission(err) {
						t.Skip("当前进程可绕过文件权限，需普通用户复测")
					}
				case "truncated":
					raw = old[:len(old)-1]
				case "null":
					raw = []byte("null")
				case "missing-array":
					raw = []byte(`{"other":"existing"}`)
				case "limit", "oversized":
					if mode == "oversized" {
						limit++
					}
					raw = append(bytes.Clone(old), bytes.Repeat([]byte(" "), limit-len(old))...)
				}
				if mode != "denied" {
					writeFile(t, path, string(raw))
				}
				if mode != "limit" {
					if !discovery {
						if actionDPICorrectList(s).OK {
							t.Error("读取失败却报告成功")
						}
						fp := captureGETHandlerJSON(s.apiDPIFP, "/api/dpi_fp")
						if msg, _ := fp["user_rules_error"].(string); msg == "" || fp["user_rules"] != nil || fp["learned"] == nil {
							t.Errorf("读取失败没有区分历史纠正与学习表 %+v", fp)
						}
						if actionDPICorrectDel(s, map[string]string{"all": "true"}).OK {
							t.Error("读取失败却允许撤销")
						}
						if actionDPIRulepackExport(s, nil).OK {
							t.Error("读取失败却生成不完整规则包")
						}
					}
					if r := add("second"); r.OK || r.Error == "" {
						t.Errorf("读取失败却可改写 %+v", r)
					}
					if mode == "denied" {
						if err := os.Chmod(path, 0600); err != nil {
							t.Fatal(err)
						}
					}
					if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, raw) {
						t.Fatal("旧文件被修改", err)
					}
					if discovery && readIDList(filepath.Join(s.hncDir, "run", "discover_confirmed.json"))["second"] {
						t.Fatal("旧件未读到却移除了待确认组")
					}
					writeFile(t, path, string(old))
				}
				if r := add("second"); !r.OK {
					t.Fatal("恢复后无法追加", r)
				}
				got := len(readDPIUserRules(s.hncDir))
				if discovery {
					got = len(s.userRules())
				}
				if got != want {
					t.Fatalf("旧项未保留，得到 %d 条，预期 %d 条", got, want)
				}
			})
		}
	}
}

func TestCorrectionCapacity(t *testing.T) {
	for _, n := range []int{511, 512} {
		for _, offset := range []int64{-86400, 0, 86400} {
			t.Run(fmt.Sprintf("n%d/offset%d", n, offset), func(t *testing.T) {
				s := correctionServer(t)
				rows := make([]dpiUserRule, n)
				now := time.Now()
				for i := range rows {
					rows[i] = dpiUserRule{ID: fmt.Sprintf("c%012x", i), Kind: "domain", Value: fmt.Sprintf("old-%d.example", i), AppID: fmt.Sprintf("book_%d", i/64), Created: now.Unix() + offset}
				}
				if err := writeDPIUserRules(s.hncDir, rows); err != nil {
					t.Fatal(err)
				}
				r := correctForTest(t, s, map[string]string{"app_id": "douyin", "name": "new.example", "dst_ip": correctionIP, "dst_port": "8443", "ja4": fptJA4A})
				dpiUserRulesReset()
				dpiUserRulesRefresh(s.hncDir)
				d, _ := dpiUserMatchName("new.example")
				a, _ := dpiUserMatchIP(correctionIP, 8443, now)
				f, ok := dpiUserMatchJA4(fptJA4A)
				if len(readDPIUserRules(s.hncDir)) != 512 || d.ID != "douyin" || a.ID != "douyin" || !ok || f.AppID != "douyin" ||
					!strings.Contains(r.Detail, "new.example") || !strings.Contains(r.Detail, correctionIP) || !strings.Contains(r.Detail, fptJA4A) {
					t.Fatalf("回执与重载结果不符 %s，域名=%s，IP=%s，指纹=%v", r.Detail, d.ID, a.ID, ok)
				}
			})
		}
	}
}

func TestCorrectionManualIDs(t *testing.T) {
	for _, names := range [][2]string{
		{"Pro 2", "Prow2"},
		{"家庭健康管理平台移动客户端测试版系列应用甲", "家庭健康管理平台移动客户端测试版系列应用乙"},
	} {
		t.Run(names[0], func(t *testing.T) {
			s := correctionServer(t)
			ids := map[string]string{}
			now := time.Now()
			var flows []appUsageDelta
			for j, name := range names {
				ip := fmt.Sprintf("203.0.113.%d", 20+j)
				// 旧前端传入碰撞的短名，新前端只传名称。
				correctForTest(t, s, map[string]string{"app_id": "user:Prow2", "app_name": name, "dst_ip": ip, "dst_port": "443"})
				a, ok := dpiUserMatchIP(ip, 443, now)
				if !ok || a.Name != name || a.ID == "" {
					t.Fatal(a, ok)
				}
				ids[name] = a.ID
				dpiUserRulesReset()
				host := fmt.Sprintf("saved-%d.example", j)
				correctForTest(t, s, map[string]string{"app_name": name, "name": host})
				b, ok := dpiUserMatchName(host)
				if !ok || b.ID != a.ID {
					t.Fatalf("同名未复用 %+v %+v", a, b)
				}
				flows = append(flows, appUsageDelta{Src: correctionClient, Dst: ip, Dport: 443, Dn: uint64((j + 1) * 1000)})
			}
			d := newDay(now.Format("20060102"))
			appUsageRecord(d, flows, map[string]string{correctionClient: fptMAC1}, nil, nil, now, 10)
			hour := d.Hours[appHourKey(d.Hours, now.Hour())]
			if len(hour) != 2 || hour[fptMAC1+"|"+ids[names[0]]][1] != 1000 || hour[fptMAC1+"|"+ids[names[1]]][1] != 2000 {
				t.Fatalf("不同全名的用量未分开 %+v %+v", ids, hour)
			}
		})
	}
}

func correctionBindings(t *testing.T, s *server, now time.Time, id int64, flows ...fpFlowRec) *fpStore {
	t.Helper()
	for i := range flows {
		f := &flows[i]
		f.Seq, f.CIP, f.MAC = int64(i+1), correctionClient, fptMAC1
		if f.Ts == 0 {
			f.Ts = now.Unix()
		}
		if f.Proto == "" {
			f.Proto = "tcp"
		}
		if f.DIP == "" {
			f.DIP = correctionIP
		}
		if f.Dport == 0 {
			f.Dport = 443
		}
	}
	raw, err := json.Marshal(fpFlowFile{Boot: now.Unix() - 900, Session: id, GeneratedAt: now.Unix(), Seq: int64(len(flows)), Flows: flows})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(s.hncDir, "run", "dpi_flows.json"), string(raw))
	st := fpFor(s.hncDir)
	st.tick(now, nil)
	return st
}

func TestCorrectionBindings(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"unique", fptJA4A}, {"reset", ""}, {"next", ""}, {"stale", ""}, {"ambiguous", ""}, {"selected", fptJA4A},
		{"wrong-sport", ""}, {"wrong-proto", ""}, {"wrong-ip", ""}, {"wrong-mac", ""}, {"explicit", rpJA4User},
		{"stale-page", ""}, {"stale-explicit", ""}, {"ip-only", ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			s := correctionServer(t)
			now := time.Now()
			change := holdDPISession620(t, s.hncDir)
			id := now.Add(-15 * time.Minute).UnixNano()
			change("ready", id)
			p := map[string]string{"mac": fptMAC1, "dst_ip": correctionIP, "dst_port": "443", "app_id": "douyin"}
			first := fpFlowRec{Sport: 40100, JA4: fptJA4A, Ts: now.Unix() - 2}
			flows := []fpFlowRec{first}
			switch tc.mode {
			case "selected", "ambiguous", "wrong-sport", "wrong-proto", "wrong-ip", "wrong-mac", "stale-page", "stale-explicit":
				flows = append(flows, fpFlowRec{Sport: 40101, JA4: rpJA4User, Ts: now.Unix() - 1})
				if tc.mode != "ambiguous" {
					p["proto"], p["src_ip"], p["src_port"], p["hotspot_session_ns"] = "tcp", correctionClient, "40100", fmt.Sprint(id)
				}
			case "stale":
				now = now.Add(-time.Duration(output.FlowLogMaxAgeSec+1) * time.Second)
			}
			correctionBindings(t, s, now, id, flows...)
			switch tc.mode {
			case "reset":
				change("reset", id+1)
			case "next":
				change("ready", id+1)
			case "ip-only":
				p["kinds"] = "ip"
			case "wrong-sport":
				p["src_port"] = "40102"
			case "wrong-proto":
				p["proto"] = "udp"
			case "wrong-ip":
				p["src_ip"] = "192.168.43.99"
			case "wrong-mac":
				p["mac"] = fptMAC2
			case "explicit":
				p["ja4"] = rpJA4User
			case "stale-page":
				p["hotspot_session_ns"] = fmt.Sprint(id - 1)
			case "stale-explicit":
				p["ja4"] = fptJA4A
				change("reset", id+1)
			}
			r := correctForTest(t, s, p)
			var got string
			for _, u := range readDPIUserRules(s.hncDir) {
				if u.Kind == "ja4" {
					got = u.Value
				}
			}
			if got != tc.want || (tc.want == "" && tc.mode != "ip-only" && !strings.Contains(r.Detail, "未保存指纹")) {
				t.Fatalf("期望指纹 %q，实际 %q，回执 %s", tc.want, got, r.Detail)
			}
		})
	}
}

func TestCorrectionConnectionViews(t *testing.T) {
	for _, mode := range []string{"static", "other-port", "domain", "unknown", "expired", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			s := correctionServer(t)
			now := time.Now()
			session := now.Add(-15 * time.Minute).UnixNano()
			holdDPISession620(t, s.hncDir)("ready", session)
			writeFile(t, filepath.Join(s.hncDir, "data", "devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","online":true,"last_seen":%d}}`, fptMAC1, correctionClient, now.Unix()))
			if mode != "unknown" {
				writeFile(t, filepath.Join(s.hncDir, "run", "ip_app_map.json"), fmt.Sprintf(`{"generated_ts":%d,"entries":[{"ip":"%s","client":"%s","app_id":"wechat","category":"social","last_seen":%d}]}`, now.Unix(), correctionIP, fptMAC1, now.Unix()))
			}
			params := map[string]string{"mac": fptMAC1, "dst_ip": correctionIP, "dst_port": "8443", "app_id": "douyin", "kinds": "ip"}
			want, port := "douyin", 8443
			if mode == "other-port" {
				want, port = "wechat", 443
			}
			if mode == "domain" {
				params["name"], params["kinds"] = "sky.example", "domain"
				writeFile(t, filepath.Join(s.hncDir, "run", "dpi_ipname.json"), fmt.Sprintf(`{"entries":{"%s":{"client":"%s","name":"sky.example","app":"wechat","category":"social","ts":%d,"exp":%d}}}`, correctionIP, fptMAC1, now.Unix(), now.Unix()+300))
			}
			correctForTest(t, s, params)
			if mode == "expired" {
				rows := readDPIUserRules(s.hncDir)
				rows[0].Expires = now.Add(-time.Second).Unix()
				if err := writeDPIUserRules(s.hncDir, rows); err != nil {
					t.Fatal(err)
				}
				want = "wechat"
			} else if mode == "revoked" {
				if r := actionDPICorrectDel(s, map[string]string{"all": "true"}); !r.OK {
					t.Fatal(r)
				}
				want = "wechat"
			}
			correctionBindings(t, s, now, session, fpFlowRec{Sport: 40100, Dport: port, JA4: fptJA4A}, fpFlowRec{Sport: 40101, Dport: port, JA4: rpJA4User})
			resetConnState()
			t.Cleanup(resetConnState)
			ct := func(dn int) {
				writeFile(t, os.Getenv("HNC_CONNTRACK_PATH"), fmt.Sprintf("ipv4 2 tcp 6 100 ESTABLISHED src=%s dst=%s sport=40100 dport=%d packets=1 bytes=500 src=%s dst=10.0.0.1 sport=%d dport=40100 packets=1 bytes=%d [ASSURED] mark=0 use=1\n", correctionClient, correctionIP, port, correctionIP, port, dn))
			}
			ct(12)
			s.liveAppsByMAC()
			ageConnState(3 * time.Second)
			ct(2_000_012)
			conns := captureGETHandlerJSON(s.apiConnections, "/api/connections?mac="+fptMAC1)
			row := conns["conns"].([]any)[0].(map[string]any)
			devs := captureGETHandlerJSON(s.apiDevices, "/api/devices")
			dev := devs["devices"].([]any)[0].(map[string]any)
			live := dev["live_apps"].([]any)[0].(map[string]any)
			if row["app_id"] != want || live["id"] != want || row["ja4"] != fptJA4A || row["hotspot_session_ns"] != fmt.Sprint(session) {
				t.Fatalf("连接=%v，实时应用=%v，预期=%s，指纹=%v，会话=%v", row["app_id"], live["id"], want, row["ja4"], row["hotspot_session_ns"])
			}
		})
	}
}

func TestCorrectionDeviceScope(t *testing.T) {
	s := correctionServer(t)
	p := map[string]string{"mac": fptMAC1, "app_id": "douyin", "name": "asset.sharedcdn.example", "dst_ip": correctionIP, "dst_port": "8443", "ja4": fptJA4A, "scope": "device"}
	correctForTest(t, s, p)
	rows := readDPIUserRules(s.hncDir)
	if len(rows) != 1 || rows[0].Kind != "ip" || rows[0].Expires-rows[0].Created != 7*86400 {
		t.Fatalf("仅当前设备不应保存全设备特征 %+v", rows)
	}
	other := map[string]ipApp{correctionIP: {ID: "wechat", Category: "social"}}
	check := func(mac string, port int, at int64, want string) {
		t.Helper()
		k := fmt.Sprintf("tcp|%s|40100|%s|%d", correctionClient, correctionIP, port)
		a, ok := fpForCurrentSession(s.hncDir).attribute(k, other, nil, time.Unix(at, 0), mac)
		if !ok || a.App.ID != want {
			t.Fatalf("设备 %s 端口 %d 命中 %q，预期 %q", mac, port, a.App.ID, want)
		}
	}
	expires := rows[0].Expires
	check(fptMAC1, 8443, expires-1, "douyin")
	check(fptMAC2, 8443, expires-1, "wechat")
	check(fptMAC1, 443, expires-1, "wechat")
	check(fptMAC1, 8443, expires, "wechat")
	if r := actionDPICorrectDel(s, map[string]string{"id": rows[0].ID}); !r.OK {
		t.Fatal(r)
	}
	check(fptMAC1, 8443, expires-1, "wechat")
	delete(p, "scope")
	delete(p, "ja4")
	r := correctForTest(t, s, p)
	if !strings.Contains(r.Detail, "未保存域名") {
		t.Fatal(r)
	}
	check(fptMAC2, 8443, expires-1, "douyin")
	check(fptMAC2, 443, expires-1, "wechat")
}

func TestCorrectionInvalidScope(t *testing.T) {
	s := correctionServer(t)
	correctForTest(t, s, map[string]string{"app_id": "douyin", "name": "shared.example", "kinds": "domain"})
	path := dpiUserRulesPath(s.hncDir)
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"device", "unknown"} {
		malformed := strings.Replace(string(old), `"kind": "domain"`, `"kind": "domain","scope":"`+scope+`"`, 1)
		writeFile(t, path, malformed)
		if r := actionDPICorrectList(s); r.OK {
			t.Errorf("无法应用的范围被当成全局规则 %+v", r)
		}
		if r := actionDPICorrect(s, map[string]string{"app_id": "douyin", "name": "other.example"}); r.OK {
			t.Errorf("无法核实作用域却改写了文件 %+v", r)
		}
	}
}

func TestCorrectionDeviceOverridesGlobal(t *testing.T) {
	s := correctionServer(t)
	p := map[string]string{"mac": fptMAC1, "app_id": "douyin", "dst_ip": correctionIP, "dst_port": "8443", "scope": "device"}
	correctForTest(t, s, p)
	device := readDPIUserRules(s.hncDir)[0]
	p["scope"], p["app_id"], p["kinds"] = "all", "wechat", "ip"
	correctForTest(t, s, p)
	now := time.Now()
	for _, tc := range []struct{ mac, want string }{{fptMAC1, "douyin"}, {fptMAC2, "wechat"}, {"", "wechat"}} {
		if a, ok := dpiUserMatchIP(correctionIP, 8443, now, tc.mac); !ok || a.ID != tc.want {
			t.Fatal(tc, a, ok)
		}
	}
	if r := actionDPICorrectDel(s, map[string]string{"id": device.ID}); !r.OK {
		t.Fatal(r)
	}
	if a, ok := dpiUserMatchIP(correctionIP, 8443, now, fptMAC1); !ok || a.ID != "wechat" {
		t.Fatal("撤销单设备纠正后未回到全局规则", a)
	}
}

func TestCorrectionSnapshot(t *testing.T) {
	s := correctionServer(t)
	p := map[string]string{"app_id": "douyin", "dst_ip": correctionIP, "dst_port": "443", "name": "sample.example", "ja4": rpJA4User}
	correctForTest(t, s, p)
	rules, err := loadDPIUserRules(s.hncDir)
	if err != nil {
		t.Fatal(err)
	}
	batch := buildDPIUserRuleSet(rules)
	p["app_id"] = "wechat"
	correctForTest(t, s, p)
	for _, tc := range []struct {
		snapshot *dpiUserRuleSet
		want     string
	}{{batch, "douyin"}, {dpiUserRulesCur.Load(), "wechat"}, {nil, ""}} {
		a, _ := tc.snapshot.matchIP(correctionIP, 443, time.Now())
		b, _ := tc.snapshot.matchName("read.sample.example")
		c, ok := tc.snapshot.matchJA4(rpJA4User)
		if a.ID != tc.want || b.ID != tc.want || ok != (tc.want != "") || ok && c.AppID != tc.want {
			t.Fatalf("期望 %q，实际 IP=%s 域名=%s 指纹=%+v", tc.want, a.ID, b.ID, c)
		}
	}
}

package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	identityA = "aa:bb:04:00:09:01"
	identityB = "aa:bb:04:00:09:02"
	identityC = "aa:bb:04:00:09:03"
	identityD = "aa:bb:04:00:09:04"
)

func identityServer(t *testing.T, names map[string]string) (string, *server) {
	t.Helper()
	dir := t.TempDir()
	mmWrite(t, dir, "data/rules.json", map[string]any{"version": 1, "devices": map[string]any{}, "blacklist": []string{}, "whitelist": []string{}})
	mmWrite(t, dir, "data/devices.json", map[string]any{})
	mmWrite(t, dir, deviceNamesRelPath, names)
	mmWrite(t, dir, "data/limit_policies.json", policyFile{Version: 1, Devices: map[string]*devicePolicy{
		identityA: {Quota: &quotaPolicy{DailyGB: 4, Action: "throttle", ThrottleDownMbps: 2, ThrottleUpMbps: 1}},
	}})
	s := newServer(dir)
	s.limitCtl.ReloadPoliciesFromDisk(true)
	t.Cleanup(func() { simStores.Delete(dir) })
	return dir, s
}

func checkIdentityOwner(t *testing.T, dir, want string) {
	t.Helper()
	pol, err := decodePolicyFile([]byte(readFileStr(filepath.Join(dir, "data/limit_policies.json"))))
	if err != nil {
		t.Fatal(err)
	}
	if len(pol) != 1 || pol[want] == nil || pol[want].Quota == nil || pol[want].Quota.DailyGB != 4 {
		t.Errorf("配额未由 %s 独占，实际 %v", want, pol)
	}
}

func identityProfile(at int64) *macProfile {
	return &macProfile{DHCPName: "Home-Tab-09", MDNSName: "Home-Tab-09-mdns", FirstSeen: at - 1800, LastSeen: at - 300, DHCPFP: "1,3,6,15", Type: "tablet", Brand: "Fixture", Model: "Sample09", OS: "TabletOS"}
}

func observeIdentity(t *testing.T, dir string, s *server, mac string, at int64) {
	t.Helper()
	mmWrite(t, dir, "data/devices.json", map[string]any{mac: map[string]any{"mac": mac, "ip": "192.168.43.44", "last_seen": at, "hostname": "Home-Tab-09", "hostname_src": "dhcp"}})
	s.macMergeStep(time.Unix(at, 0), collectMacObs(dir, nil))
}

// 开启自动继承会立即发起复核，不能直接照搬上一轮的高分建议。
func TestMergeIdentityAutoRechecks(t *testing.T) {
	for _, tc := range []struct {
		name    string
		age     int64
		change  string
		inherit bool
	}{
		{"新建议", 30, "", true}, {"窗口末秒", 86400, "", true},
		{"过期建议", 86401, "", false},
		{"旧地址重现于过窗前", 86399, "rejoin", false},
		{"旧地址重现于过窗时", 86400, "rejoin", false},
		{"旧地址重现于过窗后", 86401, "rejoin", false},
		{"画像改动后不再达标", 30, "score", false},
		{"画像增加了同分对手", 30, "twin", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s := identityServer(t, map[string]string{identityA: "原设备"})
			now := time.Now().Truncate(time.Second)
			start := now.Unix() - tc.age
			if tc.change == "rejoin" {
				start -= 300
			}
			pol := defaultRMACPolicy()
			pol.AutoInherit = false
			if err := saveRMACPolicy(dir, pol); err != nil {
				t.Fatal(err)
			}
			f := loadMacMergeFile(dir)
			f.Bootstrapped = true
			f.Profiles[identityA] = identityProfile(start)
			f.Profiles[identityC] = identityProfile(start)
			p := f.Profiles[identityC]
			p.FirstSeen, p.LastSeen, p.New = start, start, true
			if err := saveMacMergeFile(dir, f); err != nil {
				t.Fatal(err)
			}
			observeIdentity(t, dir, s, identityC, start)
			f = loadMacMergeFile(dir)
			if cs := f.Suggestions[identityC]; len(cs) != 1 || cs[0].Score != 100 || cs[0].OldMAC != identityA {
				t.Fatalf("初始建议 %v", cs)
			}
			if tc.change == "rejoin" {
				observeIdentity(t, dir, s, identityA, start+tc.age)
				observeIdentity(t, dir, s, identityC, now.Unix())
			} else {
				mmWrite(t, dir, "data/devices.json", map[string]any{identityC: map[string]any{"mac": identityC, "ip": "192.168.43.44", "last_seen": now.Unix()}})
				f.Profiles[identityC].LastSeen = now.Unix()
				if tc.change == "score" {
					f.Profiles[identityA].Model = "Other"
					f.Profiles[identityA].Brand = "Other"
				}
				if tc.change == "twin" {
					f.Profiles[identityB] = identityProfile(start)
				}
				if err := saveMacMergeFile(dir, f); err != nil {
					t.Fatal(err)
				}
			}
			if tc.age == macMergeNewWindow && tc.change == "" {
				// 固定窗口末秒，避免异步任务跨秒后改变判定。
				pol.AutoInherit = true
				if err := saveRMACPolicy(dir, pol); err != nil {
					t.Fatal(err)
				}
				s.rmacReconcile(now)
			} else {
				r := dispatchAction(s, "rmac_policy_set", map[string]string{"auto_inherit": "true"}, true)
				if !r.OK {
					t.Fatal(r)
				}
				s.shutdownWG.Wait()
			}
			names := mmRead(t, dir, deviceNamesRelPath)
			want := identityA
			if tc.inherit {
				want = identityC
			}
			aliases := loadMACAliases(dir)
			t.Logf("age=%d aliases=%v names=%v", tc.age, aliases, names)
			if (aliases[identityA] == identityC) != tc.inherit || len(names) != 1 || names[want] != "原设备" {
				t.Errorf("错误的迁移结果，期望归属 %s", want)
			}
			checkIdentityOwner(t, dir, want)
			if tc.age > macMergeNewWindow && !tc.inherit {
				list := captureGETHandlerJSON(s.apiMacMerge, "/api/mac_merge")["suggestions"].([]any)
				rows := []map[string]any{{"mac": identityC}}
				s.annotateMacMerge(rows, nil)
				card, _ := rows[0]["merge_suggestion"].(map[string]any)
				if len(list) != 1 || list[0].(map[string]any)["history_only"] != true || card["history_only"] != true || card["manual_review"] != true {
					t.Errorf("旧建议丢失或未标出仅供人工核对 %v %v", list, card)
				}
			}
		})
	}
}

func TestMergeIdentityAmbiguous(t *testing.T) {
	for _, threshold := range []int{85, 83, 82, 65} {
		t.Run(fmt.Sprint(threshold), func(t *testing.T) {
			dir, s := identityServer(t, map[string]string{identityA: "Old-A", identityB: "Old-B"})
			now := time.Now()
			at := now.Unix()
			f := loadMacMergeFile(dir)
			f.Bootstrapped = true
			for _, mac := range []string{identityA, identityB, identityC} {
				f.Profiles[mac] = identityProfile(at)
			}
			p := f.Profiles[identityC]
			p.FirstSeen, p.LastSeen, p.New = at-15, at, true
			if err := saveMacMergeFile(dir, f); err != nil {
				t.Fatal(err)
			}
			r := dispatchAction(s, "rmac_policy_set", map[string]string{"auto_inherit": "true", "auto_inherit_score": fmt.Sprint(threshold)}, true)
			if !r.OK {
				t.Fatal(r)
			}
			s.shutdownWG.Wait()
			observeIdentity(t, dir, s, identityC, at)
			list := captureGETHandlerJSON(s.apiMacMerge, "/api/mac_merge")["suggestions"].([]any)
			rows := []map[string]any{{"mac": identityC}}
			s.annotateMacMerge(rows, map[string]any{})
			card := rows[0]["merge_suggestion"].(map[string]any)
			if len(list) != 2 {
				t.Fatal(list)
			}
			for i, mac := range []string{identityA, identityB} {
				rec := list[i].(map[string]any)
				if rec["old_mac"] != mac || rec["score"] != float64(100) || rec["manual_review"] != true || !strings.Contains(fmt.Sprint(rec["reasons"]), "建议人工确认") {
					t.Errorf("相近建议未按原始分数展示并提示人工确认 %v", rec)
				}
			}
			if card["old_mac"] != identityA || card["score"] != float64(100) || card["manual_review"] != true {
				t.Errorf("卡片首选不一致 %v", card)
			}
			s.rmacReconcile(now)
			if al := loadMACAliases(dir); len(al) != 0 || mmRead(t, dir, deviceNamesRelPath)[identityC] != nil {
				t.Errorf("存在歧义仍自动迁移 %v", al)
			}
			checkIdentityOwner(t, dir, identityA)
		})
	}
}

func TestMergeIdentityReviewMargin(t *testing.T) {
	for _, gap := range []int{11, 12} {
		t.Run(fmt.Sprint(gap), func(t *testing.T) {
			dir, s := identityServer(t, map[string]string{identityA: "A"})
			now := time.Now()
			at := now.Unix()
			f := loadMacMergeFile(dir)
			f.Bootstrapped = true
			for _, mac := range []string{identityA, identityB, identityC, identityD} {
				p := identityProfile(at)
				p.MDNSName, p.VendorClass = "android", "tablet"
				switch mac {
				case identityB, identityD:
					// 35 主机名 + 6 通用名 + 15 指纹 + 15 型号 + 15 时间，系统 3 或设备类型 2。
					p.Brand, p.VendorClass = "", ""
					if gap == 11 {
						p.Type = ""
					} else {
						p.OS = ""
					}
				case identityC:
					p.FirstSeen, p.LastSeen, p.New = at-15, at, true
				}
				f.Profiles[mac] = p
			}
			if err := saveMacMergeFile(dir, f); err != nil {
				t.Fatal(err)
			}
			observeIdentity(t, dir, s, identityC, at)
			cs := loadMacMergeFile(dir).Suggestions[identityC]
			if len(cs) != 3 || cs[0].Score != 100 || cs[1].Score != 100-gap || cs[2].Score != 100-gap {
				t.Fatal(cs)
			}
			for _, c := range cs {
				if c.ManualReview != (gap < 12) {
					t.Fatalf("相近建议组标记错误 %v", cs)
				}
			}
			s.rmacReconcile(now)
			want := identityA
			if gap == 12 {
				want = identityC
			}
			checkIdentityOwner(t, dir, want)
		})
	}
}

func mergeAt(t *testing.T, s *server, from, to string, at time.Time) {
	t.Helper()
	s.actionMu.Lock()
	defer s.actionMu.Unlock()
	r, err := s.deviceMerge(from, to, false, at)
	if err != nil || len(r.Warnings) > 0 {
		t.Fatalf("合并 %s → %s 失败 %v %v", from, to, r, err)
	}
}

// 同一目标的归档按实际提交顺序撤销。每步都重建服务，检查拒绝乱序时配置无变化。
func TestMergeIdentitySplitOrder(t *testing.T) {
	for _, order := range []string{"ACD", "ADC", "CAD", "CDA", "DAC", "DCA"} {
		t.Run(order, func(t *testing.T) {
			dir, s := identityServer(t, map[string]string{identityD: "独立备注"})
			mmWrite(t, dir, "data/device_ident_override.json", map[string]any{identityC: map[string]any{"brand": "Fixture", "model": "Tab-C", "type": "tablet", "ts": 1}})
			at := time.Now().Truncate(time.Second)
			src := map[rune]string{'A': identityA, 'C': identityC, 'D': identityD}
			active := "ACD"
			for _, c := range active {
				mergeAt(t, s, src[c], identityB, at)
			}
			check := func() {
				t.Helper()
				aliases := loadMACAliases(dir)
				if len(aliases) != len(active) {
					t.Fatalf("绑定意外变化 %q %v", active, aliases)
				}
				for _, c := range active {
					if aliases[src[c]] != identityB {
						t.Fatalf("%c 绑定丢失 %v", c, aliases)
					}
				}
				owner := func(c rune) string {
					if strings.ContainsRune(active, c) {
						return identityB
					}
					return src[c]
				}
				checkIdentityOwner(t, dir, owner('A'))
				ns := mmRead(t, dir, deviceNamesRelPath)
				id := mmRead(t, dir, "data/device_ident_override.json")
				if len(ns) != 1 || ns[owner('D')] != "独立备注" || len(id) != 1 || id[owner('C')] == nil {
					t.Fatalf("仍绑定 %q 时归属错误 %v %v", active, ns, id)
				}
			}
			check()
			split := func(c rune) {
				t.Helper()
				s = newServer(dir)
				s.limitCtl.ReloadPoliciesFromDisk(true)
				latest := rune(active[len(active)-1])
				resp := dispatchAction(s, "device_unmerge", map[string]string{"from_mac": src[c], "to_mac": identityB}, false)
				if c == latest {
					if !resp.OK || strings.Contains(resp.Detail, "旧版") {
						t.Fatalf("无法恢复 %c %v", c, resp)
					}
					active = active[:len(active)-1]
				} else if resp.OK || resp.Error != "conflict" || !strings.Contains(resp.Detail, src[latest]) {
					t.Fatalf("乱序拆分未明确提示先拆 %c %v", latest, resp)
				}
				check()
			}
			for _, c := range order {
				split(c)
			}
			for len(active) > 0 {
				split(rune(active[len(active)-1]))
			}
		})
	}
}

func TestMergeIdentitySplitAdvice(t *testing.T) {
	dir, s := identityServer(t, map[string]string{identityA: "A"})
	at := time.Now().Truncate(time.Second)
	for _, from := range []string{identityA, identityC, identityD} {
		mergeAt(t, s, from, identityB, at)
	}
	list := captureGETHandlerJSON(s.apiMacMerge, "/api/mac_merge")["merged_list"].([]any)
	if len(list) != 3 {
		t.Fatal(list)
	}
	for _, raw := range list {
		rec := raw.(map[string]any)
		if rec["from_mac"] != identityD && rec["unmerge_after"] != identityD || rec["from_mac"] == identityD && asString(rec["unmerge_after"]) != "" {
			t.Fatalf("未正确标出应先拆的地址 %v", rec)
		}
	}
	rows := []map[string]any{{"mac": identityB}}
	s.annotateMacMerge(rows, nil)
	if rows[0]["merged_from"] != identityD {
		t.Fatalf("设备卡指向了较早的绑定 %v", rows)
	}
	r := dispatchAction(s, "device_unmerge", map[string]string{"mac": identityB}, false)
	if !r.OK || loadMACAliases(dir)[identityD] != "" || len(loadMACAliases(dir)) != 2 {
		t.Fatal(r, loadMACAliases(dir))
	}
}

// 后并入的设备没有可迁移配置。只比较指纹不足以发现此时仍有其他绑定。
func TestMergeIdentityAutoSplitOrder(t *testing.T) {
	dir, s := identityServer(t, map[string]string{identityA: "A"})
	at := time.Now().Truncate(time.Second)
	mergeAt(t, s, identityA, identityB, at)
	mergeAt(t, s, identityC, identityB, at)
	mmWrite(t, dir, "data/devices.json", map[string]any{identityA: map[string]any{"ip": "192.168.43.71", "last_seen": at.Unix() + 10}})
	s.rmacReconcile(at.Add(10 * time.Second))
	if len(loadMACAliases(dir)) != 2 {
		t.Fatal("自动重连拆掉了较早的绑定")
	}
	checkIdentityOwner(t, dir, identityB)
	if r := dispatchAction(s, "device_unmerge", map[string]string{"from_mac": identityC, "to_mac": identityB}, false); !r.OK {
		t.Fatal(r)
	}
	s.rmacReconcile(at.Add(11 * time.Second))
	if len(loadMACAliases(dir)) != 0 {
		t.Fatal("撤销最新合并后，旧设备的自动拆分未恢复")
	}
	checkIdentityOwner(t, dir, identityA)
}

func TestMergeIdentityArchiveAt65(t *testing.T) {
	old := func(i int) string { return fmt.Sprintf("aa:01:09:88:09:%02x", i) }
	dest := func(i int) string { return fmt.Sprintf("aa:02:09:88:09:%02x", i) }
	dir, s := identityServer(t, map[string]string{old(1): "首台", old(65): "末台"})
	at := time.Now().Truncate(time.Second)
	for i := 1; i <= 65; i++ {
		mergeAt(t, s, old(i), dest(i), at)
	}
	aliases := loadMACAliases(dir)
	history := loadMacMergeArchives(dir).Archives
	if len(aliases) != 65 {
		t.Fatal(aliases)
	}
	for from, to := range aliases {
		if findArchiveInSlice(history, from, to) == nil {
			t.Errorf("%s → %s 缺少归档", from, to)
		}
	}
	for _, i := range []int{65, 1} {
		r := dispatchAction(newServer(dir), "device_unmerge", map[string]string{"from_mac": old(i), "to_mac": dest(i)}, false)
		ns := mmRead(t, dir, deviceNamesRelPath)
		if !r.OK || ns[old(i)] != map[int]string{1: "首台", 65: "末台"}[i] || ns[dest(i)] != nil {
			t.Errorf("第 %d 台无法完整恢复 %v %v", i, r, ns)
		}
	}
}

func TestMergeIdentityArchiveCapacityBeforeWrites(t *testing.T) {
	for _, kind := range []string{"别名已满", "归档已满"} {
		t.Run(kind, func(t *testing.T) {
			dir, s, ops := mmFixture(t)
			if kind == "别名已满" {
				aliases := map[string]string{}
				for i := range macAliasesMax {
					aliases[fmt.Sprintf("aa:01:09:88:%02x:%02x", i>>8, i&255)] = "aa:02:09:88:00:ff"
				}
				if err := saveMACAliases(dir, aliases); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := saveMACAliases(dir, map[string]string{identityA: identityB}); err != nil {
					t.Fatal(err)
				}
				f := macMergeArchiveFile{Version: 1, Archives: []*macMergeArchive{{FromMAC: identityA, ToMAC: identityB, MergedAt: time.Now().Unix(), FromName: strings.Repeat("x", mergeSnapshotMax-400)}}}
				mmWrite(t, dir, macMergeArchivesRelPath, f)
				if _, err := checkedArchives(dir, time.Now().Unix()); err != nil {
					t.Fatal(err)
				}
			}
			before := loadMACAliases(dir)
			got := merge620(s)
			if got.OK || got.Error != "conflict" || !strings.Contains(got.Detail, "请先拆分") || len(ops.calls) != 0 || len(loadMACAliases(dir)) != len(before) || mmRead(t, dir, deviceNamesRelPath)[mmOld] != "小明的手机" {
				t.Fatalf("容量不足却触发变更 %v %v", got, ops.calls)
			}
		})
	}
}

func TestMergeIdentityArchiveChain(t *testing.T) {
	for _, delta := range []int64{-1, 0, 1} {
		t.Run(fmt.Sprint(delta), func(t *testing.T) {
			dir, s := identityServer(t, map[string]string{identityA: "原设备"})
			start := time.Now().Truncate(time.Second).Add(-70 * 24 * time.Hour)
			mergeAt(t, s, identityA, identityB, start)
			mergeAt(t, s, identityB, identityC, start.Add(70*24*time.Hour))
			at := start.Add(time.Duration(macMergeArchiveTTL+delta) * time.Second)
			pruneMACAliases(dir, at.Unix())
			aliases, _, err := checkedAliases(dir, at.Unix())
			if err != nil || aliases[identityA] != identityC || aliases[identityB] != identityC {
				t.Fatal(aliases, err)
			}
			if findMacMergeArchive(dir, identityA, identityB, at.Unix()) == nil {
				t.Error("压平后的有效别名丢失初始归档")
			}
			for _, pair := range [][2]string{{identityB, identityC}, {identityA, identityB}} {
				s = newServer(dir)
				s.limitCtl.ReloadPoliciesFromDisk(true)
				s.actionMu.Lock()
				r, err := s.deviceUnmerge(pair[0], pair[1], false, at)
				s.actionMu.Unlock()
				if err != nil || r.LegacyFallback || len(r.Warnings) > 0 {
					t.Fatalf("无法恢复 %v %v %v", pair, r, err)
				}
				checkIdentityOwner(t, dir, pair[0])
				ns := mmRead(t, dir, deviceNamesRelPath)
				if len(ns) != 1 || ns[pair[0]] != "原设备" {
					t.Fatal(ns)
				}
			}
		})
	}
}

func TestMergeIdentityProfile(t *testing.T) {
	for _, kind := range []string{"已有画像", "已有画像后观测", "无画像", "独立观测", "同名观测", "别名异常后恢复", "迁入纠正", "旧版无画像", "旧版独立观测"} {
		t.Run(kind, func(t *testing.T) {
			dir, s := identityServer(t, map[string]string{})
			at := time.Now().Unix()
			f := loadMacMergeFile(dir)
			f.Bootstrapped = true
			f.Profiles[identityA] = identityProfile(at)
			f.Profiles[identityA].Apps = []string{"source"}
			if strings.HasPrefix(kind, "已有画像") {
				f.Profiles[identityB] = &macProfile{FirstSeen: at - 2000, LastSeen: at - 500, DHCPName: "OwnPhone", Type: "phone", Model: "Old"}
			}
			if kind == "迁入纠正" {
				mmWrite(t, dir, "data/device_ident_override.json", map[string]any{identityA: map[string]any{"type": "tablet", "model": "Sample09", "ts": at - 200}})
			}
			if err := saveMacMergeFile(dir, f); err != nil {
				t.Fatal(err)
			}
			mergeAt(t, s, identityA, identityB, time.Unix(at, 0))
			if p := loadMacMergeFile(dir).Profiles[identityB]; p == nil || p.DHCPFP == "" {
				t.Fatal("未合入画像")
			}
			switch kind {
			case "独立观测", "同名观测", "别名异常后恢复", "已有画像后观测", "旧版独立观测":
				name := "OwnPhone"
				if kind == "同名观测" || kind == "别名异常后恢复" {
					name = "Home-Tab-09"
				} else if kind == "已有画像后观测" {
					name = "NewPhone"
				}
				s.macMergeStep(time.Unix(at+5, 0), map[string]*macObs{identityB: {inDevices: true, lastSeen: at + 5, dhcpName: name, typ: "phone", apps: []string{"target"}}})
			case "迁入纠正":
				s.macMergeStep(time.Unix(at+5, 0), collectMacObs(dir, nil))
			}
			if kind == "别名异常后恢复" {
				saved := filterRead(t, macAliasesPath(dir))
				mmWrite(t, dir, macAliasesRelPath, "{")
				s.macMergeStep(time.Unix(at+6, 0), nil)
				mmWrite(t, dir, macAliasesRelPath, saved)
			}
			if strings.HasPrefix(kind, "旧版") {
				f = loadMacMergeFile(dir)
				f.Observed = nil
				if err := saveMacMergeFile(dir, f); err != nil {
					t.Fatal(err)
				}
			}
			r := dispatchAction(newServer(dir), "device_unmerge", map[string]string{"from_mac": identityA, "to_mac": identityB}, false)
			if !r.OK {
				t.Fatal(r)
			}
			f = loadMacMergeFile(dir)
			b := f.Profiles[identityB]
			if len(f.Observed) != 0 {
				t.Errorf("拆分之后残留观测记录 %v", f.Observed)
			}
			switch kind {
			case "无画像", "迁入纠正", "旧版无画像":
				if b != nil {
					t.Errorf("空目标保留来源画像 %v", b)
				}
			case "已有画像后观测":
				if b == nil || b.DHCPName != "NewPhone" || b.DHCPFP != "" || b.Model != "Old" || strings.Join(b.Apps, ",") != "target" {
					t.Errorf("未保留目标原有画像和近期独立观测 %v", b)
				}
			case "已有画像":
				if b == nil || b.DHCPName != "OwnPhone" || b.DHCPFP != "" || b.Model != "Old" {
					t.Errorf("未恢复已有画像 %v", b)
				}
			default:
				name := "OwnPhone"
				if kind == "同名观测" || kind == "别名异常后恢复" {
					name = "Home-Tab-09"
				}
				if b == nil || b.DHCPName != name || b.DHCPFP != "" || b.Model != "" || b.FirstSeen != at+5 || b.Type != "phone" || strings.Join(b.Apps, ",") != "target" {
					t.Errorf("拆分后未仅保留独立观测 %v", b)
				}
			}
			p := identityProfile(at)
			p.FirstSeen, p.LastSeen, p.New = at+20, at+20, true
			f.Profiles[identityC] = p
			cs := macMergeCandidates(f, identityC, loadMACAliases(dir), at+20)
			if len(cs) != 1 || cs[0].OldMAC != identityA {
				t.Errorf("拆分后出现多余候选 %v", cs)
			}
		})
	}
}

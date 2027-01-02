package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func transferCorrections(t *testing.T, from, to *server, includeImported bool) rulepack {
	t.Helper()
	r := actionDPIRulepackExport(from, map[string]string{"include_imported": fmt.Sprint(includeImported)})
	var detail struct{ Name string }
	if !r.OK || json.Unmarshal([]byte(r.Detail), &detail) != nil {
		t.Fatal("导出失败", r)
	}
	raw, err := os.ReadFile(filepath.Join(from.hncDir, "exports", detail.Name))
	var p rulepack
	if err != nil || json.Unmarshal(raw, &p) != nil {
		t.Fatal("无法读取规则包", err)
	}
	if bytes.Contains(raw, []byte(correctionIP)) || bytes.Contains(raw, []byte(fptMAC1)) {
		t.Fatal("规则包含设备地址")
	}
	rep, err := importRulepack(to.hncDir, raw, time.Now())
	if err != nil || !rep.OK || len(rep.Skipped) != 0 || rep.Added.Suffixes+rep.Merged.Suffixes != p.Counts.Suffixes ||
		rep.Added.Fingerprints != p.Counts.Fingerprints || rep.Added.Startup != p.Counts.Startup {
		t.Fatalf("迁移失败 %+v %+v %v", rep, p.Counts, err)
	}
	return p
}

func TestRulepackCorrectionMatchers(t *testing.T) {
	from, to, next := correctionServer(t), correctionServer(t), correctionServer(t)
	writeFile(t, userRulesPath(from.hncDir), `{"rules":[
        {"id":"review-map","app":"图册","category":"video","domains":["domains.example"],"suffixes":["suffixes.example"],"matchers":[
            {"type":"exact_domain","value":"exact.example"},{"type":"domain_suffix","value":"legacy.example"},
            {"type":"sni_suffix","value":"sni.example"},{"type":"suffix","value":"suffix.example"},{"type":"domain","value":"domain.example"}]},
        {"id":"review_map","category":"game","app":"手册","suffixes":["game.example"]},
        {"id":"excluded","category":"video","app":"基础服务","do_not_attribute_to_app":true,"suffixes":["exclude.example"]},
        {"id":"excluded_user","category":"video","app":"基础服务","do_not_attribute_to_user_app":true,"matchers":[{"type":"exact_domain","value":"user.exclude.example"}]}
    ]}`)
	for _, step := range []struct {
		a, b    *server
		include bool
	}{{from, to, false}, {to, next, true}} {
		p := transferCorrections(t, step.a, step.b, step.include)
		if p.Counts.Suffixes != 10 {
			t.Errorf("域名写法有遗漏 %+v", p.Counts)
		}
		plan, err := output.PreviewRuleDir(rpRulesDir(step.b.hncDir), "", nil)
		if err != nil {
			t.Fatal(err)
		}
		byID := map[string]output.RulePreviewEntry{}
		for _, entry := range plan.Active {
			byID[entry.ID] = entry
		}
		a, b := byID["imp_review-map"], byID["imp_review_map"]
		if len(a.Suffixes) != 6 || !slices.Equal(a.ExactDomains, []string{"exact.example"}) || !slices.Equal(b.Suffixes, []string{"game.example"}) {
			t.Errorf("精确域、后缀或连字符 ID 在传输中改变 %+v %+v", a, b)
		}
		cat := loadAppCatalog(step.b.hncDir)
		for _, id := range []string{"imp_excluded", "imp_excluded_user"} {
			r := byID[id]
			if !r.NoApp || cat.apps[id] != nil || len(r.Suffixes)+len(r.ExactDomains) != 1 {
				t.Errorf("排除项被提升或丢失 %+v", r)
			}
		}
	}
}

func TestRulepackCorrectionScope(t *testing.T) {
	for _, tc := range []struct{ id, name string }{{"douyin", "抖音"}, {"", "阅读笔记"}, {"", "Pro 2"}, {"user:Old19", "旧应用"}} {
		t.Run(tc.name, func(t *testing.T) {
			from, to := correctionServer(t), correctionServer(t)
			correctForTest(t, from, map[string]string{"app_id": tc.id, "app_name": tc.name, "mac": fptMAC1, "name": "reading.example", "ja4": rpJA4User, "dst_ip": correctionIP, "dst_port": "443"})
			p := transferCorrections(t, from, to, false)
			if p.Counts.Fingerprints != 1 || p.Counts.Suffixes != 1 {
				t.Fatalf("纠正项丢失 %+v", p.Counts)
			}
			now := time.Now()
			var rows []fpFlowRec
			for i, alpn := range []string{"h2", "", "h2", ""} {
				port := 443
				if i > 1 {
					port = 8443
				}
				rows = append(rows, fpFlowRec{DIP: "203.0.113.119", Dport: port, Sport: 39000 + i, JA4: rpJA4User, ALPN: alpn})
			}
			st := correctionBindings(t, to, now, 0, rows...)
			for _, row := range rows {
				key := fmt.Sprintf("tcp|%s|%d|%s|%d", correctionClient, row.Sport, row.DIP, row.Dport)
				fa, ok := st.attribute(key, nil, nil, now, fptMAC1)
				a := loadAppCatalog(to.hncDir).apps[fa.App.ID]
				if !ok || fa.Src != "imported" || fa.App.Name != tc.name || a == nil || !slices.Contains(a.Suffixes, "reading.example") {
					t.Errorf("导入的手工纠正未按 JA4 保留范围 端口=%d ALPN=%q %+v", row.Dport, row.ALPN, fa)
				}
				if id, _ := fpPredict(to.hncDir, row.JA4, row.ALPN, row.Dport, "", now); id == "" || id != fa.App.ID {
					t.Errorf("评估查询与归属不一致 %q %+v", id, fa)
				}
				if _, ok := st.attribute(key, nil, map[string]ipName{row.DIP: {Name: "other.example"}}, now, fptMAC1); ok {
					t.Error("指纹覆盖了域名证据")
				}
			}
			if err := exportCompiledFPForDPID(to.hncDir, now); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(to.hncDir, "run", "dpi_fp_compiled.json"))
			var compiled compiledFPBundleOut
			if err != nil || json.Unmarshal(data, &compiled) != nil || compiled.ExactFP[rpJA4User].AppName != tc.name {
				t.Error("实时分类器缺少 JA4 规则", err)
			}
		})
	}
}

func TestRulepackLegacyFingerprintScope(t *testing.T) {
	s := correctionServer(t)
	p := rpBase()
	p.Fingerprints = []rulepackFP{
		{JA4: rpJA4Good, AppID: "douyin", Category: "video", Source: "user_correction"},
		{JA4: rpJA4Low, AppID: "douyin", Category: "video"},
		{JA4: rpJA4Gen, AppID: "douyin", Category: "video", Port: "443", ALPN: "h2", Source: "learned"},
	}
	now := time.Now()
	r, err := importRulepack(s.hncDir, rpPackJSON(t, p), now)
	if err != nil || r.Added.Fingerprints != 2 || r.Skipped["bad_fp_scope"] != 1 {
		t.Fatalf("无法判断范围的旧条目必须明确跳过 %+v %v", r, err)
	}
	for _, tc := range []struct {
		ja4, alpn string
		port      int
		want      string
	}{
		{rpJA4Good, "h2", 8443, "douyin"}, {rpJA4Low, "", 443, ""}, {rpJA4Gen, "h2", 443, "douyin"},
		{rpJA4Gen, "", 443, ""}, {rpJA4Gen, "h2", 8443, ""},
	} {
		if id, _ := fpPredict(s.hncDir, tc.ja4, tc.alpn, tc.port, "", now); id != tc.want {
			t.Errorf("%+v 实际 %s", tc, id)
		}
	}
}

func TestRulepackAppIdentity(t *testing.T) {
	for _, id := range []string{"books", "douyin", strings.Repeat("r", 64)} {
		t.Run(id, func(t *testing.T) {
			from, to, next := correctionServer(t), correctionServer(t), correctionServer(t)
			now := time.Now()
			const host = "story.example"
			name := "阅读器"
			if id == "douyin" {
				name = "抖音"
			}
			writeFile(t, userRulesPath(from.hncDir), fmt.Sprintf(`{"rules":[{"id":%q,"app":%q,"category":"video","suffixes":[%q]}]}`, id, name, host))
			rows := make([]fpFlowRec, 80)
			for i := range rows {
				rows[i] = fpFlowRec{Sport: 30000 + i, JA4: fptJA4A, SNI: host, App: id, AppName: name, Category: "video", ALPN: "h2"}
			}
			correctionBindings(t, from, now, 0, rows...)
			starts := startupFor(from.hncDir)
			starts.mu.Lock()
			starts.loaded = true
			starts.table = newStartupTable()
			for i := 0; i < 4; i++ {
				starts.table.addStart(id, name, []string{"first.story.example", "read.story.example"}, now.Unix(), false)
			}
			starts.mu.Unlock()
			for _, step := range []struct {
				a, b    *server
				include bool
			}{{from, to, false}, {to, next, true}} {
				p := transferCorrections(t, step.a, step.b, step.include)
				if p.Counts.Suffixes != 1 || p.Counts.Fingerprints != 1 || p.Counts.Startup != 1 || p.Fingerprints[0].AppID != id || p.Startup[0].AppID != id {
					t.Fatalf("导出ID或数量不一致 %+v", p)
				}
				var target string
				for appID, a := range loadAppCatalog(step.b.hncDir).apps {
					if slices.Contains(a.Suffixes, host) {
						target = appID
					}
				}
				if target == "" || (id == "douyin" && target != id) || (id != "douyin" && !strings.HasPrefix(target, "imp_")) {
					t.Fatal("没有对应域名归属", target)
				}
				const remote = "203.0.113.119"
				st := correctionBindings(t, step.b, now, 0, fpFlowRec{DIP: remote, Sport: 39444, JA4: fptJA4A, ALPN: "h2"})
				startup := rpReadImportedStartup(step.b.hncDir)
				if len(startup) != 1 || startup[0].AppID != target {
					t.Errorf("启动指纹与域名归属不一致 %s %+v", target, startup)
				}
				d := newDay(now.Format("20060102"))
				owner := map[string]string{correctionClient: fptMAC1}
				names := map[string]ipName{correctionIP: {Name: host, App: target, AppName: name, Category: "video", Client: fptMAC1}}
				cx := &identCtx{st: newIdentState(), owner: owner, now: now, names: names, sigKey: map[string]bool{}, fp: st}
				appUsageRecordIdent(d, []appUsageDelta{
					{Src: correctionClient, Dst: correctionIP, Key: "tcp|" + correctionClient + "|39445|" + correctionIP + "|443", Dport: 443, Dn: 7300},
					{Src: correctionClient, Dst: remote, Key: "tcp|" + correctionClient + "|39444|" + remote + "|443", Dport: 443, Dn: 1800},
				}, owner, nil, names, now, 10, cx)
				hour := d.Hours[appHourKey(d.Hours, now.Hour())]
				if len(hour) != 1 || hour[fptMAC1+"|"+target][1] != 9100 {
					t.Errorf("同一应用被拆分 %+v", hour)
				}
			}
		})
	}
}

// 老版本导入的指纹与启动记录可能仍使用源 ID。后来补入域名或重新导入时，三处必须收敛。
func TestRulepackIncrementalAppIdentity(t *testing.T) {
	for _, mode := range []string{"fingerprints-first", "domains-first", "repeat-bundle"} {
		t.Run(mode, func(t *testing.T) {
			s := correctionServer(t)
			const id = "reader"
			fp := rpBase()
			fp.Fingerprints = []rulepackFP{{JA4: rpJA4Good, AppID: id, App: "阅读", Category: "video", Port: "443", ALPN: "h2", Source: "learned"}}
			fp.Startup = []startupPackEntry{{AppID: id, App: "阅读", Category: "video", Starts: 10, Tokens: []startupPackTok{{T: "start.example", F: 1}, {T: "page.example", F: 1}}}}
			dom := rpBase()
			dom.DomainRules = []rulepackDomain{{ID: id, App: "阅读", Category: "video", Suffixes: []string{"reader.example"}}}
			put := func(p rulepack) {
				t.Helper()
				r, err := importRulepack(s.hncDir, rpPackJSON(t, p), time.Now())
				if err != nil || !r.OK || len(r.Skipped) > 0 {
					t.Fatal(r, err)
				}
			}
			switch mode {
			case "domains-first":
				put(dom)
				put(fp)
			case "fingerprints-first":
				put(fp)
				put(dom)
			case "repeat-bundle":
				put(fp)
				fp.DomainRules = dom.DomainRules
				put(fp)
				put(fp)
			}
			fps, starts := rpReadImportedFP(s.hncDir), rpReadImportedStartup(s.hncDir)
			if len(fps) != 1 || len(starts) != 1 || fps[0].AppID != "imp_reader" || starts[0].AppID != "imp_reader" {
				t.Fatalf("追加导入后映射不一致 %+v %+v", fps, starts)
			}
		})
	}
}

func TestRulepackExcludedFeatures(t *testing.T) {
	s := correctionServer(t)
	p := rpBase()
	p.DomainRules = []rulepackDomain{{ID: "tracker", App: "公共组件", Category: "video", NoUserApp: true, AttachTo: "douyin", Suffixes: []string{"tracker.example"}}}
	p.Fingerprints = []rulepackFP{{JA4: rpJA4Good, AppID: "tracker", Category: "video", Port: "443"}}
	p.Startup = []startupPackEntry{{AppID: "tracker", Category: "video", Starts: 10, Tokens: []startupPackTok{{T: "tracker.example", F: 1}, {T: "other.example", F: 1}}}}
	r, err := importRulepack(s.hncDir, rpPackJSON(t, p), time.Now())
	if err != nil || r.Added.DomainRules != 1 || r.Added.Fingerprints != 0 || r.Added.Startup != 0 || r.Skipped["no_app"] != 2 {
		t.Fatalf("禁止归属的应用特征被接受 %+v %v", r, err)
	}
	plan, err := output.PreviewRuleDir(rpRulesDir(s.hncDir), "", nil)
	if err != nil || plan.Attached["imp_tracker"] != "" || loadAppCatalog(s.hncDir).apps["imp_tracker"] != nil {
		t.Fatal("排除规则挂入应用", err)
	}
}

// 同包多行可指向同一应用。行内去重不计重复，跨行按新增、合并、未变分别计数。
func TestRulepackRepeatedDomainRows(t *testing.T) {
	root, p := packFixture(t)
	p.DomainRules = []rulepackDomain{
		{ID: "book", App: "阅读", Category: "game", Suffixes: []string{"*.Z.example.", "z.example"},
			Matchers: []output.RuleDomainMatcher{{Type: "exact_domain", Value: "z.example"}}},
		{ID: " book ", App: "另一名称", Category: "game", Suffixes: []string{"z.example", "a.example"},
			Matchers: []output.RuleDomainMatcher{
				{Type: "domain_suffix", Value: "A.example."},
				{Type: "exact_domain", Value: "Z.example."},
				{Type: "exact_domain", Value: "a.example"},
			}},
		{ID: "book", Category: "game", Matchers: []output.RuleDomainMatcher{{Type: "exact_domain", Value: "a.example"}}},
		{ID: "book", Category: "game", Suffixes: []string{"blocked.example"}, NoApp: true},
	}
	code, r := packPost(t, root, p)
	if code != 200 || !r.OK || r.Preview == nil || r.Preview.Active != 1 || r.Skipped["id_conflict"] != 1 ||
		r.Added != (rulepackCounts{DomainRules: 1, Suffixes: 2, Fingerprints: 1, Startup: 1}) ||
		r.Merged != (rulepackCounts{DomainRules: 1, Suffixes: 2}) ||
		r.Unchanged != (rulepackCounts{DomainRules: 1, Suffixes: 3}) {
		t.Fatalf("首轮回执有误 HTTP=%d %+v", code, r)
	}
	path := packPaths(root)[0]
	before := packRead(t, path)
	var f rpImportedDomainFile
	if err := json.Unmarshal(before, &f); err != nil || len(f.Rules) != 1 {
		t.Fatal("不能读回唯一的规则", err)
	}
	row := f.Rules[0]
	if row.ID != "imp_book" || row.App != "阅读" || !slices.Equal(row.Suffixes, []string{"a.example", "z.example"}) ||
		!slices.Equal(row.Matchers, []output.RuleDomainMatcher{{Type: "exact_domain", Value: "z.example"}, {Type: "exact_domain", Value: "a.example"}}) {
		t.Fatalf("合并后归属、范围或顺序改变 %+v", row)
	}
	p.Note = "只改来源"
	code, r = packPost(t, root, p)
	if code != 200 || !r.OK || r.Preview != nil || r.Skipped["id_conflict"] != 1 ||
		r.Unchanged != (rulepackCounts{DomainRules: 3, Suffixes: 7, Fingerprints: 1, Startup: 1}) ||
		r.Merged != (rulepackCounts{}) || r.Added != (rulepackCounts{}) || !bytes.Equal(before, packRead(t, path)) {
		t.Fatalf("再次导入改变了原件或计数 HTTP=%d %+v", code, r)
	}
}

func TestRulepackCorrectionDomainGrouping(t *testing.T) {
	root, _ := packFixture(t)
	rpWrite(t, dpiUserRulesPath(root), `{"schema":1,"rules":[
		{"kind":"domain","value":"Z.example.","app_id":"douyin","app_name":"首项","category":"video"},
		{"kind":"domain","value":"z.example","app_id":"otherapp","category":"game"},
		{"kind":"domain","value":"A.example","app_id":"douyin","app_name":"后项","category":"game"},
		{"kind":"domain","value":"*.z.example","app_id":"douyin","category":"game"}
	]}`)
	p := buildRulepack(root, "", false, "", time.Now())
	if p.Counts != (rulepackCounts{DomainRules: 2, Suffixes: 3}) || len(p.DomainRules) != 2 {
		t.Fatalf("同一应用纠正的导出计数有误 %+v", p.Counts)
	}
	first, second := p.DomainRules[0], p.DomainRules[1]
	if first.ID != "douyin" || first.AttachTo != "douyin" || first.App != "首项" || first.Category != "video" ||
		!slices.Equal(first.Suffixes, []string{"a.example", "z.example"}) ||
		second.ID != "otherapp" || second.AttachTo != "" || !slices.Equal(second.Suffixes, []string{"z.example"}) {
		t.Fatalf("跨应用去重、排序或归属有误 %+v", p.DomainRules)
	}
}

func TestRulepackStartupTokenReimport(t *testing.T) {
	root, p := packFixture(t)
	p.Fingerprints, p.DomainRules = nil, nil
	p.Startup[0].Tokens[0].F = 0.004
	p.Startup[0].Tokens[1].T = "  READ.BOOKS.EXAMPLE "
	// 很小的正频率舍入成 0，旧件中的 -0 与本次规范化的 0 在原有 JSON 中不同。
	path := startupImportedPath(root)
	rpWrite(t, path, `{"schema":1,"startup":[{"app_id":"book","app":"阅读","category":"game","starts":10,"tokens":[{"t":"open.books.example","f":-0},{"t":"read.books.example","f":0.9}]}]}`)
	if code, r := packPost(t, root, p); code != 200 || r.Merged.Startup != 1 || len(r.Skipped) > 0 || bytes.Contains(packRead(t, path), []byte(`"f":-0`)) {
		t.Fatalf("启动指纹有变化却未合并 HTTP=%d %+v", code, r)
	}
	if code, r := packPost(t, root, p); code != 200 || r.Unchanged.Startup != 1 || r.Merged.Startup != 0 {
		t.Fatalf("已规范化的启动指纹重复写入 HTTP=%d %+v", code, r)
	}
}

func TestRulepackIncrementalExclusion(t *testing.T) {
	root, p := packFixture(t)
	now := time.Now()
	features := p
	features.DomainRules = nil
	if code, r := packPost(t, root, features); code != 200 || r.Added.Fingerprints != 1 || r.Added.Startup != 1 {
		t.Fatal(code, r)
	}
	if err := exportCompiledFPForDPID(root, now); err != nil {
		t.Fatal(err)
	}
	output.SetCompiledFPPath(filepath.Join(root, "run"))
	check := func(phase, want string) {
		t.Helper()
		id, _ := fpPredict(root, rpJA4Good, "", 443, "", now)
		compiled, ok := output.MatchCompiledEncrypted(rpJA4Good, "", "", "", nil, "", 0)
		st := startupFor(root)
		st.mu.Lock()
		defer st.mu.Unlock()
		var starts []string
		for _, app := range st.modelLocked(now.Unix()).apps {
			starts = append(starts, app.id)
		}
		if id != want || compiled.AppID != want || ok != (want != "") || strings.Join(starts, ",") != want {
			t.Errorf("%s 期望 %q，服务端 %q，采集器 %q，启动模型 %v", phase, want, id, compiled.AppID, starts)
		}
	}
	check("排除前", "book")
	p.DomainRules[0].NoUserApp = true
	domains := p
	domains.Fingerprints, domains.Startup = nil, nil
	if code, r := packPost(t, root, domains); code != 200 || r.Added.DomainRules != 1 || r.Warning != "" {
		t.Fatal(code, r)
	}
	output.BumpCompiledFPGen()
	check("排除后热重载", "")
	if code, r := packPost(t, root, p); code != 200 || r.Skipped["no_app"] != 2 || r.Unchanged.DomainRules != 1 {
		t.Fatal(code, r)
	}
	clearSampleStores(root)
	check("整包重导后重建", "")
	if out := buildRulepack(root, "", true, "", now); out.Counts != (rulepackCounts{DomainRules: 1, Suffixes: 1}) {
		t.Errorf("转发时仍带排除特征 %+v", out.Counts)
	}
}

func TestRulepackMergedParentConflict(t *testing.T) {
	for _, mode := range []string{"same-pack", "two-packs"} {
		t.Run(mode, func(t *testing.T) {
			root, p := packFixture(t)
			p.DomainRules[0].AttachTo = "douyin"
			if mode == "two-packs" {
				if code, r := packPost(t, root, p); code != 200 || r.Added.DomainRules != 1 {
					t.Fatal(code, r)
				}
				p.DomainRules = nil
			}
			p.DomainRules = append(p.DomainRules, rulepackDomain{ID: "book", Category: "game", AttachTo: "game_x",
				Suffixes: []string{"b.gamex.example", "second.example"}})
			if code, r := packPost(t, root, p); code != 200 || r.Skipped["conflict"] != 1 || r.Merged.Suffixes != 1 {
				t.Errorf("未按实际挂靠目标校验 HTTP=%d %+v", code, r)
			}
			app := loadAppCatalog(root).apps["douyin"]
			if app == nil || !slices.Contains(app.Suffixes, "books.example") || !slices.Contains(app.Suffixes, "second.example") || slices.Contains(app.Suffixes, "b.gamex.example") {
				t.Errorf("合并后挂靠或范围错误 %+v", app)
			}
		})
	}
}

func TestRulepackExclusionKeepsOtherFeatures(t *testing.T) {
	root, p := packFixture(t)
	p.DomainRules = nil
	for i, id := range []string{"douyin", "other"} {
		fp, start := p.Fingerprints[0], p.Startup[0]
		fp.AppID, start.AppID = id, id
		fp.JA4 = []string{rpJA4Gen, rpJA4Low}[i]
		p.Fingerprints = append(p.Fingerprints, fp)
		p.Startup = append(p.Startup, start)
	}
	if code, r := packPost(t, root, p); code != 200 || r.Added.Fingerprints != 3 || r.Added.Startup != 3 {
		t.Fatal(code, r)
	}
	// book 可改挂，douyin 已有同名本机应用，other 的域名未获接受。
	p.DomainRules = []rulepackDomain{
		{ID: "book", NoApp: true, Suffixes: []string{"book.example"}},
		{ID: "book", NoApp: true, Suffixes: []string{"second.example"}},
		{ID: "douyin", NoApp: true, Suffixes: []string{"excluded.example"}},
		{ID: "other", NoApp: true, Suffixes: []string{"sharedcdn.example"}},
	}
	p.Fingerprints, p.Startup = p.Fingerprints[2:], p.Startup[2:]
	p.Fingerprints[0].App, p.Startup[0].App = "更新", "更新"
	if code, r := packPost(t, root, p); code != 200 || r.Skipped["shared_apex"] != 1 || r.Merged.Fingerprints != 1 || r.Merged.Startup != 1 {
		t.Fatal(code, r)
	}
	fp, starts := rpReadImportedFP(root), rpReadImportedStartup(root)
	if len(fp) != 2 || len(starts) != 2 || fp[0].AppID != "douyin" || starts[0].AppID != "douyin" ||
		fp[1].AppID != "other" || starts[1].AppID != "other" || fp[1].App != "更新" || starts[1].App != "更新" {
		t.Errorf("排除后误删或错改其他特征 %+v %+v", fp, starts)
	}
}

func TestRulepackImportedParentCollision(t *testing.T) {
	for _, mode := range []string{"same-pack", "child-first", "parent-first", "local"} {
		t.Run(mode, func(t *testing.T) {
			root, child := packFixture(t)
			child.DomainRules[0].AttachTo = "imp_exclude"
			parent := rpBase()
			parent.DomainRules = []rulepackDomain{{ID: "exclude", Category: "game", NoApp: true, Suffixes: []string{"infrastructure.example"}}}
			put := func(p rulepack) {
				t.Helper()
				if code, r := packPost(t, root, p); code != 200 || !r.OK || len(r.Skipped) != 0 {
					t.Fatal(code, r)
				}
			}
			want := "imp_book"
			switch mode {
			case "same-pack":
				child.DomainRules = append(child.DomainRules, parent.DomainRules...)
				put(child)
			case "child-first":
				put(child)
				put(parent)
			case "parent-first":
				put(parent)
				put(child)
			case "local":
				rpWrite(t, userRulesPath(root), `{"rules":[{"id":"imp_exclude","category":"game","suffixes":["local.example"]}]}`)
				put(child)
				want = "imp_exclude"
			}
			app := loadAppCatalog(root).apps[want]
			id, _ := fpPredict(root, rpJA4Good, "", 443, "", time.Now())
			starts := rpReadImportedStartup(root)
			if app == nil || !slices.Contains(app.Suffixes, "books.example") || id != want || len(starts) != 1 || starts[0].AppID != want {
				t.Errorf("期望 %q，域名归属 %+v，指纹 %q，启动特征 %+v", want, app, id, starts)
			}
		})
	}
}

func TestRulepackCorrectedDomainOwners(t *testing.T) {
	from, to := correctionServer(t), correctionServer(t)
	rpWrite(t, userRulesPath(from.hncDir), `{"rules":[
		{"id":"gallery","app":"相册","category":"video","suffixes":["aaa.example","img.aaa.example","keep.example"],
		 "matchers":[{"type":"exact_domain","value":"api.aaa.example"},{"type":"exact_domain","value":"exact.example"}]},
		{"id":"reader","app":"阅读","category":"video","suffixes":["zzz.example"]}
	]}`)
	correctForTest(t, from, map[string]string{"app_id": "reader", "name": "aaa.example", "kinds": "domain"})
	p := transferCorrections(t, from, to, false)
	if got := rulepackSummary(from.hncDir, time.Now())["exportable"]; got != p.Counts {
		t.Errorf("摘要与实际可转发范围不符 %+v %+v", got, p.Counts)
	}
	owners := loadAppCatalog(to.hncDir).domains
	for host, want := range map[string]string{"aaa.example": "imp_reader", "img.aaa.example": "imp_reader", "api.aaa.example": "imp_reader",
		"zzz.example": "imp_reader", "keep.example": "imp_gallery", "exact.example": "imp_gallery", "other.exact.example": ""} {
		if got, _ := owners.owner(host); got != want {
			t.Errorf("接收端 %s 归属 %q，期待 %q", host, got, want)
		}
	}
}

func TestRulepackConflictingCorrections(t *testing.T) {
	s := correctionServer(t)
	rpWrite(t, dpiUserRulesPath(s.hncDir), `{"schema":1,"rules":[
		{"kind":"domain","value":"dup.example","app_id":"reader"},
		{"kind":"domain","value":"dup.example","app_id":"gallery"}
	]}`)
	if r := actionDPIRulepackExport(s, nil); r.OK || !strings.Contains(r.Error, "dup.example") {
		t.Errorf("同一后缀有两条互斥纠正，导出应说明冲突域名 %+v", r)
	}
}

func TestRulepackRelayCorrectionIdentity(t *testing.T) {
	for _, id := range []string{"reader", strings.Repeat("r", 64)} {
		t.Run(id, func(t *testing.T) {
			a, b, c := correctionServer(t), correctionServer(t), correctionServer(t)
			rpWrite(t, userRulesPath(a.hncDir), fmt.Sprintf(`{"rules":[
				{"id":%q,"app":"阅读","category":"video","suffixes":["books.example"]},
				{"id":"imp_reader","app":"阅读","category":"video","suffixes":["other.example"]}
			]}`, id))
			transferCorrections(t, a, b, false)
			bookID, _ := loadAppCatalog(b.hncDir).domains.owner("books.example")
			correctForTest(t, b, map[string]string{"app_id": bookID, "name": "stories.example", "ja4": rpJA4User, "kinds": "domain,ja4"})
			transferCorrections(t, b, c, true)
			owners := loadAppCatalog(c.hncDir).domains
			books, _ := owners.owner("books.example")
			stories, _ := owners.owner("stories.example")
			other, _ := owners.owner("other.example")
			fp, _ := fpPredict(c.hncDir, rpJA4User, "h2", 443, "", time.Now())
			if books == "" || books != stories || books != fp || other == "" || other == books {
				t.Fatalf("同一来源应共用 ID，独立同名应用应保留 books=%q stories=%q fingerprint=%q other=%q", books, stories, fp, other)
			}
		})
	}
}

func TestRulepackLearningSourceErrors(t *testing.T) {
	for _, name := range []string{"fp_learned.json", "startup_fp.json"} {
		t.Run(name, func(t *testing.T) {
			s := correctionServer(t)
			path := filepath.Join(s.hncDir, "data", name)
			const broken = `{"schema":1,`
			rpWrite(t, path, broken)
			sum := rulepackSummary(s.hncDir, time.Now())
			r := actionDPIRulepackExport(s, nil)
			if !strings.Contains(sum["source_error"].(string), name) || r.OK || !strings.Contains(r.Error, name) {
				t.Errorf("损坏来源未报告给摘要或导出 %+v %+v", sum, r)
			}
			if files, err := os.ReadDir(filepath.Join(s.hncDir, "exports")); err != nil || len(files) != 0 || string(packRead(t, path)) != broken {
				t.Errorf("写出了不完整规则包或覆盖了原件 %v %v", files, err)
			}
			rpWrite(t, path, `{"schema":1,"entries":[],"apps":[]}`)
			if r := actionDPIRulepackExport(s, nil); !r.OK {
				t.Errorf("修复后的空集合与缺失来源应允许导出 %+v", r)
			}
		})
	}
}

func TestRulepackIndependentRelay(t *testing.T) {
	for _, name := range []string{"Gallery", "Reader"} {
		t.Run(name, func(t *testing.T) {
			a, b, c := correctionServer(t), correctionServer(t), correctionServer(t)
			const first, second = "cloud-backup.test", "cloud--backup.test"
			confirm := func(s *server, host, app string) string {
				t.Helper()
				if r := actionDiscoverConfirm(s, map[string]string{"id": "group", "suffixes": host, "name": app, "category": "video"}); !r.OK {
					t.Fatal(r)
				}
				id, _ := loadAppCatalog(s.hncDir).domains.owner(host)
				starts := startupFor(s.hncDir)
				starts.mu.Lock()
				defer starts.mu.Unlock()
				starts.loaded = true
				starts.table = newStartupTable()
				for range 4 {
					starts.table.addStart(id, app, []string{"open." + host, "read." + host}, time.Now().Unix(), false)
				}
				return id
			}
			id := confirm(a, first, "Reader")
			if id == "" || confirm(b, second, name) != id {
				t.Fatal("两个来源应独立生成相同的短 ID")
			}
			correctForTest(t, a, map[string]string{"app_id": id, "ja4": rpJA4Good, "kinds": "ja4"})
			correctForTest(t, b, map[string]string{"app_id": id, "name": "pictures.example", "ja4": rpJA4Gen, "kinds": "domain,ja4"})
			prior := correctionServer(t)
			transferCorrections(t, b, prior, false)
			priorGallery, _ := loadAppCatalog(prior.hncDir).domains.owner(second)
			transferCorrections(t, a, b, false)
			reader, _ := loadAppCatalog(b.hncDir).domains.owner(first)
			correctForTest(t, b, map[string]string{"app_id": reader, "name": "books.example", "ja4": rpJA4User, "kinds": "domain,ja4"})
			p := transferCorrections(t, b, c, true)
			check := func(s *server) {
				t.Helper()
				cat := loadAppCatalog(s.hncDir)
				book, _ := cat.domains.owner(first)
				gallery, _ := cat.domains.owner(second)
				if book == "" || gallery == "" || book == gallery || cat.apps[book] == nil || cat.apps[gallery] == nil ||
					cat.apps[book].Name != "Reader" || cat.apps[gallery].Name != name {
					t.Fatalf("独立首域的归属错误 %s=%s %s=%s %+v", first, book, second, gallery, p.DomainRules)
				}
				for host, want := range map[string]string{"books.example": book, "pictures.example": gallery} {
					if got, _ := cat.domains.owner(host); got != want {
						t.Errorf("%s 应归 %s，得到 %s", host, want, got)
					}
				}
				starts := rpReadImportedStartup(s.hncDir)
				if len(starts) != 2 {
					t.Fatalf("独立启动记录丢失 %+v", starts)
				}
				for _, start := range starts {
					host := first
					if start.AppID == gallery {
						host = second
					}
					if start.AppID != gallery && start.AppID != book || len(start.Tokens) == 0 || !strings.HasSuffix(start.Tokens[0].T, "."+host) {
						t.Errorf("启动记录未跟随对应应用 %+v", start)
					}
				}
				for key, want := range map[string]string{rpJA4Good: book, rpJA4User: book, rpJA4Gen: gallery} {
					if got, _ := fpPredict(s.hncDir, key, "h2", 443, "", time.Now()); got != want {
						t.Errorf("指纹 %s 应归 %s，得到 %s", key, want, got)
					}
				}
			}
			check(c)
			put := func(s *server, pack rulepack) {
				t.Helper()
				if code, r := packPost(t, s.hncDir, pack); code != 200 || !r.OK {
					t.Fatalf("接收转发失败 HTTP=%d %+v", code, r)
				}
				check(s)
			}
			put(prior, p)
			if got, _ := loadAppCatalog(prior.hncDir).domains.owner(second); got != priorGallery {
				t.Fatalf("本机旧引用变化 %s -> %s", priorGallery, got)
			}
			unchanged := func(pack rulepack) {
				t.Helper()
				before := map[string][]byte{}
				for _, path := range packPaths(c.hncDir) {
					before[path] = packRead(t, path)
				}
				code, r := packPost(t, c.hncDir, pack)
				if code != 200 || !r.OK || r.Added != (rulepackCounts{}) || r.Merged != (rulepackCounts{}) || len(r.Skipped) > 0 {
					t.Fatalf("重复或循环转发改变了分包 %+v", r)
				}
				for path, raw := range before {
					if !bytes.Equal(raw, packRead(t, path)) {
						t.Errorf("重复或循环转发改写了 %s", path)
					}
				}
				check(c)
			}
			unchanged(buildRulepack(b.hncDir, "重导", true, "", time.Now()))
			d := correctionServer(t)
			transferCorrections(t, c, d, true)
			check(d)
			unchanged(buildRulepack(d.hncDir, "回传", true, "", time.Now()))
			unchanged(buildRulepack(prior.hncDir, "已有旧包", true, "", time.Now()))
			put(a, buildRulepack(c.hncDir, "回到来源", true, "", time.Now()))
			put(b, buildRulepack(a.hncDir, "再次中继", true, "", time.Now()))
			unchanged(buildRulepack(b.hncDir, "循环", true, "", time.Now()))
		})
	}
}

func TestRulepackRelaySelection(t *testing.T) {
	for _, firstFull := range []bool{false, true} {
		t.Run(fmt.Sprint(firstFull), func(t *testing.T) {
			a, b, c := correctionServer(t), correctionServer(t), correctionServer(t)
			rpWrite(t, userRulesPath(a.hncDir), `{"rules":[{"id":"reader","app":"阅读","category":"video","suffixes":["books.example"]}]}`)
			transferCorrections(t, a, b, false)
			correctForTest(t, b, map[string]string{"app_id": "imp_reader", "name": "stories.example", "ja4": rpJA4User, "kinds": "domain,ja4"})
			first := transferCorrections(t, b, c, firstFull)
			second := buildRulepack(b.hncDir, "", !firstFull, "", time.Now())
			local := first
			if firstFull {
				local = second
			}
			if len(local.DomainRules) != 1 || !slices.Equal(local.DomainRules[0].Suffixes, []string{"stories.example"}) {
				t.Fatalf("默认导出应只含本机纠正 %+v", local.DomainRules)
			}
			if code, r := packPost(t, c.hncDir, second); code != 200 || !r.OK || len(r.Skipped) > 0 || r.Merged.Fingerprints != 0 {
				t.Errorf("切换分享范围不应触发冲突或指纹改挂 HTTP=%d %+v", code, r)
			}
			cat := loadAppCatalog(c.hncDir)
			books, _ := cat.domains.owner("books.example")
			stories, _ := cat.domains.owner("stories.example")
			fp, _ := fpPredict(c.hncDir, rpJA4User, "h2", 443, "", time.Now())
			if books == "" || books != stories || books != fp {
				t.Errorf("两次分享拆分了同一应用 books=%s stories=%s 指纹=%s", books, stories, fp)
			}
		})
	}
}

func TestRulepackPriorDomainConflict(t *testing.T) {
	from, to := correctionServer(t), correctionServer(t)
	rpWrite(t, userRulesPath(from.hncDir), `{"rules":[
		{"id":"gallery","app":"相册","category":"video","suffixes":["aaa.example"],"matchers":[{"type":"exact_domain","value":"img.bbb.example"}]},
		{"id":"reader","app":"阅读","category":"video","suffixes":["zzz.example"]}
	]}`)
	transferCorrections(t, from, to, false)
	before := packRead(t, packPaths(to.hncDir)[0])
	for _, host := range []string{"aaa.example", "bbb.example"} {
		correctForTest(t, from, map[string]string{"app_id": "reader", "name": host, "kinds": "domain"})
	}
	relay := correctionServer(t)
	direct := transferCorrections(t, from, relay, false)
	for _, p := range []rulepack{direct, buildRulepack(relay.hncDir, "", true, "", time.Now())} {
		code, r := packPost(t, to.hncDir, p)
		if code != 200 || !r.OK || r.Skipped["conflict"] != 2 || len(r.Conflicts) != 2 || r.Merged.Suffixes != 0 {
			t.Errorf("已有其他应用的后缀和精确子域，导入应提示冲突 HTTP=%d %+v", code, r)
		}
		if !bytes.Equal(before, packRead(t, packPaths(to.hncDir)[0])) {
			t.Error("冲突不应改写已有域名归属")
		}
	}
}

func TestRulepackReturnNumberedCorrection(t *testing.T) {
	a, b := correctionServer(t), correctionServer(t)
	for _, host := range []string{"cloud-backup.test", "cloud--backup.test"} {
		if r := actionDiscoverConfirm(a, map[string]string{"id": "group", "name": host, "suffixes": host, "category": "video"}); !r.OK {
			t.Fatal(r)
		}
	}
	transferCorrections(t, a, b, false)
	id, _ := loadAppCatalog(b.hncDir).domains.owner("cloud--backup.test")
	correctForTest(t, b, map[string]string{"app_id": id, "name": "stories.example", "kinds": "domain,ja4", "ja4": rpJA4User})
	code, r := packPost(t, a.hncDir, buildRulepack(b.hncDir, "", true, "", time.Now()))
	owners := loadAppCatalog(a.hncDir).domains
	first, _ := owners.owner("cloud-backup.test")
	second, _ := owners.owner("cloud--backup.test")
	stories, _ := owners.owner("stories.example")
	fp, _ := fpPredict(a.hncDir, rpJA4User, "h2", 443, "", time.Now())
	if code != 200 || !r.OK || len(r.Conflicts) > 0 || first == second || second == "" || stories != second || fp != second {
		t.Errorf("回传纠正未回到原首域 HTTP=%d %+v 首项=%s 次项=%s 纠正=%s 指纹=%s", code, r, first, second, stories, fp)
	}
}

func TestRulepackNumberedRelayWithPrior(t *testing.T) {
	a, b, c := correctionServer(t), correctionServer(t), correctionServer(t)
	hosts := []string{"cloud-backup.test", "cloud--backup.test", "cloud---backup.test", "cloud----backup.test"}
	for i, host := range hosts {
		s := a
		if i >= 2 {
			s = b
		}
		if r := actionDiscoverConfirm(s, map[string]string{"id": "group", "name": host, "suffixes": host, "category": "video"}); !r.OK {
			t.Fatal(r)
		}
	}
	transferCorrections(t, b, c, false)
	transferCorrections(t, a, b, false)
	p := buildRulepack(b.hncDir, "", true, "", time.Now())
	for range 2 {
		if code, r := packPost(t, c.hncDir, p); code != 200 || !r.OK || len(r.Skipped) != 0 {
			t.Fatalf("含序号的来源转发失败 HTTP=%d %+v", code, r)
		}
		cat := loadAppCatalog(c.hncDir)
		for _, host := range hosts {
			id, _ := cat.domains.owner(host)
			if app := cat.apps[id]; app == nil || app.Name != host {
				t.Errorf("%s 的原始应用被其他来源合并 %+v", host, app)
			}
		}
	}
}

func TestRulepackPriorParentDuplicate(t *testing.T) {
	s := correctionServer(t)
	p := rpBase()
	p.DomainRules = []rulepackDomain{
		{ID: "book", App: "阅读", Category: "video", Suffixes: []string{"books.test"}},
		{ID: "video", App: "视频", Category: "video", Suffixes: []string{"media.books.test"}},
	}
	if code, r := packPost(t, s.hncDir, p); code != 200 || r.Added.Suffixes != 2 {
		t.Fatal(code, r)
	}
	p.DomainRules = p.DomainRules[:1]
	if code, r := packPost(t, s.hncDir, p); code != 200 || r.Unchanged.Suffixes != 1 || len(r.Skipped) != 0 {
		t.Fatalf("父域未变化，独立子域不应阻止重复导入 HTTP=%d %+v", code, r)
	}
}

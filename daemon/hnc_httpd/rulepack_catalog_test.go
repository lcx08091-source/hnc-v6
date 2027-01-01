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
	"testing/synctest"
	"time"

	"hnc.io/dpid/output"
)

func TestRulepackCatalogLegacySuffix(t *testing.T) {
	from, to := correctionServer(t), correctionServer(t)
	rpWrite(t, userRulesPath(from.hncDir), `{"rules":[{"id":"reader","category":"video",
		"suffixes":["*.Reader.Example.","invalid.*.example"],
		"matchers":[{"type":"exact_domain","value":"only.example"},{"type":"exact_domain","value":"*.bad.example"}]}]}`)
	verify := func(s *server, id string) {
		t.Helper()
		plan, err := output.PreviewRuleDir(rpRulesDir(s.hncDir), "", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range plan.Active {
			if row.ID == id {
				if !slices.Equal(row.Suffixes, []string{"reader.example"}) || !slices.Equal(row.ExactDomains, []string{"only.example"}) {
					t.Errorf("规则 %s 匹配范围错误，后缀 %v，精确域 %v", id, row.Suffixes, row.ExactDomains)
				}
				return
			}
		}
		t.Errorf("规则 %s 未进入应用目录", id)
	}
	verify(from, "reader")
	transferCorrections(t, from, to, false)
	verify(to, "imp_reader")
	p := rpBase()
	p.DomainRules = []rulepackDomain{{ID: "another", Category: "video", Suffixes: []string{"api.reader.example", "free.example"}}}
	if status, report := packPost(t, from.hncDir, p); status != 200 || report.Added.Suffixes != 1 || report.Skipped["conflict"] != 1 {
		t.Fatalf("本机已有的旧式后缀未受保护 HTTP=%d %+v", status, report)
	}
}

func TestRulepackCatalogFingerprintReload(t *testing.T) {
	for _, mode := range []string{"same-mtime", "read-retry"} {
		t.Run(mode, func(t *testing.T) {
			root, p := packFixture(t)
			now := time.Now()
			paths := []string{fpImportedPath(root), startupImportedPath(root)}
			send := func(name string) {
				t.Helper()
				p.Fingerprints[0].App, p.Startup[0].App = name, name
				if status, rep := packPost(t, root, p); status != 200 || !rep.OK {
					t.Fatal(status, rep)
				}
				for _, path := range paths {
					if err := os.Chtimes(path, now, now); err != nil {
						t.Fatal(err)
					}
				}
			}
			check := func(want string) {
				t.Helper()
				_, fp := fpPredict(root, rpJA4Good, "", 443, "", now)
				s := startupFor(root)
				s.mu.Lock()
				defer s.mu.Unlock()
				var startup string
				for _, app := range s.modelLocked(now.Unix()).apps {
					if app.id == "imp_book" {
						startup = app.name
					}
				}
				if fp != want || startup != want {
					t.Errorf("期望 %q，指纹 %q，启动模型 %q", want, fp, startup)
				}
			}
			if mode == "same-mtime" {
				send("阅读")
				check("阅读")
				send("图书")
			} else {
				send("图书")
				for _, path := range paths {
					if err := os.Chmod(path, 0); err != nil {
						t.Fatal(err)
					}
					if _, err := os.ReadFile(path); !os.IsPermission(err) {
						t.Skip("当前用户可绕过文件权限")
					}
				}
				check("")
				for _, path := range paths {
					if err := os.Chmod(path, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			check("图书")
			if r := actionDPIRulepackClear(root); !r.OK {
				t.Fatal(r)
			}
			check("")
		})
	}
}

func TestRulepackCatalogDiscoveryCategories(t *testing.T) {
	from, to := correctionServer(t), correctionServer(t)
	files, err := filepath.Glob("../../data/dpi_rules.d/*.json")
	if err != nil || len(files) == 0 {
		t.Fatal("无法读取随模块提供的分包", err)
	}
	for _, f := range files {
		rpWrite(t, filepath.Join(rpRulesDir(to.hncDir), filepath.Base(f)), string(packRead(t, f)))
	}
	for _, category := range []string{"unknown", "tool", "education", "video"} {
		r := actionDiscoverConfirm(from, map[string]string{"id": category, "suffixes": category + ".example", "name": category, "category": category})
		if !r.OK {
			t.Fatal(r)
		}
	}
	p := transferCorrections(t, from, to, false)
	if p.Counts.Suffixes != 4 {
		t.Fatalf("发现页导出数量不符 %+v", p.Counts)
	}
	catalog := loadAppCatalog(to.hncDir)
	for _, d := range p.DomainRules {
		app := catalog.apps["imp_"+d.ID]
		if app == nil || app.Category != d.Category || !slices.Equal(app.Suffixes, d.Suffixes) {
			t.Errorf("分类 %q 未完整导入 %+v", d.Category, app)
		}
	}
}

func TestRulepackCatalogSameSecondExport(t *testing.T) {
	s := correctionServer(t)
	synctest.Test(t, func(t *testing.T) {
		save := func(note string) string {
			t.Helper()
			resp := actionDPIRulepackExport(s, map[string]string{"note": note})
			var receipt struct{ Name string }
			if !resp.OK || json.Unmarshal([]byte(resp.Detail), &receipt) != nil || !isExportArchive(receipt.Name) {
				t.Fatal(resp)
			}
			return filepath.Join(s.hncDir, "exports", receipt.Name)
		}
		a, b := save("第一份"), save("第二份")
		if !bytes.Contains(packRead(t, a), []byte("第一份")) || !bytes.Contains(packRead(t, b), []byte("第二份")) {
			t.Fatalf("同秒导出的两份互相覆盖 %s %s", filepath.Base(a), filepath.Base(b))
		}
	})
}

func TestRulepackCatalogCompiledUserCorrection(t *testing.T) {
	s := correctionServer(t)
	correctForTest(t, s, map[string]string{"app_id": "douyin", "ja4": rpJA4User, "kinds": "ja4"})
	now := time.Now()
	path := filepath.Join(s.hncDir, "run", "dpi_fp_compiled.json")
	if err := exportCompiledFPForDPID(s.hncDir, now); err != nil {
		t.Fatal(err)
	}
	original := packRead(t, path)
	if !bytes.Contains(original, []byte(rpJA4User)) {
		t.Fatal("未编译手工纠正")
	}
	release, err := output.LockRuleDirectory(rpRulesDir(s.hncDir))
	if err != nil {
		t.Fatal(err)
	}
	err = exportCompiledFPForDPID(s.hncDir, now)
	release()
	if err != nil || !bytes.Equal(original, packRead(t, path)) {
		t.Errorf("目录同步时丢失了独立的手工纠正 %v", err)
	}
	rpWrite(t, dpiUserRulesPath(s.hncDir), "{")
	if err := exportCompiledFPForDPID(s.hncDir, now); err == nil || !bytes.Equal(original, packRead(t, path)) {
		t.Error("纠正原件损坏后仍然发布残缺指纹")
	}
}

func TestRulepackCatalogCompiledCapacity(t *testing.T) {
	root, _ := packFixture(t)
	ja4 := func(i int) string { return fmt.Sprintf("t13d1516h2_%012x_bbbbbbbbbbbb", i) }
	const total = 6000
	for begin := 0; begin < total; begin += 2000 {
		p := rpBase()
		for i := begin; i < begin+2000; i++ {
			p.Fingerprints = append(p.Fingerprints, rulepackFP{JA4: ja4(i), Port: "443", ALPN: "h2", AppID: "reader", App: strings.Repeat("阅读", 31), Category: "video", Purity: 1, Support: 100})
		}
		if c, rep := packPost(t, root, p); c != 200 || rep.Added.Fingerprints != 2000 {
			t.Fatal(c, rep)
		}
	}
	if err := exportCompiledFPForDPID(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw := packRead(t, filepath.Join(root, "run", "dpi_fp_compiled.json"))
	if len(raw) > 4<<20 {
		t.Fatalf("已保存 %d 条指纹，编译产物 %d 字节超过读取上限", total, len(raw))
	}
	var bundle compiledFPBundleOut
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	output.SetCompiledFPPath(filepath.Join(root, "run"))
	for i := 0; i < total; i++ {
		if app, ok := output.MatchCompiledEncrypted(ja4(i), "h2", "", "", nil, "", 0); !ok || app.AppID != "reader" {
			t.Fatalf("第 %d 个 443 规则无法在采集器命中 %+v", i, app)
		}
		if r := bundle.ExactFP[ja4(i)+"|h2"]; r.AppID != "reader" || r.Port != "443" || r.ALPN != "h2" {
			t.Fatalf("第 %d 个 443 规则不可用 %+v", i, r)
		}
	}
	t.Logf("保留了 %d 条指纹，编译产物 %d 字节", total, len(raw))
}

func TestRulepackCatalogUserOverridesImported(t *testing.T) {
	s := correctionServer(t)
	p := rpBase()
	p.Fingerprints = []rulepackFP{
		{JA4: rpJA4Good, Port: "443", ALPN: "h2", AppID: "wechat", App: "微信", Category: "social"},
		{JA4: rpJA4Gen, Port: "443", ALPN: "h2", AppID: "wechat", App: "微信", Category: "social"},
	}
	if c, r := packPost(t, s.hncDir, p); c != 200 || r.Added.Fingerprints != 2 {
		t.Fatal(c, r)
	}
	correctForTest(t, s, map[string]string{"app_id": "douyin", "ja4": rpJA4Good, "kinds": "ja4"})
	now := time.Now()
	if err := exportCompiledFPForDPID(s.hncDir, now); err != nil {
		t.Fatal(err)
	}
	output.SetCompiledFPPath(filepath.Join(s.hncDir, "run"))
	for _, tc := range []struct{ ja4, want string }{{rpJA4Good, "douyin"}, {rpJA4Gen, "wechat"}} {
		app, ok := output.MatchCompiledEncrypted(tc.ja4, "h2", "", "", nil, "", 0)
		if !ok || app.AppID != tc.want {
			t.Errorf("手工纠正后指纹 %s 期望 %s，匹配 %s", tc.ja4, tc.want, app.AppID)
		}
	}
}

func TestRulepackCatalogRevokedCompiled(t *testing.T) {
	t.Run("unreadable-source", func(t *testing.T) {
		s := correctionServer(t)
		root := s.hncDir
		p := rpBase()
		p.Fingerprints = []rulepackFP{{JA4: rpJA4Gen, Port: "443", ALPN: "h2", AppID: "wechat", App: "微信", Category: "social"}}
		if code, report := packPost(t, root, p); code != 200 || !report.OK {
			t.Fatal(code, report)
		}
		correctForTest(t, s, map[string]string{"app_id": "douyin", "ja4": rpJA4User, "kinds": "ja4"})
		if err := exportCompiledFPForDPID(root, time.Now()); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "run", "dpi_fp_compiled.json")
		previous := packRead(t, path)
		broken := fpImportedPath(root)
		original := packRead(t, broken)
		rpWrite(t, broken, "{")
		del := actionDPICorrectDel(s, map[string]string{"all": "true"})
		if !del.OK || del.Status != actionStatusPartial || !strings.Contains(del.Detail, "立即蒸馏并同步热点") {
			t.Errorf("指纹原件损坏时撤销未提示恢复方式 %+v", del)
		}
		if !bytes.Equal(previous, packRead(t, path)) || string(packRead(t, broken)) != "{" {
			t.Error("发布失败破坏原件或上次编译文件")
		}
		rpWrite(t, broken, string(original))
		if err := exportCompiledFPForDPID(root, time.Now()); err != nil {
			t.Fatal(err)
		}
		output.SetCompiledFPPath(filepath.Dir(path))
		if _, ok := output.MatchCompiledEncrypted(rpJA4User, "h2", "", "", nil, "", 0); ok {
			t.Error("恢复后已撤销的规则重新出现")
		}
		if app, ok := output.MatchCompiledEncrypted(rpJA4Gen, "h2", "", "", nil, "", 0); !ok || app.AppID != "wechat" {
			t.Error("恢复后导入规则丢失")
		}
	})
	t.Run("old-bundle", func(t *testing.T) {
		root, p := packFixture(t)
		path := filepath.Join(root, "run", "dpi_fp_compiled.json")
		const other = `{"version":1,"exact_splt":{"flow|test":{"app_id":"reader","app_name":"阅读","category":"video","conf":1}}}`
		rpWrite(t, path, other)
		if code, rep := packPost(t, root, p); code != 200 || rep.Warning != "" {
			t.Fatal(code, rep)
		}
		output.SetCompiledFPPath(filepath.Dir(path))
		if app, ok := output.MatchCompiledEncrypted("test", "", "", "", nil, "flow", 0); !ok || app.AppID != "reader" {
			t.Errorf("刷新 JA4 影响了旧 SPLT %+v", app)
		}
		const unknown = `{"version":2,"other":["保留"]}`
		rpWrite(t, path, unknown)
		removed := actionDPIRulepackClear(root)
		if !removed.OK || removed.Status != actionStatusPartial || !strings.Contains(removed.Detail, "立即蒸馏并同步热点") || string(packRead(t, path)) != unknown {
			t.Errorf("清除后覆盖未知格式或未提示刷新失败 %+v", removed)
		}
		if code, rep := packPost(t, root, p); code != 200 || !rep.OK || !strings.Contains(rep.Warning, "立即蒸馏并同步热点") || string(packRead(t, path)) != unknown {
			t.Errorf("导入后覆盖未知格式或未提示刷新失败 %d %+v", code, rep)
		}
	})
	for _, mode := range []string{"user", "imported"} {
		t.Run(mode, func(t *testing.T) {
			s := correctionServer(t)
			p := rpBase()
			p.Fingerprints = []rulepackFP{{JA4: rpJA4Gen, Port: "443", ALPN: "h2", AppID: "wechat", App: "微信", Category: "social"}}
			if c, r := packPost(t, s.hncDir, p); c != 200 || r.Added.Fingerprints != 1 {
				t.Fatal(c, r)
			}
			correctForTest(t, s, map[string]string{"app_id": "douyin", "ja4": rpJA4User, "kinds": "ja4"})
			if err := exportCompiledFPForDPID(s.hncDir, time.Now()); err != nil {
				t.Fatal(err)
			}
			runDir := filepath.Join(s.hncDir, "run")
			output.SetCompiledFPPath(runDir)
			check := func(phase, user, imported string) {
				t.Helper()
				id := ""
				if u, ok := dpiUserMatchJA4(rpJA4User); ok {
					id = u.AppID
				}
				got, _ := fpPredict(s.hncDir, rpJA4Gen, "h2", 443, "", time.Now())
				if id != user || got != imported {
					t.Errorf("%s 服务端手工和导入指纹应为 %q、%q，实为 %q、%q", phase, user, imported, id, got)
				}
				for ja4, want := range map[string]string{rpJA4User: user, rpJA4Gen: imported} {
					app, ok := output.MatchCompiledEncrypted(ja4, "h2", "", "", nil, "", 0)
					if ok != (want != "") || app.AppID != want {
						t.Errorf("%s 采集器指纹 %s 期望 %q，匹配 %q", phase, ja4, want, app.AppID)
					}
				}
			}
			check("撤销前", "douyin", "wechat")
			user, imported := "douyin", "wechat"
			if mode == "user" {
				if r := actionDPICorrectDel(s, map[string]string{"all": "true"}); !r.OK {
					t.Fatal(r)
				}
				user = ""
			} else {
				if r := actionDPIRulepackClear(s.hncDir); !r.OK {
					t.Fatal(r)
				}
				imported = ""
			}
			output.BumpCompiledFPGen()
			check("撤销后热重载", user, imported)
			output.SetCompiledFPPath(runDir)
			check("清空采集器缓存", user, imported)
			clearSampleStores(s.hncDir)
			dpiUserRulesReset()
			if err := exportCompiledFPForDPID(s.hncDir, time.Now()); err != nil {
				t.Fatal(err)
			}
			output.SetCompiledFPPath(runDir)
			check("从原件重建", user, imported)
			if mode == "user" {
				correctForTest(t, s, map[string]string{"app_id": "douyin", "ja4": rpJA4User, "kinds": "ja4"})
			} else {
				if c, r := packPost(t, s.hncDir, p); c != 200 || r.Added.Fingerprints != 1 {
					t.Fatal(c, r)
				}
			}
			output.BumpCompiledFPGen()
			check("恢复后热重载", "douyin", "wechat")
		})
	}
}

func TestRulepackCatalogCompiledTooLarge(t *testing.T) {
	root, p := packFixture(t)
	if status, rep := packPost(t, root, p); status != 200 || !rep.OK {
		t.Fatal(status, rep)
	}
	if err := exportCompiledFPForDPID(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "run", "dpi_fp_compiled.json")
	original := packRead(t, path)
	f := rpImportedFPFile{Schema: 1}
	for i := 0; i < 18000; i++ {
		f.Entries = append(f.Entries, rulepackFP{
			JA4: fmt.Sprintf("t13d1516h2_%012x_bbbbbbbbbbbb", i), Port: "443", ALPN: strings.Repeat("x", 32),
			AppID: "reader", App: "阅读", Category: "video", Purity: 1, Support: 100, Source: "rulepack:测试@2026-10-04",
		})
	}
	raw, err := rpMarshalBounded(f, rpFPMaxBytes, false)
	if err != nil {
		t.Fatal(err)
	}
	rpWrite(t, fpImportedPath(root), string(raw))
	if err := exportCompiledFPForDPID(root, time.Now()); err == nil || !bytes.Equal(original, packRead(t, path)) || !bytes.Equal(raw, packRead(t, fpImportedPath(root))) {
		t.Errorf("编译超限导致源文件或上次可用版本异常，错误为 %v", err)
	}
	output.SetCompiledFPPath(filepath.Join(root, "run"))
	if app, ok := output.MatchCompiledEncrypted(rpJA4Good, "", "", "", nil, "", 0); !ok || app.AppID != rpImportedID(p.Fingerprints[0].AppID) {
		t.Fatalf("上次编译文件已无法匹配 %+v", app)
	}
}

func TestRulepackCatalogDirectExactDomain(t *testing.T) {
	s := correctionServer(t)
	p := rpBase()
	p.DomainRules = []rulepackDomain{{
		ID: "forwarded", App: "阅读", Category: "video", Suffixes: []string{"*.Reader.Example."},
		Matchers: []output.RuleDomainMatcher{
			{Type: "exact_domain", Value: "Only.Example."},
			{Type: "exact_domain", Value: "*.Wrong.Example."},
		},
	}}
	status, rep := packPost(t, s.hncDir, p)
	if status != 200 || !rep.OK || rep.Added.Suffixes != 2 || rep.Skipped["bad_suffix"] != 1 {
		t.Errorf("精确域通配写法应被单独拒绝 HTTP=%d %+v", status, rep)
	}
	plan, err := output.PreviewRuleDir(rpRulesDir(s.hncDir), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range plan.Active {
		if row.ID == "imp_forwarded" {
			if !slices.Equal(row.Suffixes, []string{"reader.example"}) || !slices.Equal(row.ExactDomains, []string{"only.example"}) {
				t.Errorf("直接导入后的后缀 %v，精确域 %v", row.Suffixes, row.ExactDomains)
			}
			return
		}
	}
	t.Fatal("直接导入时丢失合法匹配器")
}

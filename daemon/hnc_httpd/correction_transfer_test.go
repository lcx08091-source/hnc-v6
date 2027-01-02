package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func correctedImport(t *testing.T, scope string) *server {
	t.Helper()
	s := correctionServer(t)
	p := rpBase()
	p.Fingerprints = []rulepackFP{
		{JA4: rpJA4Good, MatchScope: scope, AppID: "wechat", App: "微信", Category: "social"},
		{JA4: rpJA4Gen, Port: "443", ALPN: "h2", AppID: "wechat", App: "微信", Category: "social"},
	}
	if scope == "" {
		p.Fingerprints[0].Port, p.Fingerprints[0].ALPN = "443", "h2"
	}
	if code, r := packPost(t, s.hncDir, p); code != 200 || r.Added.Fingerprints != 2 {
		t.Fatal(code, r)
	}
	correctForTest(t, s, map[string]string{"app_id": "douyin", "ja4": rpJA4Good, "kinds": "ja4"})
	return s
}

func TestCorrectionBackup(t *testing.T) {
	const file = "dpi_user_rules.json"
	empty := map[string][]byte{file: []byte(`{"schema":1,"rules":[]}`)}
	t.Run("replace", func(t *testing.T) {
		s := correctedImport(t, "")
		root := s.hncDir
		original := packRead(t, dpiUserRulesPath(root))
		if err := exportCompiledFPForDPID(root, time.Now()); err != nil {
			t.Fatal(err)
		}
		output.SetCompiledFPPath(filepath.Join(root, "run"))
		check := func(want string) {
			t.Helper()
			rule, ok := dpiUserMatchJA4(rpJA4Good)
			if ok != (want == "douyin") || ok && rule.AppID != want {
				t.Errorf("期望归属 %s，当前手工纠正 %+v", want, rule)
			}
			got, _ := fpPredict(root, rpJA4Good, "h2", 443, "", time.Now())
			if got != "wechat" {
				t.Errorf("原导入指纹应保留微信，实际 %s", got)
			}
			app, ok := output.MatchCompiledEncrypted(rpJA4Good, "h2", "", "", nil, "", 0)
			if !ok || app.AppID != want {
				t.Errorf("采集器应匹配 %s，实际 %s", want, app.AppID)
			}
		}
		check("douyin")
		if _, err := restoreValidatedBackupBundle(root, empty, s); err != nil {
			t.Fatal(err)
		}
		output.BumpCompiledFPGen()
		check("wechat")
		if _, err := restoreValidatedBackupBundle(root, map[string][]byte{file: original}, s); err != nil {
			t.Fatal(err)
		}
		output.BumpCompiledFPGen()
		check("douyin")
	})
	t.Run("no-table", func(t *testing.T) {
		s := correctedImport(t, "")
		if _, err := restoreValidatedBackupBundle(s.hncDir, empty, s); err != nil {
			t.Fatal(err)
		}
		if rule, ok := dpiUserMatchJA4(rpJA4Good); ok {
			t.Errorf("空规则恢复后仍有手工纠正 %+v", rule)
		}
		if _, err := os.Stat(filepath.Join(s.hncDir, "run", "dpi_fp_compiled.json")); !os.IsNotExist(err) {
			t.Errorf("恢复时不应新建编译表 %v", err)
		}
	})
	t.Run("unknown-version", func(t *testing.T) {
		s, _ := newRestoreTarget(t)
		path := filepath.Join(s.hncDir, "run", "dpi_fp_compiled.json")
		const unknown = `{"version":2,"other":["保留"]}`
		rpWrite(t, path, unknown)
		if _, err := restoreValidatedBackupBundle(s.hncDir, map[string][]byte{"device_names.json": []byte("{}")}, s); err != nil {
			t.Fatalf("无关备份不应触发指纹刷新 %v", err)
		}
		if _, err := restoreBackupFiles(s.hncDir, empty, false); err != nil {
			t.Fatalf("离线恢复不应刷新编译表 %v", err)
		}
		src := t.TempDir()
		rpWrite(t, dpiUserRulesPath(src), string(empty[file]))
		reply := policyBackupPost(t, s, policyBundle(t, src))
		if reply["ok"] != true || reply["status"] != actionStatusPartial ||
			!strings.Contains(fmt.Sprint(reply["restored_files"]), file) || !strings.Contains(fmt.Sprint(reply["warnings"]), "立即蒸馏并同步热点") {
			t.Errorf("应报告恢复成功及重试方式 %v", reply)
		}
		if got := string(packRead(t, path)); got != unknown {
			t.Errorf("未知格式的编译表已被覆盖 %s", got)
		}
	})
}

func TestRulepackPriority(t *testing.T) {
	for _, tc := range []struct{ name, scope string }{{"exact", ""}, {"ja4", "ja4"}} {
		t.Run("manual-over-imported-"+tc.name, func(t *testing.T) {
			from, to := correctedImport(t, tc.scope), correctionServer(t)
			p := transferCorrections(t, from, to, true)
			if p.Counts.Fingerprints != 2 {
				t.Errorf("纠正项与独立导入项应各保留一条 %+v", p.Fingerprints)
			}
			for _, tc := range []struct{ ja4, alpn, want string }{
				{rpJA4Good, "h2", "douyin"},
				{rpJA4Good, "", "douyin"},
				{rpJA4Gen, "h2", "wechat"},
				{rpJA4Gen, "", ""},
			} {
				got, _ := fpPredict(to.hncDir, tc.ja4, tc.alpn, 443, "", time.Now())
				if got != tc.want {
					t.Errorf("转发 %s ALPN=%q 期望 %q，实际 %q", tc.ja4, tc.alpn, tc.want, got)
				}
			}
		})
	}
}

func TestRulepackPriorityLearned(t *testing.T) {
	const qtp = "qtp1_0123456789ab"
	for _, tc := range []struct{ mode, correction, fallback string }{
		{"manual", "douyin", "douyin"},
		{"generic", "wechat", ""},
		{"learned", "", ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			from := correctionServer(t)
			if tc.correction != "" {
				correctForTest(t, from, map[string]string{"app_id": tc.correction, "ja4": rpJA4Good, "kinds": "ja4"})
			}
			p := rpBase()
			p.Fingerprints = []rulepackFP{
				{JA4: rpJA4Good, ALPN: "h2", Port: "443", AppID: "wechat", App: "微信", Category: "social"},
				{JA4: rpJA4Good, ALPN: "h2", Port: "443", QTP: qtp, AppID: "wechat", App: "微信", Category: "social"},
			}
			if tc.mode == "learned" {
				p.Fingerprints[0].ALPN, p.Fingerprints[0].QTP = "h3", qtp
			}
			if code, r := packPost(t, from.hncDir, p); code != 200 || r.Added.Fingerprints != 2 {
				t.Fatal(code, r)
			}
			now := time.Now()
			rows := make([]fpFlowRec, 80)
			for i := range rows {
				rows[i] = fpFlowRec{Sport: 31000 + i, JA4: rpJA4Good, SNI: "v.douyin.com", App: "douyin", AppName: "抖音", Category: "video", ALPN: "h2"}
			}
			rows = append(rows, fpFlowRec{Sport: 32000, Proto: "udp", ALPN: "h2", JA4: rpJA4Good, QTP: qtp})
			st := correctionBindings(t, from, now, 0, rows...)
			owner, ok := st.attribute("udp|"+correctionClient+"|32000|"+correctionIP+"|443", nil, nil, now, fptMAC1)
			if !ok || owner.App.ID != "douyin" {
				t.Fatalf("发送端命中错误 %+v", owner)
			}
			if err := exportCompiledFPForDPID(from.hncDir, now); err != nil {
				t.Fatal(err)
			}
			output.SetCompiledFPPath(filepath.Join(from.hncDir, "run"))
			for _, q := range []string{"", qtp} {
				app, matched := output.MatchCompiledEncrypted(rpJA4Good, "h2", q, "", nil, "", 0)
				if !matched || app.AppID != owner.App.ID {
					t.Errorf("QTP=%q，连接归属 %q，采集器命中 %q", q, owner.App.ID, app.AppID)
				}
			}
			if tc.mode == "learned" {
				if app, ok := output.MatchCompiledEncrypted(rpJA4Good, "h3", qtp, "", nil, "", 0); !ok || app.AppID != "wechat" {
					t.Errorf("不同 ALPN 的导入项应独立命中，得到 %+v", app)
				}
				if app, ok := output.MatchCompiledEncrypted(rpJA4Good, "h3", "", "", nil, "", 0); ok {
					t.Errorf("缺少 QTP 的 h3 观测应保留未知，得到 %+v", app)
				}
			}
			summary := rulepackSummary(from.hncDir, now)
			if summary["exportable"].(rulepackCounts).Fingerprints != 1 || summary["imported"].(rulepackCounts).Fingerprints != 2 {
				t.Errorf("摘要应列出一条本机有效指纹和两条原始导入记录 %+v", summary)
			}
			for _, inc := range []bool{false, true} {
				to := correctionServer(t)
				p := transferCorrections(t, from, to, inc)
				count, h3 := 1, tc.fallback
				if inc && tc.mode == "learned" {
					count, h3 = 2, "wechat"
				}
				if p.Counts.Fingerprints != count {
					t.Errorf("应导出 %d 条有效指纹 %+v", count, p.Fingerprints)
				}
				if got, _ := fpPredict(to.hncDir, rpJA4Good, "h3", 443, qtp, now); got != h3 {
					t.Errorf("同一 JA4 的 h3 应匹配 %q，实际 %q", h3, got)
				}
				for _, q := range []string{"", qtp} {
					if got, _ := fpPredict(to.hncDir, rpJA4Good, "h2", 443, q, now); got != "douyin" {
						t.Errorf("QTP=%q，转发后期望抖音，实际 %s", q, got)
					}
				}
				if got, _ := fpPredict(to.hncDir, rpJA4Good, "", 8443, "", now); got != tc.fallback {
					t.Errorf("转发后其他端口应匹配 %q，实际 %q", tc.fallback, got)
				}
			}
		})
	}
}

func TestRulepackPriorityPortAndQTP(t *testing.T) {
	for _, mode := range []string{"local-port", "local-qtp", "imported-port", "generic"} {
		t.Run(mode, func(t *testing.T) {
			from := correctionServer(t)
			p := rpBase()
			p.Fingerprints = []rulepackFP{{JA4: fpqJA4, ALPN: "h3", Port: "443", QTP: fpqQTPA, AppID: "wechat", App: "微信", Category: "social"}}
			if mode == "imported-port" {
				p.Fingerprints[0].QTP = ""
			}
			if code, r := packPost(t, from.hncDir, p); code != 200 || r.Added.Fingerprints != 1 {
				t.Fatal(code, r)
			}
			now := time.Now()
			var rows []fpFlowRec
			for i := 0; i < 80; i++ {
				row := fpFlowRec{Proto: "udp", Sport: 31000 + i, JA4: fpqJA4, ALPN: "h3", App: "douyin", AppName: "抖音", SNI: "v.douyin.com", Category: "video"}
				if mode == "imported-port" {
					row.Dport = 8443
				}
				rows = append(rows, row)
				if mode == "imported-port" {
					continue
				}
				row.Sport, row.App, row.AppName, row.SNI = 33000+i, "wechat", "微信", "weixin.qq.com"
				switch mode {
				case "local-port":
					row.Dport = 8443
				case "local-qtp":
					row.QTP = fpqQTPB
				}
				rows = append(rows, row)
			}
			want, qtp := "douyin", fpqQTPA
			switch mode {
			case "generic":
				want = ""
			case "imported-port":
				want, qtp = "wechat", ""
			}
			rows = append(rows, fpFlowRec{Proto: "udp", Sport: 32000, JA4: fpqJA4, ALPN: "h3", QTP: qtp})
			st := correctionBindings(t, from, now, 0, rows...)
			fa, _ := st.attribute("udp|"+correctionClient+"|32000|"+correctionIP+"|443", nil, nil, now, fptMAC1)
			predicted, _ := fpPredict(from.hncDir, fpqJA4, "h3", 443, qtp, now)
			if err := exportCompiledFPForDPID(from.hncDir, now); err != nil {
				t.Fatal(err)
			}
			output.SetCompiledFPPath(filepath.Join(from.hncDir, "run"))
			compiled, _ := output.MatchCompiledEncrypted(fpqJA4, "h3", qtp, "", nil, "", 0)
			if fa.App.ID != want || predicted != want || compiled.AppID != want {
				t.Errorf("期望 %q，连接 %q，自评 %q，采集器 %q", want, fa.App.ID, predicted, compiled.AppID)
			}
		})
	}
}

func TestRulepackGenericQTPFallback(t *testing.T) {
	s := correctionServer(t)
	p := rpBase()
	p.Fingerprints = []rulepackFP{{JA4: fpqJA4, ALPN: "h3", Port: "443", AppID: "wechat", App: "微信", Category: "social"}}
	if code, r := packPost(t, s.hncDir, p); code != 200 || r.Added.Fingerprints != 1 {
		t.Fatal(code, r)
	}
	now := time.Now()
	if err := exportCompiledFPForDPID(s.hncDir, now); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.hncDir, "run", "dpi_fp_compiled.json")
	output.SetCompiledFPPath(filepath.Dir(path))
	if before, _ := output.MatchCompiledEncrypted(fpqJA4, "h3", fpqQTPA, "", nil, "", 0); before.AppID != "wechat" {
		t.Fatal("旧表未命中", before)
	}
	f := &fptFlows{boot: 1}
	for i := 0; i < 80; i++ {
		app, sni := "wechat", "weixin.qq.com"
		if i < 16 {
			app, sni = "douyin", "v.douyin.com"
		}
		f.addQUIC(correctionClient, 31000+i, correctionIP, sni, app, fpqQTPA, now.Unix())
	}
	queries := []string{fpqQTPA, fpqQTPB, ""}
	for i, q := range queries {
		f.addQUIC(correctionClient, 32000+i, correctionIP, "", "", q, now.Unix())
	}
	f.write(t, s.hncDir)
	st := fpFor(s.hncDir)
	st.tick(now, nil)
	clearSampleStores(s.hncDir)
	modeServe.recover(s.hncDir)
	output.BumpCompiledFPGen()
	for i, q := range queries {
		want := "wechat"
		if q == fpqQTPA {
			want = ""
		}
		fa, _ := st.attribute(fmt.Sprintf("udp|%s|%d|%s|443", correctionClient, 32000+i, correctionIP), nil, nil, now)
		predicted, _ := fpPredict(s.hncDir, fpqJA4, "h3", 443, q, now)
		compiled, _ := output.MatchCompiledEncrypted(fpqJA4, "h3", q, "", nil, "", 0)
		if fa.App.ID != want || predicted != want || compiled.AppID != want {
			t.Errorf("QTP=%q 期望 %q，连接 %q，自评 %q，采集器 %q", q, want, fa.App.ID, predicted, compiled.AppID)
		}
	}
	first, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	clearSampleStores(s.hncDir)
	modeServe.recover(s.hncDir)
	if next, err := os.Stat(path); err != nil || !os.SameFile(first, next) {
		t.Errorf("启动不应重写相同指纹表 %v", err)
	}
}

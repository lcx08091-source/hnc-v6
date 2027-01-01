package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func evalPlayerFixture(t *testing.T) string {
	t.Helper()
	dir := evalDir(t)
	dpiUserRulesReset()
	t.Cleanup(dpiUserRulesReset)
	t.Cleanup(func() { dpiEvalCache.Store(dpiEvalResult{}) })
	writeFileT(t, filepath.Join(dir, "run", "service.path"), dir)
	writePkgMap(t, dir, map[string]string{"test.player": "player"})
	writeRules(t, dir, map[string]string{"player": "播放器", "tencent_game": "腾讯游戏"})
	return dir
}

// 用同一条样本分别走在线学习归属和历史回算。单项能力不能替代综合判断。
func TestEvalNamedFlowConsistency(t *testing.T) {
	for _, tc := range []struct {
		name, sni           string
		count               int
		outer, fp, combined bool
	}{
		{"证据不足", "unlisted.example", 47, false, false, false},
		{"普通域名", "unlisted.example", 50, false, true, false},
		{"无域名", "", 50, false, true, true},
		{"公共外层", "cloudflare-ech.com", 50, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := evalPlayerFixture(t)
			at := time.Now()
			const ip = "203.0.113.73"
			f := &fptFlows{boot: 1}
			for i := 0; i < tc.count; i++ {
				f.add(fptMAC1, "192.168.43.20", 30000+i, "203.0.113.3", 443, fptJA4A, "known.example", "player", "video", at.Unix())
			}
			f.add(fptMAC1, "192.168.43.20", 31111, ip, 443, fptJA4A, tc.sni, "", "", at.Unix())
			f.recs[len(f.recs)-1].ECHOuter = tc.outer
			f.write(t, dir)
			names := map[string]ipName{}
			if tc.sni != "" {
				names[ip] = ipName{Client: fptMAC1, Name: tc.sni, Src: "sni"}
			}
			st := fpFor(dir)
			st.tick(at, names)
			online, matched := st.attribute("tcp|192.168.43.20|31111|"+ip+"|443", nil, names, at, fptMAC1)
			appendSample(t, dir, at, evalSample{Ts: at.Unix(), Pkg: "test.player", UID: 10123, SNI: tc.sni, JA4: fptJA4A, ALPN: "h2", DPort: 443, RIP: ip})
			res := evalDPI(dir, 1, at)
			fp, combined := res.Methods["fp"], res.Methods["combined"]
			if res.Samples != 1 || online.JA4 != fptJA4A || matched != tc.combined || (fp.Correct == 1) != tc.fp || (combined.Correct == 1) != matched || (combined.Predicted == 1) != matched || (!matched && (combined.Judged != 0 || len(res.TopUnknown) != 1)) || !strings.Contains(res.Note, "回算") {
				t.Fatalf("在线 %+v 命中 %v，单项 %+v，综合 %+v，说明 %q", online, matched, fp, combined, res.Note)
			}
		})
	}
}

func TestEvalCorrectionSnapshot(t *testing.T) {
	dir := evalPlayerFixture(t)
	s := newServer(dir)
	now := time.Date(2026, 11, 5, 12, 30, 0, 0, time.Local)
	at := now.Add(-15 * time.Minute)
	sample := evalSample{Ts: at.Unix(), Pkg: "test.player", UID: 10123, SNI: "iegcom.com", RuleID: "tencent_game", RIP: "203.0.113.73", DPort: 443}
	appendSample(t, dir, at, sample)
	check := func(want int, prev string) string {
		t.Helper()
		mem := evalGet(dir, 1, false, now)
		dpiEvalCache.Store(dpiEvalResult{})
		disk := evalGet(dir, 1, false, now)
		force := evalGet(dir, 1, true, now)
		for _, r := range []dpiEvalResult{mem, disk, force} {
			m := r.Methods["combined"]
			if !r.ready(1, now) || r.source == "" || r.source == prev || r.source != mem.source || r.GeneratedAt != now.Unix() || m.Judged != 1 || m.Correct != want || r.Methods["rule"].Correct != 0 {
				t.Fatalf("%v，期望综合正确 %d，得到 %+v，回算时间 %d，摘要 %q，前次摘要 %q", now, want, m, r.GeneratedAt, r.source, prev)
			}
		}
		now = now.Add(time.Second)
		return mem.source
	}
	tag := check(0, "")
	if res := actionDPICorrect(s, map[string]string{"app_id": "player", "app_name": "播放器", "name": sample.SNI, "kinds": "domain"}); !res.OK {
		t.Fatal(res)
	}
	tag = check(1, tag)
	if res := actionDPICorrectDel(s, map[string]string{"all": "true"}); !res.OK {
		t.Fatal(res)
	}
	tag = check(0, tag)
	rule := dpiUserRule{ID: "fix", Kind: "ip", Value: sample.RIP, Port: 443, AppID: "player", Expires: now.Add(time.Second).Unix()}
	if err := writeDPIUserRules(dir, []dpiUserRule{rule}); err != nil {
		t.Fatal(err)
	}
	tag = check(1, tag)
	// 过期瞬间模拟重启，先读上次回算的磁盘副本。
	dpiEvalCache.Store(dpiEvalResult{})
	tag = check(0, tag)
	// 缓存失效不能依赖用户规则的内存副本，损坏文件也不能当作无纠正。
	if err := os.WriteFile(dpiUserRulesPath(dir), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if r := evalGet(dir, 1, false, now); r.HistoryStatus != "partial" || r.ready(1, now) || r.source != "" {
		t.Errorf("纠正规则损坏仍返回完整缓存 %+v", r)
	}
	rule.Expires = 0
	if err := writeDPIUserRules(dir, []dpiUserRule{rule}); err != nil {
		t.Fatal(err)
	}
	dpiUserRulesReset()
	tag = check(1, tag)
	// 同长度同时间戳的就地更新也改变预测结果。
	path := dpiUserRulesPath(dir)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), "player", "otherx", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	tag = check(0, tag)
	// 本机样本没有客户端 MAC，热点设备的专属纠正不能影响它。
	rule.Scope, rule.MAC = "device", fptMAC1
	if err := writeDPIUserRules(dir, []dpiUserRule{rule}); err != nil {
		t.Fatal(err)
	}
	check(0, tag)
}

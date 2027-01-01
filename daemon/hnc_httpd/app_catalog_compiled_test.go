package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

// 对出厂目录逐项比对。只看总数无法发现一个缺失 ID 正好被说明条目补齐。
func TestAppCatalogCompiled(t *testing.T) {
	root := fptDir(t)
	dir := filepath.Join(root, "etc", "dpi_rules.d")
	if err := os.CopyFS(dir, os.DirFS("../../data/dpi_rules.d")); err != nil {
		t.Fatal(err)
	}
	plan, err := output.PreviewRuleDir(dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(root)
	resp := captureGETHandlerJSON(s.apiAppTime, "/api/app_time?days=1")
	cat := loadAppCatalog(root)
	api := map[string]string{}
	for _, g := range resp["categories"].([]any) {
		group := g.(map[string]any)
		for _, a := range group["apps"].([]any) {
			api[a.(map[string]any)["id"].(string)] = group["id"].(string)
		}
	}
	notes, ok := resp["informational_rule_ids"].([]any)
	if !ok || !slices.Contains(notes, any("tencent_game_family")) || slices.Contains(notes, any("tencent_game")) {
		t.Errorf("说明条目没有单列 %+v", notes)
	}
	count := 0
	for _, r := range plan.Active {
		if r.NoApp || r.ID == "" || strings.HasPrefix(r.ID, "_") || output.AppTier(r.Category) != output.TierApp {
			continue
		}
		count++
		a := cat.apps[r.ID]
		if a == nil || api[r.ID] != r.Category || a.Name != r.Name || !slices.Equal(a.Suffixes, r.Suffixes) || !slices.Equal(a.ExactDomains, r.ExactDomains) {
			t.Errorf("分类器与应用目录不一致 %s，目录 %+v，类别 %q", r.ID, a, api[r.ID])
		}
	}
	if len(api) != count || len(cat.apps) != count || api["tencent_game"] != "game" || api["tencent_game_family"] != "" {
		t.Errorf("分类器 %d 项，目录 %d 项，接口 %d 项，腾讯游戏 %q，说明条目 %q", count, len(cat.apps), len(api), api["tencent_game"], api["tencent_game_family"])
	}
	now := time.Now()
	x := connSources{apps: appControlsFile{CategoryBlocks: []categoryBlock{{MAC: fptMAC1, Category: "game", Ts: now.Unix()}}}}
	blocks, err := s.effectiveBlocks(x, now)
	if err != nil {
		t.Fatal(err)
	}
	dns := buildDNSBlockSet(expandConnBlockDomains(blocks), encdnsConf{}, nil)
	for host, want := range map[string]bool{"iegcom.com": true, "api.iegcom.com": true, "tencentgames.com": true, "myapp.com": false, "api.myapp.com": false} {
		if got := dns.match(fptMAC1, host); got != want {
			t.Errorf("游戏静态展开 %s 命中 %t，期望 %t", host, got, want)
		}
	}
}

func TestAppCatalogReloadContent(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "dpi_rules.d")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "99-local.json")
	stamp := time.Unix(1800000000, 0)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	check := func(domain string) {
		t.Helper()
		a := loadAppCatalog(root).apps["youtube"]
		if a == nil || !slices.Equal(a.Suffixes, []string{domain}) {
			t.Fatalf("期望 %s，得到 %+v", domain, a)
		}
	}
	const first = `{"rules":[{"id":"youtube","category":"video","domains":["one.example"]}]}`
	write(first)
	check("one.example")
	write(strings.Replace(first, "one.example", "two.example", 1))
	check("two.example")
	write("{")
	check("two.example")
	write(first)
	check("one.example")
}

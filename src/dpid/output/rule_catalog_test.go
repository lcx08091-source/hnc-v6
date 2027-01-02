package output

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 应用目录的预览必须与实际分类器逐项相同，尤其是外部覆盖与内建补全同时出现时。
func TestRuleCatalogRuntime(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "data", "dpi_rules.d")
	src := ruleSource{dir: dir}
	live := src.load(time.Now())
	if !strings.HasPrefix(live.version, "external-d:") {
		t.Fatalf("未能加载出厂规则 %q", live.version)
	}
	preview, err := PreviewRuleDir(dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Active) != len(live.rules) {
		t.Fatalf("预览 %d 条，运行时 %d 条", len(preview.Active), len(live.rules))
	}
	for i, rule := range live.rules {
		p := preview.Active[i]
		if rule.ID != p.ID || rule.Name != p.Name || rule.Category != p.Category || rule.appSignal() != p.AppSignal() || !slices.Equal(rule.Suffixes, p.Suffixes) || !slices.Equal(rule.ExactDomains, p.ExactDomains) {
			t.Errorf("第 %d 条，运行时 %q，预览 %q，匹配器或应用标识不同", i, rule.ID, p.ID)
		}
	}
	for host, want := range map[string]string{"iegcom.com": "tencent_game", "api.iegcom.com": "tencent_game", "tencentgames.com": "tencent_game_common", "myapp.com": "tencent_group"} {
		if r, ok := live.classifyHost(host); !ok || r.ID != want {
			t.Errorf("%s 实际归属 %q，期望 %q", host, r.ID, want)
		}
	}
}

func TestRuleCatalogLegacy(t *testing.T) {
	dir := t.TempDir()
	raw := []byte(`[{"id":"legacy_player","name":"旧播放器","category":"video","suffixes":["*.Legacy.Example.","*.com","*.203.0.113.2","x.*.example","*.*.example"],"matchers":[{"type":"exact_domain","value":"*.exact.example"}]}]`)
	if err := os.WriteFile(filepath.Join(dir, "99-user-custom.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if ValidateRuleSubset(raw) == nil {
		t.Fatal("未封装的本地旧规则不能作为新分包提交")
	}
	src := ruleSource{dir: dir}
	live := src.load(time.Now())
	for _, host := range []string{"legacy.example", "cdn.legacy.example"} {
		if r, ok := live.classifyHost(host); !ok || r.ID != "legacy_player" {
			t.Errorf("旧格式域名 %s 未被分类器识别，得到 %q", host, r.ID)
		}
	}
	preview, err := PreviewRuleDir(dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range preview.Active {
		if p.ID == "legacy_player" {
			if !slices.Equal(p.Suffixes, []string{"legacy.example"}) || len(p.ExactDomains) != 0 {
				t.Fatalf("旧格式扩大了匹配范围 %+v", p)
			}
			return
		}
	}
	t.Fatal("应用目录漏掉了旧规则")
}

// 超出原始记录上限时，现有目录按运行中分类器的实际截断结果展示。
// 新增导入仍须报错，避免把超量规则当作可全部启用。
func TestRuleCatalogRuntimeLimit(t *testing.T) {
	dir := t.TempDir()
	const item = `{"id":"head","category":"video","suffixes":["head.example"]}`
	const batch = 8192
	for i, left := 0, maxRawExternalRules; left > 0; i, left = i+1, left-batch {
		rules := strings.Repeat(item+",", min(left, batch)-1) + item
		if err := os.WriteFile(filepath.Join(dir, "10-"+strconv.Itoa(i)+".json"), []byte(`{"rules":[`+rules+`]}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tail := []byte(`{"rules":[{"id":"tail","category":"video","suffixes":["tail.example"]}]}`)
	if err := os.WriteFile(filepath.Join(dir, "50-tail.json"), tail, 0600); err != nil {
		t.Fatal(err)
	}
	src := ruleSource{dir: dir}
	live := src.load(time.Now())
	if r, ok := live.classifyHost("head.example"); !ok || r.ID != "head" {
		t.Fatalf("未加载上限内的应用 %+v", r.ID)
	}
	if r, ok := live.classifyHost("tail.example"); ok {
		t.Fatalf("意外加载超限应用 %s", r.ID)
	}
	var prev *RulePreview
	p, err := prev.Refresh(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.SourceByID["head"] == "" || p.SourceByID["tail"] != "" || len(live.rules) != len(p.Active) {
		t.Fatalf("容量边界的规则集不同 %+v", p.SourceByID)
	}
	// 普通预演供导入前后对照，不能复用目录展示的截断策略。
	for _, name := range []string{"", "50-tail.json"} {
		if _, err := PreviewRuleDir(dir, name, tail); err == nil || !strings.Contains(err.Error(), "原始条目上限") {
			t.Fatalf("严格预演 %q 未报告容量超限，得到 %v", name, err)
		}
	}
	if err := os.Remove(filepath.Join(dir, "50-tail.json")); err != nil {
		t.Fatal(err)
	}
	atLimit, err := PreviewRuleDir(dir, "", nil)
	if err != nil || atLimit.SourceByID["head"] == "" || len(atLimit.Active) != len(live.rules) {
		t.Fatalf("恰好达到上限时应通过预演，得到 %v，来源 %v", err, atLimit.SourceByID)
	}
}

func TestRuleMergeBase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "99-user-custom.json")
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{`{"rules":[]}`, true},
		{`{"rules":null}`, false},
		{`{"nested":{"rules":[]}}`, false},
		{`{"rules":[{"id":"inert"}]}`, false},
		{`{"rules":[]`, false},
	} {
		if err := os.WriteFile(path, []byte(tc.raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := CheckRuleMergeBase(path); (err == nil) != tc.ok {
			t.Errorf("已有目标 %s，校验错误 %v", tc.raw, err)
		}
		if CheckRuleFile(path) == nil || ValidateRuleSubset([]byte(tc.raw)) == nil {
			t.Errorf("仍须拒绝没有匹配器的新上传 %s", tc.raw)
		}
	}
}

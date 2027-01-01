package output

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 使用常驻进程的真实加载器复核预编译结果，包括挂靠、出厂分包、内置规则与用户规则优先级。
func TestRulePreviewMatchesColdAndHot(t *testing.T) {
	dir := t.TempDir()
	files, err := filepath.Glob("../../../data/dpi_rules.d/*.json")
	if err != nil || len(files) == 0 {
		t.Fatal("未找到出厂分包", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		writeRule650(t, dir, filepath.Base(f), string(raw))
	}
	now := time.Unix(1800000000, 0)
	src := ruleSource{dir: dir}
	src.load(now)
	const name = "_imported.json"
	var rs []externalRule
	for i := 0; i < 1000; i++ {
		rs = append(rs, externalRule{ID: fmt.Sprintf("imp_reader_%04d", i), Category: "game", App: fmt.Sprintf("阅读%d", i), Suffixes: []string{fmt.Sprintf("r%d.book.example", i)}})
	}
	rs = append(rs, externalRule{ID: "imp_more", Category: "game", Suffixes: []string{"attach.book.example"}, ParentRuleID: rs[0].ID})
	raw, err := json.Marshal(externalRuleFile{Rules: rs})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PreviewRuleDir(dir, name, raw)
	if err != nil || len(plan.Excluded) == 0 || plan.Attached["imp_more"] != rs[0].ID {
		t.Fatal(err, plan.Attached, len(plan.Excluded))
	}
	if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
		t.Fatal("预检改动了有效目录")
	}
	writeRule650(t, dir, name, string(raw))
	check := func(plan RulePreview) {
		t.Helper()
		now = now.Add(ruleRefreshEvery)
		hot, cold := src.load(now), (&ruleSource{dir: dir}).load(now)
		skipped := map[string]bool{}
		for _, id := range plan.Excluded {
			skipped[id] = true
		}
		for i, r := range rs {
			want := r.ID
			if i == 1000 {
				want = rs[0].ID
			}
			if skipped[want] {
				want = ""
			}
			assertRule650(t, hot, r.Suffixes[0], want)
			assertRule650(t, cold, r.Suffixes[0], want)
		}
		if len(hot.rules) != len(plan.Active) {
			t.Fatal(len(hot.rules), len(plan.Active))
		}
		for i, r := range hot.rules {
			if plan.Active[i].ID != r.ID {
				t.Fatalf("编译顺序不符 %d %s %s", i, r.ID, plan.Active[i].ID)
			}
		}
	}
	check(plan)
	const own = "99-user-custom.json"
	writeRule650(t, dir, own, ruleBody650("own", "user.book.example"))
	with, err := PreviewRuleDir(dir, "", nil)
	if err != nil || len(with.Excluded) != len(plan.Excluded)+1 {
		t.Fatal(err, len(with.Excluded))
	}
	check(with)
	if err := os.Remove(filepath.Join(dir, own)); err != nil {
		t.Fatal(err)
	}
	restored, err := PreviewRuleDir(dir, "", nil)
	if err != nil || len(restored.Excluded) != len(plan.Excluded) {
		t.Fatal(err, len(restored.Excluded))
	}
	check(restored)
}

func TestRulePreviewInterrupted(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "dpi_rules.d")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	const name = "_imported.json"
	writeRule650(t, dir, name, ruleBody650("old", "old.book.example"))
	src := &ruleSource{dir: dir}
	now := time.Unix(1800000000, 0)
	assertRule650(t, src.load(now), "old.book.example", "old")
	stage := filepath.Join(root, ".dpi_rulepack_v1")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(stage, "pending")
	if err := os.WriteFile(marker, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	writeRule650(t, dir, name, ruleBody650("next", "new.book.example"))
	now = now.Add(ruleRefreshEvery)
	hot, cold := src.load(now), (&ruleSource{dir: dir}).load(now)
	assertRule650(t, hot, "old.book.example", "old")
	assertRule650(t, hot, "new.book.example", "")
	assertRule650(t, cold, "new.book.example", "")
	if _, err := PreviewRuleDir(dir, "", nil); err == nil {
		t.Fatal("事务中途不应展示未提交的规则")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	assertRule650(t, src.load(now.Add(ruleRefreshEvery)), "new.book.example", "next")
}

func TestGeneratedRulePublication(t *testing.T) {
	etc := t.TempDir()
	dir := filepath.Join(etc, "dpi_rules.d")
	old := filepath.Join(etc, ".dpi_rules_sync.old.42")
	for _, name := range []string{autoExpandOutFile, autoPromotedOutFile} {
		t.Run(name, func(t *testing.T) {
			raw := []byte(`{"rules":[{"id":"book","_apex":"reader.test","suffixes":["api.reader.test"]}]}`)
			if err := writeGeneratedRules(dir, name, raw); err != nil {
				t.Fatal(err)
			}
			release, err := LockRuleDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(dir, old); err != nil {
				release()
				t.Fatal(err)
			}
			if _, err := loadGeneratedRules(dir, name); err == nil {
				t.Error("同步换目录时把旧分包当成空库")
			}
			if err := writeGeneratedRules(dir, name, []byte("{}")); err == nil {
				t.Error("同步换目录时仍写入")
			}
			release()
			if _, err := loadGeneratedRules(dir, name); err == nil {
				t.Fatal("中断后当成空库")
			}
			release, err = LockRuleDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			release()
			loaded, err := loadGeneratedRules(dir, name)
			want := "api.reader.test"
			if name == autoPromotedOutFile {
				want = "reader.test"
			}
			if err != nil || loaded[want].ID != "book" {
				t.Fatal("未恢复原件", err, loaded)
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(`{"rules":null}`), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadGeneratedRules(dir, name); err == nil {
				t.Error("无效分包当成空库")
			}
		})
	}
}

package output

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeRule650(t *testing.T, dir, name, body string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	// 同一 inode、相同长度和相同时间也要能识别更新。
	stamp := time.Unix(1700000000, 0)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
}

func ruleBody650(id, host string) string {
	return fmt.Sprintf(`{"rules_version":%q,"rules":[{"id":%q,"domains":[%q]}]}`, id, id, host)
}

func assertRule650(t *testing.T, got loadedRules, host, want string) {
	t.Helper()
	match, ok := got.classifyHost(host)
	if (want != "") != ok || match.ID != want {
		t.Fatalf("%s 在 %q 命中 %q，期望 %q", host, got.version, match.ID, want)
	}
}

func TestRuleReloadFailure650(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"零字节", ""},
		{"截断", `{"rules":[`},
		{"错误类型", `{"rules":"bad"}`},
		{"缺少规则", `{}`},
		{"空值", `{"rules":null}`},
		{"普通分包空数组", `{"rules":[]}`},
		{"无法编译", `{"rules":[{"id":"bad","suffixes":["*"]}]}`},
		{"超限", strings.Repeat(" ", externalRulesSubsetMaxBytes+1)},
		{"目录", ""},
		{"符号链接", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &ruleSource{dir: t.TempDir()}
			now := time.Unix(1800000000, 0)
			writeRule650(t, src.dir, "10.json", ruleBody650("old_a", "a.example"))
			writeRule650(t, src.dir, "20.json", ruleBody650("old_b", "b.example"))
			old := src.load(now)
			assertRule650(t, old, "b.example", "old_b")
			writeRule650(t, src.dir, "10.json", ruleBody650("new_a", "a.example"))
			path := filepath.Join(src.dir, "20.json")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "目录":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "符号链接":
				if err := os.Symlink("10.json", path); err != nil {
					t.Fatal(err)
				}
			default:
				writeRule650(t, src.dir, "20.json", tc.body)
			}
			InvalidateRuleCache()
			kept := src.load(now)
			if kept.seq != old.seq || kept.version != old.version || kept.index != old.index {
				t.Fatalf("坏分包替换了上次快照 %q → %q", old.version, kept.version)
			}
			assertRule650(t, kept, "a.example", "old_a")
			assertRule650(t, kept, "b.example", "old_b")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			writeRule650(t, src.dir, "20.json", ruleBody650("new_b", "b.example"))
			failed := src.current.Load()
			if src.load(now.Add(ruleRefreshEvery-time.Nanosecond)).seq != old.seq || src.current.Load() != failed {
				t.Fatal("失败后未按刷新间隔退避")
			}
			repaired := src.load(now.Add(ruleRefreshEvery))
			assertRule650(t, repaired, "a.example", "new_a")
			assertRule650(t, repaired, "b.example", "new_b")
			assertRule650(t, old, "a.example", "old_a")
			if repaired.version != "external-d:new_a,new_b" || repaired.seq == old.seq {
				t.Fatalf("修复后未完整重载 %q", repaired.version)
			}
		})
	}
}

func TestRuleColdAndRemoval650(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dpi_rules.d")
	src := &ruleSource{dir: dir}
	now := time.Unix(1800000000, 0)
	refresh := func() loadedRules {
		now = now.Add(ruleRefreshEvery)
		return src.load(now)
	}
	if refresh().seq != fallbackRules.seq {
		t.Fatal("冷启动缺目录应使用内置规则")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeRule650(t, dir, "20-bad.json", "{")
	if refresh().seq != fallbackRules.seq {
		t.Fatal("冷启动无可用分包应使用内置规则")
	}
	writeRule650(t, dir, "10.json", ruleBody650("base", "a.example"))
	writeRule650(t, dir, "30-meta.json", `{"rules":[{"id":"meta","suffixes":[]}]}`)
	assertRule650(t, refresh(), "a.example", "base")
	const custom = "99-user-custom.json"
	writeRule650(t, dir, custom, ruleBody650("user", "a.example"))
	assertRule650(t, refresh(), "a.example", "user")
	writeRule650(t, dir, custom, `{"rules":null}`)
	assertRule650(t, refresh(), "a.example", "user")
	// 发现页删除最后一条用户规则会明确写入空数组。
	writeRule650(t, dir, custom, `{"rules_version":"user-20261229","rules":[]}`)
	assertRule650(t, refresh(), "a.example", "base")
	writeRule650(t, dir, custom, ruleBody650("user", "a.example"))
	assertRule650(t, refresh(), "a.example", "user")
	if err := os.Remove(filepath.Join(dir, custom)); err != nil {
		t.Fatal(err)
	}
	assertRule650(t, refresh(), "a.example", "base")
	writeRule650(t, dir, custom, "{")
	assertRule650(t, refresh(), "a.example", "base")
	// 同步脚本交换目录时，源目录可暂时消失。
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	assertRule650(t, refresh(), "a.example", "base")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if refresh().seq != fallbackRules.seq {
		t.Fatal("目录稳定为空应撤销所有外部规则")
	}
	writeRule650(t, dir, "10.json", "{")
	assertRule650(t, refresh(), "a.example", "")
	writeRule650(t, dir, "10.json", ruleBody650("next", "a.example"))
	assertRule650(t, refresh(), "a.example", "next")
	writeRule650(t, dir, "10.json", ruleBody650("last", "a.example"))
	assertRule650(t, refresh(), "a.example", "last")
}

func TestRuleConcurrentReload650(t *testing.T) {
	src := &ruleSource{dir: t.TempDir()}
	now := time.Unix(1800000000, 0)
	writeRule650(t, src.dir, "10.json", ruleBody650("a0", "a.example"))
	writeRule650(t, src.dir, "20.json", ruleBody650("b0", "b.example"))
	first := src.load(now)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 6 {
		wg.Go(func() {
			<-start
			for range 500 {
				s := src.load(now)
				a, _ := s.classifyHost("a.example")
				b, _ := s.classifyHost("b.example")
				if len(a.ID) < 2 || len(b.ID) < 2 || a.ID[1:] != b.ID[1:] ||
					s.version != "external-d:"+a.ID+","+b.ID || s.index.rulesSeq != s.seq {
					t.Errorf("并发读取看到了不完整快照 %q / %q / %q", s.version, a.ID, b.ID)
					return
				}
			}
		})
	}
	close(start)
	defer wg.Wait()
	for i := 1; i <= 10; i++ {
		writeRule650(t, src.dir, "20.json", "{")
		writeRule650(t, src.dir, "10.json", ruleBody650(fmt.Sprintf("a%d", i), "a.example"))
		InvalidateRuleCache()
		assertRule650(t, src.load(now), "a.example", fmt.Sprintf("a%d", i-1))
		writeRule650(t, src.dir, "20.json", ruleBody650(fmt.Sprintf("b%d", i), "b.example"))
		InvalidateRuleCache()
		assertRule650(t, src.load(now), "b.example", fmt.Sprintf("b%d", i))
	}
	assertRule650(t, first, "a.example", "a0")
}

func TestRuleDirectoryChangedDuringLoad650(t *testing.T) {
	for _, change := range []string{"等长覆盖", "新增", "删除", "交换目录"} {
		t.Run(change, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "dpi_rules.d")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			src := &ruleSource{dir: dir}
			now := time.Unix(1800000000, 0)
			writeRule650(t, dir, "10.json", ruleBody650("old", "a.example"))
			old := src.load(now)
			writeRule650(t, dir, "10.json", ruleBody650("new", "a.example"))
			before, err := scanRuleDir(dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			// 在两轮读取中间确定地修改目录，不依赖调度器抢占时机。
			switch change {
			case "等长覆盖":
				writeRule650(t, dir, "10.json", ruleBody650("end", "a.example"))
			case "新增":
				writeRule650(t, dir, "20.json", ruleBody650("add", "b.example"))
			case "删除":
				if err := os.Remove(filepath.Join(dir, "10.json")); err != nil {
					t.Fatal(err)
				}
			case "交换目录":
				if err := os.Rename(dir, dir+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				writeRule650(t, dir, "10.json", ruleBody650("new", "a.example"))
			}
			next := *src.current.Load()
			if err := src.compileDir(before, &next); err == nil || next.index != old.index || next.seq != old.seq {
				t.Fatalf("目录变化时接纳了不一致的快照 %q，错误 %v", next.version, err)
			}
			assertRule650(t, next.loadedRules, "a.example", "old")
			stable := src.load(now.Add(ruleRefreshEvery))
			want := map[string]string{"等长覆盖": "end", "新增": "new", "删除": "", "交换目录": "new"}
			assertRule650(t, stable, "a.example", want[change])
		})
	}
}

// 使用出厂规则测量普通命中与五秒兜底检查。两种路径都应复用现有索引。
func BenchmarkRuleSourceStable650(b *testing.B) {
	for _, step := range []time.Duration{0, ruleRefreshEvery} {
		b.Run(step.String(), func(b *testing.B) {
			src := &ruleSource{dir: filepath.Join(testDataDir, "dpi_rules.d")}
			now := time.Unix(1800000000, 0)
			first := src.load(now)
			if first.seq == fallbackRules.seq {
				b.Fatal("未加载出厂规则")
			}
			b.ReportAllocs()
			for b.Loop() {
				now = now.Add(step)
				if src.load(now).index != first.index {
					b.Fatal("规则不变却重复编译")
				}
			}
		})
	}
}

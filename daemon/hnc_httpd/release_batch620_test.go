package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// 仅在临时副本里、候选已通过校验和 fsync 之后换主。无需 goroutine 抢时序，
// 也不在生产脚本中留测试入口。原始配置、接管者和所有链接都位于临时目录。
func TestReleaseBatch620(t *testing.T) {
	bin := filepath.Join("..", "..", "bin")
	script, err := os.ReadFile(filepath.Join(bin, "hnc_json"))
	if err != nil {
		t.Fatal(err)
	}
	guard, err := os.ReadFile(filepath.Join(bin, "json_guard.sh"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(script), "\n")
	hook := -1
	batch := false
	for i, line := range lines {
		if line == "set_device_batch() {" {
			batch = true
		}
		if batch && strings.HasPrefix(strings.TrimSpace(line), `fsync_file "$tmp" `) {
			hook = i
			break
		}
	}
	if hook < 0 {
		t.Fatal("缺少批量提交的 fsync 注入点")
	}
	lines[hook] += `
  . "$HNC_BASE/after-sync"
  printf '%s\n' "$$" > "$HNC_BASE/reached"
`
	const mac = "aa:bb:cc:dd:ee:05"
	const initial = `{"devices":{"AA:BB:CC:DD:EE:05":{"mark_id":6,"delay_ms":20,"custom":{"mark_id":6}},"aa:bb:cc:dd:ee:06":{"mark_id":7}}}`
	changed := strings.Replace(initial, `"delay_ms":20`, `"delay_ms":21`, 1)
	for _, tc := range []struct{ name, inject string }{
		{"release", ":"},
		{"ordinary", ":"},
		{"new-lock", `mv "$LOCKDIR" "$LOCKDIR.old"; mkdir "$LOCKDIR"
echo "$$" > "$LOCKDIR/pid"; echo new > "$LOCKDIR/ts"`},
		{"new-pid", `echo "$NEXT_PID" > "$LOCKDIR/pid"; echo new > "$LOCKDIR/ts"`},
		{"pid-link", `mv "$LOCKDIR/pid" "$HNC_BASE/owner"; ln -s "$HNC_BASE/owner" "$LOCKDIR/pid"`},
		{"content", `cat "$HNC_BASE/new" > "$target"`},
		{"target-link", `mv "$target" "$HNC_BASE/other"; ln -s "$HNC_BASE/other" "$target"`},
		{"restore", `mkdir "$target_dir/.hnc-restore-v1"; : > "$target_dir/.hnc-restore-v1/pending"`},
		{"candidate-link", `mv "$tmp" "$HNC_BASE/other"; ln -s "$HNC_BASE/other" "$tmp"`},
		{"data-link", `mv "$target_dir" "$HNC_BASE/old"; mkdir "$HNC_BASE/foreign"; ln -s "$HNC_BASE/foreign" "$target_dir"
cp "$HNC_BASE/old/rules.json" "$target"; echo keep > "$tmp"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := func(name string) string { return filepath.Join(dir, name) }
			read := func(name string) string {
				t.Helper()
				b, err := os.ReadFile(path(name))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			rules := path("data/rules.json")
			writeFileT(t, rules, initial)
			writeFileT(t, path("new"), changed)
			writeFileT(t, path("bin/hnc_json"), strings.Join(lines, "\n"))
			writeFileT(t, path("bin/json_guard.sh"), string(guard))
			writeFileT(t, path("after-sync"), tc.inject+"\n")
			args := []string{path("bin/hnc_json"), "release-device-batch", rules, mac, "6",
				fmt.Sprintf("%x", sha256.Sum256([]byte(initial))), "mark_id", "0", "auto"}
			if tc.name == "ordinary" {
				args = []string{args[0], "set-device-batch", rules, mac}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "sh", append(args, "delay_ms", "0", "auto")...)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C", "HNC=" + dir, "TMPDIR=" + dir, fmt.Sprintf("NEXT_PID=%d", os.Getpid())}
			out, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			if _, e := os.Stat(path("reached")); e != nil {
				t.Fatalf("未经过同步后的注入点: %v %s", err, out)
			}
			pid := read("reached")
			actual := read("data/rules.json")
			if tc.name == "ordinary" || tc.name == "release" {
				if err != nil {
					t.Fatalf("正常提交失败: %v %s", err, out)
				}
				want := strings.Replace(initial, `"delay_ms":20`, `"delay_ms":0`, 1)
				if tc.name == "release" {
					want = strings.Replace(want, `"mark_id":6`, `"mark_id":0`, 1)
				}
				var gotDoc, wantDoc any
				if json.Unmarshal([]byte(actual), &gotDoc) != nil || json.Unmarshal([]byte(want), &wantDoc) != nil || !reflect.DeepEqual(gotDoc, wantDoc) {
					t.Fatalf("提交字段或其他设备有误: %s", actual)
				}
			} else {
				if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 {
					t.Errorf("应拒绝提交，实际为 %v %s", err, out)
				}
				want := initial
				if tc.name == "content" {
					want = changed
				}
				if actual != want {
					t.Errorf("覆盖了接管者的配置: %s", actual)
				}
			}
			switch tc.name {
			case "new-lock", "new-pid":
				if tc.name == "new-pid" {
					pid = fmt.Sprintf("%d\n", os.Getpid())
				}
				if read("run/json.lock/pid") != pid || read("run/json.lock/ts") != "new\n" {
					t.Error("破坏了接管者的锁")
				}
			case "pid-link":
				if _, e := os.Readlink(path("run/json.lock/pid")); e != nil || read("owner") != pid {
					t.Error("误删了锁链接或所有者")
				}
			default:
				if _, e := os.Lstat(path("run/json.lock")); !os.IsNotExist(e) {
					t.Error("未释放自己的锁")
				}
			}
			switch tc.name {
			case "target-link":
				if link, e := os.Readlink(rules); e != nil || link != path("other") || read("other") != initial {
					t.Error("替换或改写了新链接")
				}
			case "data-link":
				if read("old/rules.json") != initial || read("foreign/.rules.json.hnc_json_batch."+strings.TrimSpace(pid)) != "keep\n" {
					t.Error("改写了原目录或误删接管者的文件")
				}
			case "candidate-link":
				if _, e := os.Readlink(rules); e == nil {
					t.Error("将链接发布为规则")
				}
				if _, e := os.Stat(path("other")); e != nil {
					t.Error("删除了链接目标")
				}
			case "restore":
				if _, e := os.Stat(path("data/.hnc-restore-v1/pending")); e != nil {
					t.Error("误删恢复记录")
				}
			}
		})
	}
}

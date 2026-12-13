//go:build !android

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 运行真实 ./bin/hnc_json + 看门狗维护入口。仅在私有临时目录操作，
// fsync 替身故意移走目录模拟提交中断，保留写入时的 inode，不发送信号。
func TestRuleCandidate620(t *testing.T) {
	for _, fault := range []string{"中断", "生成中换文件", "同内容换文件", "原地改写", "丢失凭据", "规则损坏", "规则丢失", "提交前改写", "正常发布", "描述符不可读"} {
		t.Run(fault, func(t *testing.T) {
			clock := &fakeClock{now: time.Now()}
			withFakeEnv(t, clock, newActionRec())
			root := t.TempDir()
			old := wdLogPath
			wdLogPath = filepath.Join(root, "watchdog.log")
			t.Cleanup(func() { wdLogPath = old })
			natRunDir = filepath.Join(root, "run")
			natDataDir = filepath.Join(root, "data")
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			read := func(path string) string { t.Helper(); b, err := os.ReadFile(path); must(err); return string(b) }
			for _, name := range []string{"run", "data", "mock", "net/test0", "bin"} {
				must(os.MkdirAll(filepath.Join(root, name), 0700))
			}
			for _, name := range []string{"hnc_json", "hnc_env.sh", "json_guard.sh"} {
				b := read(filepath.Join("../../../../bin", name))
				must(os.WriteFile(filepath.Join(root, "bin", name), []byte(b), 0600))
			}
			const mac = "aa:bb:cc:dd:ee:01"
			const first = `{"version":1,"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":7}}}`
			rules := filepath.Join(natDataDir, "rules.json")
			legacy := filepath.Join(natDataDir, ".rules.json.hnc_json_del.1234")
			must(os.WriteFile(rules, []byte(first), 0600))
			must(os.WriteFile(legacy, []byte("legacy"), 0600))
			must(os.WriteFile(filepath.Join(natDataDir, "devices.json"), []byte("{}"), 0600))
			must(os.WriteFile(filepath.Join(natRunDir, "hnc_state"), []byte("ACTIVE:test0\n"), 0600))
			must(os.WriteFile(filepath.Join(root, "net/test0/ifindex"), []byte("8\n"), 0600))
			const syncStub = `#!/bin/sh
set -eu
[ "$1" = fsync ] || exit 1
case "$MODE" in
   正常发布|描述符不可读) exit 0 ;;
   提交前改写) printf '%s\n' '{"version":2,"devices":{}}' > "$2" ;;
   *) stage=${2%/*}; printf '%s\n' "$2" > "$HNC/trace"; mv "$stage" "$HNC/hold" ;;
esac
`
			must(os.WriteFile(filepath.Join(root, "mock/busybox"), []byte(syncStub), 0700))
			if fault == "生成中换文件" {
				must(os.WriteFile(filepath.Join(root, "mock/sha256sum"), []byte(`#!/bin/sh
set -eu
if [ "${1:-}" = /proc/self/fd/7 ]; then
    dest=$(readlink /proc/self/fd/7)
    cp "$dest" "$dest.new"; chmod 600 "$dest.new"; mv "$dest.new" "$dest"
    printf '%s\n' "$dest" > "$HNC/trace"
fi
exec /usr/bin/sha256sum "$@"
`), 0700))
			}
			if fault == "描述符不可读" {
				must(os.WriteFile(filepath.Join(root, "mock/stat"), []byte(`#!/bin/sh
case "$*" in */proc/self/fd/7*) exit 1;; esac
exec /usr/bin/stat "$@"
`), 0700))
			}
			call := func(args ...string) (string, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, "/bin/sh", append([]string{filepath.Join(root, "bin/hnc_json")}, args...)...)
				cmd.Env = []string{"HNC=" + root, "HNC_DIR=" + root, "HNC_TEST_MODE=1", "HNC_SYS_NET=" + filepath.Join(root, "net"), "MODE=" + fault, "PATH=" + filepath.Join(root, "mock") + ":/usr/bin:/bin"}
				out, err := cmd.CombinedOutput()
				return strings.TrimSpace(string(out)), err
			}
			generation, err := call("device-generation", rules, "7", "test0")
			must(err)
			out, err := call("del-device", rules, mac, generation)
			backups, x := filepath.Glob(filepath.Join(natDataDir, ".json_backups/rules.json.*.bak"))
			must(x)
			if len(backups) != 1 || read(backups[0]) != first {
				t.Fatalf("原件备份失效，%s", out)
			}
			if fault == "正常发布" || fault == "描述符不可读" {
				if err != nil || strings.Contains(read(rules), mac) {
					t.Fatalf("删除未提交，%v %s", err, out)
				}
				left, x := filepath.Glob(filepath.Join(natDataDir, ".hnc-json-del.*"))
				must(x)
				if len(left) != 0 {
					t.Fatalf("正常提交残留 %v", left)
				}
				if fault == "描述符不可读" && !strings.Contains(out, "recovery") {
					t.Fatalf("缺少降级提示 %q", out)
				}
				return
			}
			if err == nil || read(rules) != first {
				t.Fatalf("异常候选被发布：%s", out)
			}
			if fault == "提交前改写" {
				if !strings.Contains(out, "private candidate changed") {
					t.Fatalf("未识别改写：%s", out)
				}
				return
			}
			candidate := strings.TrimSpace(read(filepath.Join(root, "trace")))
			dir := filepath.Dir(candidate)
			if filepath.Dir(dir) != natDataDir {
				t.Fatalf("候选不在私有目录 %q", candidate)
			}
			if fault != "生成中换文件" {
				must(os.Rename(filepath.Join(root, "hold"), dir))
			}
			owner := filepath.Join(dir, "owner")
			if !strings.HasPrefix(read(owner), "hnc-json-del-v1 ") {
				t.Fatal("缺少生成凭据")
			}
			switch fault {
			case "同内容换文件":
				must(os.WriteFile(candidate+".new", []byte(read(candidate)), 0600))
				must(os.Rename(candidate+".new", candidate))
			case "原地改写":
				must(os.WriteFile(candidate, []byte(strings.Replace(read(candidate), ":1", ":2", 1)), 0600))
			case "丢失凭据":
				must(os.Remove(owner))
			case "规则损坏":
				must(os.WriteFile(rules, []byte(`{"a":1,"a":2}`), 0600))
			case "规则丢失":
				must(os.Remove(rules))
			}
			ls := newLoopState()
			clock.now = clock.now.Add(logRotateInterval + time.Minute)
			ls.tick(wdState{kind: stateUnavailable})
			_, err = os.Lstat(candidate)
			if fault == "中断" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("未回收中断的候选 %v", err)
				}
				if _, err = os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("目录仍在 %v", err)
				}
			} else {
				must(err)
			}
			if read(legacy) != "legacy" || read(backups[0]) != first {
				t.Fatal("触及历史文件或备份")
			}
		})
	}
}

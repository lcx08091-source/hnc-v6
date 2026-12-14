//go:build linux || android

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 与 apply_app_qos.sh 使用同一 tc_lock_enter 和 tc_save_marker。
// 在临时目录发布占用记录，不加载设备命令或调用实际网络。
func TestNativeMarkHandoff620(t *testing.T) {
	for _, mode := range []string{"before_firewall", "during_tc", "handoff", "other_slot", "unreadable", "limit_owner"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			run := func(name string) string { return filepath.Join(dir, "run", name) }
			raw, e := os.ReadFile(filepath.Join("..", "..", "bin", "tc_ownership.sh"))
			if e != nil {
				t.Fatal(e)
			}
			writeStub(t, dir, "tc_ownership.sh", string(raw))
			owner, row, ready := "app_qos.pending", "wlan3 9", true
			switch mode {
			case "before_firewall", "during_tc":
				ready = false
			case "other_slot":
				row = "wlan3 8"
			case "unreadable":
				row = "wlan3 ?"
			case "limit_owner":
				owner = "app_limits.devs"
			}
			publish := `
. "$HNC_DIR/bin/tc_ownership.sh" || exit 70
tc_lock_enter app_qos || exit 12
tc_lock_verify &&
    tc_save_marker "$HNC_DIR/run/` + owner + `" "` + row + `" &&
    tc_lock_release || exit 71
echo published >> "$HNC_DIR/run/order"
`
			writeStub(t, dir, "publish.sh", publish)
			writeStub(t, dir, "hnc_ipc", "#!"+testShellBin()+"\necho \"$*\" >> \"$HNC_DIR/run/order\"\n")
			prev := nativeBPFDirPath
			t.Cleanup(func() { nativeBPFDirPath = prev })
			nativeBPFDirPath = dir
			attempted := 0
			attempt := func() {
				attempted++
				rc, out := runBin(dir, "publish.sh")
				if rc != 12 {
					t.Errorf("持锁期间其它接口进入了 TC 事务 rc=%d out=%q", rc, out)
				}
			}
			switch mode {
			case "before_firewall":
				nlEnsureFWBaseHooksFn = func() bool { attempt(); return true }
			case "during_tc":
				k.delHook = func(n int, c hnc08Call) error {
					if n == 2 {
						attempt()
					}
					return nil
				}
			default:
				// 在解锁后的同步副作用中安排另一个正常持锁的发布者。
				writeStub(t, dir, "hnc_clsact_sync.sh", publish)
			}
			r := tryNativeRuleClearEx(dir, hnc08MAC)
			events := hnc08ScriptCalls(run("order"))
			current, e := os.ReadFile(run(owner))
			t.Logf("attempts=%d owner=%q events=%q verified=%t", attempted, current, events, r.Verified)
			if !r.OK || !r.Verified || len(k.deletes) != 2 {
				t.Fatalf("本口撤限失败 %+v", r)
			}
			if _, err := os.Lstat(run("tc_action.lock")); !os.IsNotExist(err) {
				t.Fatal("遗留 TC 锁", err)
			}
			if ready {
				if e != nil || string(current) != row+"\n" || !strings.HasPrefix(events, "published\n") {
					t.Fatal("未在解锁后发布占用记录", e)
				}
			} else if attempted != 1 || !os.IsNotExist(e) {
				t.Fatal("事务内允许并发改归属", e)
			}
			want := ""
			if ready {
				want = "published\n"
			}
			if !ready || mode == "other_slot" {
				want += "OFFLOAD_NOTIFY_LIMIT " + hnc08MAC + " 0\n"
			}
			if events != want {
				t.Fatalf("offload 通知未匹配最新归属，得到 %q 期望 %q", events, want)
			}
		})
	}
}

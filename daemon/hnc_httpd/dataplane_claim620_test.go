//go:build linux || android

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func dpClaimFixture(t *testing.T, member string, age time.Duration, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lock")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if member != "" {
		if err := os.WriteFile(filepath.Join(path, member), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if age > 0 {
		old := time.Now().Add(-age)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestDPClaim620UnsafeV6(t *testing.T) {
	for _, name := range []string{"link", "claimLink", "long", "foreign"} {
		t.Run(name, func(t *testing.T) {
			const dead = "99999999\n"
			path := dpClaimFixture(t, "pid", 0, dead)
			keep := "evidence"
			want := dead
			switch name {
			case "link":
				if err := os.Remove(filepath.Join(path, "pid")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(keep, filepath.Join(path, "pid")); err != nil {
					t.Fatal(err)
				}
			case "claimLink":
				if err := os.Mkdir(filepath.Join(path, keep), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(keep, filepath.Join(path, "reclaim")); err != nil {
					t.Fatal(err)
				}
				keep = filepath.Join(keep, "owner")
			case "long":
				keep, want = "pid", strings.Repeat(" ", 520)+dead
			}
			if err := os.WriteFile(filepath.Join(path, keep), []byte(want), 0600); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-time.Minute)
			if name == "claimLink" {
				if err := os.Chtimes(filepath.Join(path, "evidence"), old, old); err != nil {
					t.Fatal(err)
				}
			}
			ok := reclaimV6SyncLock(path)
			dir := filepath.Dir(path)
			items, err := os.ReadDir(dir)
			if err != nil || len(items) != 1 {
				t.Fatalf("锁或证据丢失 %v %v", items, err)
			}
			b, err := os.ReadFile(filepath.Join(dir, items[0].Name(), keep))
			if ok || err != nil || string(b) != want || name != "foreign" && items[0].Name() != filepath.Base(path) {
				t.Fatalf("异常输入不应授权回收，结果 %v，保留内容 %t，目录 %v，错误 %v", ok, string(b) == want, items, err)
			}
		})
	}
}

func TestDPClaim620Age(t *testing.T) {
	live := fmt.Sprintf("%d\n", os.Getpid())
	for _, tc := range []struct {
		name, member, owner string
		age                 time.Duration
		want                bool
	}{
		{"dead", "pid", "99999999\n", 0, true},
		{"live", "pid", live, time.Minute, false},
		{"missingYoung", "", "", 0, false},
		{"missingOld", "", "", 6 * time.Second, true},
		{"emptyYoung", "pid", "", 0, false},
		{"emptyOld", "pid", "", 6 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := dpClaimFixture(t, tc.member, tc.age, tc.owner)
			got := reclaimV6SyncLock(path)
			items, err := os.ReadDir(filepath.Dir(path))
			if err != nil || got != tc.want || tc.want && len(items) != 0 || !tc.want && (len(items) != 1 || items[0].Name() != filepath.Base(path)) {
				t.Fatalf("预期回收 %v，实际 %v，目录 %v，错误 %v", tc.want, got, items, err)
			}
		})
	}
}

// 固定两条时序，不依赖调度器碰巧在读完旧目录和登记之间换线程。
func TestDPClaim620ExclusivePublication(t *testing.T) {
	for _, name := range []string{"owner", "pid"} {
		t.Run(name, func(t *testing.T) {
			path := dpClaimFixture(t, "", time.Minute, "")
			l, err := pinDPLock(path)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			absent, err := l.record(name)
			if err != nil || absent.info != nil {
				t.Fatal("初始目录应为空", err)
			}
			first, err := l.publish(name, fmt.Sprintf("%d\n", os.Getpid()))
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := l.seal(name, absent); ok || !l.matches(name, first) {
				t.Fatal("迟到的回收者覆盖了先登记的申请者")
			}
			// 同一 PID 甚至同样的文本在替换后也不能授权旧事务释放新文件。
			p := filepath.Join(path, name)
			if err := os.Rename(p, p+".old"); err != nil {
				t.Fatal(err)
			}
			next, err := l.publish(name, first.line)
			if err != nil {
				t.Fatal(err)
			}
			if l.releaseRecord(name, first) || !l.matches(name, next) {
				t.Fatal("旧事务误删同内容的新登记")
			}
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			sealed, ok := l.seal(name, absent)
			if !ok {
				t.Fatal("空锁封占失败")
			}
			if _, err := l.publish(name, first.line); !os.IsExist(err) || !l.matches(name, sealed) {
				t.Fatal("回收过程中仍成功登记", err)
			}
		})
	}
}

func TestDPClaim620ShellAndGo(t *testing.T) {
	// 仅竞争临时目录中的真实锁。Go 和脚本都先核实对方持有的锁，不能进入对方的临界区。
	script, err := filepath.Abs("../../bin/tc_ownership.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	lease, err := acquireNativeDataplaneLease(dir, "go_initial")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", `
        . "$1" || exit 1
        HNC_DIR=$2
        unset HNC_TC_LOCK_HELD _HNC_TC_OWNER
        if tc_lock_enter blocked; then exit 2; fi
        echo blocked
        read -r ack && [ "$ack" = release ] || exit 3
        tc_lock_enter script || exit 4
        echo held
        read -r ack && [ "$ack" = release ] || exit 5
        tc_lock_verify && tc_lock_release || exit 6
    `, "sh", script, dir)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()
	scan := bufio.NewScanner(stdout)
	if !scan.Scan() || scan.Text() != "blocked" || !lease.current() {
		t.Fatal("脚本抢占了原生锁", scan.Err())
	}
	lease.release()
	if _, err = fmt.Fprintln(stdin, "release"); err != nil {
		t.Fatal(err)
	}
	if !scan.Scan() || scan.Text() != "held" {
		t.Fatal("脚本未接管", scan.Err())
	}
	path := filepath.Join(dir, "run", "tc_action.lock")
	if tryReclaimTCActionLock(path) {
		t.Fatal("原生回收抢占了脚本活锁")
	}
	if _, err = fmt.Fprintln(stdin, "release"); err != nil {
		t.Fatal(err)
	}
	if err = cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("脚本未释放", err)
	}
	again, err := acquireNativeDataplaneLease(dir, "go_again")
	if err != nil {
		t.Fatal(err)
	}
	again.release()
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("原生未释放", err)
	}
}

func TestDPClaim620GateRecovery(t *testing.T) {
	for _, name := range []string{"empty", "young", "dead", "live", "depthDir", "busy"} {
		t.Run(name, func(t *testing.T) {
			member, value, age := "pid", "99999999\n", time.Minute
			switch name {
			case "empty":
				member = ""
			case "young":
				member = ""
				age = 0
			case "live":
				value = fmt.Sprintf("%d\n", os.Getpid())
			}
			path := dpClaimFixture(t, member, age, value)
			switch name {
			case "depthDir":
				if err := os.Mkdir(filepath.Join(path, "depth"), 0700); err != nil {
					t.Fatal(err)
				}
			case "busy":
				if err := os.Mkdir(path+".reclaim", 0700); err != nil {
					t.Fatal(err)
				}
			case "dead":
				if err := os.WriteFile(filepath.Join(path, "depth"), []byte("2"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			tryReclaimStaleGateDir(path)
			_, err := os.Lstat(path)
			if name == "dead" || name == "empty" {
				if !os.IsNotExist(err) {
					t.Fatal("死锁未清理", err)
				}
			} else {
				if err != nil {
					t.Fatal("不应清理该锁", err)
				}
				if member != "" {
					b, e := os.ReadFile(filepath.Join(path, member))
					if e != nil || string(b) != value {
						t.Fatal("持有者改变", e)
					}
				}
			}
			if _, err = os.Lstat(path + ".reclaim"); (name == "busy" && err != nil) || (name != "busy" && !os.IsNotExist(err)) {
				t.Fatal("回收互斥目录与原状态不一致", err)
			}
		})
	}
}

func TestDPClaim620GateReaper(t *testing.T) {
	for _, mode := range []string{"missing", "dead", "young", "live"} {
		t.Run(mode, func(t *testing.T) {
			path := dpClaimFixture(t, "pid", time.Minute, "99999999\n")
			guard := path + ".reclaim"
			if err := os.Mkdir(guard, 0700); err != nil {
				t.Fatal(err)
			}
			if mode == "dead" || mode == "live" {
				pid := 99999999
				if mode == "live" {
					pid = os.Getpid()
				}
				if err := os.WriteFile(filepath.Join(guard, "pid"), []byte(fmt.Sprintf("%d\n", pid)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if mode != "young" {
				old := time.Now().Add(-time.Minute)
				if err := os.Chtimes(guard, old, old); err != nil {
					t.Fatal(err)
				}
			}
			tryReclaimStaleGateDir(path)
			_, err := os.Lstat(path)
			_, guardErr := os.Lstat(guard)
			if mode == "missing" || mode == "dead" {
				if !os.IsNotExist(err) || !os.IsNotExist(guardErr) {
					t.Fatal("过期回收锁导致后续请求永久无法接管", err, guardErr)
				}
			} else if err != nil || guardErr != nil {
				t.Fatal("回收者仍活跃或正在写入", err, guardErr)
			}
		})
	}
}

func TestDPClaim620DoubleInterruption(t *testing.T) {
	for _, field := range []string{"owner", "pid"} {
		t.Run(field, func(t *testing.T) {
			path := dpClaimFixture(t, "", 0, "")
			claim := filepath.Join(path, "reclaim")
			if err := os.Mkdir(claim, 0700); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-time.Minute)
			for _, d := range []string{claim, path} {
				if err := os.Chtimes(d, old, old); err != nil {
					t.Fatal(err)
				}
			}
			if !reclaimDPLock(path, field) {
				t.Fatal("回收旧 claim 不能重置已超时主目录的宽限")
			}
			if files, err := os.ReadDir(filepath.Dir(path)); err != nil || len(files) != 0 {
				t.Fatal("清理不完整", files, err)
			}
		})
	}
}

func TestDPClaim620CloseFailure(t *testing.T) {
	for _, mode := range []string{"self", "replaced", "updated"} {
		t.Run(mode, func(t *testing.T) {
			path := dpClaimFixture(t, "", 0, "")
			l, err := pinDPLock(path)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ticket, err := l.publish("owner", fmt.Sprintf("%d apply 1\n", os.Getpid()))
			if err != nil {
				t.Fatal(err)
			}
			want := ticket.line
			file := filepath.Join(path, "owner")
			switch mode {
			case "replaced":
				if err = os.Rename(file, file+".old"); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(file, []byte(want), 0600); err != nil {
					t.Fatal(err)
				}
			case "updated":
				want = "1 other 2\n"
				if err = os.WriteFile(file, []byte(want), 0600); err != nil {
					t.Fatal(err)
				}
			}
			// 只注入写入完成后的错误，其余用真实目录和文件核对。
			if _, err = l.finishPublication("owner", ticket, os.ErrPermission); !errors.Is(err, os.ErrPermission) {
				t.Fatal("丢失原始错误", err)
			}
			if mode == "self" {
				if _, err = os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("登记失败仍留下持有者", err)
				}
			} else if b, err := os.ReadFile(file); err != nil || string(b) != want {
				t.Fatal("登记失败后误清理其他持有者", err)
			}
		})
	}
}

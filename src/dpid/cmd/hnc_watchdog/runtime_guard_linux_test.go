//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 只加载正式锁函数，管道控制持有期。不执行运行树替换。
func shellRuntimeGuard(t *testing.T, root string, useFlock bool, whileHeld func()) bool {
	t.Helper()
	bin := t.TempDir()
	names := []string{"mkdir", "rmdir", "date", "stat", "rm"}
	if useFlock {
		names = append(names, "flock")
	}
	for _, name := range names {
		src, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(src, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	lib, err := filepath.Abs("../../../../bin/hnc_rollback.sh")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", `_hnc_import_guard=1
. "$1" || exit 2
if rb_take_runtime_lock "$2"; then
    echo held
    IFS= read -r release
else
    echo busy
fi
exit 0`, "hnc_runtime_sync.sh", lib, root)
	cmd.Env = []string{"HNC_TEST_MODE=1", "PATH=" + bin}
	cmd.Stderr = os.Stderr
	ch, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s := bufio.NewScanner(out)
	line := ""
	if s.Scan() {
		line = s.Text()
	}
	if line == "held" && whileHeld != nil {
		whileHeld()
	}
	ch.Close()
	if err = cmd.Wait(); err != nil {
		t.Fatalf("shell %v: %q", err, line)
	}
	if line != "held" && line != "busy" {
		t.Fatalf("unexpected shell result %q", line)
	}
	return line == "held"
}

func enterRuntimeGuard(t *testing.T) bool {
	t.Helper()
	entered := false
	err := withRuntimeLaunchGuard(func() error { entered = true; return nil })
	if !(err == nil && entered || errors.Is(err, errRuntimeSwitchBusy) && !entered) {
		t.Fatalf("unexpected guard outcome entered=%t err=%v", entered, err)
	}
	return entered
}

func TestRuntimeGuardBothOrders(t *testing.T) {
	for _, first := range []string{"go", "shell"} {
		for _, fd := range []bool{false, true} {
			for _, flock := range []bool{false, true} {
				t.Run(fmt.Sprintf("first=%s/fd=%t/flock=%t", first, fd, flock), func(t *testing.T) {
					root := isolatedWatchdogRuntime(t)
					if fd {
						if err := os.WriteFile(filepath.Join(root, "run/.rollback-guard.fd"), nil, 0600); err != nil {
							t.Fatal(err)
						}
					}
					var overlap bool
					if first == "go" {
						err := withRuntimeLaunchGuard(func() error {
							overlap = shellRuntimeGuard(t, root, flock, nil)
							return nil
						})
						if err != nil {
							t.Fatal(err)
						}
					} else {
						granted := shellRuntimeGuard(t, root, flock, func() { overlap = enterRuntimeGuard(t) })
						if granted != (!fd || flock) {
							t.Errorf("发布许可=%t，已启用文件锁但缺少 flock 时应推迟", granted)
						}
					}
					if overlap {
						t.Error("启动和发布同时获得许可")
					}
					// 恢复必要命令后，两侧必须都能进。
					if !enterRuntimeGuard(t) || !shellRuntimeGuard(t, root, fd || flock, nil) {
						t.Fatal("释放后不能重新取锁")
					}
				})
			}
		}
	}
}

func TestRuntimeGuardAfterCrash(t *testing.T) {
	if root := os.Getenv("HNC_TEST_GUARD_CRASH"); root != "" {
		watchdogRuntimeDir, pausePath = root, filepath.Join(root, "data/hnc.paused")
		err := withRuntimeLaunchGuard(func() error { os.Exit(17); return nil })
		t.Fatalf("子进程未持锁：%v", err)
	}
	for _, fd := range []bool{false, true} {
		root := isolatedWatchdogRuntime(t)
		guard := filepath.Join(root, "run/.rollback-guard")
		child := exec.Command(os.Args[0], "-test.run=^TestRuntimeGuardAfterCrash$", "-test.timeout=5s")
		child.Env = append(os.Environ(), "HNC_TEST_GUARD_CRASH="+root)
		if out, err := child.CombinedOutput(); err == nil || child.ProcessState == nil || child.ProcessState.ExitCode() != 17 {
			t.Fatalf("子进程意外结果 %v %s", err, out)
		}
		if _, err := os.Stat(filepath.Join(guard, "pid."+strconv.Itoa(child.Process.Pid))); err != nil {
			t.Fatal(err)
		}
		if fd {
			if err := os.WriteFile(guard+".fd", nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"hnc_httpd", "hotspotd", "hnc_launcher", "hnc_dpid"} {
			err := spawnDaemon(filepath.Join(root, "absent", name), nil, filepath.Join(root, "missing.log"), filepath.Join(root, "run", name+".pid"))
			if !os.IsNotExist(err) {
				t.Errorf("fd=%t 未到达 %s 启动点：%v", fd, name, err)
			}
		}
	}
}

func TestRuntimeGuardRecoveryBoundaries(t *testing.T) {
	for _, mode := range []string{"go", "shell", "upgrade"} {
		for _, kind := range []string{"old-empty", "fresh-empty", "dead", "live", "reused", "foreign", "multiple", "bad", "overflow", "link", "hard-link"} {
			t.Run(mode+"/"+kind, func(t *testing.T) {
				root := isolatedWatchdogRuntime(t)
				guard := filepath.Join(root, "run/.rollback-guard")
				if err := os.Mkdir(guard, 0700); err != nil {
					t.Fatal(err)
				}
				write := func(name, value string) {
					t.Helper()
					if err := os.WriteFile(filepath.Join(guard, name), []byte(value), 0600); err != nil {
						t.Fatal(err)
					}
				}
				live := "pid." + strconv.Itoa(os.Getpid())
				const dead = "pid.2147483647"
				switch kind {
				case "old-empty":
					old := time.Now().Add(-time.Hour)
					if err := os.Chtimes(guard, old, old); err != nil {
						t.Fatal(err)
					}
				case "live":
					write(live, "")
				case "reused":
					write(live, "9999999999999\n")
				case "dead":
					write(dead, "")
				case "multiple":
					write(dead, "")
					write("pid.2147483646", "")
				case "foreign":
					write(dead, "")
					write(".other", "")
				case "bad":
					write(dead, "a\n")
				case "overflow":
					write(live, "99999999999999999999\n")
				case "hard-link":
					write(dead, "")
					if err := os.Link(filepath.Join(guard, dead), filepath.Join(root, "external")); err != nil {
						t.Fatal(err)
					}
				case "link":
					if err := os.Symlink("missing", filepath.Join(guard, dead)); err != nil {
						t.Fatal(err)
					}
				}
				var got bool
				if mode == "go" {
					got = enterRuntimeGuard(t)
				} else {
					got = shellRuntimeGuard(t, root, mode == "upgrade", nil)
				}
				if got != (kind == "old-empty" || kind == "dead" || kind == "reused") {
					t.Errorf("许可=%t", got)
				}
				if !got && kind == "foreign" {
					if _, err := os.Stat(filepath.Join(guard, dead)); err != nil {
						t.Fatal("非唯一锁主的登记被回收")
					}
				}
			})
		}
	}
}

func TestRuntimeGuardConcurrentRecovery(t *testing.T) {
	root := isolatedWatchdogRuntime(t)
	guard := filepath.Join(root, "run/.rollback-guard")
	if err := os.Mkdir(guard, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(guard, "pid.2147483647"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var entered atomic.Int32
	start, release := make(chan struct{}), make(chan struct{})
	ready := make(chan struct{}, 16)
	for range 16 {
		wg.Go(func() {
			<-start
			err := withRuntimeLaunchGuard(func() error {
				entered.Add(1)
				ready <- struct{}{}
				<-release
				return nil
			})
			if err != nil {
				if !errors.Is(err, errRuntimeSwitchBusy) {
					t.Error(err)
				}
				ready <- struct{}{}
			}
		})
	}
	close(start)
	for range 16 {
		<-ready
	}
	close(release)
	wg.Wait()
	if entered.Load() != 1 || !enterRuntimeGuard(t) {
		t.Fatalf("并发恢复获得许可的数量=%d", entered.Load())
	}
}

func TestRuntimeGuardReplacementKeepsSamePID(t *testing.T) {
	for _, side := range []string{"go", "shell"} {
		t.Run(side, func(t *testing.T) {
			root := isolatedWatchdogRuntime(t)
			path := filepath.Join(root, "run/.rollback-guard")
			var name string
			var data []byte
			replace := func() {
				entries, err := os.ReadDir(path)
				if err != nil || len(entries) != 1 {
					t.Fatalf("找不到唯一持锁者 %v %v", entries, err)
				}
				name = filepath.Join(path, entries[0].Name())
				data, err = os.ReadFile(name)
				if err != nil || len(data) == 0 {
					t.Fatalf("找不到启动时刻 %q %v", data, err)
				}
				if err = os.Rename(path, path+".previous"); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(name, data, 0600); err != nil {
					t.Fatal(err)
				}
				if enterRuntimeGuard(t) {
					t.Fatal("另一代同名锁仍由活进程持有")
				}
			}
			if side == "go" {
				if err := withRuntimeLaunchGuard(func() error { replace(); return nil }); err != nil {
					t.Fatal(err)
				}
			} else if !shellRuntimeGuard(t, root, false, replace) {
				t.Fatal("未获得目录锁")
			}
			if got, err := os.ReadFile(name); err != nil || string(got) != string(data) {
				t.Fatalf("同名新目录的有效登记被清除 %q %v", got, err)
			}
		})
	}
}

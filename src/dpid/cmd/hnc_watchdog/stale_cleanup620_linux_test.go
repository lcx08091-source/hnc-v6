package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func cleanupRoot620(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"run", "bin", "data", "logs"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, script := range []string{"watchdog.sh", "hnc_capability_read.sh", "tc_ownership.sh"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "bin", script))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(root, "bin", script), b, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write("run/hnc_state", "ACTIVE:wlan2\n")
	// 真实的看门狗入口与进程组，清理动作只记录调用并返回测试给定的结果。
	write("bin/cleanup_stale_rules.sh", `#!/bin/sh
printf 'call\n' >> "$HNC_DIR/run/calls"
exit "$(cat "$HNC_DIR/run/result")"
`)
	write("run/result", "0\n")
	t.Setenv("HNC_TEST_MODE", "1")
	return root
}

func cleanupAction620(t *testing.T, root string) actionResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return invokeAction(ctx, root, root+"/bin/watchdog.sh", "cleanup_stale_rules")
}

func TestStale620OnlyAfterSuccess(t *testing.T) {
	root := cleanupRoot620(t)
	day := root + "/run/wdg_last_stale_cleanup_day"
	for _, want := range []int{11, 14, 8, 0, 0} {
		if err := os.WriteFile(root+"/run/result", []byte(strconv.Itoa(want)), 0600); err != nil {
			t.Fatal(err)
		}
		got := cleanupAction620(t, root)
		if got.err != nil || got.exitCode != want {
			t.Errorf("清理实际返回 %d，守护报告 %+v", want, got)
		}
		_, err := os.Lstat(day)
		if want != 0 && !os.IsNotExist(err) {
			t.Error("失败前置写入今日成功标记")
		}
		if want == 0 && err != nil {
			t.Errorf("未保存完成标记 %v", err)
		}
	}
	b, e := os.ReadFile(root + "/run/calls")
	if string(b) != "call\ncall\ncall\ncall\n" || e != nil {
		t.Errorf("失败须重试，成功同日只执行一次 %q %v", b, e)
	}
}

func TestStale620RejectUnsafeOrMissing(t *testing.T) {
	for _, name := range []string{"linked-day", "removed-script", "inactive", "invalid-state", "replaced-proof"} {
		t.Run(name, func(t *testing.T) {
			root := cleanupRoot620(t)
			day := root + "/run/wdg_last_stale_cleanup_day"
			foreign := root + "/foreign"
			if err := os.WriteFile(foreign, []byte("unchanged"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			want := 14
			switch name {
			case "linked-day":
				err = os.Symlink(foreign, day)
			case "removed-script":
				want = 8
				err = os.Remove(root + "/bin/cleanup_stale_rules.sh")
			case "inactive":
				err = os.WriteFile(root+"/run/hnc_state", []byte("PENDING\n"), 0600)
			case "invalid-state":
				err = os.WriteFile(root+"/run/hnc_state", []byte("ACTIVE:wlan0\nPENDING\n"), 0600)
			case "replaced-proof":
				err = os.WriteFile(root+"/bin/cleanup_stale_rules.sh", []byte("mkdir \"$HNC_DIR/run/wdg_last_stale_cleanup_day\" || exit 14\nexit 0\n"), 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			got := cleanupAction620(t, root)
			if got.exitCode != want || got.err != nil {
				t.Errorf("条件不满足时错误确认 %+v，预期 %d", got, want)
			}
			if b, e := os.ReadFile(foreign); e != nil || string(b) != "unchanged" {
				t.Errorf("覆盖了其他对象 %q %v", b, e)
			}
			if _, e := os.Lstat(root + "/run/calls"); !os.IsNotExist(e) {
				t.Error("启动了本应跳过的清理")
			}
		})
	}
}

func TestStale620RetryBudget(t *testing.T) {
	root := cleanupRoot620(t)
	var workers sync.WaitGroup
	defer workers.Wait()
	base := time.Now()
	j := staleCleanupJob{next: base}
	ctx := t.Context()
	j.tick(ctx, &workers, root, true, base.Add(-time.Second))
	j.tick(ctx, &workers, root, false, base)
	if j.done != nil {
		t.Fatal("未到维护期或尚未激活时运行清理")
	}
	for i, tc := range []struct {
		code  int
		delay time.Duration
	}{
		{11, 5 * time.Minute}, {14, 30 * time.Minute}, {14, logRotateInterval},
		{11, 5 * time.Minute}, {8, logRotateInterval}, {0, logRotateInterval},
	} {
		if err := os.WriteFile(root+"/run/result", []byte(strconv.Itoa(tc.code)), 0600); err != nil {
			t.Fatal(err)
		}
		at := j.next
		j.tick(ctx, &workers, root, true, at)
		if j.done == nil {
			t.Fatal("到期未运行")
		}
		original := j.done
		workers.Wait()
		if j.done != original {
			t.Fatal("后台任务不得重排主循环状态")
		}
		j.tick(ctx, &workers, root, true, at)
		if j.done != nil || !j.next.Equal(at.Add(tc.delay)) {
			t.Fatalf("第 %d 轮退避 %s，预期 %s", i, j.next.Sub(at), tc.delay)
		}
		j.tick(ctx, &workers, root, true, j.next.Add(-time.Second))
		if j.done != nil {
			t.Fatal("提前重试")
		}
		if b, e := os.ReadFile(root + "/run/calls"); e != nil || len(b) != (i+1)*len("call\n") {
			t.Fatalf("第 %d 轮调用计数不符 %q %v", i, b, e)
		}
	}
	j.finish(base, actionResult{exitCode: -1, err: context.DeadlineExceeded})
	if j.next.Sub(base) != 5*time.Minute {
		t.Fatal("超时未安排有界重试")
	}
}

func TestStale620CancellationAndSingleWorker(t *testing.T) {
	root := cleanupRoot620(t)
	ctx, cancel := context.WithCancel(t.Context())
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	if err := os.WriteFile(root+"/bin/cleanup_stale_rules.sh", []byte("echo ready >> \"$HNC_DIR/run/calls\"\nexec sleep 600\n"), 0700); err != nil {
		t.Fatal(err)
	}
	var j staleCleanupJob
	j.tick(ctx, &workers, root, true, time.Now())
	original := j.done
	until := time.Now().Add(4 * time.Second)
	for {
		if b, e := os.ReadFile(root + "/run/calls"); e == nil && string(b) == "ready\n" {
			break
		}
		if time.Now().After(until) {
			t.Fatal("未启动清理子进程")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := range 50 {
		j.tick(ctx, &workers, root, true, time.Now().Add(time.Duration(i)*24*time.Hour))
		if original != j.done {
			t.Fatal("前一轮未结束时重复启动")
		}
	}
	cancel()
	select {
	case res := <-j.done:
		if res.err == nil || res.exitCode == 0 {
			t.Errorf("取消误报成功 %+v", res)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("取消后未按退出预算回收")
	}
	workers.Wait()
	if _, err := os.Stat(root + "/run/wdg_last_stale_cleanup_day"); !os.IsNotExist(err) {
		t.Fatal("取消后出现当日完成标记")
	}
	if b, e := os.ReadFile(root + "/run/calls"); e != nil || string(b) != "ready\n" {
		t.Errorf("出现重复任务 %q %v", b, e)
	}
}

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// 回收一个已退出的写者及其遗弃的空 guard 不能要求下一次轮询。
// 直接核对单次操作的结果，不依赖调度器能否在 100 ms 内唤醒进程。
func TestRulesLockRecoveryPass620(t *testing.T) {
	for _, state := range []string{"dead", "unpublished", "empty", "live", "guardYoung", "guardBusy", "foreign"} {
		t.Run(state, func(t *testing.T) {
			ld := filepath.Join(t.TempDir(), "json.lock")
			guard := ld + ".reclaim"
			for _, dir := range []string{ld, guard} {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			pid := "99999999"
			switch state {
			case "live":
				pid = strconv.Itoa(os.Getpid())
			case "empty":
				pid = ""
			case "guardBusy":
				writeFileT(t, filepath.Join(guard, "other"), "keep")
			case "foreign":
				writeFileT(t, filepath.Join(ld, "other"), "keep")
			}
			if state != "unpublished" {
				writeFileT(t, filepath.Join(ld, "pid"), pid)
			}
			old := time.Now().Add(-time.Minute)
			for _, dir := range []string{ld, guard} {
				if dir == guard && state == "guardYoung" {
					continue
				}
				if err := os.Chtimes(dir, old, old); err != nil {
					t.Fatal(err)
				}
			}
			reclaimStaleJSONLockDir(ld)
			if state == "dead" || state == "unpublished" || state == "empty" {
				for _, dir := range []string{ld, guard} {
					if _, err := os.Lstat(dir); !os.IsNotExist(err) {
						t.Fatal("回收后仍不得不等待下一轮", dir, err)
					}
				}
				return
			}
			if got, err := os.ReadFile(filepath.Join(ld, "pid")); err != nil || string(got) != pid {
				t.Fatalf("不应改变 pid %q %v", got, err)
			}
			if state == "guardYoung" || state == "guardBusy" {
				if _, err := os.Lstat(guard); err != nil {
					t.Fatal("仍在使用的回收目录被移除", err)
				}
			}
			if state == "guardBusy" || state == "foreign" {
				at := ld
				if state == "guardBusy" {
					at = guard
				}
				if got, err := os.ReadFile(filepath.Join(at, "other")); err != nil || string(got) != "keep" {
					t.Fatal("未知数据被移除", err)
				}
			}
		})
	}
}

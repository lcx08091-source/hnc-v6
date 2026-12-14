//go:build linux || android

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLimitLockEmpty620(t *testing.T) {
	for _, name := range []string{"missing", "zero", "fresh", "live", "foreign"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "tc_action.lock")
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			var file, data string
			switch name {
			case "zero":
				file = "owner"
			case "live":
				file, data = "owner", fmt.Sprintf("%d restore 1\n", os.Getpid())
			case "foreign":
				file, data = "other", "keep"
			}
			if file != "" {
				if err := os.WriteFile(filepath.Join(path, file), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			// 模拟持有者在 mkdir 之后、写完 owner 之前退出。新目录仍在写入宽限期内。
			if name != "fresh" {
				past := time.Now().Add(-(dpTCLockStaleSec + 1) * time.Second)
				if err := os.Chtimes(path, past, past); err != nil {
					t.Fatal(err)
				}
			}
			reclaimed := tryReclaimTCActionLock(path)
			items, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "missing", "zero":
				if !reclaimed || len(items) != 0 {
					t.Fatalf("陈旧空锁回收不完整，结果 %v，残留 %v", reclaimed, items)
				}
			default:
				if reclaimed || len(items) != 1 {
					t.Fatalf("不得认领未知数据或仍在使用的锁，结果 %v，目录 %v", reclaimed, items)
				}
				if name != "foreign" && items[0].Name() != filepath.Base(path) {
					t.Fatal("新目录或活锁被移走", items)
				}
				if file != "" {
					b, err := os.ReadFile(filepath.Join(dir, items[0].Name(), file))
					if err != nil || string(b) != data {
						t.Fatalf("原始内容未保留 %q %v", b, err)
					}
				}
			}
		})
	}
}

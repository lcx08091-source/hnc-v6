package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
)

// 子进程真实限写，分别覆盖不轮转、临时备份短写、零写和成功保留末 4 MiB。
func TestWatchdogRotationWriteLimit(t *testing.T) {
	if os.Getenv("HNC_TEST_LOG_ROTATE") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestWatchdogRotationWriteLimit$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), "HNC_TEST_LOG_ROTATE=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	signal.Ignore(syscall.SIGXFSZ)
	var orig syscall.Rlimit
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(syscall.Getrlimit(syscall.RLIMIT_FSIZE, &orig))
	for _, tc := range []struct{ size, limit int }{
		{logMaxBytes - 1, 1024}, {logMaxBytes, 1024}, {4*logMaxBytes - 1, 1024},
		{4 * logMaxBytes, 0}, {4*logMaxBytes + 1, 8}, {4*logMaxBytes + 1, 1024}, {4*logMaxBytes + 1, 4 * logMaxBytes},
	} {
		t.Run(fmt.Sprintf("%d/%d", tc.size, tc.limit), func(t *testing.T) {
			dir := t.TempDir()
			wdLogPath = filepath.Join(dir, "watchdog.log")
			latest := []byte("最新完整诊断记录\n")
			previous := []byte("上一份备份\n")
			input := bytes.Repeat([]byte("x"), tc.size)
			copy(input, "原始文件开头\n")
			input[len(input)-len(latest)-1] = '\n'
			copy(input[len(input)-len(latest):], latest)
			must(os.WriteFile(wdLogPath, input, 0600))
			must(os.WriteFile(wdLogPath+".1", previous, 0600))
			before, err := os.Stat(wdLogPath)
			must(err)
			limited := orig
			limited.Cur = uint64(tc.limit)
			must(syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited))
			rotated, rotateErr := rotateLogLocked(wdLogPath)
			must(syscall.Setrlimit(syscall.RLIMIT_FSIZE, &orig))
			after, err := os.Stat(wdLogPath)
			must(err)
			current, err := os.ReadFile(wdLogPath)
			must(err)
			backup, err := os.ReadFile(wdLogPath + ".1")
			must(err)
			files, err := os.ReadDir(dir)
			must(err)
			if len(files) != 2 || !os.SameFile(before, after) {
				t.Fatalf("轮转后目录或 inode 异常 %v", files)
			}
			if (rotateErr != nil) != (tc.limit < 4*logMaxBytes && tc.size >= logMaxBytes) || rotated != (tc.limit == 4*logMaxBytes) {
				t.Fatalf("轮转回执 %t %v", rotated, rotateErr)
			}
			switch {
			case tc.limit == 4*logMaxBytes:
				if len(current) != 0 || !bytes.Equal(backup, input[len(input)-4*logMaxBytes:]) {
					t.Fatal("轮转成功后未保留最新尾段")
				}
			case tc.size >= 4*logMaxBytes && tc.limit >= len(latest):
				if len(current) >= 4*logMaxBytes || !bytes.HasSuffix(current, latest) || !bytes.Equal(backup, previous) {
					t.Fatalf("主文件 %d 字节，保留末行 %t，保留旧备份 %t，回执 %v", len(current), bytes.HasSuffix(current, latest), bytes.Equal(backup, previous), rotateErr)
				}
			default:
				if !bytes.Equal(current, input) || !bytes.Equal(backup, previous) {
					t.Fatal("备份失败后原始文件或旧副本发生变化")
				}
			}
		})
	}
}

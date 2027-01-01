//go:build linux && !android

package output

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
	"time"
)

func restartHistory(at time.Time) {
	h := NewHistorySampler(NewWriter(filepath.Join(HistoryDir, "dpi_state.json"), "test"))
	h.Tick(at)
	h.Tick(at.Add(time.Minute))
}

func TestHistoryRestartMixedDays(t *testing.T) {
	h, w, start := historyFixture620(t)
	first, second := start.Add(24*time.Minute), start.Add(26*time.Minute)
	firstLock, err := openHistory(h.pathFor(first), true)
	if err != nil {
		t.Fatal(err)
	}
	defer firstLock.Close()
	secondLock, err := openHistory(h.pathFor(second), true)
	if err != nil {
		t.Fatal(err)
	}
	defer secondLock.Close()
	feedHistory620(t, w, first, 900, 81)
	feedHistory620(t, w, second, 120, 12)
	h.Tick(second)
	feedHistory620(t, w, second.Add(time.Minute), 30, 13)
	h.Tick(second.Add(time.Minute))
	if err := firstLock.Close(); err != nil {
		t.Fatal(err)
	}
	at := second.Add(5 * time.Minute)
	restartHistory(at)
	expectHistory620(t, h, first, 900, 81)
	if err := secondLock.Close(); err != nil {
		t.Fatal(err)
	}
	restartHistory(at)
	restartHistory(at)
	rows := archivedHistory(t)
	if len(rows) != 3 || rows[0].TX != 900 || rows[1].TX != 120 || rows[2].TX != 30 || rows[2].RX != 13 {
		t.Fatalf("分两次恢复后的文件发生丢失或重复 %+v", rows)
	}
	for _, name := range []string{"stats.write_err", "stats.pending"} {
		if _, err := os.Stat(filepath.Join(HistoryDir, name)); !os.IsNotExist(err) {
			t.Fatal("完全恢复后仍有残留", name, err)
		}
	}
}

// 只限制子进程的单文件上限，先使真实日文件短写，再杀掉持有内存队列的进程。
// 重启前按指定字节数还原补写中断的文件，包括全部落盘但尚未清理的状态。
func TestHistoryRestartInterruptedAppend(t *testing.T) {
	at := time.Date(2026, 12, 10, 23, 36, 0, 0, time.UTC)
	if dir := os.Getenv("HNC_HISTORY_TEST_CHILD"); dir != "" {
		HistoryDir = dir
		w := NewWriter(filepath.Join(dir, "dpi_state.json"), "test")
		h := NewHistorySampler(w)
		h.Tick(at.Add(-time.Minute))
		st, err := os.Stat(h.pathFor(at))
		if err != nil {
			t.Fatal(err)
		}
		signal.Ignore(syscall.SIGXFSZ)
		var lim syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
			t.Fatal(err)
		}
		lim.Cur = uint64(st.Size()) + 13
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
			t.Fatal(err)
		}
		feedHistory620(t, w, at, 111, 22)
		h.Tick(at)
		if _, err := os.Stat(filepath.Join(dir, "stats.write_err")); err != nil {
			t.Fatal(err)
		}
		t.Fatal(syscall.Kill(os.Getpid(), syscall.SIGKILL))
	}
	for _, stage := range []string{"prepared", "partial", "legacy", "complete", "conflict", "truncated"} {
		t.Run(stage, func(t *testing.T) {
			h, w, _ := historyFixture620(t)
			// 旧行和新行的 JSON 完全相同，不能单凭内容吞掉合法的第二笔增量。
			feedHistory620(t, w, at, 111, 22)
			h.Tick(at)
			path := h.pathFor(at)
			row, err := os.ReadFile(path)
			if err != nil || len(row) < 16 {
				t.Fatal("首笔历史无效", err)
			}
			original := bytes.Repeat(row, 64)
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHistoryRestartInterruptedAppend$")
			cmd.Env = append(os.Environ(), "HNC_HISTORY_TEST_CHILD="+HistoryDir)
			out, err := cmd.CombinedOutput()
			if ctx.Err() != nil || err == nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("未走到短写后被杀 %v %s", err, out)
			}
			if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, original) {
				t.Fatal("短写未回退", err)
			}
			after := bytes.Clone(original)
			switch stage {
			case "partial", "legacy":
				after = append(after, row[:13]...)
			case "complete":
				after = append(after, row...)
			case "conflict":
				after = append(after, []byte("foreign\n")...)
			case "truncated":
				after = after[:len(after)-4]
			}
			if err := os.WriteFile(path, after, 0600); err != nil {
				t.Fatal(err)
			}
			want := append(bytes.Clone(original), row...)
			if stage == "legacy" {
				// 启动入口先迁移旧目录，再启动采样器。旧行不能写进未补齐的半行。
				dir := t.TempDir()
				legacy := []byte("{\"t\":1796945700,\"mac\":\"aa:bb:cc:dd:ee:02\",\"rx\":41}\n")
				src := filepath.Join(dir, filepath.Base(path))
				if err := os.WriteFile(src, legacy, 0600); err != nil {
					t.Fatal(err)
				}
				lock, err := openHistory(path, true)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				if err := MigrateLegacyHistory(dir, HistoryDir); err == nil {
					t.Fatal("日文件被锁定时迁移未报错")
				}
				if b, err := os.ReadFile(src); err != nil || !bytes.Equal(b, legacy) {
					t.Fatal("补写被阻塞时旧记录丢失", err)
				}
				if err := lock.Close(); err != nil {
					t.Fatal(err)
				}
				if err := MigrateLegacyHistory(dir, HistoryDir); err != nil {
					t.Fatal(err)
				}
				want = append(want, legacy...)
			}
			restartHistory(at.Add(time.Minute))
			restartHistory(at.Add(2 * time.Minute))
			blocked := stage == "truncated" || stage == "conflict"
			if blocked {
				want = after
			}
			b, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(b, want) {
				t.Fatalf("恢复文件错误，取得 %d 字节，期望 %d 字节，错误 %v", len(b), len(want), err)
			}
			for _, name := range []string{"stats.pending", "stats.write_err"} {
				if _, err := os.Stat(filepath.Join(HistoryDir, name)); blocked && err != nil || !blocked && !os.IsNotExist(err) {
					t.Fatalf("恢复证据 %s 异常 %v", name, err)
				}
			}
		})
	}
}

func TestHistoryRestartBeforeMarkerRemoval(t *testing.T) {
	h, w, at := historyFixture620(t)
	held, err := openHistory(h.pathFor(at), true)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	feedHistory620(t, w, at, 71, 17)
	h.Tick(at)
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(HistoryDir, "stats.write_err")
	blocked := filepath.Join(HistoryDir, "previous-marker")
	if err := os.Rename(marker, blocked); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(marker, 0700); err != nil {
		t.Fatal(err)
	}
	restartHistory(at)
	expectHistory620(t, h, at, 71, 17)
	if err := os.Remove(marker); err != nil {
		t.Fatal("修改了非普通文件", err)
	}
	if err := os.Rename(blocked, marker); err != nil {
		t.Fatal(err)
	}
	restartHistory(at)
	expectHistory620(t, h, at, 71, 17)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("历史已补齐，重启后仍未消除旧故障", err)
	}
}

// 单文件上限允许写故障提示，但装不下本次待补。重启后只有实际落盘的前缀能补齐。
func TestHistoryRestartWithoutLatestPage(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		prefix, restart, republished bool
	}{
		{"首次发布失败", false, true, false},
		{"已有待补前缀", true, true, false},
		{"进程内重试", true, false, false},
		{"新页已发布但旧提示尚未更新", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// RLIMIT_FSIZE 作用于整个进程。即使随后复原，写缓存依赖日志时
			// 遇到的短写仍会让 go test 在 PASS 后失败。每个场景单独限写。
			if os.Getenv("HNC_HISTORY_PAGE_CHILD") != "1" {
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v")
				cmd.Env = append(os.Environ(), "HNC_HISTORY_PAGE_CHILD=1")
				out, err := cmd.CombinedOutput()
				if err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name()+" ")) {
					t.Fatalf("子进程未完成限写测试 %v\n%s", err, out)
				}
				return
			}
			h, w, _ := historyFixture620(t)
			base := time.Date(2026, 12, 11, 0, 10, 0, 0, time.UTC)
			var lock *os.File
			if tc.prefix {
				var err error
				lock, err = openHistory(h.pathFor(base), true)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				feedHistory620(t, w, base, 41, 0)
				h.Tick(base)
			}
			first, last := base.Add(time.Hour), base.Add(8*time.Hour)
			for at := first; !at.After(last); at = at.Add(time.Hour) {
				feedHistory620(t, w, at, 88, 0)
			}
			func() {
				signal.Ignore(syscall.SIGXFSZ)
				defer signal.Reset(syscall.SIGXFSZ)
				var old syscall.Rlimit
				if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
					t.Fatal(err)
				}
				limited := old
				limited.Cur = 768
				if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
						t.Fatal(err)
					}
				}()
				h.Tick(last)
			}()
			path := filepath.Join(h.dir, "stats.write_err")
			warning, err := os.ReadFile(path)
			if err != nil {
				t.Fatal("未写出故障提示", err)
			}
			if tc.republished {
				h.Tick(last.Add(time.Second))
				// 还原已发布待补文件、尚未替换故障提示时的磁盘状态。
				if err := os.WriteFile(path, warning, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if lock != nil {
				if err := lock.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if tc.restart {
				w = NewWriter(filepath.Join(h.dir, "dpi_state.json"), "restart")
				h = NewHistorySampler(w)
			}
			h.Tick(last.Add(time.Minute))
			later := last.Add(time.Hour)
			held, err := openHistory(h.pathFor(later), true)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			feedHistory620(t, w, later, 13, 0)
			h.Tick(later)
			if err := held.Close(); err != nil {
				t.Fatal(err)
			}
			restartHistory(later.Add(time.Minute))
			want := 1
			if tc.prefix {
				want++
			}
			lost := tc.restart && !tc.republished
			if !lost {
				want += 8
			}
			if rows := archivedHistory(t); len(rows) != want || rows[len(rows)-1].TX != 13 || tc.prefix && rows[0].TX != 41 {
				t.Fatalf("补写后缺行或重复入账 %+v", rows)
			}
			for _, at := range []time.Time{base, first, last, later} {
				wantGap := lost && (at == first || at == last)
				if got, err := HistoryGapBetween(h.dir, at.Unix(), at.Unix()); err != nil || got != wantGap {
					t.Errorf("时刻=%s 缺口=%t 期望=%t 错误=%v", at, got, wantGap, err)
				}
			}
		})
	}
}

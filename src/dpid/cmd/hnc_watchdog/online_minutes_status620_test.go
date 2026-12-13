//go:build unix

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func online620M4(t *testing.T) string {
	t.Helper()
	prev := m4LogWarnAt
	m4LogWarnAt = time.Time{}
	t.Cleanup(func() { m4LogWarnAt = prev })
	return m4TestEnv(t)
}

func online620Write(t *testing.T, path, data string) os.FileInfo {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func online620Want(t *testing.T, path, want string) {
	t.Helper()
	if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() || st.Size() != int64(len(want)) {
		t.Fatalf("日志类型或长度异常: %v err=%v wantLen=%d", st, err, len(want))
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != want {
		t.Fatalf("日志异常: got %q err=%v, want %q", b[:min(len(b), 120)], err, want[:min(len(want), 120)])
	}
}

func TestOnlineStatus620DeviceBudget(t *testing.T) {
	a := withTempOnlineAcc(t)
	if b, ok := a.readDev(); ok || b != nil {
		t.Fatal("缺失设备表不可用")
	}
	const capBytes = 16 << 20
	data := bytes.Repeat([]byte(" "), capBytes)
	copy(data, "{}")
	if err := os.WriteFile(a.devices, data, 0600); err != nil {
		t.Fatal(err)
	}
	if b, ok := a.readDev(); !ok || !bytes.Equal(b, data) {
		t.Errorf("应支持生产设备表 16 MiB 的完整边界，得到 %d 字节", len(b))
	}
	if err := os.Truncate(a.devices, capBytes+1); err != nil {
		t.Fatal(err)
	}
	if b, ok := a.readDev(); ok || b != nil {
		t.Fatalf("超限时不应交给分钟采样器: %d", len(b))
	}
}

// 每个目标都只在临时目录内构造。回归到阻塞打开时，短暂接通 FIFO 解救被测 goroutine。
func TestOnlineStatus620FIFOs(t *testing.T) {
	for _, op := range []string{"read", "flush", "m4"} {
		t.Run(op, func(t *testing.T) {
			online620M4(t)
			p := m4GoWriteLog
			if err := syscall.Mkfifo(p, 0600); err != nil {
				t.Fatal(err)
			}
			done := make(chan bool, 1)
			go func() {
				switch op {
				case "read":
					_, ok := newOnlineAccum("", p).readDev()
					done <- !ok
				case "flush":
					done <- appendCappedLines(p, []byte("ok\n"), 16) != nil
				case "m4":
					m4Log("ok")
					done <- true
				}
			}()
			select {
			case refused := <-done:
				if !refused {
					t.Fatal("FIFO 不得视为有效文件")
				}
			case <-time.After(time.Second):
				f, err := os.OpenFile(p, os.O_RDWR|syscall.O_NONBLOCK, 0)
				if err != nil {
					t.Fatal(err)
				}
				if op == "read" {
					_ = f.Close()
				} else {
					defer f.Close()
				}
				<-done
				t.Fatal("等待 FIFO 对端，拖住看门狗")
			}
			if st, err := os.Lstat(p); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
				t.Fatalf("FIFO 被误替换: %v %v", st, err)
			}
		})
	}
}

func TestOnlineStatus620Aliases(t *testing.T) {
	for _, kind := range []string{"soft", "hard", "linked_parent"} {
		t.Run(kind, func(t *testing.T) {
			dir := online620M4(t)
			backing := filepath.Join(dir, "source")
			before := online620Write(t, backing, "{}\n")
			var err error
			switch kind {
			case "soft":
				err = os.Symlink(backing, m4GoWriteLog)
			case "hard":
				err = os.Link(backing, m4GoWriteLog)
			case "linked_parent":
				alias := filepath.Join(dir, "alias")
				err = os.Symlink(dir, alias)
				m4GoWriteLog = filepath.Join(alias, "source")
			}
			if err != nil {
				t.Fatal(err)
			}
			link, err := os.Lstat(m4GoWriteLog)
			if err != nil {
				t.Fatal(err)
			}
			if b, ok := newOnlineAccum("", m4GoWriteLog).readDev(); ok || b != nil {
				t.Error("设备表别名不可采样")
			}
			for _, n := range []int64{64, 3} {
				if err := appendCappedLines(m4GoWriteLog, []byte("x\n"), n); err == nil {
					t.Errorf("别名不可追加或裁切: limit=%d", n)
				}
			}
			m4Log("x")
			after, err := os.Lstat(m4GoWriteLog)
			if err != nil || !os.SameFile(link, after) {
				t.Errorf("替换了别名: %v %v", after, err)
			}
			if current, err := os.Stat(backing); err != nil || !os.SameFile(before, current) {
				t.Errorf("覆盖了目标: %v %v", current, err)
			}
			online620Want(t, backing, "{}\n")
		})
	}
}

func TestOnlineStatus620LineBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, old, extra, want string
		limit                  int64
		reject                 bool
	}{
		{"empty", "", "a\n", "a\n", 8, false},
		{"exact", "a\nbb\n", "cc\n", "a\nbb\ncc\n", 8, false},
		{"aligned_history", "0\n1\n2\n3\n4\n", "5\n", "3\n4\n5\n", 8, false},
		{"inside_history", "01234567\n4\n", "5\n", "4\n5\n", 8, false},
		{"aligned_batch", "", "0\n1\n2\n3\n4\n", "1\n2\n3\n4\n", 8, false},
		{"inside_batch", "0\n", "long1\n2\n3\n", "2\n3\n", 7, false},
		{"torn_history", "a\n{\"m\":", "b\n", "a\nb\n", 16, false},
		{"valid_history", "{\"m\":3}", "b\n", "{\"m\":3}\nb\n", 16, false},
		{"single_too_long", "a\n", "12345678\n", "a\n", 8, true},
		{"broken_batch", "a\n", "b\nc", "a\n", 8, true},
		{"no_budget", "a\n", "b\n", "a\n", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "online_hours.jsonl")
			if tc.old != "" {
				online620Write(t, path, tc.old)
			}
			err := appendCappedLines(path, []byte(tc.extra), tc.limit)
			if (err != nil) != tc.reject {
				t.Fatalf("错误判定不符 err=%v", err)
			}
			online620Want(t, path, tc.want)
			if st, err := os.Stat(path); err != nil || tc.old != "" && st.Mode().Perm()&0077 != 0 {
				t.Fatalf("原私有日志不应放宽权限: %v err=%v", st, err)
			}
		})
	}
}

func TestOnlineStatus620FlushRetry(t *testing.T) {
	a := withTempOnlineAcc(t)
	final := a.file
	// NAME_MAX 允许旧文件，不允许再附加 .tmp.<pid>.<seq>，确定性模拟提交前失败。
	a.file = filepath.Join(filepath.Dir(final), strings.Repeat("z", 252))
	old := "{\"m\":3}\n"
	st := online620Write(t, a.file, old)
	t0 := time.Date(2026, 10, 7, 10, 0, 0, 0, cst)
	setDevices(t, a, t0, macA)
	a.sample(t0)
	errs := 0
	a.failLog = func(string, ...any) { errs++ }
	t1 := t0.Add(onlineFlushEvery)
	a.flush(t1)
	if errs != 1 || a.pending[onlineKey{"20261007", macA}] != 5 || !a.flushed.Equal(t0) {
		t.Fatalf("写失败后丢失重试状态: errors=%d pending=%v flushed=%v", errs, a.pending, a.flushed)
	}
	if got, err := os.Stat(a.file); err != nil || !os.SameFile(st, got) {
		t.Fatalf("失败替换了历史文件: %v err=%v", got, err)
	}
	online620Want(t, a.file, old)
	if err := os.Rename(a.file, final); err != nil {
		t.Fatal(err)
	}
	a.file = final
	a.flush(t1)
	a.flush(t1)
	if len(a.pending) != 0 || !a.flushed.Equal(t1) || errs != 1 {
		t.Fatalf("重试后未提交: errors=%d pending=%v flushed=%v", errs, a.pending, a.flushed)
	}
	online620Want(t, final, old+fmt.Sprintf("{\"t\":%d,\"day\":\"20261007\",\"mac\":\"%s\",\"m\":5}\n", t1.Unix(), macA))
}

func TestOnlineStatus620M4HotAppend(t *testing.T) {
	online620M4(t)
	st := online620Write(t, m4GoWriteLog, "old\n")
	for i := range 32 {
		m4Log(fmt.Sprint(i))
	}
	if got, err := os.Stat(m4GoWriteLog); err != nil || !os.SameFile(st, got) {
		t.Fatalf("高频日志正常追加不应每次替换整文件: %v err=%v", got, err)
	}
	if lines := readLines(t, m4GoWriteLog); len(lines) != 33 || lines[0] != "old" || lines[32] != "31" {
		t.Fatalf("追加内容不完整: %v", lines)
	}
	online620Write(t, m4GoWriteLog, "intact\nbroken")
	m4Log("new")
	online620Want(t, m4GoWriteLog, "intact\nnew\n")
}

// 固定输入为写入可用、读取被拒绝的真实文件，保护裁剪分支不能用新一条覆盖全部历史。
func TestOnlineStatus620UnreadableOldLog(t *testing.T) {
	online620M4(t)
	p := m4GoWriteLog
	history := strings.Repeat("a\n", m4GoWriteLogMaxBytes/2)
	st := online620Write(t, p, history)
	if err := os.Chmod(p, 0200); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(p); err == nil {
		_ = f.Close()
		t.Skip("此凭据可绕过 UNIX 文件读权限，无法注入 EACCES")
	} else if !os.IsPermission(err) {
		t.Fatal(err)
	}
	if err := appendCappedLines(p, []byte("x\n"), m4GoWriteLogMaxBytes); err == nil {
		t.Error("不能将读取失败当成空历史")
	}
	m4Log("x")
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Stat(p); err != nil || !os.SameFile(st, got) {
		t.Errorf("读失败仍替换了历史: %v err=%v", got, err)
	}
	online620Want(t, p, history)
	m4Log("x")
	online620Want(t, p, history[:len(history)/2]+"x\n")
}

func TestOnlineStatus620SparseTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "online_hours.jsonl")
	const offset = int64(1 << 30)
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt([]byte("\na\nb\n"), offset)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatalf("准备稀疏文件: %v %v", err, closeErr)
	}
	if err := appendCappedLines(p, []byte("c\n"), 8); err != nil {
		t.Fatal(err)
	}
	online620Want(t, p, "a\nb\nc\n")
}

func TestOnlineStatus620M4FailureRecovery(t *testing.T) {
	dir := online620M4(t)
	log, err := os.Create(filepath.Join(dir, "watchdog.log"))
	if err != nil {
		t.Fatal(err)
	}
	logMu.Lock()
	old := logFile
	logFile = log
	logMu.Unlock()
	t.Cleanup(func() {
		logMu.Lock()
		logFile = old
		logMu.Unlock()
		_ = log.Close()
	})
	if err := os.Mkdir(m4GoWriteLog, 0700); err != nil {
		t.Fatal(err)
	}
	for range 16 {
		m4Log("cannot write")
	}
	if lines := readLines(t, log.Name()); len(lines) != 1 || !strings.Contains(lines[0], "m4_owner:") {
		t.Fatalf("短时间重复失败应只告警一次: %v", lines)
	}
	if err := os.Remove(m4GoWriteLog); err != nil {
		t.Fatal(err)
	}
	m4Log("now available")
	online620Want(t, m4GoWriteLog, "now available\n")
}

func TestOnlineStatus620BatchReadDuringCommit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "online_hours.jsonl")
	batch := []byte("A\nB\n")
	online620Write(t, p, string(batch))
	done := make(chan error, 1)
	go func() {
		for range 24 {
			if err := appendCappedLines(p, batch, 32); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	// 32 字节和半容量均为批次整数倍。并发读取不能观察到缺失、中间态或跨批拼接。
	for {
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 || len(b) > 32 || !bytes.Equal(b, bytes.Repeat(batch, len(b)/len(batch))) {
			t.Fatalf("观察到不完整提交: %q err=%v write=%v", b, err, <-done)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			return
		default:
		}
	}
}

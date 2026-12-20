package output

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func historyFixture620(t *testing.T) (*HistorySampler, *Writer, time.Time) {
	t.Helper()
	old := HistoryDir
	HistoryDir = t.TempDir()
	t.Cleanup(func() { HistoryDir = old })
	w := NewWriter(filepath.Join(t.TempDir(), "dpi_state.json"), "test")
	now := time.Date(2026, 12, 10, 23, 35, 0, 0, time.UTC)
	h := NewHistorySampler(w)
	h.Tick(now)
	return h, w, now
}

// 沿用真实 DNS 归属和双向计数，只生成离线事件。
func feedHistory620(t *testing.T, w *Writer, now time.Time, tx, rx uint64) {
	t.Helper()
	const host = "upos-sz-mirrorcos.bilivideo.com"
	const mac = "aa:bb:cc:dd:ee:02"
	const ip = "192.168.43.10"
	const remote = "203.0.113.10"
	tb := NewIPNameTable()
	w.SetIPNameTable(tb)
	tb.RecordDNS(host, []string{remote}, 300, now)
	w.RecordDNS(mac, ip, "192.168.43.1", host, now)
	if tx > 0 {
		w.RecordFlow(mac, ip, remote, false, 443, tx, true, now)
	}
	if rx > 0 {
		w.RecordFlow(mac, ip, remote, false, 443, rx, false, now)
	}
}

func expectHistory620(t *testing.T, h *HistorySampler, at time.Time, tx, rx uint64) {
	t.Helper()
	data, err := os.ReadFile(h.pathFor(at))
	if err != nil {
		t.Fatal(err)
	}
	var row historySample
	if err := json.Unmarshal(data, &row); err != nil || row.Ts != at.Unix() || row.TX != tx || row.RX != rx || row.MAC != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("历史行与实际采样不符，期望 %v tx=%d rx=%d，实际 %q %v", at, tx, rx, data, err)
	}
}

func TestHistoryRetryPreservesOriginalDay620(t *testing.T) {
	h, w, zero := historyFixture620(t)
	before := zero.Add(15 * time.Minute)
	after := before.Add(15 * time.Minute)
	feedHistory620(t, w, before, 900, 81)
	path := h.pathFor(before)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	h.Tick(before)
	marker := filepath.Join(HistoryDir, "stats.write_err")
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("缺少写入故障提示", err)
	}
	// 次日再次写入失败时，API 仍须把缺口归属到上一日的原始采样时刻。
	h.Tick(after.Add(-time.Minute))
	if b, err := os.ReadFile(marker); err != nil || !bytes.HasPrefix(b, []byte(before.Format(time.RFC3339)+": ")) {
		t.Fatalf("跨日重试改变了历史缺口的归属 %q %v", b, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	feedHistory620(t, w, after, 120, 12)
	h.Tick(after)
	h.Tick(after.Add(time.Minute))
	expectHistory620(t, h, before, 900, 81)
	expectHistory620(t, h, after, 120, 12)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("恢复后旧错误未消除")
	}
}

func TestHistoryRecreatedOwnerKeepsFreshCounters620(t *testing.T) {
	h, w, zero := historyFixture620(t)
	before := zero.Add(15 * time.Minute)
	after := before.Add(15 * time.Minute)
	feedHistory620(t, w, before, 1000, 40)
	h.Tick(before)
	w.mu.Lock()
	w.removeClientLocked("aa:bb:cc:dd:ee:02")
	w.mu.Unlock()
	feedHistory620(t, w, after, 40, 1000)
	h.Tick(after)
	expectHistory620(t, h, before, 1000, 40)
	expectHistory620(t, h, after, 40, 1000)
}

func TestHistoryConcurrentTicksNoDuplicate620(t *testing.T) {
	h, w, zero := historyFixture620(t)
	at := zero.Add(time.Minute)
	feedHistory620(t, w, at, 75, 750)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); h.Tick(at) }()
	}
	wg.Wait()
	expectHistory620(t, h, at, 75, 750)
}

func TestHistoryNoWritesThroughLinksOrPipe620(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			h, _, at := historyFixture620(t)
			dst := h.pathFor(at)
			victim := filepath.Join(t.TempDir(), "victim")
			if err := os.WriteFile(victim, []byte("protected"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(victim, dst)
			case "hardlink":
				err = os.Link(victim, dst)
			case "fifo":
				err = syscall.Mkfifo(dst, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- h.append([]historySample{{Ts: at.Unix(), TX: 1}}, at) }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("异常路径被接受")
				}
			case <-time.After(500 * time.Millisecond):
				if kind == "fifo" {
					f, err := os.OpenFile(dst, os.O_RDONLY|syscall.O_NONBLOCK, 0)
					if err == nil {
						<-done
						_ = f.Close()
					}
				}
				t.Fatal("写入被阻塞")
			}
			if raw, err := os.ReadFile(victim); err != nil || string(raw) != "protected" {
				t.Fatal("修改了非 HNC 文件", err)
			}
		})
	}
}

func TestHistoryMergeRefusesInterruptedDestination620(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	name := "stats.20261212.jsonl"
	row := []byte("{\"t\":123,\"tx\":10}\n")
	original := append([]byte(strings.Repeat("z", 300*1024)+"\n"), row...)
	if err := os.WriteFile(filepath.Join(src, name), row, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, name), original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateLegacyHistory(src, dst); err == nil {
		t.Fatal("目标扫描中断仍删除了源文件")
	}
	if got, err := os.ReadFile(filepath.Join(src, name)); err != nil || !bytes.Equal(got, row) {
		t.Fatal("源记录损坏", err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, name)); err != nil || !bytes.Equal(got, original) {
		t.Fatal("目标记录损坏", err)
	}
}

func TestHistoryMergePreservesUnrelatedPaths620(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	name := "stats.20261212.jsonl"
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("protected"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(src, name)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "stats.notes.jsonl"), []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateLegacyHistory(src, dst); err == nil {
		t.Fatal("迁移接受了软链接")
	}
	if _, err := os.Lstat(filepath.Join(src, name)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(src, "stats.notes.jsonl")); err != nil {
		t.Fatal("越界移动非日期文件", err)
	}
}

func TestHistoryAppendRollsBackPartialBatch620(t *testing.T) {
	h, _, now := historyFixture620(t)
	path := h.pathFor(now)
	original := []byte(`{"t":1,"tx":35}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	err := appendHistoryRows(path, func(w *bufio.Writer) error {
		if _, err := w.Write(bytes.Repeat([]byte{'X'}, 32768)); err != nil {
			return err
		}
		if err := w.Flush(); err != nil {
			return err
		}
		return syscall.ENOSPC
	})
	if err == nil {
		t.Fatal("注入的 ENOSPC 被吞掉")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("未恢复到原有末尾 %v 大小=%d", err, len(got))
	}
	if err := h.append([]historySample{{Ts: 2, TX: 90}}, now); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.HasPrefix(got, append(original, '\n')) || bytes.Count(got, []byte{'\n'}) != 2 {
		t.Fatalf("恢复后记录粘连 %v %q", err, got)
	}
}

func TestHistoryReaderAndWriterBoundedContention620(t *testing.T) {
	h, w, now := historyFixture620(t)
	at := now.Add(5 * time.Minute)
	feedHistory620(t, w, at, 100, 900)
	held, err := openHistory(h.pathFor(at), true)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if f, _, err := OpenHistorySnapshot(h.pathFor(at)); err == nil {
		_ = f.Close()
		t.Fatal("读取了写入中的批次")
	}
	h.Tick(at)
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	h.Tick(at.Add(time.Minute))
	expectHistory620(t, h, at, 100, 900)
}

func TestHistorySnapshotDoesNotBlockAppend620(t *testing.T) {
	h, _, now := historyFixture620(t)
	if err := h.append([]historySample{{Ts: now.Unix(), TX: 90}}, now); err != nil {
		t.Fatal(err)
	}
	f, n, err := OpenHistorySnapshot(h.pathFor(now))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = h.append([]historySample{{Ts: now.Unix() + 1, TX: 100}}, now); err != nil {
		t.Fatal("读取期间追加失败", err)
	}
	b, err := io.ReadAll(io.LimitReader(f, n))
	var got historySample
	if err != nil || json.Unmarshal(b, &got) != nil || got.TX != 90 {
		t.Fatalf("快照混入后续写入 %v %q", err, b)
	}
}

func TestHistoryCopyToDifferentStorage620(t *testing.T) {
	h, _, at := historyFixture620(t)
	dst := h.pathFor(at)
	src := filepath.Join(t.TempDir(), filepath.Base(dst))
	data := bytes.Repeat([]byte("{\"t\":1,\"tx\":35}\n"), 4096)
	if err := os.WriteFile(src, data, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := openHistory(src, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err = copyHistoryFile(f, fi, dst); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(data, got) {
		t.Fatal("跨存储复制丢行", err)
	}
	if _, err = os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("复制成功未移除源文件")
	}
}

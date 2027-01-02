package output

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 四台手机每台五个应用。在测试中使用小页，覆盖补写过程中的中断与重放。
func firstHistoryPage(t *testing.T, h *HistorySampler, now time.Time) []historySample {
	t.Helper()
	var rows []historySample
	for a := range 5 {
		for d := range 4 {
			rows = append(rows, historySample{Ts: now.Unix(), MAC: fmt.Sprintf("02:10:22:33:44:%02x", d), AppID: fmt.Sprintf("app_%d", a), TX: uint64(a + 1), RX: uint64(d + 1), EventTime: true})
		}
	}
	const budget = 640
	n := historyPageSize(rows, budget)
	if n < 1 || n >= len(rows) {
		t.Fatalf("首份待补大小 %d / %d", n, len(rows))
	}
	body, err := json.Marshal(rows[:n])
	more, extraErr := json.Marshal(rows[:n+1])
	if err != nil || extraErr != nil || len(body)-1 > budget || len(more)-1 <= budget {
		t.Fatalf("待补分页边界错误 %d / %d", len(body), len(more))
	}
	h.pending, h.pendingAt, h.dirty = append([]historySample(nil), rows...), now, true
	if err := h.commitDay(n, n); err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestHistoryPageProgress(t *testing.T) {
	h, _, now := historyFixture620(t)
	rows := firstHistoryPage(t, h, now)
	next := rows[0]
	next.Ts++
	next.TX = 942
	if err := h.retry(now); err != nil {
		t.Fatalf("合法短行不应使整批堵塞 %v", err)
	}
	if err := h.append([]historySample{next}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, e := os.Stat(filepath.Join(h.dir, "stats.pending")); !os.IsNotExist(e) {
		t.Errorf("待补状态未撤销 %v", e)
	}
	f, e := os.Open(h.pathFor(now))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	i := 0
	for scan.Scan() {
		var r historySample
		if err := json.Unmarshal(scan.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if i < len(rows) {
			if r != rows[i] {
				t.Fatalf("第 %d 行不符 %+v", i, r)
			}
		} else if r != next {
			t.Fatalf("尾行不符 %+v", r)
		}
		i++
	}
	if scan.Err() != nil || i != len(rows)+1 {
		t.Fatalf("行数=%d err=%v", i, scan.Err())
	}
}

// 第一页已同步但第二页尚未保存就停机。核实旧页且不重复追加，同时告知读者缺口。
func TestHistoryPageRestart(t *testing.T) {
	h, w, now := historyFixture620(t)
	firstHistoryPage(t, h, now)
	check, err := os.Stat(filepath.Join(h.dir, "stats.pending"))
	if err != nil || check.Size() > historyPendingLimit {
		t.Fatalf("待补越界 %v %v", check, err)
	}
	old, err := os.Stat(h.pathFor(now))
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewHistorySampler(w)
	restarted.Tick(now.Add(time.Second))
	got, err := os.Stat(h.pathFor(now))
	if err != nil || got.Size() != old.Size() {
		t.Fatalf("重启重复入账 %v %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "stats.write_err")); err != nil {
		t.Fatalf("未标记内存中断的缺口 %v", err)
	}
	feedHistory620(t, w, now.Add(time.Minute), 41, 30)
	restarted.Tick(now.Add(2 * time.Minute))
	if info, err := os.Stat(h.pathFor(now)); err != nil || info.Size() <= old.Size() {
		t.Fatalf("未恢复正常追加 %v %v", info, err)
	}
}

func TestHistoryDirectoryBarrier(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint("restart=", restart), func(t *testing.T) {
			h, w, now := historyFixture620(t)
			if err := os.Chmod(h.dir, 0300); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(h.dir, 0700) })
			if d, err := os.Open(h.dir); err == nil {
				_ = d.Close()
				t.Skip("进程能够绕过目录读取限制")
			}
			feedHistory620(t, w, now, 903, 81)
			h.Tick(now)
			if _, err := os.Stat(filepath.Join(h.dir, "stats.pending")); err != nil {
				t.Fatalf("目录不可同步时未保留待补 %v", err)
			}
			if restart {
				h = NewHistorySampler(w)
			}
			h.Tick(now.Add(time.Second))
			if st, err := os.Stat(h.pathFor(now)); err != nil || st.Size() != 0 {
				t.Fatalf("未持久化待补先行入账 %v %v", st, err)
			}
			if err := os.Chmod(h.dir, 0700); err != nil {
				t.Fatal(err)
			}
			h.Tick(now.Add(time.Minute))
			rows := archivedHistory(t)
			if len(rows) != 1 || rows[0].TX != 903 || rows[0].RX != 81 {
				t.Fatalf("目录恢复后的账单 %v", rows)
			}
			for _, name := range []string{"stats.pending", "stats.write_err"} {
				if _, err := os.Stat(filepath.Join(h.dir, name)); !os.IsNotExist(err) {
					t.Fatalf("恢复后残留 %s %v", name, err)
				}
			}
		})
	}
}

func TestHistoryLostIntervalSurvivesLaterRetry(t *testing.T) {
	h, w, start := historyFixture620(t)
	thru := start.Add(time.Minute)
	h.gapAt = start
	h.pendingAt, h.dirty, h.pending = start, true, []historySample{{Ts: start.Unix(), MAC: "00:11:22:33:44:55", TX: 4}}
	h.Tick(thru)
	next := thru.Add(2 * time.Hour)
	held, err := openHistory(h.pathFor(next), true)
	if err != nil {
		t.Fatal(err)
	}
	feedHistory620(t, w, next, 61, 15)
	h.Tick(next)
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	NewHistorySampler(w).Tick(next.Add(time.Minute))
	if _, err := os.Stat(filepath.Join(h.dir, "stats.write_err")); !os.IsNotExist(err) {
		t.Errorf("临时错误未解除 %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(h.dir, "stats.gaps"))
	var got [][2]int64
	if err != nil || json.Unmarshal(raw, &got) != nil || len(got) != 1 || got[0] != [2]int64{start.Unix(), thru.Unix()} {
		t.Errorf("永久缺口被后续成功的补写覆盖 %q %v", raw, err)
	}
}

func TestHistoryGapBounds(t *testing.T) {
	h, _, at := historyFixture620(t)
	path := filepath.Join(h.dir, "stats.gaps")
	base := at.Unix()
	for i := maxHistoryGaps; i >= 0; i-- {
		n := base + int64(i)*100
		if err := h.saveGap(n+2, n); err != nil {
			t.Fatal(err)
		}
	}
	// 重复恢复同一段须幂等，溢出只合并最早两段。
	for range 2 {
		if err := h.saveGap(base+200, base+205); err != nil {
			t.Fatal(err)
		}
	}
	saved, st, err := historyGaps(path)
	gaps := saved.Events
	if err != nil || len(gaps) != maxHistoryGaps || st.Size() > 8192 || gaps[0] != [2]int64{base, base + 102} || gaps[1] != [2]int64{base + 200, base + 205} {
		t.Fatalf("缺口表 %v %v", gaps, err)
	}
	for _, bad := range []string{"[]", "[null]", "[[0,1]]", "[[1,2,3]]", "[[11,10]]", "[[1,4],[3,5]]", `{"blocked":[9,4]}`, `{"ends":[[1,4],[3,5]]}`, `{"events":[[9,12]],"bogus":1}`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := HistoryGapBetween(h.dir, base, base); err == nil {
			t.Errorf("损坏的时间段被静默跳过 %s", bad)
		}
	}
}

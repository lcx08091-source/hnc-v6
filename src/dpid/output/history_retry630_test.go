package output

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryRetryAcrossMonth630(t *testing.T) {
	for _, zone := range []*time.Location{time.UTC, time.FixedZone("UTC+8", 8*3600)} {
		t.Run(zone.String(), func(t *testing.T) {
			_, w, _ := historyFixture620(t)
			h := NewHistorySampler(w)
			step := 15 * time.Minute
			first := time.Date(2026, 9, 30, 23, 35, 0, 0, zone)
			h.Tick(first.Add(-step))
			previous, current := h.pathFor(first), h.pathFor(first.Add(2*step))
			held, err := openHistory(previous, true)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			marker := filepath.Join(HistoryDir, "stats.write_err")
			want := map[string][]historySample{}
			// UTC 时两个文件分别受阻，第一天恢复后第二天仍无法写入。
			// UTC+8 时跨月的所有行都在同一个 UTC 文件。
			if current != previous {
				if err := os.Mkdir(current, 0700); err != nil {
					t.Fatal(err)
				}
			}
			for i, v := range [][2]uint64{{900, 81}, {500, 50}, {120, 12}, {70, 7}, {40, 4}} {
				at := first.Add(time.Duration(i) * step)
				path := h.pathFor(at)
				want[path] = append(want[path], historySample{Ts: at.Unix(), TX: v[0], RX: v[1]})
				if i == 3 {
					if err := held.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if i == 4 && current != previous {
					if err := os.Remove(current); err != nil {
						t.Fatal(err)
					}
				}
				feedHistory620(t, w, at, v[0], v[1])
				h.Tick(at)
				if i == 3 && current != previous {
					b, err := os.ReadFile(marker)
					if err != nil || !bytes.HasPrefix(b, []byte(first.Add(2*step).Format(time.RFC3339)+": ")) {
						t.Fatalf("未提示剩余最早缺口 %q %v", b, err)
					}
				}
			}
			h.Tick(first.Add(5 * step))
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("补写完毕后提示未移除", err)
			}
			for path, rows := range want {
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
				if len(lines) != len(rows) {
					t.Fatalf("日期文件 %s 行数异常 %q", path, b)
				}
				for j, want := range rows {
					var got historySample
					if err := json.Unmarshal(lines[j], &got); err != nil || got.Ts != want.Ts || got.TX != want.TX || got.RX != want.RX {
						t.Fatalf("采样时间或增量错位 %v，期望 %v", got, want)
					}
				}
			}
		})
	}
}

func TestHistoryRetryLimit630(t *testing.T) {
	h, w, zero := historyFixture620(t)
	// 在内存构造已满批次，避免数千次文件操作。
	h.pendingAt = zero
	h.pending = make([]historySample, historyRetryRows)
	for i := range h.pending {
		h.pending[i] = historySample{Ts: zero.Unix(), MAC: "aa:bb:cc:dd:ee:02", TX: 1}
	}
	path := h.pathFor(zero)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	first := zero.Add(time.Minute)
	feedHistory620(t, w, first, 900, 81)
	h.Tick(first)
	if len(h.pending) != historyRetryRows {
		t.Fatal("未限制重试缓存")
	}
	second := zero.Add(2 * time.Minute)
	feedHistory620(t, w, second, 120, 12)
	h.Tick(second)
	if c, err := ReadHistoryCoverage(h.dir); err != nil || !c.Missing(first.Unix(), first.Unix(), false) {
		t.Fatalf("未标记最早受阻时间 %+v %v", c, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	after := zero.Add(30 * time.Minute)
	h.Tick(after)
	NewHistorySampler(NewWriter("", "test")).Tick(after.Add(time.Minute))
	rows := archivedHistory(t)
	if len(rows) != historyRetryRows+1 {
		t.Fatalf("丢失或重复入账 %d 行", len(rows))
	}
	// 同一小时的增量仍有可信事件时间，不能改写为恢复后的次日。
	last := rows[len(rows)-1]
	if last.Ts != second.Unix() || last.TX != 1020 || last.RX != 93 || !last.EventTime || last.TimeUncertain {
		t.Fatalf("满队列恢复后的事件 %+v", last)
	}
	if c, err := ReadHistoryCoverage(h.dir); err != nil || c.Missing(first.Unix(), after.Unix(), false) {
		t.Fatalf("可恢复的增量不应留下缺口 %+v %v", c, err)
	}
}

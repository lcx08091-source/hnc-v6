package main

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// 复用同一条连续视频会话。临时用目录占用目标路径，使原子替换失败，
// 同时保留一份早先成功提交的日表。恢复后必须替换这份可读但过时的表。
func TestFgTimelineMidnightRetry(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		before int
	}{{"normal", 5}, {"flush_failure", 5}, {"roll_failure", 5}, {"just_flushed", 1}, {"just_flushed", 5}, {"just_flushed", 9}, {"flushed_then_failed", 5}} {
		t.Run(fmt.Sprintf("%s_%ds", tc.mode, tc.before), func(t *testing.T) {
			dir := t.TempDir()
			s := newServer(dir)
			edge := time.Date(2029, 1, 1, 0, 0, 0, 0, time.Local)
			start := edge.Add(-time.Duration(80+tc.before) * time.Second)
			b := newFgTB(t, start)
			b.m.load(dir, b.now)
			dt := 10 * time.Second
			for i := 0; i < 5; i++ {
				b.tick(dt, b.video(dt))
			}
			b.m.flush(b.now)
			old := start.Format("20060102")
			path := fgDayPath(dir, old)
			if d := fgLoadDay(dir, old); d == nil || len(d.Devices[fgMAC]) != 1 || d.Devices[fgMAC][0].End != b.now.Unix() {
				t.Fatalf("首次提交未保存完整旧段 %+v", d)
			}
			for i := 0; i < 3; i++ {
				b.tick(dt, b.video(dt))
			}
			if tc.mode == "just_flushed" || tc.mode == "flushed_then_failed" {
				b.m.flush(b.now)
			}
			if tc.mode == "flush_failure" || tc.mode == "roll_failure" || tc.mode == "flushed_then_failed" {
				if err := os.Rename(path, path+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if tc.mode == "flush_failure" {
					b.m.flush(b.now)
				} else {
					b.tick(dt, b.video(dt))
					b.m.flush(b.now)
					got := s.fgTimelinePayload(b.m, fgMAC, 2, b.now)
					if dates, _ := got["save_pending_dates"].([]string); len(dates) != 1 || dates[0] != old {
						t.Errorf("未提示旧日写盘待重试 %v", dates)
					}
					if got["total_fg_sec"] != int64(90) {
						t.Errorf("旧日暂不可写，仍应能查询两段完整历史，实际 %v 秒", got["total_fg_sec"])
					}
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".saved", path); err != nil {
					t.Fatal(err)
				}
			}
			if b.now.Before(edge) {
				b.tick(dt, b.video(dt))
			}
			b.m.flush(b.now)
			b.m.flush(b.now.Add(time.Minute))
			if pending := s.fgTimelinePayload(b.m, fgMAC, 2, b.now)["save_pending_dates"]; pending != nil {
				t.Fatalf("提交成功仍提示待写 %v", pending)
			}
			// 新模型从磁盘读回，排除内存副本掩盖丢写。
			fresh := newFgModel()
			fresh.load(dir, b.now)
			got := s.fgTimelinePayload(fresh, fgMAC, 2, b.now)
			rows := got["sessions"].([]fgOutSess)
			if len(rows) != 2 {
				t.Fatalf("期望两段且无重复，实际 %+v", rows)
			}
			t.Logf("旧日末端偏移=%d 秒，新日开始偏移=%d 秒，总时长=%v 秒", rows[0].End-edge.Unix(), rows[1].Start-edge.Unix(), got["total_fg_sec"])
			if rows[0].Start != start.Unix() || rows[0].End != edge.Unix() || rows[1].Start != edge.Unix() || rows[1].End != b.now.Unix() || got["total_fg_sec"] != int64(90) {
				t.Fatalf("跨日会话未在午夜相接 %+v", rows)
			}
		})
	}
}

// 多个不同日期暂时无法写入时，各天独立重试。超过正常保留期的历史
// 不重新写回。长间隔只推进伪时钟，避免把停顿算成连续会话。
func TestFgTimelineMultiplePendingDays(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2029, 1, 1, 12, 0, 0, 0, time.Local)
	b := newFgTB(t, start)
	b.m.load(dir, start)
	mono := fakeMono(t)
	const count = fgKeepDays + 2
	paths := make([]string, 0, count)
	for i := 0; i < count; i++ {
		b.now = start.AddDate(0, 0, i)
		for j := 0; j < 6; j++ {
			b.tick(tk, b.video(tk))
		}
		path := fgDayPath(dir, b.now.Format("20060102"))
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
		*mono += 24 * time.Hour
	}
	b.now = start.AddDate(0, 0, count)
	b.tick(tk)
	for _, path := range paths {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	b.m.flush(b.now)
	b.m.flush(b.now)
	for i, path := range paths {
		if i < count-fgKeepDays {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("过期时间线被重写 %s", path)
			}
			continue
		}
		date := start.AddDate(0, 0, i).Format("20060102")
		d := fgLoadDay(dir, date)
		if d == nil || len(d.Devices[fgMAC]) != 1 {
			t.Errorf("第 %s 天没有保存一份会话 %+v", date, d)
			continue
		}
		if s := d.Devices[fgMAC][0]; s.End-s.Start != 60 {
			t.Errorf("第 %s 天时长错误 %+v", date, s)
		}
	}
}

func TestFgTimelineMidnightExistingDay(t *testing.T) {
	for _, mode := range []string{"full_devices", "full_sessions", "same_app", "other_app"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			edge := time.Date(2029, 1, 1, 0, 0, 0, 0, time.Local)
			date := edge.Format("20060102")
			s := newServer(dir)
			b := newFgTB(t, edge.Add(-85*time.Second))
			b.m.load(dir, b.now)
			for i := 0; i < 8; i++ {
				b.tick(tk, b.video(tk))
			}
			old := fgSession{App: "previous", Start: edge.Unix(), End: edge.Unix() + 2}
			next := &fgDay{Date: date, Devices: map[string][]fgSession{}}
			switch mode {
			case "full_devices":
				for i := 0; i < fgMaxDevsPerDay; i++ {
					next.Devices[fmt.Sprintf("aa:bb:cc:11:22:%02x", i)] = []fgSession{old}
				}
			case "full_sessions":
				rows := make([]fgSession, fgMaxSessPerDev)
				for i := range rows {
					rows[i] = fgSession{App: "short", Start: edge.Unix(), End: edge.Unix()}
				}
				rows[len(rows)-1] = old
				next.Devices[fgMAC] = rows
			case "same_app":
				old.App = "bilibili"
				next.Devices[fgMAC] = []fgSession{old}
			case "other_app":
				next.Devices[fgMAC] = []fgSession{old}
			}
			if _, err := fgSaveDay(dir, next); err != nil {
				t.Fatal(err)
			}
			b.tick(tk, b.video(tk))
			b.m.flush(b.now)
			live := s.fgTimelinePayload(b.m, fgMAC, 1, b.now)
			day, err := readFgDay(dir, date)
			if err != nil || day == nil {
				t.Fatalf("午夜续写后无法重读，错误=%v 内存会话数=%d 待写=%v", err, len(live["sessions"].([]fgOutSess)), live["save_pending_dates"])
			}
			got := day.Devices[fgMAC]
			t.Logf("重读设备数=%d 本设备会话数=%d 时长=%v 秒", len(day.Devices), len(got), live["total_fg_sec"])
			if mode == "full_devices" {
				if len(day.Devices) != fgMaxDevsPerDay || len(got) != 0 || live["total_fg_sec"] != int64(0) {
					t.Errorf("满表不应再接入新设备，设备数=%d 时长=%v", len(day.Devices), live["total_fg_sec"])
				}
				return
			}
			want := map[string]int{"full_sessions": fgMaxSessPerDev, "same_app": 1, "other_app": 2}[mode]
			if len(got) != want || live["total_fg_sec"] != int64(5) || got[len(got)-1].End != b.now.Unix() || got[len(got)-1].App != "bilibili" {
				t.Fatalf("既有会话重复或丢失，磁盘段数=%d 内存秒数=%v", len(got), live["total_fg_sec"])
			}
			if mode != "same_app" && (got[len(got)-2] != old || got[len(got)-1].Start != old.End) {
				t.Fatal("续段与已有记录重叠")
			}
		})
	}
}

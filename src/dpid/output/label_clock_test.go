package output

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestLabelSamplesDedupCorrection(t *testing.T) {
	w := lsvNew(t)
	host := "unlisted.example"
	send := func(off int, name string, want bool) {
		t.Helper()
		w.Observe(lsvInput(lsvDay1.Add(time.Duration(off)*time.Second), 10123, "test.player", name, "ja4"))
		select {
		case s := <-w.ch:
			if got := w.handle(s); got != want {
				t.Errorf("偏移 %d，域名 %s，写入 %t，期望 %t", off, name, got, want)
			}
		default:
			t.Fatal("样本未入队")
		}
	}
	checkVisible := func(offset, want int) {
		t.Helper()
		lines := lsvLines(t, lsvPath(w, lsvDay1, labelSamplesJSONLEXT))
		visible := 0
		for _, line := range lines {
			var row LabelSample
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				t.Fatal(err)
			}
			if row.Ts <= lsvDay1.Add(time.Duration(offset)*time.Second).Unix() && row.SNI == host {
				visible++
			}
		}
		if visible != want {
			t.Fatalf("校时到偏移 %d 后可见 %d 行，期望 %d", offset, visible, want)
		}
	}
	send(0, host, true)
	send(-1, host, false)
	send(599, host, false)
	send(600, host, true)
	send(-2400, host, true)
	send(-2401, host, false)
	send(-2405, host, false)
	send(-2400, "other.example", true)
	send(-1801, host, false)
	send(-1800, host, true)
	send(-1200, host, true)
	checkVisible(-1200, 3)
	if w.Stats().Deduped != 5 || w.Stats().Written != 6 {
		t.Fatalf("第一次校时后统计异常 %+v", w.Stats())
	}
	// 第二次回拨后仍应正常重建基准，允许的乱序边界不能绕过去重。
	send(-4200, host, true)
	send(-4200-int(selfOwnerMaxAge/time.Second)-1, host, false)
	send(-3601, host, false)
	send(-3600, host, true)
	checkVisible(-3600, 2)
	if w.Stats().Deduped != 7 || w.Stats().Written != 8 {
		t.Fatalf("第二次校时后统计异常 %+v", w.Stats())
	}
}

func setRetentionClock(t *testing.T, data string, now time.Time) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(data, "clock_hwm"), []byte(strconv.FormatInt(now.Unix(), 10)), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDailyRetentionWaitsForClockCorrection(t *testing.T) {
	t.Run("same-day", checkRetentionSameDay)
	for _, tc := range []struct {
		name, directory, prefix, suffix string
		days                            int
	}{
		{"startup", "self_studio", labelSamplesPrefix, labelSamplesJSONLEXT, SelfStudioLabelRetentionDays},
		{"rollover", "self_studio", labelSamplesPrefix, labelSamplesCapEXT, SelfStudioLabelRetentionDays},
		{"self", "self_studio", "self_attrib.", ".jsonl", SelfAttribRetainDays},
		{"history", "dpi_history", HistoryFilePrefix, HistoryFileSuffix, HistoryRetainDays},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := filepath.Join(t.TempDir(), "data")
			dir := filepath.Join(data, tc.directory)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			setRetentionClock(t, data, lsvDay1)
			boundary := mkDaily(t, dir, tc.prefix, tc.suffix, lsvDay1, tc.days, false)
			expired := mkDaily(t, dir, tc.prefix, tc.suffix, lsvDay1, tc.days+1, false)
			w := NewLabelSamplesWriter(dir)
			w.loc = time.UTC
			w.classify = func(string) (l3Rule, bool) { return l3Rule{}, false }
			t.Cleanup(w.closeFile)
			trim := func(now time.Time) {
				switch tc.name {
				case "startup":
					w.now = func() time.Time { return now }
					ctx, cancel := context.WithCancel(t.Context())
					cancel()
					w.Run(ctx)
				case "rollover":
					if !w.handle(lsvSample(now, "test.player", "video.example", "j1")) {
						t.Fatal("清理期间不能暂停正常采样")
					}
				default:
					trimDailyFiles(dir, tc.prefix, tc.days, now)
				}
			}
			later := lsvDay1.AddDate(0, 0, 40)
			trim(later)
			for _, path := range []string{boundary, expired} {
				if _, err := os.Stat(path); err != nil {
					t.Errorf("校时前不应删除 %s: %v", filepath.Base(path), err)
				}
			}
			trim(lsvDay1)
			if _, err := os.Stat(boundary); err != nil {
				t.Errorf("保留期边界文件丢失: %v", err)
			}
			if _, err := os.Stat(expired); !os.IsNotExist(err) {
				t.Errorf("校时后未清理过期文件: %v", err)
			}
			setRetentionClock(t, data, later)
			trim(later)
			if _, err := os.Stat(boundary); !os.IsNotExist(err) {
				t.Errorf("日期核实后仍被当作已清理: %v", err)
			}
		})
	}
}

func checkRetentionSameDay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(lsvDay1.Sub(time.Now()))
		a, root := selfSocketFixture(t)
		a.jsonlDir = SelfStudioDir(root)
		if err := os.MkdirAll(a.jsonlDir, 0700); err != nil {
			t.Fatal(err)
		}
		w := NewLabelSamplesWriter(a.jsonlDir)
		w.loc = time.UTC
		label := mkDaily(t, w.dir, labelSamplesPrefix, labelSamplesJSONLEXT, lsvDay1, SelfStudioLabelRetentionDays+2, false)
		self := mkDaily(t, w.dir, "self_attrib.", ".jsonl", lsvDay1, SelfAttribRetainDays+2, false)
		data := filepath.Join(root, "data")
		setRetentionClock(t, data, lsvDay1.AddDate(0, 0, -1))
		ctx, cancel := context.WithCancel(t.Context())
		var workers sync.WaitGroup
		defer func() {
			cancel()
			workers.Wait() // 写入器退出前还会提交统计，必须等它关闭后再清理目录。
		}()
		workers.Go(func() { w.Run(ctx) })
		workers.Go(func() { a.RunSampler(ctx, func() bool { return true }) })
		a.SampleNow()
		synctest.Wait()
		for _, path := range []string{label, self} {
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("未对时便删除 %s: %v", filepath.Base(path), err)
			}
		}
		setRetentionClock(t, data, lsvDay1)
		time.Sleep(labelSamplesStatsEvery)
		synctest.Wait()
		for _, path := range []string{label, self} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("对时后仍未清理 %s: %v", filepath.Base(path), err)
			}
		}
	})
}

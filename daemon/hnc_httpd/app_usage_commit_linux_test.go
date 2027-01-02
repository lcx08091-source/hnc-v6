//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestAppUsageFailedCommit(t *testing.T) {
	for _, tc := range []struct {
		name         string
		first, retry bool
	}{
		{"retry", true, true},
		{"restart", true, false},
		{"no_previous_day", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			date := start.Format("20060102")
			feed := func(sec, up int) {
				t.Helper()
				if got := usageFeed620(t, dir, s, start.Add(time.Duration(sec)*time.Second), usageCT620(usageTarget, 1000, up)); got != 8192 {
					t.Fatal(got)
				}
			}
			var last int64
			feed(10, 9192)
			if tc.first {
				s.appUsageFlush(start.Add(11 * time.Second))
				st, err := os.Stat(appUsagePath(dir, date))
				if err != nil {
					t.Fatal(err)
				}
				last = st.ModTime().Unix()
			}
			feed(20, 17384)
			data := filepath.Join(dir, "data")
			t.Cleanup(func() { _ = os.Chmod(data, 0755) })
			if err := os.Chmod(data, 0555); err != nil {
				t.Fatal(err)
			}
			if f, err := os.CreateTemp(data, "probe"); err == nil {
				f.Close()
				t.Skip("进程能绕过目录权限")
			}
			if err := flushAppUsageDays(dir, ""); err == nil {
				t.Fatal("写入失败未报告")
			}
			check := func(status string, up, active float64) {
				t.Helper()
				for _, r := range []struct {
					endpoint, field string
					want            float64
				}{
					{"app_usage", "total_up", up},
					{"app_time", "total_active_sec", active},
				} {
					got := period620Get(t, s, r.endpoint+"?days=2&mac="+period620Dev)
					if got[r.field] != r.want || got["history_status"] != status {
						t.Errorf("%s %v 状态=%v，期望 %v %s", r.endpoint, got[r.field], got["history_status"], r.want, status)
					}
					commits, _ := got["history_last_commit"].(map[string]any)
					if status == "available" {
						if got["history_reason"] != "" || len(commits) != 0 {
							t.Error("重试成功后仍有缺口", got)
						}
						continue
					}
					if got["history_reason"] != "writer_failed" || commits[date] != float64(last) {
						t.Errorf("%s 写入失败提示不完整 %v %v", r.endpoint, got["history_reason"], commits)
					}
					errDates := got["coverage"].(map[string]any)["error_dates"].([]any)
					if len(errDates) != 1 || errDates[0] != date {
						t.Errorf("错误日期 %v", errDates)
					}
				}
			}
			check("partial", 16384, 20)
			if tc.retry {
				if err := os.Chmod(data, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.finishAppUsage(start.Add(21 * time.Second)); (err == nil) != tc.retry {
				t.Fatalf("停止时提交结果 %v，重试=%v", err, tc.retry)
			}
			s.flushCriticalStateOnShutdown(start.Add(22 * time.Second))
			if err := os.Chmod(data, 0755); err != nil {
				t.Fatal(err)
			}
			resetAppTimeGlobals(t)
			if tc.retry {
				check("available", 16384, 20)
				return
			}
			if tc.first {
				// 可写后重新启动服务，随后清空瞬态运行目录。永久缺口仍应能读到。
				migrateAndPruneAppUsageFiles(dir, "")
				run := filepath.Join(dir, "run")
				if err := os.Rename(run, run+".previous"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(run, 0700); err != nil {
					t.Fatal(err)
				}
				check("partial", 8192, 10)
			} else {
				check("unavailable", 0, 0)
			}
			// 新进程只能从旧表继续记账。后续写入不能证明此前缺失的区间已经补齐。
			d := loadAppUsageDay(dir, date)
			if d == nil {
				t.Fatal("无法加载日表")
			}
			key := period620Dev + "|douyin"
			hour := strconv.Itoa((start.Hour() + 1) % 24)
			d.Hours[hour] = map[string][2]uint64{key: {17, 0}}
			if d.Active == nil {
				d.Active = map[string]map[string]uint32{}
			}
			d.Active[hour] = map[string]uint32{key: 1}
			appUsage.mu.Lock()
			appUsage.day, appUsage.dirty = d, true
			appUsage.mu.Unlock()
			s.appUsageFlush(start.Add(30 * time.Second))
			resetAppTimeGlobals(t)
			if tc.first {
				check("partial", 8209, 11)
			} else {
				check("partial", 17, 1)
			}
		})
	}
}

func TestAppUsagePendingCommitFailure(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	prev := period620Day(now.AddDate(0, 0, -1), period620Dev)
	curr := period620Day(now, period620Dev)
	old := appUsagePath(dir, prev.Date)
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	appUsage.mu.Lock()
	appUsage.pending, appUsage.pendingDirty = prev, true
	appUsage.day, appUsage.dirty = curr, true
	appUsage.mu.Unlock()
	if err := flushAppUsageDays(dir, ""); err == nil {
		t.Error("旧日提交失败未返回")
	}
	if _, err := os.Stat(appUsagePath(dir, curr.Date)); err != nil {
		t.Fatal("未提交可写的新日表", err)
	}
	if err := os.Remove(old); err != nil {
		t.Fatal(err)
	}
	s.flushCriticalStateOnShutdown(now)
	for _, d := range []*appUsageDay{prev, curr} {
		if got, err := readAppUsageDay(dir, d.Date); err != nil || got == nil {
			t.Fatal("未补齐日期", d.Date, err)
		}
	}
	resetAppTimeGlobals(t)
	got := period620Get(t, s, "app_usage?days=2&mac="+period620Dev)
	if got["history_status"] != "available" || got["total_up"] != float64(200) {
		t.Errorf("旧日补齐后的报表 %v", got)
	}
}

func TestAppUsageHistoryIssuePriority(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	before := now.AddDate(0, 0, -1)
	prev := period620Day(before, period620Dev)
	if err := saveAppUsageDay(dir, prev); err != nil {
		t.Fatal(err)
	}
	prev.Active["8"][period620Dev+"|douyin"] = 86401
	if err := saveAppUsageDay(dir, prev); err == nil {
		t.Fatal("无效时长已提交")
	}
	m := newFgModel()
	m.load(dir, before)
	view := s.fgTimelinePayload(m, period620Dev, 1, before)
	active := view["active_history"].(map[string]any)
	if view["history_status"] != "empty" || active["history_status"] != "partial" || active["history_reason"] != "writer_failed" {
		t.Errorf("缺口只影响按流量计算的时长，前台=%v 对照=%v", view["history_status"], active)
	}
	if err := os.Mkdir(appUsagePath(dir, now.Format("20060102")), 0700); err != nil {
		t.Fatal(err)
	}
	for _, api := range []string{"app_usage", "app_time"} {
		got := period620Get(t, s, api+"?days=2&mac="+period620Dev)
		if got["history_reason"] != "read_failed" || got["history_status"] != "partial" {
			t.Errorf("%s 旧提示遮住日表读取错误 %v %v", api, got["history_status"], got["history_reason"])
		}
	}
}

//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppTimeFirstCommitRecovery(t *testing.T) {
	for _, prior := range []bool{true, false} {
		name := "no_previous_table"
		if prior {
			name = "with_previous_table"
		}
		t.Run(name, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			period620Set(t, s)
			feed := func(i int) uint64 {
				return usageFeed620(t, dir, s, start.Add(time.Duration(i)*10*time.Second), usageCT620(usageTarget, 1000, 1000+i*8192))
			}
			for i := 1; i <= 6; i++ {
				if n := feed(i); n != 8192 {
					t.Fatalf("第 %d 轮记录 %d 字节", i, n)
				}
				if i == 5 && prior {
					if err := s.appUsageFlush(start.Add(50 * time.Second)); err != nil {
						t.Fatal(err)
					}
				}
			}
			data := filepath.Join(dir, "data")
			t.Cleanup(func() { _ = os.Chmod(data, 0755) })
			if err := os.Chmod(data, 0555); err != nil {
				t.Fatal(err)
			}
			if f, err := os.CreateTemp(data, "probe"); err == nil {
				f.Close()
				t.Skip("当前进程可绕过只读权限")
			}
			s.connBlockRefresh()
			if !testFlowDNS(dir) {
				t.Fatal("60 秒已达限，未生成 DNS 规则")
			}
			if err := s.finishAppUsage(start.Add(61 * time.Second)); err == nil {
				t.Fatal("只读目录未产生写入错误")
			}
			if err := os.Chmod(data, 0755); err != nil {
				t.Fatal(err)
			}
			resetAppTimeGlobals(t)
			s = newServer(dir)
			migrateAndPruneAppUsageFiles(dir, "")
			old := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
			commits, _ := old["history_last_commit"].(map[string]any)
			last, ok := commits[start.Format("20060102")].(float64)
			if old["history_reason"] != "writer_failed" || !ok || (last > 0) != prior {
				t.Errorf("写入失败被误报为 %v，最后提交=%v", old["history_reason"], commits)
			}
			first, second := feed(7), feed(8)
			if err := s.finishAppUsage(start.Add(81 * time.Second)); err != nil {
				t.Fatal(err)
			}
			resetAppTimeGlobals(t)
			s = newServer(dir)
			s.connBlockRefresh()
			a := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
			u := period620Get(t, s, "app_usage?days=1&mac="+period620Dev)
			t.Logf("重启后基线=%d 增量=%d 写盘重载后 up=%v sec=%v history=%v reason=%v DNS=%t", first, second, u["total_up"], a["total_active_sec"], a["history_status"], a["history_reason"], testFlowDNS(dir))
			want := 1
			if prior {
				want += 5
			}
			if first != 0 || second != 8192 || u["total_up"] != float64(want*8192) || a["total_active_sec"] != float64(want*10) || a["history_status"] != "partial" || a["history_reason"] != "writer_failed" || !testFlowDNS(dir) {
				t.Error("恢复可写后应继续累计，同时保留旧缺口和当日达限目标")
			}
		})
	}
}

func TestAppTimeMissingCommittedTable(t *testing.T) {
	for _, marker := range []string{"previous", "invalid"} {
		t.Run(marker, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			day := period620Day(start, period620Dev)
			if err := saveAppUsageDay(dir, day); err != nil {
				t.Fatal(err)
			}
			resetAppTimeGlobals(t)
			period620Set(t, s)
			if !testFlowDNS(dir) {
				t.Fatal("预置限时规则未生效")
			}
			if err := markAppWriteGap(dir, day.Date); err != nil {
				t.Fatal(err)
			}
			if marker == "invalid" {
				writeFileT(t, appWriteMarkers(dir, day.Date)[0], "{")
			}
			path := appUsagePath(dir, day.Date)
			if err := os.Rename(path, path+".held"); err != nil {
				t.Fatal(err)
			}
			s = newServer(dir)
			for i := 1; i <= 2; i++ {
				usageFeed620(t, dir, s, start.Add(time.Duration(i)*10*time.Second), usageCT620(usageTarget, 1000, 1000+i*8192))
			}
			if err := s.finishAppUsage(start.Add(21 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("缺失的旧表不应被重建")
			}
			a := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
			if a["history_reason"] != "read_failed" || a["history_status"] != "unavailable" {
				t.Errorf("未识别旧表缺失 %v / %v", a["history_reason"], a["history_status"])
			}
		})
	}
}

func TestAppTimeIndependentDevicesAfterWriteGap(t *testing.T) {
	const other = "aa:bb:cc:00:00:02"
	for _, seconds := range []uint32{50, 60} {
		t.Run((time.Duration(seconds) * time.Second).String(), func(t *testing.T) {
			dir, s := period620Setup(t)
			now := time.Now()
			if err := saveAppUsageDay(dir, period620Day(now, period620Dev)); err != nil {
				t.Fatal(err)
			}
			period620Set(t, s)
			if r := actionAppTimeLimitSet(s, map[string]string{"mac": other, "app_id": "douyin", "minutes": "1"}); !r.OK || !testFlowDNS(dir) {
				t.Fatal(r)
			}
			// 第一台只剩同日达限回执，第二台已在写入恢复后独立累计。两台从未合并。
			d := period620Day(now, other)
			d.WriteGapAfter = new(int64)
			d.Active["8"][other+"|douyin"] = seconds
			if err := saveAppUsageDay(dir, d); err != nil {
				t.Fatal(err)
			}
			resetAppTimeGlobals(t)
			s = newServer(dir)
			s.connBlockRefresh()
			a := period620Get(t, s, "app_time?mac="+other)
			limit := a["app_time_limits"].([]any)[0].(map[string]any)
			blocked := strings.Contains(readFileStr(connBlocksDNS(dir)), other+" douyin.com\n")
			if !testFlowDNS(dir) || blocked != (seconds >= 60) || a["history_reason"] != "writer_failed" || limit["used_sec"] != float64(seconds) || limit["enforced"] != blocked {
				t.Errorf("实际 %d 秒，限时=%v，缺口=%v，规则=%s", seconds, limit, a["history_reason"], readFileStr(connBlocksDNS(dir)))
			}
		})
	}
}

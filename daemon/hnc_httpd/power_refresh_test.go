package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestPowerRefreshEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{hncDir: t.TempDir()}
		if err := os.Mkdir(filepath.Join(s.hncDir, "run"), 0700); err != nil {
			t.Fatal(err)
		}
		ring, levels, fs := powerSt.ring, powerSt.levels, powerSt.fs
		defer func() { powerSt.ring, powerSt.levels, powerSt.fs = ring, levels, fs }()
		powerSt.ring, powerSt.levels = nil, nil
		boot := time.Hour
		reads, fail := 0, false
		canPersist := true
		powerSt.fs = powerFS{SelfPID: 100,
			BootNS: func() int64 { return int64(boot) },
			ReadDir: func(p string) ([]string, error) {
				if p == "/proc" {
					reads++
					if !fail {
						return []string{"100"}, nil
					}
				}
				return nil, os.ErrPermission
			},
			ReadFile: func(p string) ([]byte, error) {
				switch p {
				case "/proc/uptime":
					return []byte(fmt.Sprintf("%.3f 0\n", boot.Seconds())), nil
				case "/proc/100/stat":
					return []byte(statLine(100, 1, "hnc_httpd", 50, 0, 0, 0, 500)), nil
				}
				return nil, os.ErrNotExist
			},
		}
		check := func(name string, refresh, read, updated bool, issue string) int64 {
			t.Helper()
			before := reads
			path := "/api/power"
			if refresh {
				path += "?refresh=1"
			}
			w := httptest.NewRecorder()
			s.apiPower(w, httptest.NewRequest("GET", path, nil))
			var got struct {
				At        int64  `json:"sampled_at"`
				Updated   *bool  `json:"refreshed"`
				Persisted *bool  `json:"persisted"`
				Issue     string `json:"reason_code"`
				Available bool   `json:"available"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil {
				t.Fatal(w.Code, w.Body.String())
			}
			if read != (got.Persisted != nil) || read && *got.Persisted != canPersist {
				t.Fatal("落盘结果与实际写入不符", name, w.Body.String())
			}
			if refresh != (got.Updated != nil) || refresh && *got.Updated != updated || got.Issue != issue || got.Available != (issue == "") || read != (reads == before+1) || !read && reads != before || updated && got.At != time.Now().Unix() {
				t.Fatalf("%s 更新时间与采样不符 %+v，读源 %d 次", name, got, reads-before)
			}
			t.Logf("%s，采样时间 %d，读源 %d 次，状态 %q", name, got.At, reads-before, got.Issue)
			return got.At
		}
		const pending = "power_stats_pending"
		first := check("首次", true, true, true, pending)
		boot += 9999 * time.Millisecond
		synctest.Sleep(9999 * time.Millisecond)
		if check("9.999 秒", true, false, false, pending) != first {
			t.Fatal("合并时改写了采样时间")
		}
		boot += time.Millisecond
		synctest.Sleep(time.Millisecond)
		check("10 秒", true, true, true, pending)
		boot += time.Minute
		synctest.Sleep(time.Second)
		check("含休眠 60 秒", true, true, true, "")
		boot += powerSampleMaxAge + time.Second
		check("仅开机时钟前进", false, false, false, "power_stats_stale")
		check("补采过期记录", true, true, true, "")
		powerSt.ring[len(powerSt.ring)-1].Wall -= 601
		check("仅墙钟前跳", true, true, true, "")
		powerSt.ring[len(powerSt.ring)-1].Wall += 60
		last := check("墙钟回退", true, true, true, "")
		fail = true
		boot += 10 * time.Second
		synctest.Sleep(10 * time.Second)
		if check("采集失败", true, true, false, "power_stats_read_failed") != last {
			t.Fatal("读失败覆盖上次有效时间")
		}
		check("失败也限频", true, false, false, "power_stats_read_failed")
		fail = false
		boot += 10 * time.Second
		synctest.Sleep(10 * time.Second)
		check("来源恢复", true, true, true, "")
		file := filepath.Join(s.hncDir, "run", "power_stats.json")
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(file, 0700); err != nil {
			t.Fatal(err)
		}
		canPersist = false
		boot += 10 * time.Second
		synctest.Sleep(10 * time.Second)
		check("读取成功但写入失败", true, true, true, "")
	})
}

// /proc/uptime 暂不可读时，内核开机时钟仍可覆盖深睡时间。
func TestPowerSleepWindowWithMissingUptime(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readable bool
		elapsed  time.Duration
	}{
		{"有 uptime", true, 5 * time.Minute},
		{"无 uptime", false, 5 * time.Minute},
		{"整分钟", true, time.Minute},
		{"不足一分钟", true, time.Minute - 10*time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			boot, ticks := 100010*time.Millisecond, uint64(20)
			fs := powerFS{
				SelfPID: 100,
				BootNS:  func() int64 { return int64(boot) },
				ReadDir: func(path string) ([]string, error) {
					if path == "/proc" {
						return []string{"100"}, nil
					}
					return nil, os.ErrNotExist
				},
				ReadFile: func(path string) ([]byte, error) {
					if path == "/proc/uptime" && tc.readable {
						return []byte(fmt.Sprintf("%.2f 0\n", boot.Seconds())), nil
					}
					if path == "/proc/100/stat" {
						return []byte(statLine(100, 1, "hnc_httpd", ticks, 0, 0, 0, 500)), nil
					}
					return nil, os.ErrPermission
				},
			}
			at := time.Unix(1_700_000_000, 0)
			before := takePowerSample(fs, "/h", at, lvlBackground)
			boot += tc.elapsed
			ticks += uint64(tc.elapsed.Seconds())
			after := takePowerSample(fs, "/h", at.Add(min(time.Minute, tc.elapsed)), lvlBackground)
			_, total := powerProcViews([]powerSample{before, after})
			if tc.elapsed < time.Minute {
				if total.CPUAvailable {
					t.Fatal("不足一分钟不能报告 CPU 窗口")
				}
			} else if !total.CPUAvailable || total.CPU5m != 1 || total.CPUSecPerHour != 36 {
				t.Errorf("含深睡窗口 %v，预期 1%%，实际 %+v", tc.elapsed, total)
			}
		})
	}
}

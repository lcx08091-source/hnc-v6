//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAppTimeLocalBoundary(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		hour, after, elapsed, bytes int
		left, right                 uint32
	}{
		{"midnight", 0, 0, 10, 8192, 10, 0},
		{"one_second", 0, 1, 10, 8192, 9, 1},
		{"nine_seconds", 0, 9, 10, 8192, 1, 9},
		{"new_day", 0, 10, 10, 8192, 0, 10},
		{"below_threshold", 0, 1, 10, 8191, 0, 0},
		{"hour", 12, 4, 10, 8192, 6, 4},
		{"capped", 0, 4, 35, 16384, 16, 4},
		{"retry", 0, 1, 10, 8192, 9, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edge := time.Date(2029, 1, 1, tc.hour, 0, 0, 0, time.Local)
			end := edge.Add(time.Duration(tc.after) * time.Second)
			duration := time.Duration(tc.elapsed) * time.Second
			mono := fakeMono(t)
			dir, s, _, _ := usageSessionFixtureAt(t, end.Add(-duration))
			oldDay := edge.Add(-time.Second)
			path := appUsagePath(dir, oldDay.Format("20060102"))
			if tc.name == "retry" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			*mono += duration
			if n := usageFeed620(t, dir, s, end, usageCT620(usageTarget, 1000, 1000+tc.bytes)); n != uint64(tc.bytes) {
				t.Fatal(n)
			}
			if tc.name == "retry" {
				s.appUsageFlush(end)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			s.appUsageFlush(end)
			s.appUsageFlush(end)
			key := period620Dev + "|douyin"
			readHour := func(at time.Time) uint32 {
				t.Helper()
				d, err := readAppUsageDay(dir, at.Format("20060102"))
				if err != nil {
					t.Fatal(err)
				}
				if d == nil {
					return 0
				}
				h := strconv.Itoa(at.Hour())
				if d.Active[h][key] > 0 {
					seen := d.Seen[key]
					if d.Apps["douyin"].Category != "video" || time.Unix(seen[0], 0).Format("20060102") != d.Date || time.Unix(seen[1], 0).Format("20060102") != d.Date {
						t.Errorf("分段计时元数据或首末时间错误，日期=%s 元数据=%+v 时间=%v", d.Date, d.Apps, seen)
					}
				}
				return d.Active[h][key]
			}
			left, right := readHour(oldDay), readHour(edge)
			reading, ok, err := appTimeUsedToday(dir, end)
			used := reading.seconds
			wantToday := int(tc.right)
			if tc.hour != 0 {
				wantToday += int(tc.left)
			}
			t.Logf("字节=%d，上一小时=%d 秒，本小时=%d 秒，今日=%d 秒", tc.bytes, left, right, used[key])
			if left != tc.left || right != tc.right || !ok || err != nil || !reading.complete(period620Dev) || used[key] != wantToday {
				t.Fatalf("日表与限时应为 %d/%d/%d，实际 %d/%d/%d，读取成功=%v，错误=%v", tc.left, tc.right, wantToday, left, right, used[key], ok, err)
			}
		})
	}
}

func appTimeTestDNS(dir string) bool {
	return strings.Contains(readFileStr(connBlocksDNS(dir)), period620Dev+" douyin.com\n")
}

// 用新测试进程读取原目录，避免读取前一进程的内存日表和别名缓存。
func TestAppTimeReceiptRecovery(t *testing.T) {
	const childKey = "HNC_TEST_TIME_RECEIPT"
	if mode := os.Getenv(childKey); mode != "" {
		dir := os.Getenv("HNC_DIR")
		if !strings.HasPrefix(filepath.Base(filepath.Dir(dir)), "TestAppTimeReceiptRecovery") || os.Getenv("HNC_CONNTRACK_PATH") != filepath.Join(dir, "ct") {
			t.Fatal("未使用隔离测试目录")
		}
		s := newServer(dir)
		now := time.Now()
		usageFeed620(t, dir, s, now, usageCT620(usageTarget, 1000, 1000+6*8192))
		s.appTimeEnforce(now)
		s.connBlockRefresh()
		data := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
		limit := data["app_time_limits"].([]any)[0].(map[string]any)
		dns := appTimeTestDNS(dir)
		complete := mode == "unflushed" || mode == "committed" || mode == "retry"
		fmt.Printf("恢复 %s 已用=%.0f 可用=%v 达限=%v DNS=%v\n", mode, limit["used_sec"], limit["usage_available"], limit["exhausted"], dns)
		if !dns || limit["usage_available"] != complete || limit["exhausted"] != complete || complete && limit["used_sec"] != float64(60) || !complete && data["app_controls_sync_pending"] != true {
			t.Fatalf("恢复后限时状态错误 %+v", limit)
		}
		if got := s.connBlockDerived(nextLocalMidnight(now)); len(got) != 0 {
			t.Fatalf("昨日的回执错误延长至次日 %+v", got)
		}
		edit := map[string]string{"mac": period620Dev, "app_id": "douyin", "minutes": "2"}
		if r := actionAppTimeLimitSet(s, edit); !r.OK || appTimeTestDNS(dir) {
			t.Fatalf("调高上限仍使用旧回执 %+v", r)
		}
		if r := actionAppTimeLimitDel(s, edit); !r.OK || appTimeTestDNS(dir) {
			t.Fatalf("删除上限失败 %+v", r)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"unflushed", "committed", "missing", "invalid", "rollback", "empty_rollback", "write_failure", "retry"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			dir, s, at, _ := usageSessionFixtureAt(t, time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, now.Location()))
			period620Set(t, s)
			for i := 1; i <= 6; i++ {
				if n := usageFeed620(t, dir, s, at.Add(time.Duration(i)*10*time.Second), usageCT620(usageTarget, 1000, 1000+i*8192)); n != 8192 {
					t.Fatal(n)
				}
				if i == 5 {
					s.appUsageFlush(at.Add(50 * time.Second))
					s.connBlockRefresh()
					if appTimeTestDNS(dir) {
						t.Fatal("50 秒提前达限")
					}
				}
			}
			path := appUsagePath(dir, at.Format("20060102"))
			old := readFileStr(path)
			if old == "" {
				t.Fatal("未保存日表")
			}
			fail := mode == "write_failure" || mode == "retry"
			if fail {
				if err := os.Rename(path, path+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			s.appTimeEnforce(time.Now())
			s.connBlockRefresh()
			if !appTimeTestDNS(dir) || lastFilterSync(dir, connSyncFile).State != actionStepVerified {
				t.Fatal("未取得同日达限回执")
			}
			if fail {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".saved", path); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "committed", "retry":
				s.appUsageFlush(at.Add(time.Minute))
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "invalid":
				writeFileT(t, path, "{")
			case "rollback":
				writeFileT(t, path, old)
			case "empty_rollback":
				writeFileT(t, path, `{"hours":{}}`)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestAppTimeReceiptRecovery$", "-test.timeout=15s")
			cmd.Env = append(os.Environ(), childKey+"="+mode)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "恢复 "+mode) {
				t.Fatalf("独立读取失败 %v %s", err, out)
			}
			t.Log(strings.TrimSpace(string(out)))
		})
	}
}

// 合并后达限，回退到可解析的旧账。另一设备的新增规则或别名与该目标无关，
// 主动拆分原设备后则应立即重算；保留凭据不能拦住用户的明确修改。
func TestAppTimeStaleReceiptOwnership(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	if err := saveMACAliases(dir, map[string]string{period620Old: period620Dev}); err != nil {
		t.Fatal(err)
	}
	d := period620Day(now, period620Old)
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	period620Set(t, s)
	if !period620Blocked(dir) {
		t.Fatal("未展开时长封锁")
	}
	d.Active["8"][period620Old+"|douyin"] = 50
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	s = newServer(dir)
	const other = "aa:bb:cc:00:00:09"
	if err := saveMACAliases(dir, map[string]string{period620Old: period620Dev, "aa:bb:cc:00:00:0a": other}); err != nil {
		t.Fatal(err)
	}
	if r := actionAppTimeLimitSet(s, map[string]string{"mac": other, "app_id": "kuaishou", "minutes": "1"}); !r.OK {
		t.Fatal(r)
	}
	if !period620Blocked(dir) || strings.Contains(readFileStr(connBlocksDNS(dir)), other+" kuaishou.com\n") {
		t.Error("旧账或其他设备变更扩张或撤销了同日达限目标")
	}
	if err := saveMACAliases(dir, nil); err != nil {
		t.Fatal(err)
	}
	s.connBlockRefresh()
	if period620Blocked(dir) {
		t.Fatal("主动拆分未解除原设备时长限制")
	}
}

// 当地时钟向前跳半小时、重复半小时和固定的 45 分钟偏移都按本地小时分桶。
func TestAppTimeCivilHour(t *testing.T) {
	for _, tc := range []struct {
		zone         string
		at           string
		want1, want2 uint32
	}{
		{"Australia/Lord_Howe", "2026-10-03T15:30:04Z", 6, 4},
		{"Australia/Lord_Howe", "2026-04-04T15:00:04Z", 10, 0},
		{"Asia/Kathmandu", "2026-01-01T20:15:04Z", 6, 4},
	} {
		t.Run(tc.at, func(t *testing.T) {
			zone, err := time.LoadLocation(tc.zone)
			if err != nil {
				t.Fatal(err)
			}
			utc, err := time.Parse(time.RFC3339, tc.at)
			if err != nil {
				t.Fatal(err)
			}
			end := utc.In(zone)
			key := period620Dev + "|douyin"
			d := newDay(end.Format("20060102"))
			appTimeStep(d, map[string]uint64{key: 8192}, map[string]string{"douyin": "video"}, end, 10)
			if d.Active["1"][key] != tc.want1 || d.Active["2"][key] != tc.want2 {
				t.Fatalf("结束时刻=%v，1 点与 2 点应为 %d/%d 秒，实际 %v", end, tc.want1, tc.want2, d.Active)
			}
		})
	}
}

// 达限后继续使用不应把每轮采样都变成全量日表写入。下一次正常刷新再提交增量。
func TestAppTimeReceiptOnlyOnTransition(t *testing.T) {
	now := time.Now()
	dir, s, at, _ := usageSessionFixtureAt(t, time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, now.Location()))
	period620Set(t, s)
	check := func(want int) {
		t.Helper()
		d, err := readAppUsageDay(dir, at.Format("20060102"))
		used := map[string]int{}
		if err != nil || !sumAppActive(d, used) || used[period620Dev+"|douyin"] != want {
			t.Fatalf("日表应为 %d 秒，实际 %v，错误 %v", want, used, err)
		}
	}
	for i := 1; i <= 7; i++ {
		usageFeed620(t, dir, s, at.Add(time.Duration(i)*tk), usageCT620(usageTarget, 1000, 1000+i*8192))
		s.connBlockRefresh()
		if i < 6 {
			check(0)
		} else {
			check(60)
		}
	}
	s.appUsageFlush(at.Add(7 * tk))
	check(70)
}

// 回执读取有原有的 32 KiB 预算。限时和类别都用满配置上限时也必须能完整重载。
func TestAppTimeReceiptAtCapacity(t *testing.T) {
	dir, _ := period620Setup(t)
	now := time.Now()
	v := filterSync{ActiveApps: map[string]bool{}, State: actionStepVerified, HadApps: true, At: now.Unix()}
	var x connSources
	for i := 0; i < appCtlMaxLimits; i++ {
		l := appTimeLimit{MAC: period620Dev, AppID: fmt.Sprintf("video_%d", i), Minutes: 1, Ts: now.Unix()}
		x.apps.TimeLimits = append(x.apps.TimeLimits, l)
		v.ActiveApps[appEvidenceKey(l.MAC, connBlockSrcAppTime, l.AppID)] = true
	}
	for i := 0; i < appCtlMaxCatBlocks; i++ {
		v.ActiveApps[appEvidenceKey(period620Dev, connBlockSrcCategory, fmt.Sprintf("cat_%d", i))] = true
	}
	v.recordAppTime(dir, x, filterSync{}, now)
	if err := v.store(dir, connSyncFile); err != nil {
		t.Fatal(err)
	}
	r := lastFilterSync(dir, connSyncFile)
	if len(r.TimeBindings) != appCtlMaxLimits || len(r.ActiveApps) != appCtlMaxLimits+appCtlMaxCatBlocks {
		t.Fatalf("重载后凭据丢失 %d/%d", len(r.TimeBindings), len(r.ActiveApps))
	}
}

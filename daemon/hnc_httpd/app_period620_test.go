//go:build unix

package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	period620Dev = "aa:bb:cc:00:00:01"
	period620Old = "aa:bb:cc:00:00:08"
)

func period620Setup(t *testing.T) (string, *server) {
	t.Helper()
	resetAppTimeGlobals(t)
	dir, s := setupAppCtlDir(t)
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "ct"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "acct"))
	ctState.mu.Lock()
	snap, prev, tried := ctState.snap, ctState.prev, ctState.acctTried
	ctState.snap, ctState.prev, ctState.acctTried = nil, nil, true
	ctState.mu.Unlock()
	appUsage.mu.Lock()
	oldGuard, oldOwners := appUsage.guard, appUsage.owners
	pending, alias := appUsage.pending, appUsage.aliasDir
	appUsage.pending, appUsage.aliasDir = nil, ""
	appUsage.guard, appUsage.owners = clockGuard{}, nil
	appUsage.mu.Unlock()
	t.Cleanup(func() {
		ctState.mu.Lock()
		ctState.snap, ctState.prev, ctState.acctTried = snap, prev, tried
		ctState.mu.Unlock()
		appUsage.mu.Lock()
		appUsage.guard, appUsage.owners = oldGuard, oldOwners
		appUsage.pending, appUsage.aliasDir = pending, alias
		appUsage.mu.Unlock()
	})
	return dir, s
}
func period620Day(now time.Time, mac string) *appUsageDay {
	d := newDay(now.Format("20060102"))
	key := mac + "|douyin"
	d.Active = map[string]map[string]uint32{"8": {key: 120}}
	d.Hours["8"] = map[string][2]uint64{key: {100, 200}}
	d.Inferred = map[string][2]uint64{key: {30, 40}}
	return d
}
func period620Set(t *testing.T, s *server) {
	t.Helper()
	if r := actionAppTimeLimitSet(s, map[string]string{"mac": period620Dev, "app_id": "douyin", "minutes": "1"}); !r.OK {
		t.Fatal(r)
	}
}
func period620Blocked(dir string) bool {
	return strings.Contains(readFileStr(connBlocksDNS(dir)), period620Dev+" douyin.com\n") && strings.Contains(readFileStr(connBlocksFlat(dir)), period620Dev+" 198.51.100.11\n")
}
func period620Get(t *testing.T, s *server, endpoint string) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/"+endpoint, nil)
	switch strings.Split(endpoint, "?")[0] {
	case "app_time":
		s.apiAppTime(w, r)
	case "app_usage":
		s.apiAppUsage(w, r)
	case "dpi_unknown":
		s.apiDPIUnknown(w, r)
	default:
		t.Fatal(endpoint)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 {
		t.Fatalf("%s HTTP %d err=%v", endpoint, w.Code, err)
	}
	return body
}

func TestAppPeriod620AliasFailure(t *testing.T) {
	for _, kind := range []string{"corrupt", "missing", "symlink", "explicit-empty"} {
		t.Run(kind, func(t *testing.T) {
			dir, s := period620Setup(t)
			now := time.Now()
			if err := saveMACAliases(dir, map[string]string{period620Old: period620Dev}); err != nil {
				t.Fatal(err)
			}
			setTodayActive(now, period620Old+"|douyin", 120)
			period620Set(t, s)
			if !period620Blocked(dir) {
				t.Fatal("前置时长封锁没有展开")
			}
			path := macAliasesPath(dir)
			switch kind {
			case "corrupt":
				writeFileT(t, path, "{")
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+".saved", path); err != nil {
					t.Fatal(err)
				}
			case "explicit-empty":
				if err := saveMACAliases(dir, nil); err != nil {
					t.Fatal(err)
				}
			}
			s.connBlockRefresh()
			if kind == "explicit-empty" {
				if period620Blocked(dir) {
					t.Fatal("已主动拆分，仍沿用旧 MAC 时长")
				}
				return
			}
			if !period620Blocked(dir) {
				t.Error("归属文件异常导致时长封锁撤销")
			}
			v, ok, pending := s.appControlsView(now)
			limits := v[period620Dev]["app_time_limits"].([]map[string]any)
			if !ok || !pending || len(limits) != 1 || limits[0]["usage_available"] != false {
				t.Errorf("异常未标记: available=%v pending=%v limits=%v", ok, pending, limits)
			}
			if got := s.connBlockDerived(nextLocalMidnight(now)); len(got) != 0 {
				t.Errorf("旧时长限制跨日: %v", got)
			}
			if r := actionAppTimeLimitDel(s, map[string]string{"mac": period620Dev, "app_id": "douyin"}); !r.OK || period620Blocked(dir) {
				t.Errorf("显式删除未解除 %v", r)
			}
		})
	}
}

func TestAppPeriod620ColdStart(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	d := period620Day(now, period620Dev)
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	period620Set(t, s)
	if !period620Blocked(dir) {
		t.Error("冷启动没有读取有效日文件，未展开应有的封锁")
	}
	v, ok, _ := s.appControlsView(now)
	limits := v[period620Dev]["app_time_limits"].([]map[string]any)
	if !ok || len(limits) != 1 || limits[0]["used_sec"] != 120 || limits[0]["exhausted"] != true {
		t.Errorf("已保存 120 秒在加载前丢失: %v", limits)
	}
	writeFileT(t, appUsagePath(dir, d.Date), "{")
	s = newServer(dir)
	s.connBlockRefresh()
	if !period620Blocked(dir) {
		t.Error("同日文件损坏导致之前已确认的封锁被撤销")
	}
	if got := s.connBlockDerived(nextLocalMidnight(now)); len(got) > 0 {
		t.Error("时长封锁不应跨日")
	}
}

func TestAppPeriod620BadPrimaryPreserved(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	d := period620Day(now, period620Dev)
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	main, legacy := appUsagePath(dir, d.Date), appUsageLegacyPath(dir, d.Date)
	writeFileT(t, main, "{")
	writeFileT(t, legacy, string(data))
	for _, ep := range []string{"app_time", "app_usage", "dpi_unknown"} {
		body := period620Get(t, s, ep)
		if body["history_status"] != "unavailable" || body["history_reason"] != "invalid_day" {
			t.Errorf("%s: 坏文件静默回退 status=%v reason=%v active=%v", ep, body["history_status"], body["history_reason"], body["total_active_sec"])
		}
	}
	migrateAndPruneAppUsageFiles(dir, "20200101")
	if readFileStr(main) != "{" || readFileStr(legacy) != string(data) {
		t.Fatal("迁移覆盖损坏主文件或删除可恢复的旧副本")
	}
	if err := saveAppUsageDay(dir, d); err == nil || readFileStr(main) != "{" {
		t.Fatal("新的保存覆盖损坏主文件")
	}
}

func TestAppPeriod620FIFOs(t *testing.T) {
	for _, op := range []string{"day", "migration", "catalog", "alerts"} {
		t.Run(op, func(t *testing.T) {
			dir, s := period620Setup(t)
			now := time.Now()
			date := now.Format("20060102")
			path := appUsagePath(dir, date)
			switch op {
			case "migration":
				path = appUsageLegacyPath(dir, date)
			case "catalog":
				path = filepath.Join(dir, "etc", "dpi_rules.d", "75-fifo.json")
			case "alerts":
				period620Set(t, s)
				path = appTimeAlertStatePath(dir)
			}
			if err := syscall.Mkfifo(path, 0600); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				switch op {
				case "day":
					if day, err := copyAppUsageDay(dir, date); day != nil || err == nil {
						t.Error("FIFO 应作为读取异常返回")
					}
				case "migration":
					migrateAndPruneAppUsageFiles(dir, "20200101")
				case "catalog":
					_ = loadAppCatalog(dir)
				case "alerts":
					s.appTimeEnforce(now)
				}
			}()
			select {
			case <-done:
			case <-time.After(time.Second):
				f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
				if err != nil {
					t.Fatal(err)
				}
				_ = f.Close()
				<-done
				t.Fatal("FIFO 阻塞后台或 HTTP 读取")
			}
			if st, err := os.Lstat(path); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
				t.Fatalf("特殊文件被替换 %v", err)
			}
		})
	}
}

func TestAppPeriod620DirIsolation(t *testing.T) {
	dir, _ := period620Setup(t)
	d := period620Day(time.Now(), period620Dev)
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	appUsage.mu.Lock()
	appUsage.day = loadAppUsageDay(dir, d.Date)
	appUsage.mu.Unlock()
	other := t.TempDir()
	if otherDay, err := copyAppUsageDay(other, d.Date); err != nil {
		t.Fatal(err)
	} else if otherDay != nil {
		t.Errorf("同名文件读取到了其他目录的时长 %+v", otherDay.Active)
	}
}
func TestAppPeriod620MergedInferred(t *testing.T) {
	dir, s := period620Setup(t)
	if err := saveMACAliases(dir, map[string]string{period620Old: period620Dev}); err != nil {
		t.Fatal(err)
	}
	if err := saveAppUsageDay(dir, period620Day(time.Now(), period620Old)); err != nil {
		t.Fatal(err)
	}
	body := period620Get(t, s, "app_usage?mac="+period620Dev)
	if body["total_up"] != float64(100) || body["inferred_bytes"] != float64(70) {
		t.Fatalf("合并设备推测流量遗漏 total_up=%v inferred=%v", body["total_up"], body["inferred_bytes"])
	}
}

func TestAppPeriod620MidnightWriteRetry(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	d := period620Day(now.AddDate(0, 0, -1), period620Dev)
	path := appUsagePath(dir, d.Date)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	appUsage.mu.Lock()
	appUsage.day, appUsage.dirty = d, true
	appUsage.mu.Unlock()
	writeFileT(t, filepath.Join(dir, "ct"), "")
	s.appUsageTick(now)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s.appUsageFlush(now)
	saved := loadAppUsageDay(dir, d.Date)
	if saved.Active["8"][period620Dev+"|douyin"] != 120 {
		t.Fatalf("日切失败后历史未恢复: %+v", saved.Active)
	}
}

func TestAppPeriod620HistoryStates(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	period620Set(t, s)
	check := func(ep, status, reason string) map[string]any {
		t.Helper()
		r := period620Get(t, s, ep)
		if r["history_status"] != status || r["history_reason"] != reason {
			t.Fatalf("%s status=%v reason=%v，期望 %s/%s", ep, r["history_status"], r["history_reason"], status, reason)
		}
		return r
	}
	timeEP := "app_time?mac=" + period620Dev
	usageEP := "app_usage?mac=" + period620Dev
	limit := func(r map[string]any) map[string]any { return r["app_time_limits"].([]any)[0].(map[string]any) }
	for _, ep := range []string{timeEP, usageEP, "dpi_unknown"} {
		r := check(ep, "empty", "no_samples")
		if ep == timeEP && limit(r)["usage_available"] != true {
			t.Fatal("首日没有异常时应从零计时")
		}
	}
	d := period620Day(now, period620Dev)
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []string{timeEP, usageEP, "dpi_unknown"} {
		check(ep, "available", "")
	}
	yesterday := appUsagePath(dir, now.AddDate(0, 0, -1).Format("20060102"))
	writeFileT(t, yesterday, "null")
	r := check(timeEP+"&days=2", "partial", "invalid_day")
	if r["total_active_sec"] != float64(120) || limit(r)["usage_available"] != true {
		t.Fatal("昨日损坏使今日有效数据不可读")
	}
	r = check(usageEP+"&days=2", "partial", "invalid_day")
	if r["readable"] != false || r["total_down"] != float64(200) {
		t.Fatal("当前采集不可用时没有显示有效历史")
	}
	check("dpi_unknown?days=2", "partial", "invalid_day")
	writeFileT(t, macAliasesPath(dir), "{")
	check(timeEP, "unavailable", "aliases_unavailable")
	check(usageEP, "unavailable", "aliases_unavailable")
	check("app_usage", "partial", "aliases_unavailable")
	check("dpi_unknown", "available", "")
	writeFileT(t, macAliasesPath(dir), "{}")
	check(timeEP, "available", "")
}

func TestAppPeriod620MissingConfirmedDay(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	d := period620Day(now, period620Dev)
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	period620Set(t, s)
	if !period620Blocked(dir) {
		t.Fatal("前置封锁未展开")
	}
	path := appUsagePath(dir, d.Date)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s = newServer(dir)
	writeFileT(t, filepath.Join(dir, "ct"), "")
	s.appUsageTick(now)
	s.connBlockRefresh()
	r := period620Get(t, s, "app_time?mac="+period620Dev)
	if r["history_status"] != "unavailable" || r["history_reason"] != "read_failed" || r["app_controls_sync_pending"] != true || !period620Blocked(dir) {
		t.Fatalf("同日丢失历史误认为新日 status=%v reason=%v pending=%v blocked=%v", r["history_status"], r["history_reason"], r["app_controls_sync_pending"], period620Blocked(dir))
	}
	// 保留应用类别的独立控制，禁止因缺少时长计量而生成新封锁。
	if resp := actionAppTimeLimitSet(s, map[string]string{"mac": period620Old, "app_id": "kuaishou", "minutes": "1"}); !resp.OK {
		t.Fatal(resp)
	}
	if !period620Blocked(dir) || strings.Contains(readFileStr(connBlocksDNS(dir)), period620Old+" kuaishou.com") {
		t.Fatal("不确定时扩大或撤销了原有封锁")
	}
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	// 恢复有效日表后，在进程内重新加载，无需等待第二天。
	s.appUsageTick(now.Add(10 * time.Second))
	r = period620Get(t, s, "app_time?mac="+period620Dev)
	if r["total_active_sec"] != float64(120) || r["history_status"] != "available" {
		t.Fatal("源恢复后未重读")
	}
}

func TestAppPeriod620RejectInvalidSources(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "oversize", "bad-date", "bad-hour", "bad-active", "bad-unknown", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			dir, s := period620Setup(t)
			d := period620Day(time.Now(), period620Dev)
			path := appUsagePath(dir, d.Date)
			reason := "invalid_day"
			switch kind {
			case "symlink", "hardlink":
				reason = "read_failed"
				writeFileT(t, path+".src", `{"hours":{}}`)
				link := os.Symlink
				if kind == "hardlink" {
					link = os.Link
				}
				if err := link(path+".src", path); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				reason = "read_failed"
				writeFileT(t, path, "")
				if err := os.Truncate(path, appDayMaxBytes+1); err != nil {
					t.Fatal(err)
				}
			case "bad-date":
				writeFileT(t, path, `{"date":"19990101","hours":{}}`)
			case "bad-hour":
				writeFileT(t, path, `{"hours":{"24":{}}}`)
			case "bad-active":
				writeFileT(t, path, `{"hours":{},"active":{"1":{"aa:bb:cc:00:00:01|douyin":86401}}}`)
			case "bad-unknown":
				writeFileT(t, path, `{"hours":{},"unknown":{"host":null}}`)
			case "duplicate":
				writeFileT(t, path, `{"hours":{},"hours":{}}`)
			}
			r := period620Get(t, s, "app_time?mac="+period620Dev)
			if r["history_status"] != "unavailable" || r["history_reason"] != reason {
				t.Fatalf("%s 异常被静默忽略 %v %v", kind, r["history_status"], r["history_reason"])
			}
			if err := saveAppUsageDay(dir, d); err == nil {
				t.Fatal("保存覆盖错误的原始文件")
			}
		})
	}
}

// 日表是在首次采样时创建的。主动拆分后应立即重新按设备计算，不应等到重启。
func TestAppPeriod620FirstSampleUnmerge(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	if err := saveMACAliases(dir, map[string]string{period620Old: period620Dev}); err != nil {
		t.Fatal(err)
	}
	d := loadAppUsageDay(dir, now.Format("20060102"))
	for i := 0; i < 6; i++ {
		appTimeStep(d, map[string]uint64{period620Old + "|douyin": 1 << 20}, map[string]string{"douyin": "video"}, now, 10)
	}
	appUsage.mu.Lock()
	appUsage.day = d
	appUsage.mu.Unlock()
	period620Set(t, s)
	if !period620Blocked(dir) {
		t.Fatal("未根据首次采样限制合并设备")
	}
	if err := saveMACAliases(dir, nil); err != nil {
		t.Fatal(err)
	}
	s.connBlockRefresh()
	if period620Blocked(dir) {
		t.Fatal("首日已有实际采样，显式拆分仍沿用了旧 MAC 时长")
	}
}

func TestAppPeriod620RetainPartial(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	setTodayActive(now, period620Dev+"|douyin", 120)
	path := filepath.Join(dir, "bin", "connblock_sync.sh")
	if err := os.WriteFile(path, []byte(readFileStr(path)+"\nexit 8\n"), 0700); err != nil {
		t.Fatal(err)
	}
	r := actionAppTimeLimitSet(s, map[string]string{"mac": period620Dev, "app_id": "douyin", "minutes": "1"})
	if r.stepState("firewall") != actionStepPartial || !period620Blocked(dir) {
		t.Fatalf("前置 rc8 未生效 %+v", r)
	}
	writeFileT(t, macAliasesPath(dir), "{")
	s.connBlockRefresh()
	if !period620Blocked(dir) {
		t.Fatal("设备仅支持部分规则时，归属异常导致已有部分目标被清空")
	}
	if got := s.connBlockDerived(nextLocalMidnight(now)); len(got) > 0 {
		t.Fatal("部分目标跨日仍被应用")
	}
}

func TestAppPeriod620AliasMissingAfterRestart(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	if err := saveMACAliases(dir, map[string]string{period620Old: period620Dev}); err != nil {
		t.Fatal(err)
	}
	if err := saveAppUsageDay(dir, period620Day(now, period620Old)); err != nil {
		t.Fatal(err)
	}
	period620Set(t, s)
	if !period620Blocked(dir) {
		t.Fatal("同日存量封锁未建立")
	}
	if err := os.Remove(macAliasesPath(dir)); err != nil {
		t.Fatal(err)
	}
	appUsage.mu.Lock()
	appUsage.aliasDir = ""
	appUsage.mu.Unlock()
	s = newServer(dir)
	s.connBlockRefresh()
	for _, ep := range []string{"app_time", "app_usage"} {
		r := period620Get(t, s, ep+"?mac="+period620Dev)
		if r["history_status"] != "unavailable" || r["history_reason"] != "aliases_unavailable" || !period620Blocked(dir) {
			t.Errorf("%s: 重启并丢失合并证据后显示正常零用量，状态 %v/%v", ep, r["history_status"], r["history_reason"])
		}
	}
	writeFileT(t, macAliasesPath(dir), "{}")
	s.connBlockRefresh()
	if period620Blocked(dir) {
		t.Fatal("主动拆分后仍受限")
	}
}

func TestAppPeriod620MalformedCells(t *testing.T) {
	dir, s := period620Setup(t)
	path := appUsagePath(dir, time.Now().Format("20060102"))
	for _, payload := range []string{
		`{"hours":{"8":{"aa:bb:cc:00:00:01|app":[7]}}}`,
		`{"hours":{"8":{"aa:bb:cc:00:00:01|app":[7,8,9]}}}`,
		`{"hours":{"8":{"no-app":[7,8]}}}`,
		`{"hours":{},"active":{"3":{"aa:bb:cc:00:00:01|douyin":null}}}`,
	} {
		writeFileT(t, path, payload)
		r := period620Get(t, s, "app_usage")
		if r["history_status"] != "unavailable" || r["history_reason"] != "invalid_day" {
			t.Errorf("残缺单元被接受 %s", payload)
		}
	}
}

func TestAppPeriod620HourCollision(t *testing.T) {
	for _, field := range []string{"hours", "active"} {
		for _, alias := range []string{"+0", "00"} {
			t.Run(field+"_"+alias, func(t *testing.T) {
				dir, s := period620Setup(t)
				period620Set(t, s)
				now := time.Now()
				d := newDay(now.Format("20060102"))
				key := period620Dev + "|douyin"
				d.Hours["0"] = map[string][2]uint64{key: {100, 200}}
				d.Active = map[string]map[string]uint32{"0": {key: 35}}
				if field == "hours" {
					d.Hours[alias] = d.Hours["0"]
				} else {
					d.Active[alias] = d.Active["0"]
				}
				raw, err := json.Marshal(d)
				if err != nil {
					t.Fatal(err)
				}
				path := appUsagePath(dir, d.Date)
				writeFileT(t, path, string(raw))
				s.connBlockRefresh()
				u := period620Get(t, s, "app_usage")
				a := period620Get(t, s, "app_time?mac="+period620Dev)
				if u["history_reason"] != "invalid_day" || a["history_reason"] != "invalid_day" || period620Blocked(dir) {
					t.Errorf("同一小时记账两次 up=%v active=%v，误封=%v", u["total_up"], a["total_active_sec"], period620Blocked(dir))
				}
				if saveAppUsageDay(dir, newDay(d.Date)) == nil || readFileStr(path) != string(raw) {
					t.Error("原始冲突数据被覆盖")
				}
			})
		}
	}
}

func TestAppPeriod620LegacyHourAppend(t *testing.T) {
	dir, s := period620Setup(t)
	now := dayStart(time.Now()).Add(10 * time.Second) // 区间从本地日首开始，完整落在 00 桶
	key := period620Dev + "|douyin"
	d := newDay(now.Format("20060102"))
	d.Hours["00"] = map[string][2]uint64{key: {5, 6}}
	d.Active = map[string]map[string]uint32{"00": {key: 35}}
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	d = loadAppUsageDay(dir, d.Date)
	if d == nil {
		t.Fatal("单个补零小时的旧日表被拒绝")
	}
	appUsageRecord(d, []appUsageDelta{{Src: "192.168.43.10", Dst: "1.1.1.1", Up: 1000, Dn: 20000}},
		map[string]string{"192.168.43.10": period620Dev}, map[string]ipApp{},
		map[string]ipName{"1.1.1.1": {Name: "v26.douyinvod.com", App: "douyin", AppName: "抖音", Category: "video"}}, now, 10)
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	d = loadAppUsageDay(dir, d.Date)
	if d == nil || len(d.Hours) != 1 || len(d.Active) != 1 || d.Hours["00"][key] != [2]uint64{1005, 20006} || d.Active["00"][key] != 45 {
		t.Fatalf("补零旧表被写成重复小时或格式变更 %+v", d)
	}
	r := period620Get(t, s, "app_time?mac="+period620Dev)
	if r["history_status"] != "available" || r["total_active_sec"] != float64(45) {
		t.Fatalf("旧小时记账错误 %v %v", r["history_status"], r["total_active_sec"])
	}
}

func TestAppPeriod620InvalidWrite(t *testing.T) {
	for _, action := range []string{"flush", "save"} {
		t.Run(action, func(t *testing.T) {
			dir, s := period620Setup(t)
			now := time.Now()
			d := period620Day(now, period620Dev)
			path := appUsagePath(dir, d.Date)
			if err := saveAppUsageDay(dir, d); err != nil {
				t.Fatal(err)
			}
			before := readFileStr(path)
			d.Active["8"][period620Dev+"|douyin"] = 86401
			switch action {
			case "save":
				if saveAppUsageDay(dir, d) == nil {
					t.Error("写入了无法读回的非法时长")
				}
			case "flush":
				appUsage.mu.Lock()
				appUsage.day, appUsage.dirty = d, true
				appUsage.mu.Unlock()
				s.appUsageFlush(now)
				appUsage.mu.Lock()
				retry := appUsage.dirty
				appUsage.mu.Unlock()
				if !retry {
					t.Error("错误写入后未保留重试状态")
				}
				period620Set(t, s)
				r := period620Get(t, s, "app_time?mac="+period620Dev)
				if r["history_reason"] != "invalid_day" || r["app_controls_sync_pending"] != true || period620Blocked(dir) {
					t.Error("无效内存时长不应继续作为有效读数或触发新封锁")
				}
			}
			if readFileStr(path) != before {
				t.Fatal("有效旧日表被不可读的内存快照替换")
			}
		})
	}
}

func TestAppPeriod620WarmWriteRetry(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	d := period620Day(now, period620Dev)
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	path := appUsagePath(dir, d.Date)
	before := readFileStr(path)
	d = loadAppUsageDay(dir, d.Date)
	d.Active["8"][period620Dev+"|douyin"] += 10
	appUsage.mu.Lock()
	appUsage.day, appUsage.dirty = d, true
	appUsage.mu.Unlock()
	writeFileT(t, path, "{")
	s.appUsageFlush(now)
	if readFileStr(path) != "{" {
		t.Fatal("正常运行中出现的损坏日表被静默覆盖")
	}
	writeFileT(t, path, before)
	s.appUsageFlush(now)
	d = loadAppUsageDay(dir, d.Date)
	if d == nil || d.Active["8"][period620Dev+"|douyin"] != 130 {
		t.Fatal("日表修复后未重试当天待写记录")
	}
}

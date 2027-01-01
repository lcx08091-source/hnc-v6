package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func restoreTestThermo(t *testing.T, pct int) string {
	t.Helper()
	cfg := defaultThermoCruiseConfig()
	cfg.LowBatPct = pct
	return restoreJSON(t, cfg)
}

func seedRestoreThermo(t *testing.T, s *server, pct int) *thermoCruiseEngine {
	t.Helper()
	e := s.v6State().thermo
	e.batteryReadHook = func() ThermoBatteryReading { return ThermoBatteryReading{} }
	e.activityHook = func() (<-chan struct{}, Activity) { return nil, Activity{Known: true, HotspotActive: false} }
	e.simActiveHook = func() bool { return false }
	writeFileT(t, e.configPath(), restoreTestThermo(t, pct))
	e.ReloadFromDisk()
	return e
}

func checkRestoredThermo(t *testing.T, s *server, mux *http.ServeMux, want int) {
	t.Helper()
	var live ThermoCruiseConfig
	w := doV6JSONReq(t, mux, "GET", "/api/v6/thermo", "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &live) != nil {
		t.Fatal(w.Body.String())
	}
	fresh := newThermoCruiseEngine(s).cfg
	if live != fresh || fresh.LowBatPct != want {
		t.Errorf("在线与重建不一致或配置不符 live=%+v fresh=%+v want=%d", live, fresh, want)
	}
	t.Logf("live=%d fresh=%d", live.LowBatPct, fresh.LowBatPct)
}

func TestBackupPendingOrdinaryWriters(t *testing.T) {
	const mac = "02:00:00:00:09:18"
	now := time.Unix(1810000000, 0)
	s, mux := newRestoreTarget(t)
	seedRestoreThermo(t, s, 22)
	data := filepath.Join(s.hncDir, "data")
	writeFileT(t, filepath.Join(data, "device_names.json"), `{"02:00:00:00:09:18":"原值"}`)
	app := map[string]string{"mac": mac, "app_id": "music", "down_mbps": "1"}
	if r := actionAppLimitSet(s.hncDir, app); !r.OK {
		t.Fatal(r)
	}
	model := startupFor(s.hncDir)
	if err := model.learnOnce(now); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"device_names.json":  []byte(`{}`),
		"app_limits.json":    []byte(`{"version":1,"items":[]}`),
		"app_limits.flat":    {},
		"startup_fp.json":    []byte(`{"schema":1}`),
		"thermo_cruise.json": []byte(restoreTestThermo(t, 57)),
	}
	old := map[string]string{}
	for name := range files {
		old[name] = filterRead(t, filepath.Join(data, name))
	}
	if _, err := stageBackupTransaction(data, files); err != nil {
		t.Fatal(err)
	}
	app["down_mbps"] = "5"
	rename := map[string]string{"mac": mac, "name": "改名"}
	for _, tc := range []struct {
		action string
		params map[string]string
	}{
		{"device_rename", rename}, {"app_limit_set", app}, {"app_limit_clear", app}, {"hotspot_save", map[string]string{"delay_sec": "177"}},
	} {
		w := doV6JSONReq(t, mux, "POST", "/api/action", restoreJSON(t, actionReq{Action: tc.action, Params: tc.params}))
		t.Logf("pending %s HTTP=%d", tc.action, w.Code)
		if w.Code < 400 {
			t.Errorf("未结事务允许 %s", tc.action)
		}
	}
	if err := model.learnOnce(now.Add(time.Hour)); err == nil {
		t.Error("未结事务允许后台提交")
	}
	if w := doV6JSONReq(t, mux, "POST", "/api/v6/thermo", `{"low_bat_pct":41}`); w.Code < 400 {
		t.Error("未结事务允许温控保存")
	}
	for name, want := range old {
		if got := filterRead(t, filepath.Join(data, name)); got != want {
			t.Errorf("未结事务期间被写入 %s", name)
		}
	}
	for range 2 {
		if err := recoverInterruptedBackup(s.hncDir); err != nil {
			t.Fatal(err)
		}
	}
	checkRestoredThermo(t, s, mux, 22)
	if r := actionDeviceRename(s.hncDir, rename); !r.OK {
		t.Fatal(r)
	}
	if r := actionAppLimitSet(s.hncDir, app); !r.OK {
		t.Fatal(r)
	}
	if err := model.learnOnce(now.Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w := doV6JSONReq(t, mux, "POST", "/api/v6/thermo", `{"low_bat_pct":41}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	checkRestoredThermo(t, s, mux, 41)
}

// 让真实恢复处理器停在文件已提交、引擎刚重载的交接点，不能把第二份配置夹在其间。
func TestBackupThermoSerialAndOverlap(t *testing.T) {
	src := t.TempDir()
	writeFileT(t, filepath.Join(src, "data/thermo_cruise.json"), restoreTestThermo(t, 57))
	writeFileT(t, filepath.Join(src, "data/device_names.json"), `{"02:00:00:00:00:01":"新"}`)
	bundle := restoreJSON(t, policyBundle(t, src))
	for _, overlap := range []bool{false, true} {
		t.Run(fmt.Sprint(overlap), func(t *testing.T) {
			s, mux := newRestoreTarget(t)
			e := seedRestoreThermo(t, s, 22)
			save := func() int { return doV6JSONReq(t, mux, "POST", "/api/v6/thermo", `{"low_bat_pct":41}`).Code }
			restore := func() int { return doV6JSONReq(t, mux, "POST", "/api/backup", bundle).Code }
			if !overlap {
				if save() != 200 || restore() != 200 {
					t.Fatal("串行写入失败")
				}
			} else {
				entered, resume := make(chan struct{}), make(chan struct{})
				var first atomic.Bool
				e.activityHook = func() (<-chan struct{}, Activity) {
					if first.CompareAndSwap(false, true) {
						close(entered)
						<-resume
					}
					return nil, Activity{Known: true, HotspotActive: false}
				}
				done := make(chan int, 1)
				go func() { done <- restore() }()
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					close(resume)
					t.Fatal("未到达热重载")
				}
				code := save()
				close(resume)
				if c := <-done; c != 200 || code != 409 {
					t.Errorf("restore=%d save=%d", c, code)
				}
			}
			checkRestoredThermo(t, s, mux, 57)
			if !strings.Contains(filterRead(t, filepath.Join(s.hncDir, deviceNamesRelPath)), "新") {
				t.Fatal("未恢复备注")
			}
			if _, err := os.Stat(filepath.Join(s.hncDir, "data", backupTxnDir)); !os.IsNotExist(err) {
				t.Errorf("残留事务 %v", err)
			}
		})
	}
}

func TestBackupThermoStageAndFailure(t *testing.T) {
	s, mux := newRestoreTarget(t)
	e := seedRestoreThermo(t, s, 22)
	data := filepath.Join(s.hncDir, "data")
	post := func(pct int) int {
		return doV6JSONReq(t, mux, "POST", "/api/v6/thermo", fmt.Sprintf(`{"low_bat_pct":%d}`, pct)).Code
	}
	// 跨进程配置锁已经由整机恢复持有。普通写入应有界返回，不能偷改暂存目标。
	func() {
		s.actionMu.Lock()
		defer s.actionMu.Unlock()
		rulesStore.mu.Lock()
		defer rulesStore.mu.Unlock()
		release, err := acquireCrossProcJSONLock(s.hncDir)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		items, err := stageBackupTransaction(data, map[string][]byte{"device_names.json": []byte(`{}`), "thermo_cruise.json": []byte(restoreTestThermo(t, 57))})
		if err != nil {
			t.Fatal(err)
		}
		if c := post(41); c != 409 {
			t.Errorf("交错写未拒绝 %d", c)
		}
		if err = commitBackupLocked(data, items); err != nil {
			t.Fatal(err)
		}
	}()
	e.ReloadFromDisk()
	checkRestoredThermo(t, s, mux, 57)
	if err := os.Chmod(data, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(data, 0700)
	if probe, err := os.CreateTemp(data, "probe"); err == nil {
		probe.Close()
		t.Skip("本机权限允许写入只读目录")
	}
	for _, v := range []int{41, 73} {
		if code := post(v); code != 500 {
			t.Errorf("写入只读目录 %d", code)
		}
		checkRestoredThermo(t, s, mux, 57)
	}
	if err := os.Chmod(data, 0700); err != nil {
		t.Fatal(err)
	}
	if code := post(31); code != 200 {
		t.Fatalf("后续保存失败 %d", code)
	}
	checkRestoredThermo(t, s, mux, 31)
}

func TestBackupThermoConcurrentFailures(t *testing.T) {
	s, mux := newRestoreTarget(t)
	e := seedRestoreThermo(t, s, 22)
	data := filepath.Join(s.hncDir, "data")
	if err := os.Chmod(data, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(data, 0700)
	if probe, err := os.CreateTemp(data, "probe"); err == nil {
		probe.Close()
		t.Skip("本机权限允许写入只读目录")
	}
	post := func(pct int) int {
		return doV6JSONReq(t, mux, "POST", "/api/v6/thermo", fmt.Sprintf(`{"low_bat_pct":%d}`, pct)).Code
	}
	e.cfgSaveMu.Lock()
	done := make(chan int, 1)
	go func() { done <- post(41) }()
	deadline := time.Now().Add(2 * time.Second)
	for s.actionMu.TryLock() {
		s.actionMu.Unlock()
		if time.Now().After(deadline) {
			e.cfgSaveMu.Unlock()
			<-done
			t.Fatal("未到达保存队列")
		}
		time.Sleep(time.Millisecond)
	}
	// 候选值必须仍不可见。另一写者收到可重试的冲突，不得发布未提交值。
	func() {
		defer e.cfgSaveMu.Unlock()
		checkRestoredThermo(t, s, mux, 22)
		if code := post(57); code != 409 {
			t.Errorf("另一写者未拒绝 %d", code)
		}
	}()
	if code := <-done; code != 500 {
		t.Errorf("只读目录写入未报错 %d", code)
	}
	checkRestoredThermo(t, s, mux, 22)
	if err := os.Chmod(data, 0700); err != nil {
		t.Fatal(err)
	}
	if code := post(57); code != 200 {
		t.Errorf("重试失败 %d", code)
	}
	checkRestoredThermo(t, s, mux, 57)
}

func TestBackupThermoDiskBaseAndReadback(t *testing.T) {
	s, mux := newRestoreTarget(t)
	e := seedRestoreThermo(t, s, 22)
	old := filterRead(t, e.configPath())
	for _, raw := range []string{`{}`, `{"low_bat_pct":null}`, `{"low_bat_pct":41,"low_bat_pct":57}`, `{"low_bat_pct":41}{}`, `{"unknown":1}`} {
		if w := doV6JSONReq(t, mux, "POST", "/api/v6/thermo", raw); w.Code != 400 || filterRead(t, e.configPath()) != old {
			t.Errorf("无效请求 %q %d", raw, w.Code)
		}
	}
	writeFileT(t, e.configPath(), "{")
	if w := doV6JSONReq(t, mux, "POST", "/api/v6/thermo", `{"low_bat_pct":41}`); w.Code < 400 || filterRead(t, e.configPath()) != "{" {
		t.Error("损坏原件被覆盖")
	}
	latest := defaultThermoCruiseConfig()
	latest.Stage2ShaperEnabled = false
	latest.LowBatPct = 53
	writeFileT(t, e.configPath(), restoreJSON(t, latest))
	if w := doV6JSONReq(t, mux, "POST", "/api/v6/thermo", `{"low_bat_pct":41}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	checkRestoredThermo(t, s, mux, 41)
	if newThermoCruiseEngine(s).cfg.Stage2ShaperEnabled {
		t.Error("局部保存覆盖了磁盘中其他字段的新值")
	}
}

// 定时任务、独立保存入口和设备迁移也能写入备份清单。通过真实文件核对
// 事务未结时的保护以及撤销完成后的可重试性。
func TestBackupPendingAuxiliaryWriters(t *testing.T) {
	s, _ := newRestoreTarget(t)
	dir := s.hncDir
	data := filepath.Join(dir, "data")
	v6 := s.v6State()
	const mac = "02:00:00:00:09:18"
	const to = "02:00:00:00:09:19"
	patch, err := parseExpressPatch([]byte(`{"bg_ceil_pct":70}`), false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	writers := []struct {
		name  string
		write func() bool
	}{
		{"dpi_user_rules.json", func() bool {
			return actionDPICorrect(s, map[string]string{"name": "music.example.org", "kinds": "domain", "app_id": "music", "app_name": "音乐", "category": "video"}).OK
		}},
		{"device_ident_override.json", func() bool { return actionDeviceIdentSet(dir, map[string]string{"mac": mac, "model": "fixture"}).OK }},
		{"dpi_experiment.json", func() bool { return actionDPIFgEngine(dir, map[string]string{"engine": fgEngineClass}).OK }},
		{"mac_aliases.json", func() bool { return saveMACAliasesAt(dir, map[string]string{mac: to}, now, nil) == nil }},
		{"self_policy.json", func() bool { studioMu.Lock(); defer studioMu.Unlock(); return saveStudioPolicyLocked(dir) == nil }},
		{"self_firewall.json", func() bool {
			e := v6.selfFirewall
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.saveLocked(now, false) == nil
		}},
		{"leakguard_config.json", func() bool { e := v6.leakGuard; e.mu.Lock(); defer e.mu.Unlock(); return e.saveStateLocked() == nil }},
		{"vector_express.json", func() bool { _, err := s.saveExpressConfig(v6.express, patch); return err == nil }},
	}
	files := map[string][]byte{}
	before := map[string]string{}
	for _, tc := range writers {
		files[tc.name] = []byte("{}")
		before[tc.name], err = backupCurrent(filepath.Join(data, tc.name))
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err = stageBackupTransaction(data, files); err != nil {
		t.Fatal(err)
	}
	for _, tc := range writers {
		if tc.write() {
			t.Errorf("待撤销期间不应写入 %s", tc.name)
		}
		if got, err := backupCurrent(filepath.Join(data, tc.name)); err != nil || got != before[tc.name] {
			t.Errorf("已修改 %s %v", tc.name, err)
		}
	}
	if err := recoverInterruptedBackup(dir); err != nil {
		t.Fatal(err)
	}
	for _, tc := range writers {
		if !tc.write() {
			t.Errorf("恢复后应允许写入 %s", tc.name)
		}
	}
	if _, err = stageBackupTransaction(data, map[string][]byte{"mac_aliases.json": []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	aliases := filterRead(t, macAliasesPath(dir))
	pruneMACAliases(dir, now+macAliasesTTL+1)
	if filterRead(t, macAliasesPath(dir)) != aliases {
		t.Error("待撤销期间定时任务裁剪别名")
	}
	if err := recoverInterruptedBackup(dir); err != nil {
		t.Fatal(err)
	}
	pruneMACAliases(dir, now+macAliasesTTL+1)
	if filterRead(t, macAliasesPath(dir)) == aliases {
		t.Error("恢复后别名裁剪未恢复")
	}
}

func TestBackupGuardAgainstStaleRuntimeSnapshot(t *testing.T) {
	s, _ := newRestoreTarget(t)
	e := s.v6State().leakGuard
	save := func() error { e.mu.Lock(); defer e.mu.Unlock(); return e.saveStateLocked() }
	cfg := defaultLeakGuardConfig()
	cfg.NotifyEnabled = !cfg.NotifyEnabled
	other := restoreJSON(t, leakGuardPersistFile{Config: cfg})
	writeFileT(t, e.persistPath(), other)
	if err := save(); err == nil || filterRead(t, e.persistPath()) != other {
		t.Fatal("后台旧快照覆盖了恢复后的配置")
	}
	e.ReloadFromDisk()
	if err := save(); err != nil {
		t.Fatal(err)
	}
	fresh := newLeakGuardEngine(s)
	if fresh.cfg.NotifyEnabled != cfg.NotifyEnabled {
		t.Error("热重载后丢失配置")
	}
}

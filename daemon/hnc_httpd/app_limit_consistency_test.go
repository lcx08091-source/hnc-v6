//go:build linux || android

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const appOtherMAC = "02:12:20:30:40:54"

func appLimitFixture(t *testing.T, row string) (*server, *hnc08Kernel) {
	t.Helper()
	s, kernel, _ := nativeCapacityTestEnv(t)
	dir := s.hncDir
	oldRoot, old6, oldSync := v6BackupSysNetRoot, ipv6StackStateFn, v6SyncOwnedDeviceFn
	t.Cleanup(func() { v6BackupSysNetRoot, ipv6StackStateFn, v6SyncOwnedDeviceFn = oldRoot, old6, oldSync })
	v6BackupSysNetRoot = filepath.Join(dir, "sys")
	writeFileT(t, filepath.Join(v6BackupSysNetRoot, "ap0", "address"), "02:12:20:30:40:aa\n")
	ipv6StackStateFn = func() string { return fwStackDisabled }
	v6SyncOwnedDeviceFn = func(string, int, int, int, []net.IP, bool) (int, error) { return 0, nil }
	mmWrite(t, dir, "data/rules.json", fmt.Sprintf(`{"devices":{"%s":{"mark_id":2,%s},"%s":{"mark_id":3,"limit_enabled":true,"down_mbps":8}}}`, mmNew, row, appOtherMAC))
	mmWrite(t, dir, "data/devices.json", fmt.Sprintf(`{"%s":{"ip":"192.168.43.22","online":true},"%s":{"ip":"192.168.43.23","online":true}}`, mmNew, appOtherMAC))
	return s, kernel
}

func appConfigSnapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	state := mmSnapshot(t, dir)
	for _, name := range []string{"data/rules.json", macMergeArchivesRelPath, "run/app_limit.dirty"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err == nil {
			state[name] = string(b)
		}
	}
	return state
}

func TestAppLimitMergeQueuePreflight(t *testing.T) {
	for name, row := range map[string]string{
		"delay":    `"delay_enabled":true,"delay_ms":40,"jitter_ms":10`,
		"loss":     `"delay_enabled":true,"loss_pct":5`,
		"sqm":      `"sqm_enabled":true`,
		"legacy":   `"sqm_enabled":"on"`,
		"ordinary": `"limit_enabled":true,"down_mbps":12`,
	} {
		t.Run(name, func(t *testing.T) {
			srv, k := appLimitFixture(t, row)
			dir := srv.hncDir
			s := newServer(dir)
			if name == "legacy" || name == "ordinary" {
				mmWrite(t, dir, appLimitsFlatRelPath, mmOld+" alpha 3\n")
			} else if err := saveAppLimits(dir, AppLimitFile{Version: 1, Items: []AppLimitItem{{MAC: mmOld, AppID: "alpha", DownMbps: 3}}}); err != nil {
				t.Fatal(err)
			}
			before := appConfigSnapshot(t, dir)
			for _, force := range []string{"false", "true"} {
				r := dispatchAction(s, "device_merge", map[string]string{"from_mac": mmOld, "to_mac": mmNew, "force": force}, true)
				if name == "ordinary" {
					mustOK(t, r, "普通设备限速可与单应用限速共存")
					f, err := readRestoreAppLimits(dir)
					if err != nil || len(f.Items) != 1 || f.Items[0].MAC != mmNew {
						t.Fatal(f, err)
					}
					rep, err := srv.NativeFullRestoreV6()
					if err != nil || rep.DevicesRestored != 2 || rep.AppLimitPending != 1 {
						t.Fatal(rep, err)
					}
					break
				}
				if r.OK || r.Error != "conflict" || !strings.Contains(r.Detail, "应用限速") || !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) || len(k.upserts) != 0 {
					t.Fatalf("force=%s 冲突合并改变了原配置或未报告原因 %+v", force, r)
				}
			}
		})
	}
}

func TestAppLimitExistingConflictIsLocal(t *testing.T) {
	srv, k := appLimitFixture(t, `"sqm_enabled":true,"limit_enabled":true,"down_mbps":12`)
	dir := srv.hncDir
	mmWrite(t, dir, appLimitsFlatRelPath, mmNew+" alpha 3\n")
	before := appConfigSnapshot(t, dir)
	rep, err := srv.NativeFullRestoreV6()
	if err == nil || rep.Complete || rep.DevicesRestored != 1 || rep.AppLimitPending != 1 || !strings.Contains(strings.Join(rep.Warnings, " "), mmNew) || len(k.upserts) == 0 {
		t.Fatalf("旧队列冲突未隔离，报告 %+v 错误 %v", rep, err)
	}
	if !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) {
		t.Fatal("恢复时改写原配置")
	}
	if got, ok := k.rate(99, 3); !ok || got != 1_000_000 {
		t.Fatalf("无关设备下行应维持 8 Mbps，读回 %d B/s", got)
	}
	if got, ok := k.rate(99, 2); !ok || got != 1_500_000 {
		t.Fatalf("冲突设备的单独总限额应维持 12 Mbps，读回 %d B/s", got)
	}
	if _, e := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); !os.IsNotExist(e) {
		t.Fatalf("不应为旧配置冲突反复重建整树 %v", e)
	}
	mustOK(t, actionAppLimitClear(dir, map[string]string{"mac": mmNew}), "允许解除旧冲突")
	f, err := readRestoreAppLimits(dir)
	if err != nil || len(f.Items) > 0 {
		t.Fatal(f, err)
	}
}

func appRows(mac string, n int) AppLimitFile {
	f := AppLimitFile{Version: 1}
	for i := 1; i <= n; i++ {
		f.Items = append(f.Items, AppLimitItem{MAC: mac, AppID: fmt.Sprintf("item%d", i), DownMbps: 2})
	}
	return f
}

func TestAppLimitUnmergeCapacity(t *testing.T) {
	for _, n := range []int{62, 63, 64} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			dir := t.TempDir()
			mmWrite(t, dir, "data/rules.json", `{"devices":{}}`)
			mmWrite(t, dir, "data/devices.json", "{}")
			if err := saveAppLimits(dir, AppLimitFile{Version: 1, Items: []AppLimitItem{{MAC: mmOld, AppID: "alpha", DownMbps: 3}, {MAC: mmNew, AppID: "alpha", DownMbps: 3}}}); err != nil {
				t.Fatal(err)
			}
			s := newServer(dir)
			mustOK(t, merge620(s), "合并重复应用")
			f := appRows(appOtherMAC, n-2)
			f.Items = append(f.Items, AppLimitItem{MAC: mmNew, AppID: "alpha", DownMbps: 3})
			if err := saveAppLimits(dir, f); err != nil {
				t.Fatal(err)
			}
			before := appConfigSnapshot(t, dir)
			r := unmerge620(s, mmNew)
			if n == 64 {
				if r.OK || r.Error != "conflict" || !strings.Contains(r.Detail, "63") || !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) {
					t.Fatalf("超额拆分未守住原绑定及归档 %+v", r)
				}
				mustOK(t, actionAppLimitClear(dir, map[string]string{"mac": appOtherMAC, "app_id": "item1"}), "释放槽位")
				r = unmerge620(s, mmNew)
			}
			mustOK(t, r, "拆分")
			got, err := readRestoreAppLimits(dir)
			if err != nil || len(got.Items) != min(n, 63) || !hasAppLimitFor(got, mmOld) || !hasAppLimitFor(got, mmNew) {
				t.Fatalf("应用清单共 %d 条，读取错误 %v", len(got.Items), err)
			}
		})
	}
}

func TestAppLimitImportCapacity(t *testing.T) {
	for _, n := range []int{62, 63, 64} {
		for _, target := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/target=%t", n, target), func(t *testing.T) {
				s, k := appLimitFixture(t, `"limit_enabled":true,"down_mbps":12`)
				dir := s.hncDir
				if target {
					mmWrite(t, dir, "run/ip_app_map.flat", fmt.Sprintf("203.0.113.17 item%d %s\n", n, mmNew))
				}
				config := appRows(mmNew, n)
				raw, err := json.Marshal(config)
				if err != nil {
					t.Fatal(err)
				}
				before := appConfigSnapshot(t, dir)
				b := backupRuleBundle(t, "", string(raw))
				files, err := validateBackupBundleWithDir(dir, b)
				if n == 64 {
					if err == nil || !strings.Contains(err.Error(), "63") {
						t.Errorf("未在备份校验时报告 63 条上限 %v", err)
					}
					_, err = restoreBackupFiles(dir, map[string][]byte{"app_limits.json": raw}, false)
					if err == nil || !strings.Contains(err.Error(), "63") || !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) {
						t.Fatalf("超额备份改变了原配置 %v", err)
					}
					if e := saveAppLimits(dir, config); e != nil {
						t.Fatal(e)
					}
					rep, e := s.NativeFullRestoreV6()
					if e == nil || len(k.upserts) != 0 || rep.DevicesRestored != 0 {
						t.Fatal(rep, e)
					}
					mustOK(t, actionAppLimitClear(dir, map[string]string{"mac": mmNew, "app_id": "item64"}), "旧版超额仍允许缩减")
				} else {
					if err != nil {
						t.Fatal(err)
					}
					if _, err = restoreBackupFiles(dir, files, false); err != nil {
						t.Fatal(err)
					}
				}
				_, got, _, e := readRestoreInputs(dir)
				if e != nil || len(got.Items) != min(n, 63) {
					t.Fatalf("应用清单共 %d 条，预检错误 %v", len(got.Items), e)
				}
				active, pending, e := s.restoreActiveAppLimits(got, map[string]int{mmNew: 2}, map[string]string{mmNew: "192.168.43.22"}, nil)
				expected := 0
				if target && n < 64 {
					expected = 1
				}
				if e != nil || len(active) != expected || pending != min(n, 63)-expected {
					t.Fatal(active, pending, e)
				}
				if expected == 0 {
					rep, e := s.NativeFullRestoreV6()
					if e != nil || rep.DevicesRestored != 2 || rep.AppLimitPending != min(n, 63) {
						t.Fatal(rep, e)
					}
				}
			})
		}
	}
}

func TestAppLimitInactiveDoesNotConsumeSlot(t *testing.T) {
	dir := t.TempDir()
	mmWrite(t, dir, "data/rules.json", `{"devices":{}}`)
	f := appRows(mmNew, 64)
	f.Items[62].DownMbps = 0
	f.Items[63].DownMbps = 0
	mmWrite(t, dir, appLimitsJSONRelPath, f)
	p := map[string]string{"mac": mmNew, "app_id": "new", "down_mbps": "3"}
	mustOK(t, actionAppLimitSet(dir, p), "两条零速率不占槽位")
	p["app_id"] = "item64"
	if r := actionAppLimitSet(dir, p); r.OK || r.Error != "conflict" {
		t.Fatalf("重新启用第 64 条未拒绝 %+v", r)
	}
}

func TestAppLimitLegacyFlatRoundTrip(t *testing.T) {
	dir := t.TempDir()
	mmWrite(t, dir, "data/rules.json", `{"devices":{"`+mmOld+`":{"mark_id":2},"`+mmNew+`":{"mark_id":3}}}`)
	flat := "# 旧版清单\n" + strings.ToUpper(mmOld) + " alpha 3.0\n" + mmNew + " beta 8\n"
	mmWrite(t, dir, appLimitsFlatRelPath, flat)
	s := newServer(dir)
	if err := repairAppLimitFlat(dir); err != nil {
		t.Fatal(err)
	}
	before := appConfigSnapshot(t, dir)
	rec := httptest.NewRecorder()
	s.apiAppLimits(rec, httptest.NewRequest("GET", "/api/app_limits", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), mmNew) || !strings.Contains(rec.Body.String(), mmOld) {
		t.Errorf("查询未显示两台设备 %s", rec.Body.String())
	}
	if card := s.evalShapingOffloadCard(dir, false); card.Metrics["app_limits_count"] != 2 {
		t.Errorf("体检漏计旧清单 %+v", card.Metrics)
	}
	b, err := ExportBackupBundle(dir)
	if err != nil || !strings.Contains(string(b.Files["app_limits.json"]), mmNew) {
		t.Errorf("缺少旧版清单 %v %s", err, b.Files["app_limits.json"])
	} else {
		dst := t.TempDir()
		files, err := validateBackupBundleWithDir(dst, b)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := restoreBackupFiles(dst, files, false); err != nil {
			t.Fatal(err)
		}
		if got, err := readRestoreAppLimits(dst); err != nil || len(got.Items) != 2 {
			t.Fatalf("应用清单共 %d 条，读取错误 %v", len(got.Items), err)
		}
	}
	mustOK(t, actionAppLimitClear(dir, map[string]string{"mac": mmOld, "app_id": "missing"}), "清除不存在项")
	if !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) {
		t.Error("清除缺项不应重写文件或触发重载")
	}
	rules := `{"devices":{"` + mmOld + `":{"mark_id":2,"sqm_enabled":true}}}`
	if _, err := restoreBackupFiles(dir, map[string][]byte{"rules.json": []byte(rules)}, false); err == nil || !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) {
		t.Fatal("仅规则导入未检查现有 flat", err)
	}
	mustOK(t, actionAppLimitSet(dir, map[string]string{"mac": mmOld, "app_id": "alpha", "down_mbps": "5"}), "首次编辑")
	want := []AppLimitItem{{MAC: mmOld, AppID: "alpha", DownMbps: 5}, {MAC: mmNew, AppID: "beta", DownMbps: 8}}
	if got, err := readRestoreAppLimits(dir); err != nil || !reflect.DeepEqual(got.Items, want) {
		t.Fatalf("应用清单共 %d 条，读取错误 %v", len(got.Items), err)
	}
}

func TestAppLimitLegacyFlatRefusesDamagedSource(t *testing.T) {
	dir := t.TempDir()
	mmWrite(t, dir, "data/rules.json", `{"devices":{}}`)
	mmWrite(t, dir, appLimitsFlatRelPath, mmOld+" alpha 3\n"+mmOld+" alpha 2\n")
	before := appConfigSnapshot(t, dir)
	if _, err := ExportBackupBundle(dir); err == nil {
		t.Error("损坏的旧清单被当作空配置")
	}
	for _, op := range []func(string, map[string]string) actionResp{actionAppLimitSet, actionAppLimitClear} {
		r := op(dir, map[string]string{"mac": mmOld, "app_id": "alpha", "down_mbps": "1"})
		if r.OK || !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) {
			t.Fatal("损坏的旧清单被覆盖", r)
		}
	}
}

func TestAppLimitMergeReverseAndArchiveConflicts(t *testing.T) {
	t.Run("source-exclusive", func(t *testing.T) {
		dir, s, ops := mmExclusiveFixture(t)
		mustOK(t, actionAppLimitSet(dir, map[string]string{"mac": mmNew, "app_id": "alpha", "down_mbps": "5"}), "设置目标应用限速")
		before := appConfigSnapshot(t, dir)
		for _, force := range []string{"false", "true"} {
			r := dispatchAction(s, "device_merge", map[string]string{"from_mac": mmOld, "to_mac": mmNew, "force": force}, true)
			if r.OK || r.Error != "conflict" || len(ops.calls) != 0 || !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) {
				t.Fatal(r, ops.calls)
			}
		}
	})
	for _, mode := range []string{"queue", "duplicate", "inactive"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, ops := mmFixture(t)
			mustOK(t, merge620(s), "合并")
			var history macMergeArchiveFile
			b, err := os.ReadFile(macMergeArchivesPath(dir))
			if err != nil || json.Unmarshal(b, &history) != nil || len(history.Archives) != 1 {
				t.Fatal(err)
			}
			snap := &history.Archives[0].FromSnap
			switch mode {
			case "queue":
				snap.Rule.SQM = true
			case "duplicate":
				snap.AppLimits = append(snap.AppLimits, snap.AppLimits[0])
			case "inactive":
				snap.Rule.SQM = true
				snap.AppLimits[0].DownMbps = 0
			}
			mmWrite(t, dir, macMergeArchivesRelPath, history)
			before := appConfigSnapshot(t, dir)
			ops.calls = nil
			r := unmerge620(s, mmNew)
			if mode == "inactive" {
				mustOK(t, r, "零速率项目与独占队列不冲突")
				f, err := readRestoreAppLimits(dir)
				if err != nil || !hasAppLimitFor(f, mmOld) {
					t.Fatal(f, err)
				}
			} else if r.OK || len(ops.calls) != 0 || !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) {
				t.Fatalf("错误的归档写入正式清单 %+v %v", r, ops.calls)
			}
		})
	}
}

type appMergeObserver struct {
	*fakeMergeOps
	snapshots []AppLimitFile
}

func (o *appMergeObserver) syncAppLimits() error {
	f, err := readAppLimits(o.dir)
	if err != nil {
		return err
	}
	o.snapshots = append(o.snapshots, f)
	return nil
}

func TestAppLimitLegacyMergeAtCapacityRollback(t *testing.T) {
	dir, s, ops := mmFixture(t)
	if err := os.Remove(filepath.Join(dir, appLimitsJSONRelPath)); err != nil {
		t.Fatal(err)
	}
	f := appRows(appOtherMAC, 62)
	f.Items = append(f.Items, AppLimitItem{MAC: mmOld, AppID: "alpha", DownMbps: 3})
	flat := "# 仅有旧清单\n" + string(appLimitFlatBytes(f))
	mmWrite(t, dir, appLimitsFlatRelPath, flat)
	observer := &appMergeObserver{fakeMergeOps: ops}
	macMergeOpsFor = func(*server) mergeOps { return observer }
	before := appConfigSnapshot(t, dir)
	macMergeFailStep = "mac_aliases"
	if r := merge620(s); r.OK || !strings.Contains(r.Detail, "mac_aliases") || !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) {
		t.Fatal("提交失败后未恢复旧清单和绑定", r)
	}
	if len(observer.snapshots) != 2 || len(observer.snapshots[0].Items) != 63 || !hasAppLimitFor(observer.snapshots[0], mmNew) || !reflect.DeepEqual(observer.snapshots[1].Items, f.Items) {
		t.Fatal("合并期间曾发布超额清单，或回滚未通知")
	}
}

func TestAppLimitLegacyFlatWriteFailure(t *testing.T) {
	dir := t.TempDir()
	mmWrite(t, dir, "data/rules.json", `{"devices":{}}`)
	mmWrite(t, dir, appLimitsFlatRelPath, mmOld+" alpha 3\n"+mmNew+" beta 8\n")
	before := appConfigSnapshot(t, dir)
	data := filepath.Join(dir, "data")
	if err := os.Chmod(data, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(data, 0700); err != nil {
			t.Error(err)
		}
	})
	r := actionAppLimitSet(dir, map[string]string{"mac": mmOld, "app_id": "alpha", "down_mbps": "5"})
	if r.OK || r.Error != "write failed" || !reflect.DeepEqual(before, appConfigSnapshot(t, dir)) {
		t.Fatalf("首次编辑写盘失败仍覆盖了旧清单 %+v", r)
	}
}

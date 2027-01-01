package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// 按实际动作写入 rules.json 后，单独模拟数据面的回执。
// 未知状态由 failOn 拒绝写入，不能据此删除设备条目。
type mergeReceiptOps struct {
	*fakeMergeOps
	config string
}

func (o mergeReceiptOps) rule(action string, p map[string]string) actionResp {
	r := o.fakeMergeOps.rule(action, p)
	if p["mac"] == mmNew {
		switch action {
		case "bl_add":
			return r.withStatus(actionStatusPendingSync)
		case "rule_set":
			if o.config != "" {
				return actionResp{Status: actionStatusPartial}.withStep("config", o.config)
			}
		}
	}
	return r
}

func TestDeviceMergeRuleReceipts(t *testing.T) {
	for _, config := range []string{actionStepApplied, actionStepVerified, actionStepUnknown} {
		t.Run(config, func(t *testing.T) {
			dir, s, ops := mmFixture(t)
			macMergeOpsFor = func(*server) mergeOps { return mergeReceiptOps{ops, config} }
			ops.failOn["rule_set "+mmNew] = config == actionStepUnknown
			before := mmRead(t, dir, "data/rules.json")
			r := merge620(s)
			if r.OK || r.Error != "merge failed" || strings.Contains(r.Detail, "待同步") || len(loadMACAliases(dir)) != 0 {
				t.Fatalf("失败时不应提交或发布待同步消息 %+v", r)
			}
			want := []string{"bl_add " + mmNew, "rule_set " + mmNew}
			if config == actionStepUnknown {
				want = append(want, "bl_del "+mmNew)
				if r.Status != actionStatusPartial || !strings.Contains(r.Detail, "rule_set 配置未确认") {
					t.Errorf("缺少未确认提示 %+v", r)
				}
			} else {
				want = append(want, "rule_clear "+mmNew, "bl_del "+mmNew, "rules_device_remove "+mmNew)
				if r.Status != actionStatusFailed || !strings.Contains(r.Detail, "已回滚") {
					t.Errorf("已落盘的失败步骤没有回滚 %+v", r)
				}
			}
			if !slices.Equal(want, ops.calls) || !reflect.DeepEqual(before, mmRead(t, dir, "data/rules.json")) {
				t.Fatalf("回滚未恢复原规则，预期 %v，实际 %v", want, ops.calls)
			}
		})
	}

	t.Run("提交后清理失败", func(t *testing.T) {
		dir, s, ops := mmFixture(t)
		macMergeOpsFor = func(*server) mergeOps { return mergeReceiptOps{ops, ""} }
		ops.failOn["rule_clear "+mmOld] = true
		r := merge620(s)
		if !r.OK || r.Status != actionStatusPartial || !strings.Contains(r.Detail, "bl_add 已保存，待同步 | rule_clear 清理未核实") {
			t.Fatalf("提交后应按顺序汇报待同步及清理警告 %+v", r)
		}
		if slices.Contains(ops.calls, "rules_device_remove "+mmOld) || loadMACAliases(dir)[mmOld] != mmNew ||
			findMacMergeArchive(dir, mmOld, mmNew, time.Now().Unix()) == nil {
			t.Fatalf("清理失败不应删除旧设备条目或撤回绑定 %v", ops.calls)
		}
	})
}

func TestDeviceMergeRollbackPreservesExistingArchive(t *testing.T) {
	dir, s, _ := mmFixture(t)
	mmWrite(t, dir, "data/encdns.json", encdnsConf{Policy: "off", Devices: map[string]string{mmOld: "strict"}})
	prior := &macMergeArchive{FromMAC: identityC, ToMAC: identityD, MergedAt: time.Now().Unix()}
	if err := upsertMacMergeArchive(dir, prior, prior.MergedAt); err != nil {
		t.Fatal(err)
	}
	snapshot := func() map[string]string {
		files := mmSnapshot(t, dir)
		for _, path := range []string{macMergeArchivesPath(dir), encdnsPath(dir), s.limitCtl.statePath(), rulesFilePath(dir)} {
			files[filepath.Base(path)] = filterRead(t, path)
		}
		return files
	}
	before := snapshot()
	macMergeFailStep = "mac_aliases"
	r := merge620(s)
	if r.OK || r.Status != actionStatusFailed || !strings.Contains(r.Detail, "mac_aliases") {
		t.Fatalf("应在发布别名前回退 %+v", r)
	}
	for path, got := range snapshot() {
		if got != before[path] {
			t.Errorf("%s 回退后的文件内容与原件不同", path)
		}
	}
}

func TestDeviceUnmergeWriteConflictRetainsRetry(t *testing.T) {
	dir, s, ops := mmFixture(t)
	mustOK(t, merge620(s), "合并")
	archive := filterRead(t, macMergeArchivesPath(dir))
	state := filterRead(t, s.limitCtl.statePath())
	known := filterRead(t, filepath.Join(dir, "data", "known_devices.json"))
	apps := filterRead(t, appControlsPath(dir))
	// 拆分已写回应用限速，另一写者随后改动应用控制文件。
	ob := &mergeSyncObserver{fakeMergeOps: ops, mutate: "app_controls.json"}
	macMergeOpsFor = func(*server) mergeOps { return ob }
	r := unmerge620(s, mmNew)
	if r.OK || r.Status != actionStatusPartial || !strings.Contains(r.Detail, "app_controls: 迁移前配置已变化") {
		t.Fatalf("并发写入没有按步骤报告 %+v", r)
	}
	if filterRead(t, appControlsPath(dir)) != "{" || !hasConnBlockFor(readConnBlocks(dir), mmOld) ||
		filterRead(t, filepath.Join(dir, "data", "known_devices.json")) != known ||
		filterRead(t, macMergeArchivesPath(dir)) != archive || filterRead(t, s.limitCtl.statePath()) != state ||
		loadMACAliases(dir)[mmOld] != mmNew {
		t.Fatal("拆分应保留并发改动，继续恢复连接封锁，暂不改动已知设备、别名、归档和账本")
	}
	filterWrite(t, appControlsPath(dir), apps)
	mustOK(t, unmerge620(s, mmNew), "重试拆分")
	f := loadAppControls(dir)
	if hasAppCtlFor(f, mmNew) || !hasAppCtlFor(f, mmOld) || loadMACAliases(dir)[mmOld] != "" {
		t.Fatal("重试未恢复原设备或解除绑定")
	}
	b, err := os.ReadFile(s.limitCtl.statePath())
	if err != nil {
		t.Fatal(err)
	}
	st, err := decodePolicyState(b)
	if err != nil || st.Devices[mmOld] == nil || st.Devices[mmNew] == nil ||
		st.Devices[mmOld].Usage.DayBytes != 3<<30 || st.Devices[mmNew].Usage.DayBytes != 1<<20 {
		t.Fatalf("重试后账本不一致 %v %v", st.Devices, err)
	}
}

// 拆分时配置写入成功但下发尚未核实。应用限速与连接封锁的成功清单口径不同。
type unmergeSyncFailures struct{ *fakeMergeOps }

func (unmergeSyncFailures) syncAppLimits() error  { return errors.New("应用限速待核实") }
func (unmergeSyncFailures) syncConnBlocks() error { return errors.New("封锁待核实") }

func TestDeviceUnmergePartialSync(t *testing.T) {
	dir, s, ops := mmFixture(t)
	mustOK(t, merge620(s), "合并")
	macMergeOpsFor = func(*server) mergeOps { return unmergeSyncFailures{ops} }
	ops.calls = nil
	ops.failOn["bl_del "+mmNew] = true
	s.actionMu.Lock()
	res, err := s.deviceUnmerge(mmOld, mmNew, false, time.Now())
	s.actionMu.Unlock()
	wantCalls := []string{"persist_offline_rule " + mmOld, "bl_del " + mmNew, "rule_clear " + mmNew,
		"device_whitelist_set " + mmNew, "persist_offline_rule " + mmNew}
	if err != nil || res == nil || !slices.Equal(ops.calls, wantCalls) {
		t.Fatalf("在线恢复出错后应完成其余动作并补写完整规则 %v %v %v", ops.calls, res, err)
	}
	wantWarnings := []string{"bl_del 恢复未核实", "app_limits: 应用限速待核实", "conn_blocks sync: 封锁待核实"}
	if !slices.Equal(res.Warnings, wantWarnings) || !slices.Contains(res.Restored, "app_limits") ||
		slices.Contains(res.Restored, "conn_blocks") || !slices.Contains(res.Restored, "mac_aliases") {
		t.Fatalf("拆分完成但缺少对应的未核实提示 %+v", res)
	}
	if !hasAppLimitFor(loadAppLimits(dir), mmOld) || !hasConnBlockFor(readConnBlocks(dir), mmOld) ||
		loadMACAliases(dir)[mmOld] != "" || len(loadMacMergeArchives(dir).Archives) != 0 {
		t.Fatal("同步警告不应阻断配置恢复和解绑")
	}
}

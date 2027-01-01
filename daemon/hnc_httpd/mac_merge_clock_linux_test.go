//go:build linux

package main

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func appendMergeHistory(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(line); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// 两个会话各有 DPI 下限和防火墙实测。即使墙钟没有前进，也不能将增量全算给原会话。
func TestMergeClockHistory(t *testing.T) {
	for _, shift := range []time.Duration{0, -5 * time.Second, time.Second} {
		t.Run(shift.String(), func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			r.quota(identityB, "monthly_gb", "10")
			const mb = 1 << 20
			mergeQuotaSample(r, 0, "old", true)
			mergeQuotaSample(r, 10, "old", true)
			at := r.now
			path := mergeQuotaHistory(r, at, identityA, 12*mb)
			mergeAt(t, s, identityA, identityB, at)
			r.now = at.Add(shift)
			appendMergeHistory(t, path, usageRow620(r.now, identityA, 4*mb, 0))
			r.now = at.Add(time.Second)
			checkMergeMonth(r, s, "重连冷读", 4*mb, 12*mb)
			mergeQuotaSample(r, 0, "new", true)
			mergeQuotaSample(r, 3, "new", true)
			checkMergeMonth(r, s, "重连后实测", 4*mb, 12*mb)
			r.checkpoint()
			r.newCtl()
			s.limitCtl = r.c
			checkMergeMonth(r, s, "重启", 4*mb, 12*mb)
			splitQuotaLab(t, s, r.now)
			checkMergeMonth(r, s, "归还", 16*mb, 0)
			r.newCtl()
			s.limitCtl = r.c
			checkMergeMonth(r, s, "拆分后重启", 16*mb, 0)
		})
	}
}

func TestMergeClockFirstHistoryAfterMerge(t *testing.T) {
	r, s := mergeQuotaLab(t)
	mergeAt(t, s, identityA, identityB, r.now)
	mergeQuotaHistory(r, r.now, identityA, 7)
	checkMergeMonth(r, s, "首次同秒追加", 7, 0)
}

func TestMergeClockRepeated(t *testing.T) {
	for _, shift := range []time.Duration{0, -5 * time.Second} {
		t.Run(shift.String(), func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			at := r.now
			path := mergeQuotaHistory(r, at, identityA, 13)
			mergeAt(t, s, identityA, identityB, at)
			r.now = at.Add(shift)
			appendMergeHistory(t, path, usageRow620(r.now, identityA, 17, 0))
			splitQuotaLab(t, s, r.now)
			mergeAt(t, s, identityA, identityC, r.now)
			appendMergeHistory(t, path, usageRow620(r.now, identityA, 23, 0))
			r.now = at.Add(time.Second)
			for i := 0; i < 2; i++ {
				out := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
				rows, _ := out["devices"].(map[string]rxTxPair)
				if rows[identityA] != (rxTxPair{RX: 23}) || rows[identityC] != (rxTxPair{RX: 30}) || rows[identityB] != (rxTxPair{}) {
					t.Errorf("第 %d 次读账，第二次移交前后应分别归 C 30 和 A 23，得到 %v", i, rows)
				}
				r.newCtl()
				s.limitCtl = r.c
			}
		})
	}
}

func TestMergeClockNoScanBeforeRotation(t *testing.T) {
	r, s := mergeQuotaLab(t)
	path := mergeQuotaHistory(r, r.now, identityA, 91)
	mergeAt(t, s, identityA, identityB, r.now)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "移交后轮转", 0, 91)
	splitQuotaLab(t, s, r.now)
	checkMergeMonth(r, s, "拆分", 91, 0)
}

func TestMergeClockSameBinding(t *testing.T) {
	for _, reboot := range []bool{false, true} {
		t.Run(fmt.Sprint("重启=", reboot), func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			const mb = 1 << 20
			mergeQuotaSample(r, 0, "same", true)
			mergeQuotaSample(r, 10, "same", true)
			mergeAt(t, s, identityA, identityB, r.now)
			if reboot {
				r.newCtl()
				s.limitCtl = r.c
			}
			mergeQuotaSample(r, 12, "same", true)
			checkMergeMonth(r, s, "同一归属首次增量", 2*mb, 10*mb)
			splitQuotaLab(t, s, r.now)
			mergeQuotaSample(r, 13, "same", true)
			checkMergeMonth(r, s, "归还再增量", 13*mb, 0)
		})
	}
}

func TestMergeClockPrefix(t *testing.T) {
	for _, change := range []string{"无末尾换行", "文件替换", "旧版账本", "跨UTC日回拨"} {
		t.Run(change, func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			r.now = time.Date(r.now.Year(), r.now.Month(), 12, 0, 0, 2, 0, time.UTC).In(time.FixedZone("east", 8*3600))
			at := r.now
			path := mergeQuotaHistory(r, at, identityA, 11)
			if change == "无末尾换行" {
				line := usageRow620(at, identityA, 11, 0)
				writeFileT(t, path, "\r\n"+line[:len(line)-1])
			}
			mergeAt(t, s, identityA, identityB, at)
			want := uint64(19)
			switch change {
			case "文件替换":
				writeFileT(t, path, usageRow620(at, identityA, 19, 0))
				want = 0
			case "旧版账本":
				const statePath = "data/limit_ctl_state.json"
				legacy := mmRead(t, r.dir, statePath)
				source := legacy["quota_handoffs"].(map[string]any)[identityA].(map[string]any)
				delete(source["parts"].([]any)[0].(map[string]any), "history")
				mmWrite(t, r.dir, statePath, legacy)
				appendMergeHistory(t, path, usageRow620(at, identityA, 19, 0))
				want = 0
			case "跨UTC日回拨":
				mergeQuotaHistory(r, at.Add(-5*time.Second), identityA, 19)
			default:
				appendMergeHistory(t, path, "\n"+usageRow620(at, identityA, 19, 0))
			}
			r.newCtl()
			s.limitCtl = r.c
			checkMergeMonth(r, s, change, want, 11)
			out := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
			if want == 0 && (out["data_status"] != "partial" || out["history_reason"] != "handoff_unverified") {
				t.Errorf("移交分界无法确认时未说明缺口 %+v", out)
			}
		})
	}
}

func TestMergeClockBothFloors(t *testing.T) {
	for _, split := range []bool{false, true} {
		t.Run(fmt.Sprint("拆分=", split), func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			path := mergeQuotaHistory(r, r.now, identityA, 91)
			appendMergeHistory(t, path, usageRow620(r.now, identityB, 43, 0))
			mergeAt(t, s, identityA, identityB, r.now)
			a, b := uint64(0), uint64(134)
			if split {
				appendMergeHistory(t, path, usageRow620(r.now, identityA, 24, 0)+usageRow620(r.now, identityB, 29, 0))
				splitQuotaLab(t, s, r.now)
				a, b = 115, 72
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			r.newCtl()
			s.limitCtl = r.c
			checkMergeMonth(r, s, "结算后轮转", a, b)
		})
	}
}

func TestMergeClockIdentityChangeBeforeSplit(t *testing.T) {
	r, s := mergeQuotaLab(t)
	const mb = 1 << 20
	mergeQuotaSample(r, 0, "first", true)
	mergeQuotaSample(r, 10, "first", true)
	mergeAt(t, s, identityA, identityB, r.now)
	mergeQuotaSample(r, 700, "second", false)
	splitQuotaLab(t, s, r.now)
	r.newCtl()
	s.limitCtl = r.c
	mergeQuotaSample(r, 703, "second", true)
	checkMergeMonth(r, s, "换归属拆分", 13*mb, 0)
}

// 账本先于别名写入。用上一次提交的文件组合复现中断，不能在重启或重试时重复移交。
func TestMergeClockInterruptedSplit(t *testing.T) {
	r, s := mergeQuotaLab(t)
	const mb = 1 << 20
	mergeQuotaSample(r, 0, "first", true)
	mergeQuotaSample(r, 10, "first", true)
	p := mergeQuotaHistory(r, r.now, identityA, 12*mb)
	mergeAt(t, s, identityA, identityB, r.now)
	mergeQuotaSample(r, 0, "second", true)
	mergeQuotaSample(r, 3, "second", true)
	appendMergeHistory(t, p, usageRow620(r.now, identityA, 4*mb, 0))
	alias, archive := macAliasesPath(r.dir), macMergeArchivesPath(r.dir)
	beforeAlias, beforeArchive := filterRead(t, alias), filterRead(t, archive)
	splitQuotaLab(t, s, r.now)
	checkMergeMonth(r, s, "正常归还", 16*mb, 0)
	writeFileT(t, alias, beforeAlias)
	writeFileT(t, archive, beforeArchive)
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "归还已存但别名尚未发布", 16*mb, 0)
	state := filterRead(t, r.c.statePath())
	writeFileT(t, r.c.statePath(), "{")
	s.actionMu.Lock()
	_, err := s.deviceUnmerge(identityA, identityB, false, r.now)
	s.actionMu.Unlock()
	if err == nil || loadMACAliases(r.dir)[identityA] != identityB {
		t.Fatal("重试时账本已损坏，不能继续发布别名")
	}
	writeFileT(t, r.c.statePath(), state)
	splitQuotaLab(t, s, r.now)
	checkMergeMonth(r, s, "重试归还", 16*mb, 0)
	r.newCtl()
	s.limitCtl = r.c
	mergeQuotaSample(r, 6, "second", true)
	checkMergeMonth(r, s, "重试后再增量", 18*mb, 0)
}

func TestMergeClockMissingArchive(t *testing.T) {
	r, s := mergeQuotaLab(t)
	const mb = 1 << 20
	mergeQuotaSample(r, 0, "first", true)
	mergeQuotaSample(r, 10, "first", true)
	mergeQuotaHistory(r, r.now, identityA, 12*mb)
	mergeAt(t, s, identityA, identityB, r.now)
	if err := os.Remove(macMergeArchivesPath(r.dir)); err != nil {
		t.Fatal(err)
	}
	r.newCtl()
	s.limitCtl = r.c
	s.actionMu.Lock()
	_, err := s.deviceUnmerge(identityA, identityB, false, r.now)
	s.actionMu.Unlock()
	if err == nil || loadMACAliases(r.dir)[identityA] != identityB {
		t.Error("已有移交的设备丢失归档时不应按旧别名直接解绑")
	}
	checkMergeMonth(r, s, "缺失归档", 0, 12*mb)
}

func TestMergeClockInterruptedMerge(t *testing.T) {
	r, s := mergeQuotaLab(t)
	const mb = 1 << 20
	mergeQuotaSample(r, 0, "first", true)
	mergeQuotaSample(r, 10, "first", true)
	mergeQuotaHistory(r, r.now, identityA, 12*mb)
	mergeAt(t, s, identityA, identityB, r.now)
	if err := saveMACAliasesAt(r.dir, map[string]string{}, r.now.Unix(), nil); err != nil {
		t.Fatal(err)
	}
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "移交已存但别名尚未发布", 0, 12*mb)
	mergeAt(t, s, identityC, identityD, r.now)
	checkMergeMonth(r, s, "其他设备的移交不能清掉尚未发布的来源", 0, 12*mb)
	mergeQuotaSample(r, 13, "first", true)
	r.jump(5 * time.Second)
	mergeAt(t, s, identityA, identityB, r.now)
	checkMergeMonth(r, s, "重试移交保留已重连增量", 3*mb, 12*mb)
	splitQuotaLab(t, s, r.now)
	checkMergeMonth(r, s, "重试后拆分", 15*mb, 0)
}

func TestMergeClockFirstSampleAcrossRestart(t *testing.T) {
	for _, split := range []bool{false, true} {
		t.Run(fmt.Sprint("先拆分=", split), func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			// 首轮定时任务尚未运行。这份读数是唯一可信的差分起点。
			mergeQuotaSample(r, 10, "same", false)
			mergeAt(t, s, identityA, identityB, r.now)
			if split {
				splitQuotaLab(t, s, r.now)
			}
			r.newCtl()
			s.limitCtl = r.c
			mergeQuotaSample(r, 13, "same", true)
			checkMergeMonth(r, s, "首轮任务", 3<<20, 0)
		})
	}
}

func TestMergeClockExpiredBaseline(t *testing.T) {
	r, s := mergeQuotaLab(t)
	mergeQuotaSample(r, 10, "same", false)
	mergeAt(t, s, identityA, identityB, r.now)
	r.jump(limitDeadDevPruneAge + 24*time.Hour)
	r.snapshot([]byte("{}"), true)
	r.checkpoint()
	r.newCtl()
	s.limitCtl = r.c
	mergeQuotaSample(r, 13, "same", true)
	checkMergeMonth(r, s, "长期离线后不能继续旧差分", 0, 0)
}

func TestMergeClockDailyQuota(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.quota(identityA, "daily_gb", "1")
	const portion = 700 << 20
	mergeQuotaSample(r, 0, "old", true)
	mergeQuotaSample(r, 700, "old", true)
	path := mergeQuotaHistory(r, r.now, identityA, portion)
	mergeAt(t, s, identityA, identityB, r.now)
	appendMergeHistory(t, path, usageRow620(r.now, identityA, portion, 0))
	mergeQuotaSample(r, 0, "new", true)
	mergeQuotaSample(r, 700, "new", true)
	_, view := hnc04View(t, r.c, identityB)
	if r.rules[identityB].Blocked || view["used_today"] != uint64(portion) {
		t.Fatalf("旧地址同秒重连使目标配额误判 %v", view)
	}
	splitQuotaLab(t, s, r.now)
	r.newCtl()
	s.limitCtl = r.c
	r.c.tick(r.now)
	_, view = hnc04View(t, r.c, identityA)
	if !r.rules[identityA].Blocked || view["used_today"] != uint64(2*portion) {
		t.Fatalf("归还后两段合计未恢复日配额 %v", view)
	}
}

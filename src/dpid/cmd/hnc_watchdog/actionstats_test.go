// actionstats_test.go — v5.28 A2: 动作记账 / 失败分类 / 小时桶 / 文件格式。
package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestActionFailedClassification 失败分类表: 每个动作的正常码 / 失败码。
func TestActionFailedClassification(t *testing.T) {
	cases := []struct {
		name string
		rc   int
		err  error
		fail bool
		why  string
	}{
		{"iface_detect", 0, nil, false, "探测到热点网卡"},
		{"iface_detect", 1, nil, false, "热点没开(hnc_iface.sh get 探测不到)是正常结果"},
		{"iface_detect", 2, nil, true, "用法错误"},
		{"is_doze", 1, nil, false, "不在 Doze"},
		{"tc_uplink_healthy", 0, nil, false, "成功"},
		{"tc_uplink_healthy", 127, nil, true, "v5.26 真机事故: 脚本内命令不存在"},
		{"tc_uplink_healthy", 126, nil, true, "命令不可执行"},
		{"migrate", 64, nil, true, "未知动作"},
		{"full_init", -1, errors.New("action full_init timed out"), true, "超时"},
		{"rotate_logs", -1, nil, true, "rc=-1(超时)即使 err 被清也按失败"},
		{"rotate_logs", 1, nil, true, "不在正常码表的动作非零即失败"},
	}
	for _, c := range cases {
		if got := actionFailed(c.name, c.rc, c.err); got != c.fail {
			t.Errorf("actionFailed(%s, rc=%d, err=%v) = %v, want %v(%s)",
				c.name, c.rc, c.err, got, c.fail, c.why)
		}
	}
}

// TestActionStatsHourBuckets 小时桶滚动: 前一小时的数据滚出 1h 窗口,
// 24 小时前的桶被淘汰。
func TestActionStatsHourBuckets(t *testing.T) {
	s := &actionStats{m: make(map[string]*actionCounter)}
	base := time.Date(2026, 10, 4, 12, 30, 0, 0, time.Local)

	s.record("iface_detect", 0, nil, 10, base)                     // 12:30 桶
	s.record("iface_detect", 0, nil, 20, base.Add(20*time.Minute)) // 12:50 桶(同小时)

	snap := s.snapshot(base.Add(30 * time.Minute))
	if got := snap.Actions["iface_detect"].Calls1H; got != 2 {
		t.Fatalf("同一小时两次调用 calls_1h = %d, want 2", got)
	}
	if got := snap.Actions["iface_detect"].AvgMS; got != 15 {
		t.Errorf("avg_ms = %v, want 15", got)
	}
	if got := snap.Actions["iface_detect"].MaxMS; got != 20 {
		t.Errorf("max_ms = %v, want 20", got)
	}

	// 13:31 快照: 窗口 12:31~13:31。12:50 那次在窗口内必须计入; 12:30 那次在
	// 10 分钟桶的容差内(窗口 60~70 分钟)可计可不计。v5.28 审查: 原断言 = 1
	// 把「跨整点丢数据」的 bug 当成了正确答案。
	s.record("iface_detect", 0, nil, 5, base.Add(61*time.Minute)) // 13:31
	snap = s.snapshot(base.Add(61 * time.Minute))
	if got := snap.Actions["iface_detect"].Calls1H; got < 2 || got > 3 {
		t.Errorf("跨小时后 calls_1h = %d, want 2~3(12:50 与 13:31 必计)", got)
	}
	snap = s.snapshot(base.Add(120 * time.Minute)) // 14:30: 12:xx 的桶全部滚出
	if got := snap.Actions["iface_detect"].Calls1H; got != 1 {
		t.Errorf("14:30 calls_1h = %d, want 1(只剩 13:31)", got)
	}

	// 25 小时前再记一桶(桶键极老), 再快照应只剩近 24h 的桶(内部淘汰)。
	old := base.Add(-25 * time.Hour)
	s.record("iface_detect", 0, nil, 1, old)
	if n := len(s.m["iface_detect"].buckets); n > 24*3600/actionBucketSec {
		t.Errorf("桶数 = %d, 应 ≤ 24 小时的桶数(懒淘汰)", n)
	}
}

// TestActionStatsFlushFileFormat 落盘文件格式 + 失败字段 + 排序。
func TestActionStatsFlushFileFormat(t *testing.T) {
	s := &actionStats{m: make(map[string]*actionCounter)}
	base := time.Date(2026, 10, 4, 12, 0, 5, 0, time.Local)

	s.record("full_restore", 0, nil, 100, base)
	s.record("full_restore", 0, nil, 300, base)
	s.record("tc_uplink_healthy", 127, nil, 50, base) // 失败(v5.26 场景)
	s.record("iface_detect", 1, nil, 30, base)        // 正常非零

	dir := t.TempDir()
	path := filepath.Join(dir, "watchdog_actions.json")
	if err := s.flush(path, base.Add(time.Minute)); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("原子写应不留 .tmp 残留")
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var out wdActionOut
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("json: %v", err)
	}
	if out.Schema != 1 {
		t.Errorf("schema = %d, want 1", out.Schema)
	}
	ch := out.Actions["full_restore"]
	if ch.Calls1H != 2 || ch.Fails1H != 0 || ch.LastRC != 0 {
		t.Errorf("full_restore = %+v", ch)
	}
	if ch.AvgMS != 200 || ch.MaxMS != 300 {
		t.Errorf("full_restore avg/max = %v/%v, want 200/300", ch.AvgMS, ch.MaxMS)
	}
	up := out.Actions["tc_uplink_healthy"]
	if up.Fails1H != 1 || up.LastRC != 127 || up.LastFailAt == 0 {
		t.Errorf("tc_uplink_healthy = %+v, want fails=1 last_rc=127 last_fail_at>0", up)
	}
	ph := out.Actions["iface_detect"]
	if ph.Fails1H != 0 || ph.LastRC != 1 {
		t.Errorf("iface_detect rc=1 不算失败: %+v", ph)
	}
	// order: calls_1h 降序(full_restore 2 → iface_detect / tc 1, 按名字)
	if len(out.Order) != 3 || out.Order[0] != "full_restore" {
		t.Errorf("order = %v, want full_restore 在首位(次数降序)", out.Order)
	}
	if got := out.actionsTotal1H(); got != 4 {
		t.Errorf("actionsTotal1H = %d, want 4", got)
	}
}

// TestActionStatsRecordFailedAt last_fail_at 滚动更新。
func TestActionStatsRecordFailedAt(t *testing.T) {
	s := &actionStats{m: make(map[string]*actionCounter)}
	base := time.Date(2026, 10, 4, 12, 0, 0, 0, time.Local)
	s.record("full_init", 0, nil, 1, base)
	if s.m["full_init"].hasFail {
		t.Fatal("成功调用不应置 hasFail")
	}
	failAt := base.Add(3 * time.Minute)
	s.record("full_init", 127, nil, 1, failAt)
	snap := s.snapshot(base.Add(4 * time.Minute))
	if got := snap.Actions["full_init"].LastFailAt; got != failAt.Unix() {
		t.Errorf("last_fail_at = %d, want %d", got, failAt.Unix())
	}
}

// TestBudgetFlushInTick 记账随 tick 每分钟落盘(不新开循环)。
func TestBudgetFlushInTick(t *testing.T) {
	if _, err := os.Stat(runDir); err == nil {
		t.Skip("沙箱里 run/ 存在时跳过(会写真 /data/local/hnc)")
	}
	clk := &fakeClock{now: time.Date(2026, 10, 4, 12, 0, 0, 0, time.Local)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	flushed := 0
	oldFlush := wdActionsFlushFn
	wdActionsFlushFn = func(string, time.Time) error { flushed++; return nil }
	t.Cleanup(func() { wdActionsFlushFn = oldFlush })

	ls := newLoopState()
	st := func(int) wdState { return wdState{kind: stateActive, iface: "wlan0"} }
	driveHour(ls, clk, st, intervalNormal)
	// 60 分钟 / 60s 节奏 → 每轮都到 60s 间隔, 60 次落盘
	if flushed != 60 {
		t.Errorf("flush 次数 = %d, want 60(每分钟一次)", flushed)
	}
}

// v5.28 审查: 「最近 1 小时」跨整点时不能把上一个整点之后的调用丢掉。
// 旧实现(整点桶 + 只收起点在窗口内的桶)在 11:05 只统计到 11:00 以后的 5 分钟。
func TestActionStatsWindowAcrossHour(t *testing.T) {
	s := &actionStats{m: make(map[string]*actionCounter)}
	base := time.Date(2026, 10, 5, 10, 0, 0, 0, time.UTC)
	for m := 6; m < 66; m++ { // 10:06 ~ 11:05 每分钟一次, 共 60 次
		at := base.Add(time.Duration(m) * time.Minute)
		s.record("iface_detect", 0, nil, 10, at)
		// 在 10:20 注入原故障，避免从 11:05 回拨到 10:20。
		if m == 20 {
			s.record("tc_uplink_healthy", 127, nil, 5, at)
		}
	}
	got := s.snapshot(base.Add(65 * time.Minute)) // 11:05 查看
	if n := got.Actions["iface_detect"].Calls1H; n != 60 {
		t.Fatalf("calls_1h = %d, want 60(跨整点不应丢掉 10:xx 的调用)", n)
	}
	if got.Actions["tc_uplink_healthy"].Fails1H != 1 {
		t.Fatalf("45 分钟前的 127 应计入 fails_1h")
	}
}

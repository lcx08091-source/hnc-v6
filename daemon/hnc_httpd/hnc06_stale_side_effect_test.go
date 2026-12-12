package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// hnc06_stale_side_effect_test.go — HNC-06-2 补测: 过期提交。
// 排队中的异步副作用必须按「执行时」的当前状态工作, 不得按提交时的旧快照覆盖更新的规则。

func TestHNC06QueuedSideEffectReReadsCurrentState(t *testing.T) {
	t.Setenv("HNC_TEST_MODE", "1") // 不触发 v6_sync.sh 外部脚本
	dir := setupNativeTierTestEnv(t, "wlan2")
	s := newServer(dir)
	hub := s.CoreHub()
	defer hub.Close()
	prev := defaultGlobalHub.Load()
	defaultGlobalHub.Store(hub)
	t.Cleanup(func() { defaultGlobalHub.Store(prev) })

	const mac = "aa:bb:cc:dd:ee:06"
	appLimits := filepath.Join(dir, "data", "app_limits.json")
	dirty := filepath.Join(dir, "run", "app_limit.dirty")
	active := []byte(`{"version":1,"items":[{"mac":"` + mac + `","app_id":"douyin","down_mbps":5}]}`)
	empty := []byte(`{"version":1,"items":[]}`)

	// 旧状态: 存在活跃的 app_limits → 副作用会写 run/app_limit.dirty
	if err := os.WriteFile(appLimits, active, 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasActiveAppLimitsState(dir) {
		t.Fatal("夹具应处于「有活跃 app_limits」的旧状态")
	}

	// 占住隔离队列的执行者, 让副作用任务真正排队(而不是立刻执行)
	release := make(chan struct{})
	started := make(chan struct{})
	if err := hub.DataplaneBulkhead.TrySubmit(func(context.Context) error {
		close(started)
		<-release
		return nil
	}); err != nil {
		t.Fatalf("占位任务必须入队: %v", err)
	}
	<-started

	// 旧状态下提交副作用(排队中, 尚未执行)
	syncNativeDataplaneSideEffects(dir, mac)

	// 排队期间规则已更新: app_limits 已清空
	if err := os.WriteFile(appLimits, empty, 0o644); err != nil {
		t.Fatal(err)
	}
	if hasActiveAppLimitsState(dir) {
		t.Fatal("新状态应已无活跃 app_limits")
	}

	before := laneSideEffects.health().Completed
	close(release)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if laneSideEffects.health().Completed > before {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if laneSideEffects.health().Completed <= before {
		t.Fatal("排队的副作用任务必须被执行")
	}

	// 断言: 滞后的任务必须按当前(新)状态执行, 不得按提交时的旧快照写脏标记
	if _, err := os.Stat(dirty); err == nil {
		t.Fatal("过期提交不得按旧状态覆盖更新的规则(app_limit.dirty 不应被写入)")
	}

	// 对照: 当前状态确实有活跃 app_limits 时, 副作用必须写脏标记(证明上面的断言不是空转)
	if err := os.WriteFile(appLimits, active, 0o644); err != nil {
		t.Fatal(err)
	}
	syncNativeDataplaneSideEffects(dir, mac)
	waitDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(waitDeadline) {
		if _, err := os.Stat(dirty); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("当前状态有活跃 app_limits 时必须写脏标记")
}

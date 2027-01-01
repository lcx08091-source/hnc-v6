package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// hnc06_work_lanes_test.go — HNC-06: 健康指标必须覆盖真实执行路径。
//
// 覆盖验收用例:
//   HNC-06-1 通过实际业务入口模拟写盘失败 / 数据面超时 / 任务恢复, 读 /api/vector_sync 检查状态变化
//   HNC-06-2 一条业务线卡住时读快照仍可用; 并发写入无丢失、无死锁
//   HNC-06-3 未接入 / 已接入空闲 / 真实过载可区分; 空闲与热点休眠不误报

func hnc06VectorSync(t *testing.T, s *server) map[string]any {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/vector_sync", s.apiVectorSync)
	rec := doV6JSONReq(t, mux, http.MethodGet, "/api/vector_sync", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/vector_sync failed: %d %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal /api/vector_sync: %v", err)
	}
	return body
}

func hnc06Lane(t *testing.T, body map[string]any, name string) map[string]any {
	t.Helper()
	raw, ok := body["work_lanes"].(map[string]any)
	if !ok {
		t.Fatalf("/api/vector_sync 缺少 work_lanes: %v", body)
	}
	lane, ok := raw[name].(map[string]any)
	if !ok {
		t.Fatalf("work_lanes 缺少车道 %s: %v", name, raw)
	}
	return lane
}

func hnc06Num(t *testing.T, m map[string]any, key string) float64 {
	t.Helper()
	v, ok := m[key].(float64)
	if !ok {
		t.Fatalf("字段 %s 缺失或非数值: %v", key, m)
	}
	return v
}

// HNC-06-1: 真实业务入口的失败 / 超时 / 恢复必须反映到 /api/vector_sync。
func TestHNC06RealPathsPublishObservationsToVectorSync(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	s := newServer(dir)

	// a) 写盘失败: 把 data/rules.json 变成目录, 真实业务入口必然失败。
	rulesPath := filepath.Join(dir, "data", "rules.json")
	_ = os.Remove(rulesPath)
	if err := os.MkdirAll(rulesPath, 0o755); err != nil {
		t.Fatal(err)
	}
	rulesStore.Invalidate(dir)
	if err := rulesStore.SetBlacklist(dir, "aa:bb:cc:dd:ee:06", true); err == nil {
		t.Fatal("预期真实写盘失败")
	}

	// b) 数据面超时: 真实单写者 Actor 入口返回超时错误。
	actor := NewDataplaneActor()
	defer actor.Close()
	if err := actor.Do("hnc06_timeout", func(*DataplaneActor) error {
		return context.DeadlineExceeded
	}); err == nil {
		t.Fatal("预期 Actor 任务返回超时错误")
	}

	// c) Shell 真实失败。
	if err := os.WriteFile(filepath.Join(dir, "bin", "hnc06_fail.sh"), []byte("#!/bin/sh\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if rc, _ := runBin(dir, "hnc06_fail.sh"); rc == 0 {
		t.Fatal("预期脚本返回非 0")
	}

	// 移除故障目录后仍然不是首装。无快照的写入必须失败，
	// 提供真实的已知良好备份后再由受控写路径恢复。
	if err := os.RemoveAll(rulesPath); err != nil {
		t.Fatal(err)
	}
	rulesStore.Invalidate(dir)
	if err := rulesStore.SetBlacklist(dir, "aa:bb:cc:dd:ee:06", true); !errors.Is(err, errMissingRules) {
		t.Fatalf("不得将已知丢失的规则当作首装: %v", err)
	}
	writeFileT(t, filepath.Join(dir, "data", ".json_backups", "rules.json.1.bak"), `{"devices":{},"blacklist":[],"hotspot_ssid":"from-backup"}`)
	if err := rulesStore.SetBlacklist(dir, "aa:bb:cc:dd:ee:06", true); err != nil {
		t.Fatalf("恢复后写入应成功: %v", err)
	}
	if got, err := rulesStore.ReadAll(dir); err != nil || got["hotspot_ssid"] != "from-backup" {
		t.Fatalf("写入没有保留恢复的配置: %v %v", got, err)
	}

	s.CoreHub().RefreshSnapshotNow()
	body := hnc06VectorSync(t, s)

	rs := hnc06Lane(t, body, "rules_store")
	if hnc06Num(t, rs, "failed") < 1 {
		t.Fatalf("写盘失败必须可见: %v", rs)
	}
	if hnc06Num(t, rs, "last_success_unix") <= 0 {
		t.Fatalf("恢复后的成功必须可见: %v", rs)
	}
	if hnc06Num(t, rs, "last_failure_unix") > hnc06Num(t, rs, "last_success_unix") {
		t.Fatalf("恢复后最近成功应晚于最近失败: %v", rs)
	}

	dp := hnc06Lane(t, body, "dataplane_actor")
	if hnc06Num(t, dp, "timeouts") < 1 {
		t.Fatalf("数据面超时必须可见: %v", dp)
	}

	sh := hnc06Lane(t, body, "shell_exec")
	if hnc06Num(t, sh, "failed") < 1 {
		t.Fatalf("Shell 失败必须可见: %v", sh)
	}

	// 覆盖范围必须写明, 不能让前端把「未接入」当成业务正常。
	for _, name := range []string{"rules_store", "dataplane_actor", "shell_exec"} {
		lane := hnc06Lane(t, body, name)
		cov, _ := lane["coverage"].(string)
		if cov == "" {
			t.Fatalf("车道 %s 必须标明覆盖范围", name)
		}
		if enabled, _ := lane["enabled"].(bool); !enabled {
			t.Fatalf("车道 %s 应为已启用", name)
		}
	}
}

// HNC-06-2: 一条业务线卡住时读快照仍可用; 并发写入无丢失、无死锁。
func TestHNC06SnapshotReadableWhileLaneStuckAndConcurrentWritesSafe(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	s := newServer(dir)
	actor := NewDataplaneActor()
	defer actor.Close()

	release := make(chan struct{})
	started := make(chan struct{})
	go func() {
		_ = actor.Do("hnc06_stuck", func(*DataplaneActor) error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started

	done := make(chan struct{})
	go func() {
		s.CoreHub().RefreshSnapshotNow()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("读快照被卡住的业务线阻塞")
	}

	body := hnc06VectorSync(t, s)
	dp := hnc06Lane(t, body, "dataplane_actor")
	if hnc06Num(t, dp, "in_flight") < 1 {
		t.Fatalf("卡住的任务必须在 in_flight 中可见: %v", dp)
	}
	close(release)

	// 并发写入: 不得丢更新、不得死锁。
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = rulesStore.Mutate(dir, func(root map[string]interface{}) error {
				root["hnc06_counter"] = anyToRuleInt(root["hnc06_counter"]) + 1
				return nil
			})
		}()
	}
	waitDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(30 * time.Second):
		t.Fatal("并发写入死锁")
	}
	root, err := rulesStore.ReadAll(dir)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if got := anyToRuleInt(root["hnc06_counter"]); got != 16 {
		t.Fatalf("并发写入丢失更新: 期望 16, got %d", got)
	}
}

// HNC-06-3: 未接入 / 已接入空闲 / 真实过载必须可区分; 空闲不误报。
func TestHNC06UnwiredIdleAndOverloadAreDistinguishable(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	s := newServer(dir)
	hub := s.CoreHub()
	defer hub.Close()

	snap := hub.RefreshSnapshotNow()
	if snap == nil {
		t.Fatal("快照为空")
	}
	storage := snap.Bulkheads["storage"]
	if storage.Wired {
		t.Fatal("storage 舱壁未接入生产任务, 必须如实标注 wired=false")
	}
	if storage.Coverage == "" {
		t.Fatal("未接入的舱壁必须写明覆盖范围")
	}
	if !snap.Bulkheads["dataplane"].Wired {
		t.Fatal("dataplane 舱壁已接入异步副作用任务, 应标注 wired=true")
	}

	// 空闲不算故障: 车道是包级全局(其它用例的失败会保留), 因此只断言「空闲不产生新的失败 / 超时」。
	baseline := snap.WorkLanes
	idle := hub.RefreshSnapshotNow().WorkLanes
	for name, lane := range idle {
		base := baseline[name]
		if lane.Failed != base.Failed || lane.Timeouts != base.Timeouts {
			t.Fatalf("空闲不得误报故障: %s before=%+v after=%+v", name, base, lane)
		}
		if !lane.Enabled {
			t.Fatalf("车道 %s 应为已启用", name)
		}
		if lane.Coverage == "" {
			t.Fatalf("车道 %s 必须标明覆盖范围", name)
		}
	}

	// 等待唯一消费者明确就位后再填满队列。旧用例在消费者首次取走元素前
	// 可能观测到一次队满，随后空出一格，导致被测请求正常入列。
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	bh := hub.DataplaneBulkhead
	if err := bh.TrySubmit(func(ctx context.Context) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("等待消费者启动超时")
	}
	for i := 0; i < cap(bh.queue); i++ {
		if err := bh.TrySubmit(func(context.Context) error { return nil }); err != nil {
			t.Fatalf("queue slot %d: %v", i, err)
		}
	}
	prevHub := defaultGlobalHub.Swap(hub)
	defer defaultGlobalHub.Store(prevHub)
	syncNativeDataplaneSideEffects(dir, "aa:bb:cc:dd:ee:06")

	snap2 := hub.RefreshSnapshotNow()
	lane := snap2.WorkLanes["dataplane_side_effects"]
	if lane.Rejected <= baseline["dataplane_side_effects"].Rejected {
		t.Fatalf("过载时副作用投递被拒必须可见: %+v", lane)
	}
	if snap2.Bulkheads["dataplane"].Rejected < 1 {
		t.Fatalf("舱壁拒绝计数必须可见: %+v", snap2.Bulkheads["dataplane"])
	}
}

// 每次从向量接口连取两份新快照，区分等待、执行和在途（含等待）。
func TestActorLaneQueueTracksCurrentBacklog(t *testing.T) {
	s := listingServer620(t, "{}", time.Now())
	writeFileT(t, filepath.Join(s.hncDir, "run", "native_dp.disabled"), "1")
	hub := s.CoreHub()
	defer s.closeCoreHub(hub)
	defer simStores.Delete(s.hncDir)
	sample := func(phase string, waiting, running, peak int) {
		t.Helper()
		for range 2 {
			hub.RefreshSnapshotNow()
			lane := hnc06Lane(t, hnc06VectorSync(t, s), "dataplane_actor")
			if depth := hnc06Num(t, lane, "queue_depth"); depth != float64(waiting) {
				t.Errorf("%s 等待=%v，应为 %d", phase, depth, waiting)
			}
			if got, ok := lane["running"].(float64); !ok || got != float64(running) {
				t.Errorf("%s 执行中=%v，应为 %d", phase, lane["running"], running)
			}
			if got, ok := lane["queue_peak"].(float64); !ok || got < float64(peak) {
				t.Errorf("%s 观测峰值=%v，应至少为 %d", phase, lane["queue_peak"], peak)
			}
			if got := hnc06Num(t, lane, "in_flight"); got != float64(waiting+running) {
				t.Errorf("%s 在途=%v，应为 %d", phase, got, waiting+running)
			}
		}
	}
	a := NewDataplaneActor()
	defer a.Close()
	a.InvalidateReconcile("wlan2")
	sample("单项完成", 0, 0, 0)
	started, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	done := make(chan error, 4)
	go func() {
		done <- a.Do("running", func(*DataplaneActor) error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started
	for range 3 {
		go func() {
			done <- a.Do("canceled", func(*DataplaneActor) error { return context.Canceled })
		}()
	}
	until := time.Now().Add(5 * time.Second)
	for len(a.reqCh) < 3 {
		if time.Now().After(until) {
			t.Fatal("未形成预期积压")
		}
		time.Sleep(time.Millisecond)
	}
	sample("一项执行三项等待", 3, 1, 3)
	resume()
	canceled := 0
	for range 4 {
		if errors.Is(<-done, context.Canceled) {
			canceled++
		}
	}
	if canceled != 3 {
		t.Fatalf("取消数=%d", canceled)
	}
	sample("取消并排空", 0, 0, 3)
	a.Close()
	if err := a.Do("closed", nil); err == nil {
		t.Fatal("关闭后仍接受请求")
	}
	sample("已关闭", 0, 0, 3)
	next := NewDataplaneActor()
	defer next.Close()
	next.InvalidateReconcile("wlan2")
	sample("重建后", 0, 0, 3)
}

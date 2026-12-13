package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

// 模拟在快训中途重启，仅剩 3 秒。期间没有页面访问或活动变化。
func TestStudioRestoredLeaseExpiresWithoutActivity(t *testing.T) {
	t.Run("timer", func(t *testing.T) { checkRestoredLease(t, false) })
	t.Run("wake_after_deadline", func(t *testing.T) { checkRestoredLease(t, true) })
}

func checkRestoredLease(t *testing.T, deepSleep bool) {
	dir := t.TempDir()
	for _, sub := range []string{"data", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	s := &server{hncDir: dir}
	// 广播通道也要随虚拟时钟一起创建和回收。
	oldCh := actState.ch
	defer func() { actState.ch = oldCh }()
	synctest.Test(t, func(t *testing.T) {
		actState.ch = make(chan struct{})
		now := time.Now()
		b, _ := json.Marshal(selfStudioPolicy{Mode: "lease_15m", PrevMode: "off", LeaseEndUnix: now.Unix() + 3})
		if err := os.WriteFile(selfPolicyPath(dir), b, 0600); err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		defer func() {
			close(stop)
			time.Sleep(5 * time.Second)
			synctest.Wait()
		}()
		go s.SelfResidentLoop(stop)
		synctest.Wait()
		if _, err := os.Stat(s.selfFlagPath()); err != nil {
			t.Fatalf("未恢复快训: %v", err)
		}
		// 模拟修复 JSON / 恢复备份。旧定时器不能清掉延长后的快训，
		// 新定时器也不能因内存缓存失效而静默消失。
		time.Sleep(time.Second)
		b, _ = json.Marshal(selfStudioPolicy{Mode: "lease_15m", PrevMode: "off", LeaseEndUnix: now.Unix() + 5})
		if err := os.WriteFile(selfPolicyPath(dir), b, 0600); err != nil {
			t.Fatal(err)
		}
		s.invalidateServerJSONCaches()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if _, err := os.Stat(s.selfFlagPath()); err != nil {
			t.Fatalf("旧回调提前结束新快训: %v", err)
		}
		before, err := os.Stat(selfRuntimePath(dir))
		if err != nil {
			t.Fatal(err)
		}
		studioMu.Lock()
		reconcileStudioFlagsLocked(s, time.Now())
		studioMu.Unlock()
		if after, err := os.Stat(selfRuntimePath(dir)); err != nil || !os.SameFile(before, after) {
			t.Fatal("同一状态重复查询不应重写运行文件")
		}
		if deepSleep {
			s.checkStudioLeaseDeadline(now.Add(20 * time.Minute))
		} else {
			time.Sleep(2 * time.Second)
		}
		synctest.Wait()
		if _, err := os.Stat(s.selfFlagPath()); !os.IsNotExist(err) {
			t.Fatalf("到期后仍在采集: %v", err)
		}
		var p selfStudioPolicy
		b, err = os.ReadFile(selfPolicyPath(dir))
		if err != nil || json.Unmarshal(b, &p) != nil || p.Mode != "off" || p.LeaseEndUnix != 0 {
			t.Fatalf("未恢复原策略: %s %v", b, err)
		}
	})
}

func TestStudioOnlySamplesKnownLitScreen(t *testing.T) {
	prev := actState.cur.Load()
	defer actState.cur.Store(prev)
	for _, a := range []Activity{{}, {Known: true}, {Known: true, ScreenKnown: true}, {Known: true, ScreenKnown: true, ScreenOn: true}} {
		actState.cur.Store(&a)
		if screenCurrentlyOn() != (a.Known && a.ScreenKnown && a.ScreenOn) {
			t.Errorf("屏幕判断错误: %+v", a)
		}
	}
}

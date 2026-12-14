package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/alert"
)

// 只用临时文件和 mmFixture 的假动作。在状态提交后卡住真实告警写入，
// 让停机发生在旧用例认为已结束、实际还有副作用的窗口内。
func TestRMAC620ShutdownWaitsForAlert(t *testing.T) {
	dir, s, _ := mmFixture(t)
	cleanupRMAC620(t, s)
	seedAuto620(t, dir, time.Now())
	path := alert.NewConfig(dir).AlertsJSONLPath
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if lock != nil {
			_ = lock.Close()
		}
	}()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if r := dispatchAction(s, "rmac_policy_set", map[string]string{"auto_inherit": "true"}, true); !r.OK {
		t.Fatal("policy not accepted")
	}
	waitLeakGuardCond(t, 2*time.Second, "自动继承状态已提交", func() bool {
		rmacMu.Lock()
		st := loadRMACState(dir)
		rmacMu.Unlock()
		return st.AutoInherited[mmNew].OldMAC == mmOld && loadMACAliases(dir)[mmOld] == mmNew
	})
	// 写告警不持入场锁。并发的重复请求只留下一个待办。
	var burst sync.WaitGroup
	for range 32 {
		burst.Go(s.triggerRMACReconcileAsync)
	}
	burst.Wait()
	s.rmacAsync.mu.Lock()
	queued := len(s.rmacAsync.wakeCh)
	s.rmacAsync.mu.Unlock()
	if queued != 1 {
		t.Fatalf("want one queued reconcile, got %d", queued)
	}
	s.beginShutdown()
	short, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if s.waitShutdownWorkers(short) {
		t.Error("shutdown reported completion before the committed inheritance alert could be written")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("alert not blocked by independent lock")
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	lock = nil
	full, finish := context.WithTimeout(context.Background(), 2*time.Second)
	defer finish()
	if !s.waitShutdownWorkers(full) {
		t.Fatal("shutdown did not finish after releasing the alert lock")
	}
	var got alert.Alert
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &got) != nil || got.Kind != "mac_merge_auto" || got.MAC != mmNew {
		t.Fatal("shutdown returned without exactly one complete inheritance alert")
	}
}

// 在注册夹具后调用，先于假动作还原和 TempDir 删除完成。包括 t.Fatal 路径。
func cleanupRMAC620(t *testing.T, s *server) {
	t.Helper()
	t.Cleanup(func() {
		s.beginShutdown()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if !s.waitShutdownWorkers(ctx) {
			t.Error("RMAC worker outlived its fixture")
		}
	})
}

// 上一次因坏状态退出后，修复输入并重新请求仍须生效；停机后两条入口都不能再动状态。
func TestRMAC620WakeAfterFailureAndStop(t *testing.T) {
	dir, s, _ := mmFixture(t)
	cleanupRMAC620(t, s)
	seedAuto620(t, dir, time.Now())
	wait := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		// 调用期间没有并发投递者，下一次投递在 Wait 返回之后。
		if !s.waitShutdownWorkers(ctx) {
			t.Fatal("RMAC worker failed to return to idle")
		}
	}
	path := rmacStatePath(dir)
	filterWrite(t, path, "{")
	s.triggerRMACReconcileAsync()
	wait()
	if filterRead(t, path) != "{" || loadMACAliases(dir)[mmOld] != "" {
		t.Fatal("damaged state was overwritten or triggered migration")
	}
	filterWrite(t, path, "{}")
	s.triggerRMACReconcileAsync()
	wait()
	if loadMACAliases(dir)[mmOld] != mmNew {
		t.Fatal("request after failure was lost")
	}

	// 到期记录是可观察的副作用：正常对账会清掉它，停机后应原样保留。
	st := rmacStateFile{Version: 2, AutoInherited: map[string]rmacAutoInheritRec{mmNew: {OldMAC: mmOld, Ts: 1}}}
	mmWrite(t, dir, "data/rmac_guard_state.json", st)
	before := filterRead(t, path)
	s.beginShutdown()
	s.triggerRMACReconcileAsync()
	s.rmacReconcile(time.Now())
	wait()
	if filterRead(t, path) != before {
		t.Fatal("stopped server changed saved state")
	}
}

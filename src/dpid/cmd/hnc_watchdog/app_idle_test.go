package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 历史 Shell 在最后一条应用限速撤销时把空字符串落成单个换行。
// 以手动时钟覆盖重启、连续到期和新的更新通知，不等待真实轮询周期。
func TestAppLimitIdleAfterLastRelease(t *testing.T) {
	w := withQosWorld(t)
	oldNow := nowFn
	now := time.Now()
	nowFn = func() time.Time { return now }
	t.Cleanup(func() { nowFn = oldNow })
	script := filepath.Join(w.bin, "apply_app_limits.sh")
	dirty := filepath.Join(w.run, "app_limit.dirty")
	put := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(w.data, "rules.json"), `{"devices":{}}`)
	put(filepath.Join(w.data, "app_limits.flat"), "")
	var retry appLimitRetry
	var last time.Time
	step := func() bool {
		defer func() { now = now.Add(appLimitApplyEvery) }()
		return retry.step(script, dirty, w.data, w.run, &last)
	}
	for _, empty := range []string{"\n", "", " \r\n"} {
		put(filepath.Join(w.run, "app_limits.applied.sig"), empty)
		if step() || len(w.scripts) != 0 || !last.IsZero() {
			t.Errorf("retired signature %q restarted application scripts: %v last=%v", empty, w.scripts, last)
		}
	}
	// 空签名不能吞掉新通知；已确认成功后不再周期运行。
	w.scripts = nil
	put(dirty, "")
	if step() || len(w.scripts) != 1 || last.IsZero() {
		t.Fatalf("fresh notification not consumed exactly once: %v last=%v", w.scripts, last)
	}
	if step() || len(w.scripts) != 1 {
		t.Fatal("empty signature caused periodic replay after success")
	}
	// 看门狗进程中断留下的 .applying 仍需补执行。
	put(dirty+".applying", "")
	if step() || len(w.scripts) != 2 {
		t.Fatal("missed interrupted replay")
	}
	put(filepath.Join(w.data, "app_limits.flat"), "aa:bb:cc:00:00:05 game 4\n")
	if !step() || len(w.scripts) != 3 {
		t.Fatal("missed configured replay")
	}
}

// 除了旧版空签名，任何已应用、待清理或未写完的状态都不能被当作空闲。
func TestAppLimitIdleRetainsRecoveryEvidence(t *testing.T) {
	for _, marker := range []string{"app_limits.targets", "app_limits.devs", "app_limits.tree", "app_limits.full_state.sig", "app_limits_inactive.marker", "app_qos.state", "app_limit.dirty.processing", "app_limit.dirty.applying", "app_limits.applied.sig"} {
		t.Run(marker, func(t *testing.T) {
			data, run := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(run, "app_limits.applied.sig"), []byte("\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(run, marker), []byte("5/9001=2000:2000,"), 0600); err != nil {
				t.Fatal(err)
			}
			if !appLimitHasWork(data, run) {
				t.Fatalf("%s was lost", marker)
			}
		})
	}
}

// 如果上轮刚落 pending 或在删除签名之前崩溃，就没有 app_qos.state。
// 空计划要送到脚本收尾。成功后下一轮不能重复调度。
func TestAppLimitIdleClosesInterruptedQoS(t *testing.T) {
	for _, marker := range []string{"app_qos.pending", "app_qos.sig"} {
		t.Run(marker, func(t *testing.T) {
			w := withQosWorld(t)
			if err := os.WriteFile(filepath.Join(w.data, "rules.json"), []byte(`{"devices":{}}`), 0600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(w.run, marker)
			if err := os.WriteFile(path, []byte("wlan2 5\n"), 0600); err != nil {
				t.Fatal(err)
			}
			plan := filepath.Join(w.run, "app_qos.plan")
			if err := os.WriteFile(plan, []byte("iface wlan2\ndev 5 aa:bb:cc:00:00:05\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if !appLimitHasWork(w.data, w.run) {
				t.Error("pending cleanup treated as idle")
			}
			if err := appQosTick("wlan2"); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(plan)
			if err != nil || len(b) != 0 || len(w.scripts) != 1 || w.scripts[0] != "apply_app_qos.sh" {
				t.Fatalf("pending QoS cleanup lost: plan=%q err=%v scripts=%v", b, err, w.scripts)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := appQosTick("wlan2"); err != nil {
				t.Fatal(err)
			}
			if appLimitHasWork(w.data, w.run) || len(w.scripts) != 1 {
				t.Fatal("successful QoS retirement replayed")
			}
		})
	}
}

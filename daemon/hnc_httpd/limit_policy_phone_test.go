package main

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

// 首次初始化在独立进程内重现，避免测试顺序影响全局 sync.Once。
// 信号采样替身仅触发真实 phoneUsage 初始化，不执行外部命令。
func TestPolicyPhoneUsageAsyncInit(t *testing.T) {
	if os.Getenv("HNC_PU_ASYNC_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPolicyPhoneUsageAsyncInit$")
		cmd.Env = append(os.Environ(), "HNC_PU_ASYNC_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("首次采样和套餐更新并发失败 %v\n%s", err, out)
		}
		return
	}
	f := newFixture(t)
	s := &server{hncDir: f.dir}
	m := newSignalMonitor(f.dir)
	start := make(chan struct{})
	result := make(chan *puEngine, 1)
	m.sampleFn = func(*server) hostSignalStatus {
		<-start
		result <- s.phoneUsage()
		return hostSignalStatus{}
	}
	m.TriggerRefresh(nil, true)
	close(start)
	r := actionPhoneUsageSetAt(f.dir, map[string]string{"billing_day": "15", "anchor_sim1_gb": "42.5"}, nowBase())
	if !r.OK {
		t.Fatal(r)
	}
	select {
	case eng := <-result:
		if eng == nil || eng.hncDir != f.dir || s.phoneUsage() != eng {
			t.Fatal("未复用已初始化的采样器")
		}
	case <-time.After(time.Second):
		t.Fatal("信号采样未完成")
	}
	deadline := time.Now().Add(time.Second)
	for m.inFlight.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if m.inFlight.Load() || m.asyncRuns.Load() != 1 {
		t.Fatal("首次信号采样未退出或被重复执行")
	}
}

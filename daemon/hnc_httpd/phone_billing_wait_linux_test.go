package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// 独立进程内使用服务实际的 phoneUsage 单例。动作只在两条读取路径都返回后才能继续，
// 超时仅用于收回死锁的子进程，测试不依赖机器快慢和人工延时。
func TestPhoneReadsDuringPolicy(t *testing.T) {
	if os.Getenv("HNC_PHONE_READ_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPhoneReadsDuringPolicy$", "-test.v")
		cmd.Env = append(os.Environ(), "HNC_PHONE_READ_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("策略下发期间读取未完成 %v\n%s", err, out)
		}
		return
	}
	f := newFixture(t)
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1", "action": "block"}); !r.OK {
		t.Fatal(r)
	}
	s := &server{hncDir: f.dir, limitCtl: f.c}
	s.phoneUsage()
	writeFileT(t, rulesFilePath(f.dir), `{"devices":{},"blacklist":[],"billing_day":15}`)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	apply := f.c.apply
	f.c.apply = func(mac string, from, to limitRule) applyResult {
		close(entered)
		<-release
		return apply(mac, from, to)
	}
	go func() { defer close(done); gqFeed(f, tMAC, 0, 2*bytesPerGB, at(28, 21, 50)) }()
	defer func() { close(release); <-done }()
	select {
	case <-entered:
	case <-done:
		t.Fatal("未触发设备动作")
	}
	check := func(day int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.apiPhoneUsage(w, httptest.NewRequest(http.MethodGet, "/api/phone_usage?period=cycle", nil))
		var got struct {
			Day   int    `json:"billing_day"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if day == 0 {
			if w.Code != http.StatusServiceUnavailable || got.Error != "config_unavailable" {
				t.Fatalf("来源丢失 %d %+v", w.Code, got)
			}
		} else if w.Code != http.StatusOK || got.Day != day {
			t.Fatalf("期待 %d 日，响应 %d %+v", day, w.Code, got)
		}
		health := statsHealth(f.dir, shEnv{}, &shState{}, time.Now())
		if ids := shIDs(health["issues"].([]shIssue)); strings.Contains(ids, "config_unavailable") != (day == 0) {
			t.Fatalf("计费日 %d，统计健康 %s", day, ids)
		}
	}
	check(15)
	// 暂时丢失已采用的来源，即使磁盘尚无有效状态也不能退回 1 日。
	if err := os.Remove(f.c.statePath()); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	writeFileT(t, rulesFilePath(f.dir), `{"devices":{},"blacklist":[]}`)
	check(0)
	writeFileT(t, rulesFilePath(f.dir), `{"devices":{},"blacklist":[],"billing_day":"17"}`)
	check(17)
}

// 换代发生在手机配置首次读取后。报表绝不能拼出上一份套餐和下一份计费日。
func TestPhoneBillingConfigGeneration(t *testing.T) {
	dir := clockTestDir(t)
	writeFileT(t, rulesFilePath(dir), `{"billing_day":15}`)
	writeFileT(t, puConfigPath(dir), `{"plan_gb":{"1":1}}`)
	e := newPuEngine(dir, ledgerPhone().env())
	e.env.billingSource = func() (string, bool) {
		writeFileT(t, puConfigPath(dir), `{"billing_day":2,"plan_gb":{"1":7}}`)
		return billingRules, true
	}
	prior := puEng.Swap(e)
	defer puEng.Store(prior)
	for _, want := range []struct {
		day  int
		plan float64
	}{{15, 1}, {2, 7}} {
		out := e.report("cycle", calNow)
		cfg, _ := out["config"].(map[string]any)
		if out["billing_day"] != want.day || cfg["plan_sim1_gb"] != want.plan {
			t.Fatalf("期待 %d 日 %.0f GiB，得到 %v %v", want.day, want.plan, out["billing_day"], cfg)
		}
	}
}

func TestPhoneBillingSourcePublication(t *testing.T) {
	f := newFixture(t)
	e := newPuEngine(f.dir, ledgerPhone().env())
	for _, cfg := range []string{
		`{"devices":{},"billing_source":"rules.json","billing_source":""}`,
		`{"devices":{},"billing_source":"unknown"}`,
	} {
		writeFileT(t, f.c.statePath(), cfg)
		if out := e.report("cycle", calNow); out["error"] != "config_unavailable" {
			t.Errorf("启动来源不明 %s，本机 %v", cfg, out["billing_day"])
		}
	}
	// 首次加载失败后按磁盘记录核验。恢复时同时发布来源和加载状态。
	f.newCtl()
	e.env.billingSource = f.c.billingSource
	prior := puEng.Swap(e)
	defer puEng.Store(prior)
	check := func(want int) {
		t.Helper()
		got := puLoadConfig(f.dir)
		if got.BillingDay != want {
			t.Fatalf("期待 %d 日，得到 %d", want, got.BillingDay)
		}
	}
	check(0)
	writeFileT(t, f.c.statePath(), `{"devices":{},"billing_source":"rules.json","billing_day":15}`)
	f.c.ReloadPoliciesFromDisk(false)
	if err := os.Remove(f.c.statePath()); err != nil {
		t.Fatal(err)
	}
	check(0)
	writeFileT(t, rulesFilePath(f.dir), `{"devices":{},"blacklist":[],"billing_day":15}`)
	check(15)
	// 本机改为独立计费日。控制器采用之后，即使缺失手机配置，也不能再用旧规则。
	writeFileT(t, puConfigPath(f.dir), `{"billing_day":"17"}`)
	check(17)
	f.c.tick(at(28, 21, 50))
	if err := os.Remove(puConfigPath(f.dir)); err != nil {
		t.Fatal(err)
	}
	check(0)
}

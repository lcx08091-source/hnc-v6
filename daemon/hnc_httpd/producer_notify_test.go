package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/alert"
)

// 这里截获提交给 notify.Emit 的信号。通知栏投递、静默和超时由 notify 包测试。
func TestProducerQuotaAfterWrite(t *testing.T) {
	f := gqSetup(t, bytesPerGB, 80)
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "throttle"}); !r.OK {
		t.Fatal(r)
	}
	signals := 0
	f.c.emitNotify = func(dir, category string) {
		if dir != f.dir || category != "quota" || f.alerts() != 1 || len(gqAlerts(f)) != 1 {
			t.Fatalf("expected both device and global records before a single quota signal, got %q %q", dir, category)
		}
		signals++
	}
	path := filepath.Join(f.dir, "run", "alerts.jsonl")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	now := nowBase()
	gqFeed(f, tMAC, 0, 2*bytesPerGB, now)
	if signals != 0 {
		t.Fatal("notification sent on failed append")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f.c.tick(now.Add(2 * time.Minute))
	f.c.tick(now.Add(3 * time.Minute))
	if signals != 1 {
		t.Fatalf("expected one retry after write recovery, got %d", signals)
	}
}

func TestProducerMonthlyQuietWarn(t *testing.T) {
	f := gqSetup(t, 1000, 80)
	signals := 0
	f.c.emitNotify = func(_, _ string) { signals++ }
	now := nowBase().Add(-10 * time.Hour)
	gqFeed(f, tMAC, 0, 810, now)
	if len(gqAlerts(f)) != 1 || signals != 0 {
		t.Fatal("global prewarning during local quiet hours should stay in the alert log")
	}
	f.writeDevices(map[string][2]int64{tMAC: {1010, 0}})
	f.c.tick(now.Add(2 * time.Minute))
	if len(gqAlerts(f)) != 2 || signals != 1 {
		t.Fatal("overage must still reach the common notification policy")
	}
}

func TestProducerPhoneQuota(t *testing.T) {
	dir := newFixture(t).dir
	if r := actionPhoneUsageSet(dir, map[string]string{"plan_sim1_gb": "1", "plan_sim2_gb": "1"}); !r.OK {
		t.Fatal(r)
	}
	now := time.Date(2026, 9, 20, 12, 0, 0, 0, time.Local)
	day := newPuDay("20260919")
	day.Cell["1|carrier-a"] = [2]uint64{puGiB, 0}
	day.Cell["2|carrier-b"] = [2]uint64{puGiB, 0}
	if err := puSaveDay(dir, day); err != nil {
		t.Fatal(err)
	}
	path := alert.NewConfig(dir).AlertsJSONLPath
	env := (&puFake{boot: "b"}).env()
	signals := 0
	on := false
	env.alertsOn = func() bool { return on }
	env.emitAlert = func(a alert.Alert) error { return alert.Append(path, a) }
	env.emitNotify = func(hncDir, category string) {
		b, err := os.ReadFile(path)
		if err != nil || strings.Count(string(b), `"kind":"phone_quota"`) != 2 || hncDir != dir || category != "quota" {
			t.Fatalf("expected both SIM records before a single quota signal, got %q %q, err=%v", hncDir, category, err)
		}
		signals++
	}
	e := newPuEngine(dir, env)
	if n := e.checkAlerts(now); n != 0 || signals != 0 {
		t.Fatal("alerts disabled")
	}
	on = true
	if n := e.checkAlerts(now); n != 2 || signals != 1 {
		t.Fatalf("two simultaneous SIM overages: recorded %d, emitted %d", n, signals)
	}
	if n := newPuEngine(dir, env).checkAlerts(now.Add(time.Minute)); n != 0 || signals != 1 {
		t.Fatal("duplicate notification after restart")
	}

	// 下一周期双卡同时超额，第一次全部失败，第二次仅卡 1 写成。
	next := newPuDay("20261019")
	next.Cell["1|carrier-a"] = [2]uint64{puGiB, 0}
	next.Cell["2|carrier-b"] = [2]uint64{puGiB, 0}
	if err := puSaveDay(dir, next); err != nil {
		t.Fatal(err)
	}
	now = now.AddDate(0, 1, 0)
	var attempts [3]int
	var current *puEngine
	env.emitAlert = func(a alert.Alert) error {
		if !current.mu.TryLock() {
			t.Fatal("alert append under usage mutex")
		}
		current.saveStateLocked(now) // 并发落盘也不能把待写事件持久化为已发。
		current.mu.Unlock()
		slot := a.Extra["slot"].(int)
		attempts[slot]++
		if attempts[slot] <= slot {
			return os.ErrPermission
		}
		return alert.Append(path, a)
	}
	env.emitNotify = func(_, _ string) {
		if !current.mu.TryLock() {
			t.Fatal("notification under usage mutex")
		}
		current.mu.Unlock()
		signals++
	}
	current = newPuEngine(dir, env)
	if n := current.checkAlerts(now); n != 0 || signals != 1 {
		t.Fatal("notification sent on failed SIM alert write")
	}
	if n := current.checkAlerts(now.Add(time.Minute)); n != 1 || signals != 2 {
		t.Fatalf("one recovered SIM: got %d, signals %d", n, signals)
	}
	current = newPuEngine(dir, env)
	if n := current.checkAlerts(now.Add(2 * time.Minute)); n != 1 || signals != 3 {
		t.Fatalf("remaining SIM after restart: got %d, signals %d", n, signals)
	}
	current = newPuEngine(dir, env)
	if n := current.checkAlerts(now.Add(3 * time.Minute)); n != 0 || attempts != [3]int{0, 2, 3} || signals != 3 {
		t.Fatalf("duplicate after restart: got %d, attempts %v, signals %d", n, attempts, signals)
	}
	b, err := os.ReadFile(path)
	if err != nil || strings.Count(string(b), `"kind":"phone_quota"`) != 4 {
		t.Fatalf("expected 4 records across two cycles: %s %v", b, err)
	}
}

func TestProducerSecuritySwitchAndCooldown(t *testing.T) {
	srv, mux, dir := newV6TestMux(t)
	lg := srv.v6State().leakGuard
	signals := 0
	lg.emitNotify = func(hncDir, category string) {
		if hncDir != dir || category != "security" {
			t.Fatalf("unexpected signal: %q %q", hncDir, category)
		}
		signals++
	}
	set := func(body string) {
		if r := doV6JSONReq(t, mux, http.MethodPost, "/api/leakguard/config", body); r.Code != http.StatusOK {
			t.Fatal(r.Body.String())
		}
	}
	set(`{"notify_enabled":false,"cooldown_sec":300}`)
	ev := LeakEvent{ID: "event1", Ts: 1800000000, MAC: tMAC, DstHost: "example.org", LeakType: "phone", RawValue: "example-1"}
	lg.IngestEvents([]LeakEvent{ev})
	if b, err := os.ReadFile(alert.NewConfig(dir).AlertsJSONLPath); err != nil || !strings.Contains(string(b), `"kind":"leakguard"`) || signals != 0 {
		t.Fatal("disabled notifications must preserve the local alert only")
	}
	set(`{"notify_enabled":true}`)
	ev.ID, ev.RawValue, ev.Ts = "event2", "example-2", ev.Ts+60
	lg.IngestEvents([]LeakEvent{ev})
	if signals != 0 {
		t.Fatal("unexpected signal during cooldown")
	}
	ev.ID, ev.RawValue, ev.Ts = "event3", "example-3", ev.Ts+300
	lg.IngestEvents([]LeakEvent{ev})
	if signals != 1 {
		t.Fatalf("expected one signal after cooldown, got %d", signals)
	}
}

func TestProducerPhoneQuotaConcurrent(t *testing.T) {
	dir := newFixture(t).dir
	if r := actionPhoneUsageSet(dir, map[string]string{"plan_sim1_gb": "1"}); !r.OK {
		t.Fatal(r)
	}
	now := time.Date(2026, 9, 20, 12, 0, 0, 0, time.Local)
	day := newPuDay("20260919")
	day.Cell["1|carrier-a"] = [2]uint64{puGiB, 0}
	if err := puSaveDay(dir, day); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	env := (&puFake{boot: "b"}).env()
	env.emitAlert = func(a alert.Alert) error {
		entered <- struct{}{}
		<-release
		return alert.Append(alert.NewConfig(dir).AlertsJSONLPath, a)
	}
	e := newPuEngine(dir, env)
	first, second := make(chan int, 1), make(chan int, 1)
	go func() { first <- e.checkAlerts(now) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("first check did not reach the writer")
	}
	go func() { second <- e.checkAlerts(now) }()
	select {
	case n := <-second:
		if n != 0 {
			t.Errorf("duplicate check reported %d appends", n)
		}
	case <-time.After(2 * time.Second):
		t.Error("duplicate check blocked behind writer")
	}
	close(release)
	if n := <-first; n != 1 || len(entered) != 0 {
		t.Fatalf("concurrent checks submitted multiple events, n=%d", n)
	}
}

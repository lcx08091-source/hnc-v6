package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppLimitStepPreservesNotificationOnPlanFailure(t *testing.T) {
	w := withQosWorld(t)
	script := filepath.Join(w.bin, "apply_app_limits.sh")
	plan := filepath.Join(w.run, "app_qos.plan")
	dirty := filepath.Join(w.run, "app_limit.dirty")
	if err := os.WriteFile(filepath.Join(w.data, "rules.json"), []byte(qosRules), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dirty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(plan, 0700); err != nil {
		t.Fatal(err)
	}
	var last time.Time
	var retry appLimitRetry
	oldNow := nowFn
	current := time.Now()
	nowFn = func() time.Time { return current }
	t.Cleanup(func() { nowFn = oldNow })
	retry.step(script, dirty, w.data, w.run, &last)
	if _, err := os.Stat(dirty); err != nil || !last.IsZero() {
		t.Errorf("lost pending QoS change on failed plan, err=%v last=%v", err, last)
	}
	if err := os.Remove(plan); err != nil {
		t.Fatal(err)
	}
	retry.step(script, dirty, w.data, w.run, &last)
	if len(w.scripts) != 1 {
		t.Fatal("failed attempt did not back off")
	}
	current = current.Add(retry.delay)
	retry.step(script, dirty, w.data, w.run, &last)
	if _, err := os.Stat(dirty); !os.IsNotExist(err) || last.IsZero() {
		t.Errorf("successful retry did not consume pending state, err=%v last=%v", err, last)
	}
}

func TestAppLimitWatcherClaimsExactlyOneUpdate(t *testing.T) {
	w := withQosWorld(t)
	if err := os.WriteFile(filepath.Join(w.data, "rules.json"), []byte(qosRules), 0600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(w.bin, "apply_app_limits.sh")
	dirty := filepath.Join(w.run, "app_limit.dirty")
	notify := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("new"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	notify(dirty)
	oldNow := nowFn
	at := time.Now()
	nowFn = func() time.Time { return at }
	t.Cleanup(func() { nowFn = oldNow })
	var last time.Time
	var retry appLimitRetry
	steps := 0
	runAppScriptFn = func(path string) error {
		steps++
		if path == script && steps == 1 {
			notify(dirty)
		}
		return nil
	}
	retry.step(script, dirty, w.data, w.run, &last)
	if got, err := os.ReadFile(dirty); err != nil || string(got) != "new" {
		t.Fatalf("lost update during execution: %q %v", got, err)
	}
	retry.step(script, dirty, w.data, w.run, &last)
	if _, err := os.Stat(dirty); !os.IsNotExist(err) || steps != 4 {
		t.Fatalf("coalescing failed %d %v", steps, err)
	}
	notify(dirty + ".applying")
	retry.step(script, dirty, w.data, w.run, &last)
	if _, err := os.Stat(dirty + ".applying"); !os.IsNotExist(err) || steps != 6 {
		t.Fatalf("crash recovery failed %d %v", steps, err)
	}
	notify(dirty)
	baseline := last
	runAppScriptFn = func(path string) error {
		steps++
		if path == script {
			return errors.New("tc busy")
		}
		return nil
	}
	for i, delay := range []time.Duration{3, 6, 12, 24, 30, 30} {
		retry.step(script, dirty, w.data, w.run, &last)
		if !last.Equal(baseline) || retry.delay != delay*time.Second || steps != 8+2*i {
			t.Fatalf("retry %d incorrect delay=%v steps=%d", i, retry.delay, steps)
		}
		if _, err := os.Stat(dirty); err != nil {
			t.Fatalf("lost dirty request %v", err)
		}
		for k := 0; k < 16; k++ {
			retry.step(script, dirty, w.data, w.run, &last)
		}
		if steps != 8+2*i {
			t.Fatal("wake storm bypassed backoff")
		}
		at = at.Add(delay * time.Second)
	}
	runAppScriptFn = func(string) error { return nil }
	retry.step(script, dirty, w.data, w.run, &last)
	if !last.Equal(at) || retry.delay != 0 {
		t.Fatalf("successful recovery not acknowledged %v %+v", last, retry)
	}
}

func TestAppLimitRejectsUnsafeOrAmbiguousDeviceRows(t *testing.T) {
	rules := []byte(`{"devices":{
		"aa:bb:cc:00:00:01":{"mark_id":1,"app_qos":true},
		"aa:bb:cc:00:00:02":{"mark_id":1,"app_qos":true},
		"bad\nrow":{"mark_id":2,"app_qos":true},
		"aa:bb:cc:00:00:03":{"mark_id":3,"app_qos":true},
		"aa:bb:cc:00:00:04":{"mark_id":4,"app_qos":true}
	}}`)
	devices := []byte(`{"aa:bb:cc:00:00:03":{"online":false,"ip":"192.168.43.44"},"aa:bb:cc:00:00:04":{"last_seen":1,"ip":"192.168.43.44"}}`)
	if plan, n := buildAppQosPlan(rules, devices, nil, "wlan2"); n != 2 || plan != "iface wlan2\ndev 3 aa:bb:cc:00:00:03\ndev 4 aa:bb:cc:00:00:04\n" {
		t.Fatalf("wrong ownership %q", plan)
	}
}

func TestAppLimitScriptFailureAndTimeout(t *testing.T) {
	script := filepath.Join(t.TempDir(), "mock.sh")
	write := func(body string) {
		if err := os.WriteFile(script, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("exit 3\n")
	if err := runBoundedShellScript(time.Second, script); err == nil {
		t.Error("nonzero script status lost")
	}
	write("exec /bin/sleep 4\n")
	start := time.Now()
	if err := runBoundedShellScript(75*time.Millisecond, script); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("timeout not propagated: %v", err)
	}
	write("exit 0\n")
	if err := runBoundedShellScript(time.Second, script); err != nil {
		t.Fatalf("successful recovery failed: %v", err)
	}
}

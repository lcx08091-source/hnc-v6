package alert

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func eventFixture(t *testing.T) (Config, *[]string) {
	t.Helper()
	cfg := NewConfig(t.TempDir())
	for _, sub := range []string{"data", "run"} {
		if err := os.MkdirAll(filepath.Join(cfg.HNCDir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	withNow(t, time.Date(2026, 12, 15, 13, 40, 0, 0, cst))
	old := emitNotification
	t.Cleanup(func() { emitNotification = old })
	var keys []string
	emitNotification = func(dir, key string) {
		if dir != cfg.HNCDir {
			t.Fatalf("wrong target: %s", dir)
		}
		keys = append(keys, key)
	}
	return cfg, &keys
}

const (
	firstMAC  = "02:ab:cd:00:00:01"
	secondMAC = "02:ab:cd:00:00:02"
)

func arrivals() DeviceEvent {
	return DeviceEvent{
		Devices: map[string]Device{
			firstMAC:  {IP: "192.0.2.21", Hostname: "private-name"},
			secondMAC: {IP: "192.0.2.22", Hostname: "含中文"},
		},
		Joined: map[string]bool{firstMAC: true, secondMAC: true},
	}
}

func TestAlertEventsPerCategory(t *testing.T) {
	for _, tc := range []struct {
		name                                      string
		config                                    string
		baseline, known, disabled, stopped, quiet bool
		count                                     int
		want                                      []string
	}{
		{name: "baseline", baseline: true, count: 2},
		{name: "only new arrivals", count: 2, want: []string{"unknown_online", "offline"}},
		{name: "one returning client", known: true, count: 1, want: []string{"unknown", "online", "offline"}},
		{name: "disabled", disabled: true, count: 2},
		{name: "stopped", stopped: true, count: 2},
		{name: "in-app disabled", config: `{"enabled":false}`, want: []string{"online", "offline"}},
		{name: "unknown disabled", config: `{"unknown_device":{"enabled":false}}`, want: []string{"online", "offline"}},
		{name: "unknown quiet", quiet: true, count: 2, want: []string{"online", "offline"}},
		{name: "bad settings", config: `{`, want: []string{"online", "offline"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, keys := eventFixture(t)
			cfg.DisableNotify = tc.disabled
			if tc.stopped {
				stop := make(chan struct{})
				close(stop)
				cfg.Done = stop
			}
			if tc.quiet {
				withNow(t, time.Date(2026, 12, 15, 2, 40, 0, 0, cst))
			}
			if tc.known {
				if err := MarkKnown(cfg, firstMAC); err != nil {
					t.Fatal(err)
				}
			}
			if tc.config != "" {
				if err := os.WriteFile(cfg.AlertsConfigPath, []byte(tc.config), 0600); err != nil {
					t.Fatal(err)
				}
			}
			e := arrivals()
			e.Baseline = tc.baseline
			e.Left = true
			n, err := ScanDevices(cfg, e)
			if n != tc.count || (err != nil) != (tc.config == "{") || !slices.Equal(*keys, tc.want) {
				t.Fatalf("count=%d err=%v emitted=%v", n, err, *keys)
			}
			records, err := ListRecent(cfg, 10)
			if err != nil || len(records) != tc.count {
				t.Fatalf("alerts=%v err=%v", records, err)
			}
			for _, r := range records {
				d, ok := e.Devices[r.MAC]
				if !ok || r.Kind != "unknown_device" || r.Detail != d.Hostname || r.IP != d.IP {
					t.Fatalf("in-app record changed: %+v", r)
				}
			}
			*keys = nil
			if n, _ := ScanDevices(cfg, DeviceEvent{Devices: e.Devices}); n != 0 || len(*keys) != 0 {
				t.Fatalf("duplicate records=%d notifications=%v", n, *keys)
			}
		})
	}
}

func TestFirstDiscoveryAndAcknowledgement(t *testing.T) {
	cfg, keys := eventFixture(t)
	e := arrivals()
	delete(e.Devices, secondMAC)
	delete(e.Joined, secondMAC)
	if n, err := ScanDevices(cfg, e); n != 1 || err != nil || !slices.Equal(*keys, []string{"unknown_online"}) {
		t.Fatalf("first discovery: count=%d err=%v emitted=%v", n, err, *keys)
	}
	ledger, err := KnownDevices(cfg)
	if err != nil || ledger[firstMAC].FirstSeen <= 0 || ledger[firstMAC].MarkedKnownAt != 0 {
		t.Fatalf("discovery must not imply acknowledgement: %v %v", ledger, err)
	}

	// 重连时日志即使已清空、去重窗口也已过去，仍然记得首次发现。
	first := time.Now().Add(-48 * time.Hour).Unix()
	if err := RestoreKnown(cfg, map[string]*KnownDevice{firstMAC: {FirstSeen: first}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.AlertsJSONLPath); err != nil {
		t.Fatal(err)
	}
	*keys = nil
	if n, err := ScanDevices(cfg, e); n != 0 || err != nil || !slices.Equal(*keys, []string{"online"}) {
		t.Fatalf("reconnect: count=%d err=%v emitted=%v", n, err, *keys)
	}
	ledger, err = KnownDevices(cfg)
	if err != nil || ledger[firstMAC] != (KnownDevice{FirstSeen: first}) {
		t.Fatalf("reconnect changed ledger: %v %v", ledger, err)
	}
	if err := MarkKnown(cfg, firstMAC); err != nil {
		t.Fatal(err)
	}
	ledger, err = KnownDevices(cfg)
	if err != nil || ledger[firstMAC].FirstSeen != first || ledger[firstMAC].MarkedKnownAt <= 0 {
		t.Fatalf("explicit acknowledgement: %v %v", ledger, err)
	}
}

func TestRecentAlertRecoversMissingDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name  string
		age   time.Duration
		count int
		key   string
	}{
		{"within window", time.Minute, 0, "online"},
		{"past configured window", 10 * time.Minute, 1, "unknown_online"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, keys := eventFixture(t)
			e := arrivals()
			delete(e.Devices, secondMAC)
			delete(e.Joined, secondMAC)
			if err := os.WriteFile(cfg.AlertsConfigPath, []byte(`{"unknown_device":{"min_interval_sec":180}}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := Append(cfg.AlertsJSONLPath, unknownAlert(firstMAC, e.Devices[firstMAC], time.Now().Add(-tc.age).Unix())); err != nil {
				t.Fatal(err)
			}
			if n, err := ScanDevices(cfg, e); n != tc.count || err != nil || !slices.Equal(*keys, []string{tc.key}) {
				t.Fatalf("recovery: count=%d err=%v emitted=%v", n, err, *keys)
			}
			ledger, err := KnownDevices(cfg)
			if err != nil || ledger[firstMAC].FirstSeen <= 0 || ledger[firstMAC].MarkedKnownAt != 0 {
				t.Fatalf("missing discovery or unintended acknowledgement: %v %v", ledger, err)
			}
			*keys = nil
			if n, err := ScanDevices(cfg, DeviceEvent{Devices: e.Devices}); n != 0 || err != nil || len(*keys) > 0 {
				t.Fatalf("periodic rescan: count=%d err=%v emitted=%v", n, err, *keys)
			}
			records, err := ListRecent(cfg, 10)
			if err != nil || len(records) != tc.count+1 {
				t.Fatalf("unexpected alert log: %v %v", records, err)
			}
		})
	}
}

func TestAlertEventsTrafficPeriodicOnly(t *testing.T) {
	for _, quiet := range []bool{false, true} {
		cfg, keys := eventFixture(t)
		now := nowLocal()
		if quiet {
			now = now.Add(-12 * time.Hour)
			withNow(t, now)
		}
		for d := 0; d <= anomalyBaselineDays; d++ {
			ts := now.AddDate(0, 0, -d).Unix() - 300
			b := int64(8 << 20)
			if d == 0 {
				b = 96 << 20
			}
			writeRows(t, filepath.Join(cfg.HNCDir, "run"), [3]int64{ts, 1, b}, [3]int64{ts, 2, b})
		}
		if n, err := ScanDevices(cfg, DeviceEvent{}); err != nil || n != 0 || len(*keys) > 0 {
			t.Fatalf("unexpected event scan %v %v %v", n, err, *keys)
		}
		if n, err := RunTraffic(cfg); err != nil || n != 2 {
			t.Fatalf("traffic records=%d err=%v", n, err)
		}
		if n, err := RunTraffic(cfg); err != nil || n != 0 {
			t.Fatalf("duplicate=%d err=%v", n, err)
		}
		if quiet && len(*keys) > 0 || !quiet && !slices.Equal(*keys, []string{"anomaly"}) {
			t.Fatalf("quiet=%v, emitted=%v", quiet, *keys)
		}
	}
}

func TestAlertEventsRetryAfterLogFailure(t *testing.T) {
	cfg, keys := eventFixture(t)
	if err := os.Mkdir(cfg.AlertsJSONLPath, 0700); err != nil {
		t.Fatal(err)
	}
	event := DeviceEvent{Devices: arrivals().Devices}
	checkFailed := func() {
		t.Helper()
		if n, err := ScanDevices(cfg, event); err == nil || n != 0 || len(*keys) != 0 {
			t.Fatalf("failed append acknowledged: n=%d err=%v keys=%v", n, err, *keys)
		}
		if ledger, err := KnownDevices(cfg); err != nil || len(ledger) != 0 {
			t.Fatalf("ledger=%v err=%v", ledger, err)
		}
	}
	checkFailed()
	if err := os.Remove(cfg.AlertsJSONLPath); err != nil {
		t.Fatal(err)
	}
	func() {
		alertsAppendMu.Lock()
		defer alertsAppendMu.Unlock()
		checkFailed()
	}()
	if n, err := ScanDevices(cfg, event); err != nil || n != 2 || !slices.Equal(*keys, []string{"unknown"}) {
		t.Fatalf("retry n=%d err=%v keys=%v", n, err, *keys)
	}
	if n, err := ScanDevices(cfg, event); err != nil || n != 0 || len(*keys) != 1 {
		t.Fatalf("duplicate n=%d err=%v keys=%v", n, err, *keys)
	}
}

// 启动扫描写入失败后，重试时既可能仅剩补写，也可能同时有真正的新设备。
func TestStartupDiscoveryRetry(t *testing.T) {
	for _, mix := range []bool{false, true} {
		cfg, keys := eventFixture(t)
		event := arrivals()
		initial := DeviceEvent{Baseline: true, Devices: map[string]Device{firstMAC: event.Devices[firstMAC]}, Startup: map[string]bool{firstMAC: true}}
		alertsAppendMu.Lock()
		n, err := ScanDevices(cfg, initial)
		alertsAppendMu.Unlock()
		if n != 0 || err == nil || !initial.Startup[firstMAC] || len(*keys) != 0 {
			t.Fatalf("首次扫描 n=%d err=%v 通知 %v", n, err, *keys)
		}
		initial.Baseline = false
		want := 1
		var categories []string
		if mix {
			initial.Devices = event.Devices
			initial.Joined = map[string]bool{secondMAC: true}
			want = 2
			categories = []string{"unknown_online"}
		}
		n, err = ScanDevices(cfg, initial)
		if err != nil || n != want || len(initial.Startup) != 0 || !slices.Equal(*keys, categories) {
			t.Fatalf("启动补写 n=%d err=%v 通知 %v，预期 %v", n, err, *keys, categories)
		}
	}
}

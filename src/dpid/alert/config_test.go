package alert

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigOverlay620(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts_config.json")
	if c, _, err := ReadConfig(path); err != nil || c != DefaultConfig() {
		t.Fatalf("missing = %+v %v", c, err)
	}
	for _, tc := range []struct {
		raw              string
		enabled, unknown bool
	}{
		{`{"enabled":false}`, false, true},
		{`{"unknown_device":{"enabled":false}}`, true, false},
		{`{"monthly_quota":{"enabled":true,"limit_bytes":1073741824}}`, true, true},
		{`{"enabled":false,"unknown_device":{"enabled":false,"min_interval_sec":60}}`, false, false},
	} {
		if err := os.WriteFile(path, []byte(tc.raw), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, _, err := ReadConfig(path)
		if err != nil || cfg.Enabled != tc.enabled || cfg.UnknownDevice.Enabled != tc.unknown || cfg.AnomalyTraffic.MinBytes != DefaultConfig().AnomalyTraffic.MinBytes {
			t.Errorf("read %s: %+v, %v", tc.raw, cfg, err)
		}
	}
	for _, s := range []string{"", "null", "{}{}", `{"enabled":null}`, `{"anomaly_traffic":{"min_bytes":-1}}`, `{"monthly_quota":{"enabled":true}}`, `{"unknown_device":{"quiet_hour_start":24}}`} {
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ReadConfig(path); err == nil || LoadConfig(path).Enabled {
			t.Errorf("invalid alerts unexpectedly active %q", s)
		}
	}
}

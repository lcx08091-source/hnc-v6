//go:build linux || android

package alert

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// 告警已写入而账本还没提交时，轮转不能让下一轮把同一设备当作新发现。
func TestAlertRotationResumesDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name string
		age  time.Duration
		want int
	}{
		{"未过冷却", time.Minute, 0},
		{"超过一天的自定义冷却", 25 * time.Hour, 0},
		{"冷却最后一秒", 26 * time.Hour, 0},
		{"已过冷却", 26*time.Hour + time.Second, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, keys := eventFixture(t)
				time.Sleep(time.Until(nowLocal()))
				if err := os.WriteFile(cfg.AlertsConfigPath, []byte(`{"unknown_device":{"min_interval_sec":93600}}`), 0600); err != nil {
					t.Fatal(err)
				}
				event := DeviceEvent{Devices: map[string]Device{firstMAC: {Hostname: "手机"}}}
				prev := unknownAlert(firstMAC, event.Devices[firstMAC], time.Now().Add(-tc.age).Unix())
				checkAlertFile(t, Append(cfg.AlertsJSONLPath, prev))
				checkAlertFile(t, MarkSeen(cfg, []string{prev.ID}))
				st, err := os.Stat(cfg.AlertsJSONLPath)
				checkAlertFile(t, err)
				padding := Alert{ID: "other", Kind: "test", Detail: "x"}
				raw, err := json.Marshal(padding)
				checkAlertFile(t, err)
				padding.Detail = strings.Repeat("x", alertsMaxFileBytes-int(st.Size())-len(raw))
				checkAlertFile(t, Append(cfg.AlertsJSONLPath, padding))
				checkAlertFile(t, Append(cfg.AlertsJSONLPath, Alert{ID: "after", Kind: "test"}))
				n, err := ScanDevices(cfg, event)
				checkAlertFile(t, err)
				if n != tc.want || len(*keys) != tc.want || n != 0 && !slices.Equal(*keys, []string{"unknown"}) {
					t.Fatalf("轮转后重扫新增 %d 条，通知 %v，期望新增 %d 条", n, *keys, tc.want)
				}
				ledger, err := KnownDevices(cfg)
				checkAlertFile(t, err)
				if ledger[firstMAC].FirstSeen == 0 || ledger[firstMAC].MarkedKnownAt != 0 {
					t.Fatalf("首次发现未恢复或被当作手动确认 %+v", ledger)
				}
				rows, seen, err := ReadRecentWithSeen(cfg, 10)
				checkAlertFile(t, err)
				if _, ok := seen[prev.ID]; tc.want == 0 && (!ok || len(rows) != 2 || rows[1].ID != prev.ID) {
					t.Fatalf("轮转后剩余 %d 条，原告警已读 %t", len(rows), ok)
				}
			})
		})
	}
}

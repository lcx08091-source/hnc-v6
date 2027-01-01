package main

import (
	"testing"
)

func TestActivityPresence620(t *testing.T) {
	const now = 1800000000.0
	for _, tt := range []struct {
		label  string
		row    map[string]any
		active bool
	}{
		{"明确离线", map[string]any{"last_seen": now - 1, "online": false}, false},
		{"过期", map[string]any{"last_seen": now - 91, "online": true}, false},
		{"临界", map[string]any{"last_seen": now - 90}, true},
		{"未来", map[string]any{"last_seen": now + 6}, false},
		{"少量偏差", map[string]any{"last_seen": now + 5}, true},
		{"损坏", map[string]any{"last_seen": "invalid", "online": true}, false},
		{"旧记录", map[string]any{"online": true}, true},
		{"旧版离线", map[string]any{"online": "false", "last_seen": now}, false},
	} {
		mac := "aa:bb:cc:dd:ee:01"
		n := countOnlineClients(map[string]any{mac: tt.row}, now, activityOnlineWindow, true, deviceListingScope{})
		screen := isDeviceEntryOnline(tt.row, "192.0.2.1", int64(now), false)
		if (n == 1) != tt.active || screen != tt.active {
			t.Errorf("%s 后台=%d 设备页=%v 期望=%v", tt.label, n, screen, tt.active)
		}
	}
}

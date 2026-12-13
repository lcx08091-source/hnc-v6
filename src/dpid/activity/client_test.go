package activity

import (
	"encoding/json"
	"math"
	"testing"
)

func TestClientPresence620(t *testing.T) {
	const now = 1800000000
	for _, tc := range []struct {
		row       map[string]any
		on, known bool
	}{
		{map[string]any{"ip": "192.0.2.1"}, false, false},
		{map[string]any{"last_seen": int64(now - 90)}, true, true},
		{map[string]any{"last_seen": "1799999910"}, true, true},
		{map[string]any{"last_seen": float64(now + 5)}, true, true},
		{map[string]any{"last_seen": now + 6}, false, true},
		{map[string]any{"last_seen": now - 91, "online": true}, false, true},
		{map[string]any{"last_seen": now, "online": "false"}, false, true},
		{map[string]any{"last_seen": json.Number("1800000000"), "online": 1}, true, true},
		{map[string]any{"online": "true"}, true, true},
		{map[string]any{"online": nil}, false, true},
		{map[string]any{"last_seen": math.Inf(1)}, false, true},
		{map[string]any{"last_seen": now + 0.5}, false, true},
	} {
		on, known := ClientPresence(tc.row, now, ClientWindowSeconds)
		if on != tc.on || known != tc.known {
			t.Errorf("%v got (%v,%v)", tc.row, on, known)
		}
	}
}

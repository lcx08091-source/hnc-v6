package dataplan

import (
	"encoding/json"
	"testing"
)

func TestDelayActive(t *testing.T) {
	for _, tc := range []struct {
		device map[string]any
		want   bool
	}{
		{nil, false},
		{map[string]any{"delay_enabled": true, "loss_pct": "0"}, false},
		{map[string]any{"delay_enabled": " FALSE ", "delay_ms": 100}, false},
		{map[string]any{"delay_enabled": false, "loss_pct": "1.2"}, false},
		{map[string]any{"delay_enabled": 0.0, "delay_ms": 5}, false},
		{map[string]any{"delay_enabled": true, "jitter_ms": 50}, true},
		{map[string]any{"delay_ms": json.Number("50")}, true},
		{map[string]any{"delay_ms": "0", "loss_pct": "0.25"}, true},
		{map[string]any{"delay_ms": "NaN", "jitter_ms": "Inf", "loss_pct": "-3"}, false},
	} {
		if got := DelayActive(tc.device); got != tc.want {
			t.Errorf("delay_active = %v want %v for %+v", got, tc.want, tc.device)
		}
	}
}

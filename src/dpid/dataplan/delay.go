package dataplan

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

// DelayActive 统一旧版本弱网配置的占用判定。显式关闭优先于历史数值，
// 开关本身不创建队列，只有非零延时、抖动或丢包才占用设备的叶子队列。
func DelayActive(device map[string]any) bool {
	switch enabled := device["delay_enabled"].(type) {
	case bool:
		if !enabled {
			return false
		}
	case float64:
		if enabled == 0 {
			return false
		}
	case int:
		if enabled == 0 {
			return false
		}
	case json.Number:
		if n, err := enabled.Float64(); err == nil && n == 0 {
			return false
		}
	case string:
		switch strings.ToLower(strings.TrimSpace(enabled)) {
		case "false", "off", "no", "0":
			return false
		}
	}
	for _, key := range []string{"delay_ms", "jitter_ms", "loss_pct"} {
		var n float64
		var err error
		switch value := device[key].(type) {
		case float64:
			n = value
		case int:
			n = float64(value)
		case int64:
			n = float64(value)
		case json.Number:
			n, err = value.Float64()
		case string:
			n, err = strconv.ParseFloat(strings.TrimSpace(value), 64)
		}
		if err == nil && n > 0 && !math.IsInf(n, 0) {
			return true
		}
	}
	return false
}

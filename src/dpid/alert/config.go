package alert

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

const maxConfigBytes = 1 << 20

// DecodeConfig 只覆盖明确传入的字段。即使单独配置了某项检测，
// 未指定的总开关也保留默认值。
// 回写时保留未知扩展字段和 JSON 数字的原始精度。
func DecodeConfig(b []byte) (AlertConfig, map[string]any, error) {
	var raw map[string]any
	invalid := func(reason string) (AlertConfig, map[string]any, error) {
		return AlertConfig{}, nil, fmt.Errorf("invalid alerts_config.json: %s", reason)
	}
	if len(b) > maxConfigBytes {
		return invalid("too large")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&raw); err != nil || raw == nil {
		return invalid("expected object")
	}
	if _, ok := raw["enabled"]; ok && raw["enabled"] == nil {
		return invalid("enabled")
	}
	for name, keys := range map[string][]string{
		"unknown_device":  {"enabled", "quiet_hour_start", "quiet_hour_end", "min_interval_sec"},
		"anomaly_traffic": {"enabled", "ratio_threshold", "min_bytes"},
		"monthly_quota":   {"enabled", "limit_bytes", "warn_at_pct"},
	} {
		v, present := raw[name]
		if !present {
			continue
		}
		section, ok := v.(map[string]any)
		if !ok {
			return invalid(name)
		}
		for _, key := range keys {
			if x, found := section[key]; found && x == nil {
				return invalid(name + "." + key)
			}
		}
	}
	c := DefaultConfig()
	if err := json.Unmarshal(b, &c); err != nil {
		return invalid("field type or trailing data")
	}
	u := c.UnknownDevice
	if u.QuietHourStart < 0 || u.QuietHourStart > 23 || u.QuietHourEnd < 0 || u.QuietHourEnd > 23 || u.MinIntervalSec <= 0 {
		return invalid("unknown_device")
	}
	a := c.AnomalyTraffic
	if a.RatioThreshold <= 0 || a.RatioThreshold > 1000 || a.MinBytes < 0 {
		return invalid("anomaly_traffic")
	}
	q := c.MonthlyQuota
	if q.LimitBytes < 0 || q.LimitBytes > 10240<<30 || q.Enabled && q.LimitBytes == 0 || q.WarnAtPct < 1 || q.WarnAtPct > 99 {
		return invalid("monthly_quota")
	}
	return c, raw, nil
}

func ReadConfig(path string) (AlertConfig, map[string]any, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return DefaultConfig(), map[string]any{}, nil
	}
	if err != nil {
		return AlertConfig{}, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return AlertConfig{}, nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxConfigBytes {
		return AlertConfig{}, nil, errors.New("invalid alert settings file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return AlertConfig{}, nil, err
	}
	return DecodeConfig(b)
}

// LoadConfig 兼容只读设置的调用方。读取出错时关闭各项检测，
// 避免根据错误的配置发出通知。
func LoadConfig(path string) AlertConfig {
	cfg, _, _ := ReadConfig(path)
	return cfg
}

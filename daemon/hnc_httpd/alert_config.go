// 通知设置与采集端共用解析和默认值。单项保存保留其它分区及未知扩展字段。
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"hnc.io/dpid/alert"
)

func alertConfigPath(hncDir string) string {
	return filepath.Join(hncDir, "data", "alerts_config.json")
}

func configReadUnavailable(w http.ResponseWriter, what string) {
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"ok": false, "error": "config unavailable", "detail": what + "暂不可读或格式异常，请检查文件后重试",
	})
}
func (s *server) apiAlertConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	cfg, _, err := alert.ReadConfig(alertConfigPath(s.hncDir))
	if err != nil || checkConfigWriteTarget(s.hncDir) != nil {
		configReadUnavailable(w, "提醒配置")
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func alertInt(p map[string]string, key string, def, minVal, maxVal int64) (int64, error) {
	v, present := p[key]
	if !present {
		return def, nil
	}
	n, e := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if e != nil || n < minVal || n > maxVal {
		return 0, fmt.Errorf("%s must be %d..%d", key, minVal, maxVal)
	}
	return n, nil
}

func alertPatch(section string, p map[string]string) (map[string]any, error) {
	raw := p["enabled"]
	if raw != "true" && raw != "false" {
		return nil, fmt.Errorf("enabled must be true/false")
	}
	sec := map[string]any{"enabled": raw == "true"}
	// 旧版本可能保存了不整 MiB 的阈值。纯开关操作保留每个字节，
	// 不把 UI 的展示单位转换回配置，也不清空未传入的静默时段。
	if len(p) == 2 && (section == "monthly_quota" || section == "anomaly_traffic" || section == "unknown_device") {
		return sec, nil
	}
	defaults := alert.DefaultConfig()
	switch section {
	case "master":
	case "monthly_quota":
		limit, e := strconv.ParseFloat(strings.TrimSpace(p["limit_gb"]), 64)
		if e != nil || math.IsNaN(limit) || limit < 0.01 || limit > 10240 {
			return nil, fmt.Errorf("limit_gb must be 0.01..10240")
		}
		warn, e := alertInt(p, "warn_pct", int64(defaults.MonthlyQuota.WarnAtPct), 1, 99)
		if e != nil {
			return nil, e
		}
		sec["limit_bytes"] = int64(limit * (1 << 30))
		sec["warn_at_pct"] = warn
	case "anomaly_traffic":
		ratio, e := strconv.ParseFloat(strings.TrimSpace(p["ratio"]), 64)
		if e != nil || math.IsNaN(ratio) || ratio <= 0 || ratio > 1000 {
			return nil, fmt.Errorf("ratio must be positive and at most 1000")
		}
		minMB, e := alertInt(p, "min_mb", defaults.AnomalyTraffic.MinBytes>>20, 0, math.MaxInt64>>20)
		if e != nil {
			return nil, e
		}
		sec["ratio_threshold"] = ratio
		sec["min_bytes"] = minMB << 20
	case "unknown_device":
		start, e := alertInt(p, "quiet_start", int64(defaults.UnknownDevice.QuietHourStart), 0, 23)
		if e != nil {
			return nil, e
		}
		end, e := alertInt(p, "quiet_end", int64(defaults.UnknownDevice.QuietHourEnd), 0, 23)
		if e != nil {
			return nil, e
		}
		cooldown, e := alertInt(p, "min_interval_sec", defaults.UnknownDevice.MinIntervalSec, 1, math.MaxInt64)
		if e != nil {
			return nil, e
		}
		sec["quiet_hour_start"], sec["quiet_hour_end"], sec["min_interval_sec"] = start, end, cooldown
	default:
		return nil, fmt.Errorf("unknown section: %s", section)
	}
	return sec, nil
}

var alertConfigMu sync.Mutex

func actionAlertConfigSet(dir string, p map[string]string) actionResp {
	section := strings.TrimSpace(p["section"])
	patch, e := alertPatch(section, p)
	if e != nil {
		return actionResp{Error: "bad params", Detail: e.Error()}
	}
	alertConfigMu.Lock()
	defer alertConfigMu.Unlock()
	release, e := acquireCrossProcJSONLock(dir)
	if e != nil {
		return actionResp{Error: "config busy", Detail: e.Error()}
	}
	defer release()
	if e := checkConfigWriteTarget(dir); e != nil {
		return actionResp{Error: "config busy", Detail: e.Error()}
	}
	path := alertConfigPath(dir)
	cfg, raw, e := alert.ReadConfig(path)
	if e != nil {
		return actionResp{Error: "read failed", Detail: "提醒配置不可读或格式异常，保留原文件"}
	}
	if section == "monthly_quota" && patch["enabled"] == true && patch["limit_bytes"] == nil && cfg.MonthlyQuota.LimitBytes <= 0 {
		return actionResp{Error: "bad params", Detail: "启用月度配额前请先设定额度"}
	}
	// 显式保存总开关，保证降级到依赖数字哨兵的读取器时仍按用户设置执行。
	raw["enabled"] = cfg.Enabled
	if section == "master" {
		raw["enabled"] = patch["enabled"]
		if !patch["enabled"].(bool) {
			// 旧采集器用正数冷却时间识别显式配置。补齐该分区的
			// 当前值，既能兼容旧版，也不用虚构月配额。
			u := cfg.UnknownDevice
			section, _ := raw["unknown_device"].(map[string]any)
			if section == nil {
				section = map[string]any{}
			}
			section["enabled"], section["min_interval_sec"] = u.Enabled, u.MinIntervalSec
			section["quiet_hour_start"], section["quiet_hour_end"] = u.QuietHourStart, u.QuietHourEnd
			raw["unknown_device"] = section
		}
	} else {
		sec, _ := raw[section].(map[string]any)
		if sec == nil {
			sec = map[string]any{}
		}
		for k, v := range patch {
			sec[k] = v
		}
		raw[section] = sec
	}
	b, e := json.MarshalIndent(raw, "", "  ")
	if e == nil {
		_, _, e = alert.DecodeConfig(b)
	}
	if e == nil {
		e = writeFileAtomicWithPerm(path, b, 0600)
	}
	if e != nil {
		return actionResp{Error: "write failed", Detail: e.Error()}
	}
	return actionResp{OK: true, Detail: "提醒配置已保存，检测器将在下次检查时读取"}
}

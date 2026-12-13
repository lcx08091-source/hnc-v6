package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func backupLimitRate(d map[string]any, name string) (float64, error) {
	v, ok := d[name]
	if !ok || v == nil || v == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(anyToRuleString(v)), 64)
	if err != nil || !validRateMbps(f) {
		return 0, fmt.Errorf("invalid %s", name)
	}
	return f, nil
}

// 禁止导入永远无法补挂的组合。手动预设、已降级的下行和待恢复上行分开保留。
func validateBackupDevice(hncDir, mac string, d map[string]any) error {
	enabled := anyToRuleBool(d["limit_enabled"]) || legacyDeviceLimit(d)
	down, err := backupLimitRate(d, "down_mbps")
	if err != nil {
		return err
	}
	up, err := backupLimitRate(d, "up_mbps")
	if err != nil {
		return err
	}
	target, err := backupLimitRate(d, "limit_target_up_mbps")
	if err != nil {
		return err
	}
	if target > 0 && (!enabled || down <= 0 || up != 0) {
		return errors.New("invalid pending upload")
	}
	if pending, exists := d["limit_pending_sync"]; exists {
		if _, ok := pending.(bool); !ok || pending == true && (!enabled || down == 0 && up == 0) {
			return errors.New("invalid limit_pending_sync")
		}
	}
	t, err := savedDelayTarget(d)
	if err != nil {
		return err
	}
	ownsQueue := t.active() || anyToRuleBool(d["sqm_enabled"])
	app := anyToRuleBool(d["app_qos"])
	if ownsQueue && app {
		return errors.New("app QoS conflicts with delay/SQM")
	}
	if (enabled || ownsQueue || app) && isBackupProtectedHostMAC(hncDir, mac) {
		return errors.New("protected host mac")
	}
	return nil
}

// 备份允许只包含一个文件。必须用恢复后的组合校验，避免绕过手动设置时
// 的队列所有权约束。清理延迟、SQM 或应用限速不受原有冲突阻止。
func validateRestoredQueues(dataDir string, files map[string][]byte) error {
	if files["rules.json"] == nil && files["app_limits.json"] == nil {
		return nil
	}
	load := func(name string, dst any) error {
		raw, ok := files[name]
		if !ok {
			var err error
			raw, _, err = readBackupRegular(filepath.Join(dataDir, name), v6BackupMaxBodyBytes)
			if os.IsNotExist(err) {
				return nil
			}
			if err != nil {
				return err
			}
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}
	var apps AppLimitFile
	if err := load("app_limits.json", &apps); err != nil {
		return err
	}
	appMAC := map[string]bool{}
	for _, a := range apps.Items {
		if a.DownMbps > 0 {
			appMAC[canonMAC(a.MAC)] = true
		}
	}
	if len(appMAC) == 0 {
		return nil
	}
	var rules struct{ Devices map[string]map[string]any }
	if err := load("rules.json", &rules); err != nil {
		return err
	}
	for mac, d := range rules.Devices {
		if !appMAC[canonMAC(mac)] {
			continue
		}
		target, err := savedDelayTarget(d)
		if err != nil {
			return fmt.Errorf("rules.json %s: %w", mac, err)
		}
		if target.active() || anyToRuleBool(d["sqm_enabled"]) {
			return fmt.Errorf("%s 的应用限速与弱网或 SQM 冲突，请先关闭其中一项", mac)
		}
	}
	return nil
}

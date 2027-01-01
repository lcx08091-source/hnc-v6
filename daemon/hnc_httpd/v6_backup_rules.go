package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"hnc.io/dpid/dataplan"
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
	app, valid := dataplan.AppQoSFlag(d["app_qos"])
	if _, exists := d["app_qos"]; exists && !valid {
		return errors.New("invalid app_qos")
	}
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
	var apps AppLimitFile
	var err error
	if raw, ok := files["app_limits.json"]; ok {
		apps, err = decodeAppLimits(raw)
	} else {
		apps, err = readAppLimits(filepath.Dir(dataDir))
	}
	if err != nil {
		return fmt.Errorf("应用限速清单读取失败: %w", err)
	}
	if len(apps.Items) == 0 {
		return nil
	}
	raw, ok := files["rules.json"]
	if !ok {
		raw, _, err = readBackupRegular(filepath.Join(dataDir, "rules.json"), v6BackupMaxBodyBytes)
		if os.IsNotExist(err) {
			return checkAppLimitCapacity(apps)
		}
		if err != nil {
			return err
		}
	}
	var rules struct{ Devices map[string]map[string]any }
	if err := json.Unmarshal(raw, &rules); err != nil {
		return fmt.Errorf("rules.json: %w", err)
	}
	exclusive := make(map[string]bool)
	for mac, d := range rules.Devices {
		target, err := savedDelayTarget(d)
		if err != nil {
			return fmt.Errorf("rules.json %s: %w", mac, err)
		}
		if target.active() || anyToRuleBool(d["sqm_enabled"]) {
			exclusive[canonMAC(mac)] = true
		}
	}
	return checkAppLimitPlan(apps, exclusive)
}

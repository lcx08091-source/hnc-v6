package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"hnc.io/dpid/runfs"
)

const backupConflictDir = ".hnc-restore-conflicts"

// 已安全完成回滚，但检测到独立写入。启动可继续；在线导入需明确告知，
// 避免同一个请求又用新备份盖掉刚保留的第三版。
type backupConflictNotice string

func (n backupConflictNotice) Error() string { return string(n) }

func validRestoreDigest(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// 在私有目录中按原文件名和内容摘要留存。跨重启重试只复用完全相同的副本；
// 不跟随链接、不覆盖别的文件，也不把原始配置内容写入日志。
func preserveRestoreConflict(dataDir, name, digest string) error {
	// 第三版必须能由本机读取。旧配置的读取上限可能大于备份单项预算。
	limit := v6BackupMaxBodyBytes
	switch name {
	case "self_policy.json", "dpi_experiment.json", "mac_aliases.json", "thermo_cruise.json":
		limit = backupFileLimit(name)
	case "dpi_user_rules.json":
		limit = dpiUserMaxBytes
	case "app_limits.json", backupTxnFlat:
		limit = appLimitConfigMaxBytes
	}
	raw, _, err := readBackupRegular(filepath.Join(dataDir, name), limit)
	if err != nil || backupDigest(raw) != digest {
		return fmt.Errorf("恢复冲突 %s 的原件已改变或不可读，保留现场", name)
	}
	if name == backupTxnFlat {
		_, err = parseAppLimitFlat(raw)
	} else if v := jsontext.Value(raw); !v.IsValid() || v.Kind() != '{' {
		err = errors.New("无效的 JSON 对象")
	} else {
		switch name {
		case "thermo_cruise.json":
			_, err = decodeThermoConfig(raw, defaultThermoCruiseConfig(), true)
		case "device_names.json":
			_, err = decodeDeviceNames(raw)
		case "app_limits.json":
			_, err = decodeAppLimits(raw)
		case "mac_aliases.json", "dpi_user_rules.json", "device_ident_override.json", "self_policy.json",
			"leakguard_config.json", "vector_express.json", "update_leash.json":
			err = validateBackupFileSemantics(name, raw)
		}
	}
	if err != nil {
		return fmt.Errorf("恢复冲突 %s 的内容异常，保留现场等待核对", name)
	}
	dir := filepath.Join(dataDir, backupConflictDir)
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	if err := backupDirCheck(dir, true); err != nil {
		return err
	}
	path := filepath.Join(dir, name+"."+digest)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if _, err := runfs.PublishSnapshot(path, raw, 0600, nil); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	got, mode, err := readBackupRegular(path, v6BackupMaxBodyBytes)
	if err != nil || mode != 0600 || !bytes.Equal(got, raw) {
		return fmt.Errorf("恢复冲突 %s 的副本校验失败，保留现场", name)
	}
	return nil
}

// 不能在 JSON 锁内反向获取 appLimitMu。仅在源文件和脚本清单均通过
// 解析且表达相同配置时保留这一对，否则整对还原并留下第三版副本。
func coherentRestoreAppLimits(dataDir string) bool {
	raw, _, err := readBackupRegular(filepath.Join(dataDir, "app_limits.json"), appLimitConfigMaxBytes)
	if err != nil {
		return false
	}
	f, err := decodeAppLimits(raw)
	if err != nil {
		return false
	}
	raw, _, err = readBackupRegular(filepath.Join(dataDir, backupTxnFlat), appLimitConfigMaxBytes)
	if err != nil {
		return false
	}
	flat, err := parseAppLimitFlat(raw)
	return err == nil && sameActiveAppLimits(f, flat)
}

type backupUndoPlan struct {
	current   map[string]string
	keep      map[string]bool
	conflicts []string
}

// 先核对整个清单、留存第三版并同步，再开始撤销。任一检查失败时，
// pending 及尚未回滚的原件都保留，修复介质或权限后可再次执行。
func planBackupUndo(dataDir string, items []backupTxnItem) (*backupUndoPlan, error) {
	p := &backupUndoPlan{current: make(map[string]string, len(items)), keep: map[string]bool{}}
	last := ""
	limits := false
	for _, it := range items {
		if !allowedRestoreTarget(it.Name) || it.Name <= last || !validRestoreDigest(it.After) || it.Before != "" && !validRestoreDigest(it.Before) {
			return nil, fmt.Errorf("invalid restore item %q", it.Name)
		}
		last = it.Name
		current, err := backupCurrent(filepath.Join(dataDir, it.Name))
		if err != nil {
			return nil, err
		}
		p.current[it.Name] = current
		if current == it.Before || current == it.After {
			continue
		}
		p.conflicts = append(p.conflicts, it.Name)
		switch it.Name {
		case backupTxnFlat, "app_limits.json":
			limits = true
		case "rules.json", "limit_policies.json", backupLocalCtlState:
			// 规则和策略控制状态必须一起撤销，不混用不同代次。
		default:
			p.keep[it.Name] = true
		}
	}
	if limits && coherentRestoreAppLimits(dataDir) {
		p.keep[backupTxnFlat], p.keep["app_limits.json"] = true, true
	}
	for _, it := range items {
		if p.keep[it.Name] || p.current[it.Name] == it.Before || it.Before == "" {
			continue
		}
		old, err := backupCurrent(filepath.Join(dataDir, backupTxnDir, "old."+it.Name))
		if err != nil || old != it.Before {
			return nil, fmt.Errorf("invalid restore preimage for %s", it.Name)
		}
	}
	for _, name := range p.conflicts {
		if err := preserveRestoreConflict(dataDir, name, p.current[name]); err != nil {
			return nil, err
		}
	}
	if len(p.conflicts) > 0 {
		if err := syncBackupDir(filepath.Join(dataDir, backupConflictDir)); err != nil {
			return nil, err
		}
		if err := syncBackupDir(dataDir); err != nil {
			return nil, err
		}
	}
	return p, nil
}

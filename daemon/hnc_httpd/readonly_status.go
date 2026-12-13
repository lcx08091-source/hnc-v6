package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// 只读接口共用运行目录的边界。devices.json 与看门狗 native.go 的读取上限一致；
// 能力文件与 readRuntimeCapabilities 一致。保留大型 DPI、应用域名等历史快照。
const (
	statusDevicesMaxBytes = 16 << 20
	statusCapsMaxBytes    = 1 << 20
)

func statusJSONLimit(path string) int64 {
	switch filepath.Base(path) {
	case billingRules:
		return controlRulesMaxBytes
	case billingPhone:
		return v6BackupMaxBodyBytes
	case "devices.json":
		return statusDevicesMaxBytes
	case "capabilities.json", "qdisc_caps.json", "watchdog_actions.json", "activity.json", "power_stats.json":
		return statusCapsMaxBytes
	default:
		return 16 << 20
	}
}

// 运行目录由服务初始化。对 data、run 等直接父目录和末级文件都不接受软链。
// 对命中缓存、仅观察文件变更的调用方，也须先查普通文件和上限。
func statusFileInfo(path string, limit int64) (os.FileInfo, error) {
	if err := backupDirCheck(filepath.Dir(path), false); err != nil {
		return nil, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, fmt.Errorf("invalid status file or too large: %s", filepath.Base(path))
	}
	return st, nil
}

func readStatusFile(path string, limit int64) ([]byte, error) {
	if err := backupDirCheck(filepath.Dir(path), false); err != nil {
		return nil, err
	}
	raw, _, err := readBackupRegular(path, limit)
	return raw, err
}

func sameStatusFile(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

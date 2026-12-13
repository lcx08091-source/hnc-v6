package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// 仅限升级哨兵调用，运行时已持 httpd 单实例锁。固定目录和文件白名单，
// 不接受外部路径、URL 或命令，也不启动 server 和网络同步脚本。
const rollbackManifest = "manifest.sha256"

func rollbackConfig(hncDir, mode string) error {
	if !filepath.IsAbs(hncDir) || filepath.Clean(hncDir) != hncDir {
		return errors.New("invalid rollback root")
	}
	parent := ".prev"
	switch mode {
	case "snapshot":
		parent = ".prev.tmp"
	case "restore":
	default:
		return errors.New("invalid rollback mode")
	}
	root := filepath.Join(hncDir, parent)
	for _, d := range []string{hncDir, filepath.Join(hncDir, "data"), root} {
		if err := backupDirCheck(d, false); err != nil {
			return err
		}
	}
	dir := filepath.Join(root, "data_cfg")
	if mode == "snapshot" {
		rulesStore.mu.Lock()
		defer rulesStore.mu.Unlock()
		unlock, err := acquireCrossProcJSONLock(hncDir)
		if err != nil {
			return err
		}
		defer unlock()
		// 升级前不能用导出接口的全新安装示例规则代替丢失的本地配置。
		if _, _, err := readBackupRegular(filepath.Join(hncDir, "data", "rules.json"), v6BackupMaxSingleFile); err != nil {
			return err
		}
		bundle, err := ExportBackupBundle(hncDir)
		if err != nil {
			return err
		}
		// 兼容旧版私有快照中两个使用旧文件名的数据项。
		for old, current := range v6BackupLegacyKeyMap {
			if bundle.Files[old] != nil || bundle.Files[current] != nil {
				continue
			}
			raw, _, err := readBackupRegular(filepath.Join(hncDir, "data", old), v6BackupMaxSingleFile)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			b, err := canonicalCompactJSON(raw)
			if err != nil {
				return err
			}
			bundle.Files[old] = b
		}
		files := make(map[string][]byte, len(bundle.Files))
		var size int64
		for name, raw := range bundle.Files {
			size += int64(len(raw))
			if size > v6BackupMaxBodyBytes {
				return errors.New("rollback data too large")
			}
			files[name] = raw
		}
		bundle.SHA256, bundle.FileSHA256 = computeBackupManifestSHA256(files)
		bundle.FileCount = len(files)
		if _, err = validateBackupBundleWithDir(hncDir, bundle); err != nil {
			return err
		}
		if err = validateRestoredQueues(filepath.Join(hncDir, "data"), files); err != nil {
			return err
		}
		if warn := backupPolicyWarning(bundle); warn != "" {
			log.Printf("rollback: %s", warn)
		}
		if err = os.Mkdir(dir, 0700); err != nil {
			return err
		}
		for name, raw := range files {
			if err = writeFreshSyncedFile(filepath.Join(dir, name), raw, 0600); err != nil {
				return err
			}
		}
		if err = writeFreshSyncedFile(filepath.Join(dir, rollbackManifest), []byte(bundle.SHA256+"\n"), 0600); err != nil {
			return err
		}
		if err = syncBackupDir(dir); err != nil {
			return err
		}
		return syncBackupDir(root)
	}

	if err := backupDirCheck(dir, true); err != nil {
		return err
	}
	digest, _, err := readBackupRegular(filepath.Join(dir, rollbackManifest), 65)
	if err != nil {
		return err
	}
	bundle := V6BackupBundle{SchemaVersion: v6BackupSchemaVersion, Files: map[string]json.RawMessage{}, SHA256: strings.TrimSpace(string(digest))}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) > 65 {
		return errors.New("too many rollback files")
	}
	var size int64
	for _, entry := range entries {
		name := entry.Name()
		if name == rollbackManifest {
			continue
		}
		if !isAllowedBackupConfigName(name) {
			return fmt.Errorf("invalid rollback config %q", name)
		}
		raw, _, err := readBackupRegular(filepath.Join(dir, name), v6BackupMaxSingleFile)
		if err != nil {
			return err
		}
		size += int64(len(raw))
		if size > v6BackupMaxBodyBytes {
			return errors.New("rollback data too large")
		}
		bundle.Files[name] = raw
	}
	if bundle.Files["rules.json"] == nil {
		return errors.New("rollback rules missing")
	}
	canon, err := validateBackupBundleWithDir(hncDir, bundle)
	if err != nil {
		return err
	}
	_, err = restoreBackupFiles(hncDir, canon, false)
	return err
}

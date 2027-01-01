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
		files, err := rollbackSnapshotFiles(hncDir)
		if err != nil {
			return err
		}
		return writeRollbackConfig(root, files)
	}

	canon, err := readRollbackConfig(hncDir, dir)
	if err != nil || canon == nil {
		return err
	}
	_, err = restoreBackupFiles(hncDir, canon, false)
	return err
}

// 调用方持有配置锁。普通启动快照和显式降级准备必须使用同一套
// 手动限速投影、脱敏、旧键兼容和配置校验。
func rollbackSnapshotFiles(hncDir string) (map[string][]byte, error) {
	// 旧安装可能尚未生成 rules.json。不要把导出接口的默认示例当成
	// 来自旧版的配置，回滚时也不能因此清空升级后才保存的手动规则。
	_, _, rulesErr := readBackupRegular(filepath.Join(hncDir, "data", "rules.json"), v6BackupMaxSingleFile)
	if rulesErr != nil && !os.IsNotExist(rulesErr) {
		return nil, rulesErr
	}
	bundle, err := ExportBackupBundle(hncDir)
	if err != nil {
		return nil, err
	}
	if os.IsNotExist(rulesErr) {
		delete(bundle.Files, "rules.json")
	}
	// 兼容旧版私有快照中两个使用旧文件名的数据项。
	for old, current := range v6BackupLegacyKeyMap {
		if bundle.Files[old] != nil || bundle.Files[current] != nil {
			continue
		}
		raw, _, err := readBackupRegular(filepath.Join(hncDir, "data", old), backupFileLimit(old))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		b, err := canonicalBackupFile(old, raw)
		if err != nil {
			return nil, err
		}
		bundle.Files[old] = b
	}
	files := make(map[string][]byte, len(bundle.Files))
	var size int64
	for name, raw := range bundle.Files {
		size += int64(len(raw))
		if size > v6BackupMaxBundleBytes {
			return nil, errors.New("rollback data too large")
		}
		files[name] = raw
	}
	bundle.SHA256, bundle.FileSHA256 = computeBackupManifestSHA256(files)
	bundle.FileCount = len(files)
	if len(files) > 0 {
		if _, err = validateBackupBundleWithDir(hncDir, bundle); err != nil {
			return nil, err
		}
	}
	if err = validateRestoredQueues(filepath.Join(hncDir, "data"), files); err != nil {
		return nil, err
	}
	if warn := backupPolicyWarning(bundle); warn != "" {
		log.Printf("rollback: %s", warn)
	}
	return files, nil
}

// 只读校验，不能通过试恢复验证另一份快照。
func readRollbackConfig(hncDir, dir string) (map[string][]byte, error) {
	if err := backupDirCheck(dir, true); err != nil {
		return nil, err
	}
	digest, _, err := readBackupRegular(filepath.Join(dir, rollbackManifest), 65)
	if err != nil {
		return nil, err
	}
	bundle := V6BackupBundle{SchemaVersion: v6BackupSchemaVersion, Files: map[string]json.RawMessage{}, SHA256: strings.TrimSpace(string(digest))}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) > 65 {
		return nil, errors.New("too many rollback files")
	}
	var size int64
	for _, entry := range entries {
		name := entry.Name()
		if name == rollbackManifest {
			continue
		}
		if !isAllowedBackupConfigName(name) {
			return nil, fmt.Errorf("invalid rollback config %q", name)
		}
		raw, _, err := readBackupRegular(filepath.Join(dir, name), backupFileLimit(name))
		if err != nil {
			return nil, err
		}
		size += int64(len(raw))
		if size > v6BackupMaxBundleBytes {
			return nil, errors.New("rollback data too large")
		}
		bundle.Files[name] = raw
	}
	if len(bundle.Files) == 0 {
		// 只有制作时即没有配置的 SHA256 空清单才可跳过文件恢复。
		empty, _ := computeBackupManifestSHA256(nil)
		if bundle.SHA256 != empty {
			return nil, errors.New("rollback configuration missing")
		}
		return nil, nil
	}
	canon, err := validateBackupBundleWithDir(hncDir, bundle)
	if err != nil {
		return nil, err
	}
	return canon, nil
}

func writeRollbackConfig(root string, files map[string][]byte) error {
	dir := filepath.Join(root, "data_cfg")
	digest, _ := computeBackupManifestSHA256(files)
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for name, raw := range files {
		if err := writeFreshSyncedFile(filepath.Join(dir, name), raw, 0600); err != nil {
			return err
		}
	}
	if err := writeFreshSyncedFile(filepath.Join(dir, rollbackManifest), []byte(digest+"\n"), 0600); err != nil {
		return err
	}
	if err := syncBackupDir(dir); err != nil {
		return err
	}
	return syncBackupDir(root)
}

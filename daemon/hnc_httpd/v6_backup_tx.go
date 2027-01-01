package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// 一次恢复只使用 data 下的私有目录。pending 落盘前绝不替换目标；
// 目标和目录全部同步后才删除 pending。未完成的事务由同一段回滚代码恢复。
const (
	backupTxnDir    = ".hnc-restore-v1"
	backupTxnMarker = "pending"
	backupTxnFlat   = "app_limits.flat"
)

type backupTxnItem struct {
	Name   string
	Before string // 空表示原文件不存在
	After  string
}

// 普通配置写者须在读取原件前取锁，并在锁内核实是否有待回滚的日志。
// 先取业务锁（如有），之后不能反向获取 rulesStore.mu，也不在锁内调用脚本。
func acquireConfigWriteLock(hncDir string) (func(), error) {
	release, err := acquireCrossProcJSONLock(hncDir)
	if err != nil {
		return nil, err
	}
	if err = checkConfigWriteTarget(hncDir); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// 配置恢复会先替换部分文件。未撤销事务的 pending 标记还在时，不能
// 让普通保存请求将任何一个恢复目标改成第三种内容，阻断下次回滚。
func checkConfigWriteTarget(hncDir string) error {
	dataDir := filepath.Join(hncDir, "data")
	if err := backupDirCheck(dataDir, false); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	tx := filepath.Join(dataDir, backupTxnDir)
	if err := backupDirCheck(tx, true); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if _, err := os.Lstat(filepath.Join(tx, backupTxnMarker)); !os.IsNotExist(err) {
		return errors.New("存在未完成的配置恢复，暂时禁止修改配置")
	}
	return nil
}

func allowedRestoreTarget(name string) bool {
	return isAllowedBackupConfigName(name) || name == backupTxnFlat || name == backupLocalCtlState
}

func backupDirCheck(dir string, private bool) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || private && st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("unsafe restore directory %s", filepath.Base(dir))
	}
	return nil
}

// 不跟随符号链接，也不阻塞在 FIFO。检查文件打开前后身份，限制实际读取量。
func readBackupRegular(path string, maxBytes int64) ([]byte, os.FileMode, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	return readRegularSnapshot(path, before, maxBytes)
}

// 对运行中的配置，复用缓存已取得的文件身份及实际长度，不扩大可接受的
// 读取范围，也不把符号链接、管道或已换代的路径当成正常配置。
func readCurrentConfig(path string, before os.FileInfo) ([]byte, error) {
	if before == nil {
		var err error
		before, err = os.Lstat(path)
		if err != nil {
			return nil, err
		}
	}
	b, _, err := readRegularSnapshot(path, before, before.Size())
	return b, err
}

func readRegularSnapshot(path string, before os.FileInfo, maxBytes int64) ([]byte, os.FileMode, error) {
	if !before.Mode().IsRegular() || before.Size() > maxBytes {
		return nil, 0, fmt.Errorf("invalid file or too large: %s", filepath.Base(path))
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(before, st) {
		return nil, 0, errors.New("restore source changed")
	}
	// 用已打开文件的大小预分配，避免大型状态快照分块增长后再整份复制。
	// 给 ReadFrom 留出探测 EOF 所需的空间。长度变化仍由限长读取和调用方核验。
	var buf bytes.Buffer
	if n := st.Size(); n >= bytes.MinRead && n <= statusDevicesMaxBytes && n <= maxBytes {
		buf.Grow(int(n) + bytes.MinRead)
	}
	_, err = buf.ReadFrom(io.LimitReader(f, maxBytes+1))
	raw := buf.Bytes()
	if err != nil {
		return nil, 0, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, 0, fmt.Errorf("%s too large", filepath.Base(path))
	}
	return raw, st.Mode().Perm(), nil
}

func writeFreshSyncedFile(path string, raw []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	if err = f.Chmod(mode); err == nil {
		if _, err = f.Write(raw); err == nil {
			err = f.Sync()
		}
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func syncBackupDir(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func backupDigest(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func backupCurrent(path string) (string, error) {
	raw, _, err := readBackupRegular(path, v6BackupMaxBodyBytes)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return backupDigest(raw), nil
}

// 目录里若有任何非本模块条目，禁止递归删除。
func checkBackupStage(dir string) ([]os.DirEntry, error) {
	if err := backupDirCheck(dir, true); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		n := e.Name()
		ok := n == backupTxnMarker || n == "manifest.tmp" || (strings.HasPrefix(n, "old.") || strings.HasPrefix(n, "new.")) && allowedRestoreTarget(n[4:])
		if !ok || !e.Type().IsRegular() {
			return nil, fmt.Errorf("unexpected restore entry %q", n)
		}
	}
	return entries, nil
}

func cleanBackupStage(dir string) error {
	entries, err := checkBackupStage(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() == backupTxnMarker {
			return errors.New("unfinished restore must be rolled back")
		}
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return os.Remove(dir)
}

func stageBackupTransaction(dataDir string, files map[string][]byte) ([]backupTxnItem, error) {
	dir := filepath.Join(dataDir, backupTxnDir)
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	active := false
	defer func() {
		if !active {
			if err := cleanBackupStage(dir); err != nil {
				log.Printf("backup stage cleanup: %v", err)
			}
		}
	}()
	names := make([]string, 0, len(files))
	for n := range files {
		if !allowedRestoreTarget(n) || len(files[n]) > int(v6BackupMaxBodyBytes) {
			return nil, fmt.Errorf("invalid restore target %q", n)
		}
		names = append(names, n)
	}
	sort.Strings(names)
	items := make([]backupTxnItem, 0, len(names))
	for _, name := range names {
		entry := backupTxnItem{Name: name, After: backupDigest(files[name])}
		path := filepath.Join(dataDir, name)
		old, mode, err := readBackupRegular(path, v6BackupMaxBodyBytes)
		if err == nil {
			entry.Before = backupDigest(old)
			if err = writeFreshSyncedFile(filepath.Join(dir, "old."+name), old, mode); err != nil {
				return nil, err
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		if err := writeFreshSyncedFile(filepath.Join(dir, "new."+name), files[name], 0600); err != nil {
			return nil, err
		}
		items = append(items, entry)
	}
	payload, err := json.Marshal(items)
	if err != nil {
		return nil, err
	}
	tmp := filepath.Join(dir, "manifest.tmp")
	if err = writeFreshSyncedFile(tmp, payload, 0600); err != nil {
		return nil, err
	}
	if err = syncBackupDir(dir); err != nil {
		return nil, err
	}
	if err = os.Rename(tmp, filepath.Join(dir, backupTxnMarker)); err != nil {
		return nil, err
	}
	active = true
	if err = syncBackupDir(dir); err != nil {
		return nil, err
	}
	if err = syncBackupDir(dataDir); err != nil {
		return nil, err
	}
	return items, nil
}

// commit 与 rollback 共用提交点。pending 删除失败则仍按未完成事务处理。
func finishBackupTransaction(dataDir string) error {
	dir := filepath.Join(dataDir, backupTxnDir)
	if err := syncBackupDir(dataDir); err != nil {
		return err
	}
	if err := syncBackupDir(dir); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, backupTxnMarker)); err != nil {
		return err
	}
	if err := syncBackupDir(dir); err != nil {
		return fmt.Errorf("restore marker sync: %w", err)
	}
	if err := cleanBackupStage(dir); err != nil {
		log.Printf("backup stage cleanup: %v", err)
	}
	return nil
}

// 每次写入前复核版本。合法的外部改动先另存，独立配置保留在线。
// 每次回滚都以当前内容判定，回滚过程再次中断也可继续。
func rollbackBackupLocked(dataDir string) error {
	dir := filepath.Join(dataDir, backupTxnDir)
	if _, err := checkBackupStage(dir); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	raw, _, err := readBackupRegular(filepath.Join(dir, backupTxnMarker), 64<<10)
	if os.IsNotExist(err) {
		return cleanBackupStage(dir)
	}
	if err != nil {
		return err
	}
	var items []backupTxnItem
	if err = jsonv2.Unmarshal(raw, &items, jsonv2.RejectUnknownMembers(true)); err != nil || len(items) == 0 || len(items) > 66 {
		return errors.New("invalid restore journal")
	}
	plan, err := planBackupUndo(dataDir, items)
	if err != nil {
		return err
	}
	for i := len(items) - 1; i >= 0; i-- {
		it := items[i]
		path := filepath.Join(dataDir, it.Name)
		current, err := backupCurrent(path)
		if err != nil || current != plan.current[it.Name] {
			return fmt.Errorf("restore target changed during rollback: %s", it.Name)
		}
		if plan.keep[it.Name] || current == it.Before {
			invalidateJSONCaches(path)
			continue
		}
		if it.Before == "" {
			err = os.Remove(path)
		} else {
			err = os.Rename(filepath.Join(dir, "old."+it.Name), path)
		}
		if err != nil {
			return err
		}
		current, err = backupCurrent(path)
		if err != nil || current != it.Before {
			return fmt.Errorf("rollback verification failed for %s", it.Name)
		}
		invalidateJSONCaches(path)
	}
	rulesStore.cachedSnapshot = nil
	rulesStore.cachedPath = ""
	if err := finishBackupTransaction(dataDir); err != nil {
		return err
	}
	if len(plan.conflicts) > 0 {
		notice := backupConflictNotice(fmt.Sprintf("已撤销中断的恢复。检测到外部改动 %s，原件已另存至 data/%s，请核对后再导入", strings.Join(plan.conflicts, "、"), backupConflictDir))
		log.Print(notice)
		return notice
	}
	return nil
}

// 调用者已持 rulesStore.mu 与跨进程 JSON 锁。
func commitBackupLocked(dataDir string, items []backupTxnItem) (err error) {
	dir := filepath.Join(dataDir, backupTxnDir)
	defer func() {
		if err != nil {
			if undoErr := rollbackBackupLocked(dataDir); undoErr != nil {
				var notice backupConflictNotice
				if errors.As(undoErr, &notice) {
					err = errors.Join(err, notice)
				} else {
					err = errors.Join(err, fmt.Errorf("restore rollback: %w", undoErr))
				}
			}
		}
	}()
	for _, it := range items {
		path := filepath.Join(dataDir, it.Name)
		tmp := filepath.Join(dir, "new."+it.Name)
		before, err := backupCurrent(path)
		if err != nil || before != it.Before {
			return fmt.Errorf("restore target changed: %s", it.Name)
		}
		staged, err := backupCurrent(tmp)
		if err != nil || staged != it.After {
			return fmt.Errorf("invalid staged data: %s", it.Name)
		}
		if before == it.After {
			continue
		}
		if err := os.Rename(tmp, path); err != nil {
			return fmt.Errorf("replace %s: %w", it.Name, err)
		}
		after, err := backupCurrent(path)
		if err != nil || after != it.After {
			return fmt.Errorf("restore verification failed for %s", it.Name)
		}
	}
	// 期间先前已替换的文件也可能被旧版本写者改动。最后再统一核对一次。
	for _, it := range items {
		current, err := backupCurrent(filepath.Join(dataDir, it.Name))
		if err != nil || current != it.After {
			return fmt.Errorf("restore target changed: %s", it.Name)
		}
	}
	return finishBackupTransaction(dataDir)
}

// 守护进程启动读取配置前调用。普通启动只需检查事务目录是否存在。
func recoverInterruptedBackup(hncDir string) error {
	if strings.TrimSpace(hncDir) == "" {
		return errors.New("empty hncDir")
	}
	dataDir := filepath.Join(hncDir, "data")
	if _, err := os.Lstat(filepath.Join(dataDir, backupTxnDir)); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if err := backupDirCheck(dataDir, false); err != nil {
		return err
	}
	rulesStore.mu.Lock()
	defer rulesStore.mu.Unlock()
	release, err := acquireCrossProcJSONLock(hncDir)
	if err != nil {
		return err
	}
	defer release()
	err = rollbackBackupLocked(dataDir)
	var notice backupConflictNotice
	if errors.As(err, &notice) {
		return nil
	}
	return err
}

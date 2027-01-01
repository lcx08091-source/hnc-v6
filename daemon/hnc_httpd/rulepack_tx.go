package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"

	"hnc.io/dpid/output"
)

// 与启动同步共用 etc 目录锁。旧件用硬链接钉住，提交前就能发现不可写的目标、
// 跨挂载点或不支持链接的文件系统。清除旧的超限文件也不需要把原件读入内存。
const rulepackStage = output.RulepackStage

var rpPublishMu sync.RWMutex // 仅在提交和恢复时排斥指纹、启动指纹的读取

type rpChange struct {
	Key         string
	Had, Delete bool
}

func rpTargets(root string) map[string]string {
	return map[string]string{
		"domains":      filepath.Join(rpRulesDir(root), rulepackImportedFile),
		"fingerprints": fpImportedPath(root),
		"startup":      startupImportedPath(root),
	}
}

func rpTxnDir(root string) string { return filepath.Join(root, "etc", rulepackStage) }

func rpLock(root string) (func(), error) {
	release, err := output.LockRuleDirectory(rpRulesDir(root))
	if err != nil {
		return nil, err
	}
	if err := rpRecover(root); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func recoverInterruptedRulepack(root string) error {
	if _, err := os.Lstat(rpTxnDir(root)); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	release, err := rpLock(root)
	if err == nil {
		release()
	}
	return err
}

func rpRegular(path string) (os.FileInfo, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s 不是普通文件", filepath.Base(path))
	}
	return st, nil
}

func rpMatches(path string, st os.FileInfo) bool {
	a, err := rpRegular(path)
	return err == nil && (a == nil && st == nil || a != nil && st != nil && os.SameFile(a, st))
}

// 中断后只清理已知的普通暂存文件。目录被占用或内容不符时保留现场。
func rpCleanStage(root string) error {
	dir := rpTxnDir(root)
	items, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	valid := map[string]bool{"journal": true}
	for key := range rpTargets(root) {
		for _, prefix := range []string{"new.", "old.", "publish.", "undo."} {
			valid[prefix+key] = true
		}
	}
	for _, e := range items {
		if !valid[e.Name()] || !e.Type().IsRegular() {
			return errors.New("规则包暂存目录内容异常，已保留现场")
		}
	}
	for _, e := range items {
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return os.Remove(dir)
}

func rpReady(root string) bool {
	return output.CheckRulepackReady(rpRulesDir(root)) == nil
}

// 只有存在 pending 的事务需要回滚。每次先核对整个计划，遇到第三种内容不覆盖。
func rpRecover(root string) error {
	dir := rpTxnDir(root)
	if err := backupDirCheck(dir, true); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	raw, _, err := readBackupRegular(filepath.Join(dir, "pending"), 4096)
	if os.IsNotExist(err) {
		return rpCleanStage(root)
	}
	if err != nil {
		return err
	}
	var changes []rpChange
	targets := rpTargets(root)
	if json.Unmarshal(raw, &changes) != nil || len(changes) == 0 || len(changes) > len(targets) {
		return errors.New("规则包事务日志损坏，已保留原件")
	}
	seen := map[string]bool{}
	for _, c := range changes {
		if targets[c.Key] == "" || seen[c.Key] || !c.Had && c.Delete {
			return errors.New("规则包事务目标无效")
		}
		seen[c.Key] = true
	}
	rpPublishMu.Lock()
	defer rpPublishMu.Unlock()
	return rpFinish(root, changes, true)
}

func rpFinish(root string, changes []rpChange, rollback bool) error {
	dir := rpTxnDir(root)
	targets := rpTargets(root)
	for _, c := range changes {
		path := targets[c.Key]
		old, err := rpRegular(filepath.Join(dir, "old."+c.Key))
		if err != nil || (old != nil) != c.Had {
			return fmt.Errorf("规则包原件异常 %s", c.Key)
		}
		newFile, err := rpRegular(filepath.Join(dir, "new."+c.Key))
		if err != nil || (newFile == nil) != c.Delete {
			return fmt.Errorf("规则包候选异常 %s", c.Key)
		}
		if rollback && c.Had && !rpMatches(path, old) && !rpMatches(filepath.Join(dir, "undo."+c.Key), old) {
			return fmt.Errorf("规则包回滚原件异常 %s", c.Key)
		}
		if !rpMatches(path, newFile) && (!rollback || !rpMatches(path, old)) {
			return fmt.Errorf("规则包文件已变化，保留现场 %s", c.Key)
		}
	}
	if rollback {
		for _, c := range changes {
			path := targets[c.Key]
			old := filepath.Join(dir, "old."+c.Key)
			prior, _ := rpRegular(old)
			if rpMatches(path, prior) {
				continue
			}
			if c.Had {
				// undo 在发布前已创建。回滚中断后可据目标的文件身份继续。
				if err := os.Rename(filepath.Join(dir, "undo."+c.Key), path); err != nil {
					return err
				}
			} else if err := os.Remove(path); err != nil {
				return err
			}
			if !rpMatches(path, prior) {
				return fmt.Errorf("规则包回滚核对失败 %s", c.Key)
			}
		}
	}
	for _, c := range changes {
		if err := syncBackupDir(filepath.Dir(targets[c.Key])); err != nil {
			return err
		}
	}
	if err := os.Remove(filepath.Join(dir, "pending")); err != nil {
		return err
	}
	if err := syncBackupDir(dir); err != nil {
		log.Printf("规则包已提交，事务标记同步失败: %v", err)
	}
	if err := rpCleanStage(root); err != nil {
		log.Printf("规则包事务清理失败: %v", err)
	}
	return nil
}

// 调用时已持有发布锁。先写完全部候选和回滚材料，再发布指纹，最后替换分类器读的域名分包。
func rpCommit(root string, updates map[string][]byte) (err error) {
	if len(updates) == 0 {
		return nil
	}
	dir := rpTxnDir(root)
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	pending := false
	var changes []rpChange
	defer func() {
		if pending {
			defer rpPublishMu.Unlock()
		}
		if err == nil {
			return
		}
		if !pending {
			_ = rpCleanStage(root)
			return
		}
		if undo := rpFinish(root, changes, true); undo != nil {
			err = errors.Join(err, fmt.Errorf("规则包回滚未完成，请保留现场并重试: %w", undo))
		}
	}()
	targets := rpTargets(root)
	for _, key := range []string{"fingerprints", "startup", "domains"} {
		raw, ok := updates[key]
		if !ok {
			continue
		}
		path := targets[key]
		parent := filepath.Dir(path)
		if err := os.MkdirAll(parent, 0755); err != nil {
			return err
		}
		if err := backupDirCheck(parent, false); err != nil {
			return err
		}
		st, err := rpRegular(path)
		if err != nil {
			return err
		}
		if raw == nil && st == nil {
			continue
		}
		if st != nil {
			for _, prefix := range []string{"old.", "undo."} {
				if err := os.Link(path, filepath.Join(dir, prefix+key)); err != nil {
					return err
				}
			}
		}
		if raw != nil {
			fresh := filepath.Join(dir, "new."+key)
			mode := os.FileMode(0600)
			if key == "domains" {
				mode = 0644
			}
			if err := writeFreshSyncedFile(fresh, raw, mode); err != nil {
				return err
			}
			if err := os.Link(fresh, filepath.Join(dir, "publish."+key)); err != nil {
				return err
			}
		}
		changes = append(changes, rpChange{Key: key, Had: st != nil, Delete: raw == nil})
	}
	if len(changes) == 0 {
		return os.Remove(dir)
	}
	journal, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	if err := writeFreshSyncedFile(filepath.Join(dir, "journal"), journal, 0600); err != nil {
		return err
	}
	if err := syncBackupDir(dir); err != nil {
		return err
	}
	if err := syncBackupDir(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(dir, "journal"), filepath.Join(dir, "pending")); err != nil {
		return err
	}
	rpPublishMu.Lock()
	pending = true
	if err := syncBackupDir(dir); err != nil {
		return err
	}
	for _, c := range changes {
		path := targets[c.Key]
		old, err := rpRegular(filepath.Join(dir, "old."+c.Key))
		if err != nil || (old != nil) != c.Had || !rpMatches(path, old) {
			return fmt.Errorf("发布期间 %s 发生变化", c.Key)
		}
		if c.Delete {
			err = os.Remove(path)
		} else {
			err = os.Rename(filepath.Join(dir, "publish."+c.Key), path)
		}
		if err != nil {
			return err
		}
		after, err := rpRegular(filepath.Join(dir, "new."+c.Key))
		if err != nil || (after == nil) != c.Delete || !rpMatches(path, after) {
			return fmt.Errorf("规则包核对失败 %s", c.Key)
		}
	}
	return rpFinish(root, changes, false)
}

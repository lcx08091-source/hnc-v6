package alert

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"hnc.io/dpid/runfs"
)

var ErrClearPartial = errors.New("清空告警仅部分生效，请重新读取")

// 在同目录准备两份替换文件。日志最后发布，日志准备文件是否还在就是恢复依据。
// 旧已读文件直接改名保留，回滚不需要再分配数据空间。run 是 tmpfs，重启时整组一起失效。
type alertReplacement struct {
	log, seen                   string
	logNext, seenNext, seenPrev string
}

func alertFiles(cfg Config) alertReplacement {
	log, seen := alertsPathFromCfg(cfg), seenPathFromCfg(cfg)
	return alertReplacement{log: log, seen: seen, logNext: log + ".clear-next", seenNext: seen + ".clear-next", seenPrev: seen + ".clear-prev"}
}

func alertFileExists(path string) (bool, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !runfs.ValidRegular(st) {
		return false, fmt.Errorf("告警文件类型无效: %s", filepath.Base(path))
	}
	return true, nil
}

// 仅在持有日志文件锁时调用。先恢复或丢弃旧已读，再删除准备文件。
// 回滚中断时保留判断提交状态所需的文件，下次读取、确认或清空仍可重试。
func (p alertReplacement) recoverLocked() error {
	backup, err := alertFileExists(p.seenPrev)
	if err != nil {
		return err
	}
	pending, err := alertFileExists(p.logNext)
	if err != nil {
		return err
	}
	if backup {
		if pending {
			err = os.Rename(p.seenPrev, p.seen)
		} else {
			err = os.Remove(p.seenPrev)
		}
		if err != nil {
			return errors.Join(ErrClearPartial, err)
		}
	}
	if staged, err := alertFileExists(p.seenNext); err != nil {
		return err
	} else if staged {
		if err := os.Remove(p.seenNext); err != nil {
			return err
		}
	}
	if pending {
		return os.Remove(p.logNext)
	}
	return nil
}

// 普通读取不创建锁文件，遇到未收尾的清空才取锁。调用方持有 seenMu。
func recoverAlertClear(cfg Config) error {
	p := alertFiles(cfg)
	if p.log == "" {
		return nil
	}
	_, logErr := os.Lstat(p.logNext)
	_, seenErr := os.Lstat(p.seenPrev)
	if os.IsNotExist(logErr) && os.IsNotExist(seenErr) {
		return nil
	}
	return withAlertsFileFlockLocked(p.log, p.recoverLocked)
}

func withAlertWriteLocked(cfg Config, fn func() error) error {
	p := alertFiles(cfg)
	if p.log == "" || p.seen == "" || p.log == p.seen {
		return errors.New("告警文件路径无效")
	}
	return withAlertsFileFlockLocked(p.log, func() error {
		if err := p.recoverLocked(); err != nil {
			return err
		}
		return fn()
	})
}

func (p alertReplacement) replaceLocked(log []byte, ids []string) (err error) {
	if err := os.MkdirAll(filepath.Dir(p.seen), 0o755); err != nil {
		return err
	}
	if _, err := alertFileExists(p.log); err != nil {
		return err
	}
	hasSeen, err := alertFileExists(p.seen)
	if err != nil {
		return err
	}
	seen, err := json.Marshal(SeenFile{IDs: ids})
	if err != nil {
		return err
	}
	if err := writeFileAtomic(p.logNext, log); err != nil {
		return err
	}
	defer func() {
		if cleanupErr := p.recoverLocked(); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
	}()
	if err := writeFileAtomic(p.seenNext, seen); err != nil {
		return err
	}
	if hasSeen {
		if err := os.Rename(p.seen, p.seenPrev); err != nil {
			return err
		}
	}
	if err := os.Rename(p.seenNext, p.seen); err != nil {
		return err
	}
	return os.Rename(p.logNext, p.log)
}

// Clear 与追加、已读确认和部分清理互斥。准备失败时两份原文件都保持不变。
func Clear(cfg Config) error {
	alertsAppendMu.Lock()
	defer alertsAppendMu.Unlock()
	seenMu.Lock()
	defer seenMu.Unlock()
	return withAlertWriteLocked(cfg, func() error {
		return alertFiles(cfg).replaceLocked(nil, []string{})
	})
}

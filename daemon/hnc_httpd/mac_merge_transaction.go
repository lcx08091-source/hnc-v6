package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"
)

type fileSnap struct {
	path    string
	data    []byte
	existed bool
	mode    os.FileMode
}

func (f fileSnap) restore() error {
	if !f.existed {
		if err := os.Remove(f.path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	mode := f.mode
	if mode == 0 {
		mode = 0600
	}
	if err := writeFileAtomicWithPerm(f.path, f.data, mode); err != nil {
		return err
	}
	got, err := mergeSnapshot(f.path)
	if err != nil {
		return err
	}
	if !got.existed || !reflect.DeepEqual(got.data, f.data) {
		return fmt.Errorf("%s 快照恢复读回失败", filepath.Base(f.path))
	}
	return nil
}

type mergeStep struct {
	name string
	do   func() error
	undo func() // 只撤销本步已经做了的部分; 可在 do 失败后调用
}

// 配置可能在网络脚本执行期间被外部管理器更新。保存前和回退前
// 均要求仍是自己核对过的完整版本，不能把第三方的新修改当作空文件。
type mergeWrite struct {
	before  fileSnap
	written []byte
}

func (m mergeWrite) undo(dir string) error {
	if m.before.path == "" {
		return nil
	}
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	cur, err := filterConfigBytes(dir, m.before.path, false)
	if err != nil {
		return err
	}
	if bytes.Equal(cur, m.before.data) {
		return nil
	}
	if !bytes.Equal(cur, m.written) {
		return errors.New("迁移后配置已变化，未覆盖新版本")
	}
	if err := m.before.restore(); err != nil {
		return err
	}
	cur, err = filterConfigBytes(dir, m.before.path, m.before.existed)
	if err != nil || !bytes.Equal(cur, m.before.data) {
		return errors.New("回退配置读回失败")
	}
	return nil
}

func writeMergeConfig(dir, path string, previous *[]byte, value any) (mergeWrite, error) {
	var marker mergeWrite
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return marker, err
	}
	switch path {
	case appControlsPath(dir):
		_, err = decodeAppControls(b)
	case connBlocksPath(dir):
		_, err = decodeConnBlocks(b)
	case filepath.Join(dir, deviceNamesRelPath):
		names, ok := value.(map[string]string)
		if !ok {
			return marker, errors.New("设备名称格式错误")
		}
		b, err = encodeDeviceNames(names)
	case identOverridePath(dir):
		if _, ok := value.(map[string]map[string]any); !ok {
			return marker, errors.New("设备识别纠正格式错误")
		}
	default:
		return marker, errors.New("不支持的迁移目标")
	}
	if err != nil {
		return marker, err
	}
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return marker, err
	}
	defer unlock()
	before, err := mergeSnapshot(path)
	if err != nil {
		return marker, err
	}
	if before.existed != (*previous != nil) || !bytes.Equal(before.data, *previous) {
		return marker, errors.New("迁移前配置已变化，已保留原件")
	}
	marker = mergeWrite{before: before, written: b}
	if err := commitFilterConfig(dir, path, *previous, b); err != nil {
		return marker, err
	}
	*previous = b
	return marker, nil
}

// 每次合并独占一条有序步骤链。回滚警告随失败返回，待同步回执和迁移项只在别名提交后公布。
type mergeTransaction struct {
	dir               string
	ops               mergeOps
	steps             []mergeStep
	migrated          map[string]bool
	warnings, pending []string
	rollbackConnSync  bool
}

func (tx *mergeTransaction) warn(format string, args ...any) {
	tx.warnings = append(tx.warnings, fmt.Sprintf(format, args...))
}

// 名称、纠正、应用控制和连接封锁均按原版本写入。即使写后核验或同步失败，
// 也要保留本步取得的写入凭据，回退须重新持有与写入时相同的模块锁。
func (tx *mergeTransaction) stageConfig(name string, mu *sync.Mutex, write func() (mergeWrite, error)) {
	var change mergeWrite
	tx.steps = append(tx.steps, mergeStep{name: name, do: func() error {
		if mu != nil {
			mu.Lock()
			defer mu.Unlock()
		}
		var err error
		change, err = write()
		if err == nil && change.before.path != "" {
			tx.migrated[name] = true
		}
		return err
	}, undo: func() {
		if mu != nil {
			mu.Lock()
			defer mu.Unlock()
		}
		if err := change.undo(tx.dir); err != nil {
			tx.warn("%v", err)
		}
	}})
}

func (tx *mergeTransaction) commit(from, to string) error {
	for i, step := range tx.steps {
		var err error
		if macMergeFailStep == step.name {
			err = errors.New("injected failure")
		} else {
			err = step.do()
		}
		if err == nil {
			continue
		}
		// 失败的那一步也可能已部分落盘，必须从它开始倒退。
		for j := i; j >= 0; j-- {
			tx.steps[j].undo()
		}
		// 先回退 app_controls 和 conn_blocks，再从同一版输入重建派生封锁。
		if tx.rollbackConnSync {
			connBlockMu.Lock()
			if err := tx.ops.syncConnBlocks(); err != nil {
				tx.warn("派生封锁恢复未确认")
			}
			connBlockMu.Unlock()
		}
		auditLog(tx.dir, macMergeAuditTID, "device_merge_rollback",
			map[string]string{"from_mac": from, "to_mac": to, "failed_step": step.name}, "error", err.Error())
		detail := "步骤 " + step.name + " 失败: " + err.Error()
		if len(tx.warnings) == 0 {
			detail += "，已回滚"
		}
		return &mergeErr{"merge failed", detail}
	}
	// 提交成功才发布待同步回执。清理来源时不再持有各步的回退快照。
	tx.warnings = append(tx.warnings, tx.pending...)
	tx.steps = nil
	return nil
}

// 别名提交前，先从迁移后的实际配置生成指纹并保存可拆分快照。
// 只有别名写入闭包在控制器持锁期间运行，归档锁和控制器锁互不嵌套。
func (tx *mergeTransaction) stageArchiveAndAlias(s *server, a *macMergeArchive, now time.Time) {
	var archive, alias fileSnap
	tx.steps = append(tx.steps, mergeStep{name: "mac_merge_archives", do: func() error {
		if a.resume {
			return nil // 重试发布别名时保留首次移交的完整快照。
		}
		var err error
		a.AutoTarget, err = s.mergeFingerprint(a, true)
		if err != nil {
			return err
		}
		archive, err = stageMergeArchive(tx.dir, a, now.Unix())
		return err
	}, undo: func() {
		if archive.path == "" {
			return
		}
		macArchiveMu.Lock()
		defer macArchiveMu.Unlock()
		if err := archive.restore(); err != nil {
			tx.warn("归档: %v", err)
		}
	}})

	tx.steps = append(tx.steps, mergeStep{name: "mac_aliases", do: func() error {
		err := s.commitMergeLedger(a, now, false, func() error {
			var err error
			alias, err = commitMACAliasStep(tx.dir, a.FromMAC, a.ToMAC, now.Unix())
			return err
		})
		if errors.Is(err, errMergeLedgerRollback) {
			tx.warn("%v", err)
		}
		if err != nil {
			return err
		}
		tx.migrated["mac_aliases"] = true
		if a.FromSnap.CtlState != nil {
			tx.migrated["limit_ctl_state"] = true
		}
		return nil
	}, undo: func() {
		if err := undoMACAliasStep(alias); err != nil {
			tx.warn("别名: %v", err)
		}
	}})
}

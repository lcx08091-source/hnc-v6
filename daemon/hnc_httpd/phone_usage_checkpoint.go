package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// 日账和采样计数器是同一笔提交。先写带本轮脏日快照的临时状态；
// 日账全部替换成功后再把它改名为正式状态。正常路径仍只写一次状态，
// 重启时只有未完成的 .pending 需要重放，正式状态中的快照一律不重放。
func puReadState(hncDir string) (*puState, error) {
	path := puStatePath(hncDir)
	b, err := os.ReadFile(path + ".pending")
	pending := !os.IsNotExist(err)
	if !pending {
		b, err = os.ReadFile(path)
		if os.IsNotExist(err) {
			// 正常冷启动时 tmpfs 已清空。此文件只在确有未落盘日账时携带快照。
			b, err = os.ReadFile(puBootPath(hncDir))
			if os.IsNotExist(err) {
				return nil, nil // 首次安装
			}
			pending = true
		}
	}
	if err != nil {
		return nil, err
	}
	var st puState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	if !pending {
		st.Days = nil
	}
	for _, d := range st.Days {
		if d == nil || !puIsAllDigits8(d.Date) {
			return nil, fmt.Errorf("无效的待恢复账单日期")
		}
		d.normalize(d.Date)
	}
	return &st, nil
}

func puBootPath(hncDir string) string {
	return filepath.Join(hncDir, "data", "phone_usage_boot.json")
}

// 保持每分钟的状态写在 run，不把网卡计数长期复制到闪存。
// 若日账替换失败而 data 仍可写，临时保留待恢复日账，重试成功后缩回启动标记。
func (e *puEngine) recordBootLocked(now time.Time) error {
	uncommitted := len(e.pendingDays) > 0 || e.dirty
	if e.bootRecorded && !uncommitted {
		return nil
	}
	e.bootRecorded = false
	marker := puState{BootID: e.bootID, Fired: e.fired, At: now.Unix()}
	if uncommitted {
		marker.Days = e.unsavedDaysLocked()
		marker.Counters = e.prev
	}
	b, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	if err = writeFileAtomicWithPerm(puBootPath(e.hncDir), b, 0600); err != nil {
		return err
	}
	e.bootRecorded = !uncommitted
	return nil
}

func (e *puEngine) unsavedDaysLocked() []*puDay {
	snaps := e.snapshotPendingDaysLocked()
	if e.day != nil && e.dirty {
		snaps = append(snaps, e.day.clone())
	}
	return snaps
}

// 调用者持 e.mu。告警只更新去重标志时也要保存未提交的日账，不能
// 单独推进计数器。返回的快照由 persist 在查询锁外写入各自的日期文件。
func (e *puEngine) saveStateLocked(now time.Time) ([]*puDay, error) {
	cut := now.AddDate(0, -3, 0).Unix()
	for k, ts := range e.fired {
		if ts < cut {
			delete(e.fired, k)
		}
	}
	snaps := e.unsavedDaysLocked()
	st := puState{BootID: e.bootID, At: now.Unix(), Counters: e.prev, Fired: e.fired, Days: snaps}
	b, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	path := puStatePath(e.hncDir)
	if err = puWriteAtomic(path+".pending", b); err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		err = os.Rename(path+".pending", path)
	}
	return snaps, err
}

func (e *puEngine) persist(now time.Time) (result error) {
	e.mu.Lock()
	if !e.loaded {
		e.mu.Unlock()
		return fmt.Errorf("流量基线未就绪")
	}
	defer func() {
		e.mu.Lock()
		bootErr := e.recordBootLocked(now)
		e.mu.Unlock()
		if result == nil {
			result = bootErr
		}
	}()
	snaps, err := e.saveStateLocked(now)
	e.mu.Unlock()
	if err != nil || len(snaps) == 0 {
		return err
	}
	for _, snap := range snaps {
		if saveErr := puSaveDay(e.hncDir, snap); saveErr != nil {
			if err == nil {
				err = saveErr
			}
			continue
		}
		e.mu.Lock()
		if reflectDayEqual(e.day, snap) {
			e.dirty = false
		}
		delete(e.pendingDays, snap.Date)
		e.mu.Unlock()
	}
	if err != nil {
		return err
	}
	path := puStatePath(e.hncDir)
	return os.Rename(path+".pending", path)
}

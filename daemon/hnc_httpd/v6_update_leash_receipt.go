package main

import (
	"encoding/json"
	"os"
	"strings"
	"time"
)

const leashMaxReceiptBytes = 2 << 20

// 运行凭据仅作为“需要检查”的信号。不会从中恢复用户地址、类号或任意命令。
// 读写和流程均由 dpMu 串行，实际撤销仍以当前内核中的完整归属为准。
func (e *updateLeashEngine) loadLeashReceipt() error {
	r := &e.dp
	if r.loaded {
		return nil
	}
	b, _, err := readBackupRegular(e.activeRunPath(), leashMaxReceiptBytes)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	r.loaded = true
	if err == nil {
		var old struct {
			Leashed []json.RawMessage
			Pending bool `json:"pending_cleanup"`
		}
		// 旧版仅有 leashed 数组。损坏的普通凭据也先检查，不把它解释为已清理。
		r.dirty = json.Unmarshal(b, &old) != nil || len(old.Leashed) > 0 || old.Pending
	}
	return nil
}

func sameLeashReceipt(st, prior os.FileInfo) bool {
	return st != nil && prior != nil && st.Mode().IsRegular() && st.Mode().Perm() == 0600 &&
		os.SameFile(st, prior) && st.Size() == prior.Size() && st.ModTime().Equal(prior.ModTime())
}
func (e *updateLeashEngine) leashReceiptCurrent() bool {
	st, err := os.Lstat(e.activeRunPath())
	return err == nil && sameLeashReceipt(st, e.dp.receipt)
}

func (e *updateLeashEngine) persistActiveLeash(leashed []UpdateLeashSession) {
	if e.srv == nil || e.srv.hncDir == "" || e.applyDataplaneFn == nil && e.mangleApplyFn == nil && e.srv.simActive() {
		return
	}
	if !e.dp.dirty {
		leashed = nil
	}
	if err := e.saveLeashReceipt(leashed, e.dp.dirty && len(leashed) == 0); err != nil {
		e.mu.Lock()
		e.dpStatus = "partial"
		if !strings.Contains(e.dpError, "记录") {
			if e.dpError != "" {
				e.dpError += "。"
			}
			e.dpError += "更新限速恢复记录无法保存"
		}
		e.mu.Unlock()
	}
}

// 冷启动可能恰好处于“热点已开、无客户端”。仅核对一次遗留状态，不开启采样与待机轮询。
func (e *updateLeashEngine) resumeIdleLeashOnce(now time.Time) {
	e.dpMu.Lock()
	defer e.dpMu.Unlock()
	if e.dp.loaded || e.srv == nil || e.srv.hncDir == "" {
		return
	}
	if err := e.loadLeashReceipt(); err != nil {
		e.mu.Lock()
		e.finishLeashStatusLocked(false, "更新限速恢复记录不可读，等待重新核验")
		e.mu.Unlock()
		return
	}
	if !e.dp.dirty {
		return
	}
	_, detail := e.syncLeashTargets(now, nil, 0, false, false, false, nil)
	e.mu.Lock()
	e.finishLeashStatusLocked(false, detail)
	e.mu.Unlock()
	e.persistActiveLeash(nil)
}

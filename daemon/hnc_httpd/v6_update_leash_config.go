package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const leashConfigLimit = 128 << 10

type leashPatch struct {
	RepairSHA256 *string `json:"repair_sha256"`
	Enabled      *bool   `json:"enabled"`
	GraceMB      *int    `json:"grace_mb"`
	LeashKbps    *int    `json:"leash_kbps"`
}

func (p leashPatch) full() bool {
	return p.Enabled != nil && p.GraceMB != nil && p.LeashKbps != nil
}
func (p leashPatch) apply(c UpdateLeashConfig) UpdateLeashConfig {
	if p.Enabled != nil {
		c.Enabled = *p.Enabled
	}
	if p.GraceMB != nil {
		c.GraceMB = *p.GraceMB
	}
	if p.LeashKbps != nil {
		c.LeashKbps = *p.LeashKbps
	}
	return c
}

func parseLeashPatch(b []byte, disk bool) (leashPatch, error) {
	var p leashPatch
	var fields map[string]json.RawMessage
	if !jsontext.Value(b).IsValid() || json.Unmarshal(b, &fields) != nil || fields == nil {
		return p, errors.New("更新限速配置必须为无重复字段的 JSON 对象")
	}
	for k, v := range fields {
		if string(v) == "null" {
			return p, errors.New("更新限速配置不可为 null")
		}
		switch k {
		case "enabled", "grace_mb", "leash_kbps":
		case "action", "repair_sha256":
			if disk {
				return p, errors.New("配置包含请求专用字段")
			}
		default:
			return p, errors.New("未知的更新限速配置项")
		}
	}
	if json.Unmarshal(b, &p) != nil {
		return p, errors.New("更新限速配置字段类型错误")
	}
	if key := p.RepairSHA256; key != nil {
		if !p.full() || len(*key) != sha256.Size*2 {
			return p, errors.New("重建需要完整配置及原文件摘要")
		}
		if b, err := hex.DecodeString(*key); err != nil || hex.EncodeToString(b) != *key {
			return p, errors.New("更新限速配置摘要无效")
		}
	}
	// 兼容仅保留 enabled 开关的旧配置；存在文件时绝不猜测用户同意启用。
	if disk && p.Enabled == nil || p.Enabled == nil && p.GraceMB == nil && p.LeashKbps == nil {
		return p, errors.New("更新限速配置缺少必要字段")
	}
	if v := p.GraceMB; v != nil && (*v < leashMinGraceMB || *v > leashMaxGraceMB) {
		return p, errors.New("grace_mb must be 10..10240")
	}
	if v := p.LeashKbps; v != nil && (*v < leashMinKbps || *v > leashMaxKbps) {
		return p, errors.New("leash_kbps must be 128..1000000")
	}
	return p, nil
}

type leashDisk struct {
	st      os.FileInfo
	raw     []byte
	cfg     UpdateLeashConfig
	damaged bool
}

func readLeashDisk(path string) (leashDisk, error) {
	d := leashDisk{cfg: defaultUpdateLeashConfig()}
	if err := backupDirCheck(filepath.Dir(path), false); err != nil && !os.IsNotExist(err) {
		return d, err
	}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return d, nil
	}
	if err != nil {
		return d, err
	}
	d.st = st
	d.raw, _, err = readRegularSnapshot(path, st, leashConfigLimit)
	if err != nil {
		return d, err
	}
	now, err := os.Lstat(path)
	if err != nil || !os.SameFile(st, now) || st.Size() != int64(len(d.raw)) || now.Size() != st.Size() || !now.ModTime().Equal(st.ModTime()) {
		return d, errors.New("更新限速配置在读取期间变化")
	}
	p, err := parseLeashPatch(d.raw, true)
	if err != nil {
		d.damaged = true
		d.cfg.Enabled = false
		return d, nil
	}
	d.cfg = p.apply(d.cfg)
	return d, nil
}

func (d leashDisk) repairSHA256() string {
	if !d.damaged {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(d.raw))
}

// 仅在直接读取损坏配置时提供原件摘要。常规轮询与聚合读取无需碰磁盘。
func (e *updateLeashEngine) addRepairState(out map[string]any) {
	if out["config_available"] != false {
		return
	}
	out["config_repairable"] = false
	if e.srv == nil || e.srv.hncDir == "" || checkConfigWriteTarget(e.srv.hncDir) != nil {
		out["config_error"] = "更新限速配置不可用，需先核对目录与配置恢复状态"
		return
	}
	d, err := readLeashDisk(e.configPath())
	switch {
	case err != nil:
		out["config_error"] = leashUnreadable
	case d.damaged:
		out["config_error"] = leashDamaged
		out["config_repairable"] = true
		out["repair_sha256"] = d.repairSHA256()
	default:
		out["config_error"] = "磁盘配置已变化，请重新载入服务后核对"
	}
}

func (d leashDisk) matches(path string) bool {
	next, err := readLeashDisk(path)
	if err != nil {
		return false
	}
	if d.st == nil || next.st == nil {
		return d.st == nil && next.st == nil
	}
	return os.SameFile(d.st, next.st) && bytes.Equal(d.raw, next.raw)
}

func (d leashDisk) commit(path string, next UpdateLeashConfig) error {
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := createSyncedTempFile(path, b, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	dir := filepath.Dir(path)
	if d.damaged {
		// 按 rules.json 的归档方式保留原始字节，先确认归档耐久，再允许替换。
		if !d.matches(path) {
			return errors.New("原配置已变化")
		}
		archive := fmt.Sprintf("%s.corrupt.%d", path, time.Now().UnixNano())
		if err := writeFreshSyncedFile(archive, d.raw, 0600); err != nil {
			return err
		}
		if err := syncBackupDir(dir); err != nil {
			return err
		}
	}
	if !d.matches(path) {
		return errors.New("配置已变化，请重新读取")
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if err := syncBackupDir(dir); err != nil {
		return err
	}
	got, err := readLeashDisk(path)
	if err != nil || got.st == nil || got.st.Mode().Perm() != 0600 || got.damaged || got.cfg != next || !bytes.Equal(got.raw, b) {
		return errors.New("更新限速配置未通过读回")
	}
	return nil
}

const leashUnreadable = "更新限速配置不可读，自动限速已停用"
const leashDamaged = "更新限速配置损坏，自动限速已停用。请核对开关、免限速额度和共享下载上限后重新保存完整配置"

func (e *updateLeashEngine) loadConfigLocked() {
	if e.srv == nil || e.srv.hncDir == "" {
		return
	}
	d, err := readLeashDisk(e.configPath())
	e.configError = ""
	switch {
	case err != nil:
		e.configError = leashUnreadable
	case d.damaged:
		e.configError = leashDamaged
	default:
		e.cfg = d.cfg
		return
	}
	e.cfg.Enabled = false
}

func (e *updateLeashEngine) suspendForConfig(detail string) {
	e.mu.Lock()
	e.cfg.Enabled = false
	e.configError = detail
	e.mu.Unlock()
	e.Wake()
}

// 兼容写入与整机恢复使用相同操作锁和跨进程锁。读回成功前不在内存发布新值。
func (s *server) saveLeashConfig(e *updateLeashEngine, p leashPatch, explicit bool) (int, error) {
	if !s.actionMu.TryLock() {
		return 409, errors.New("其他配置操作正在进行，请刷新后重试")
	}
	defer s.actionMu.Unlock()
	e.cfgSaveMu.Lock()
	defer e.cfgSaveMu.Unlock()
	release, err := acquireCrossProcJSONLock(s.hncDir)
	if err != nil {
		return 503, errors.New("暂时无法取得配置锁")
	}
	defer release()
	if err := checkConfigWriteTarget(s.hncDir); err != nil {
		return 503, err
	}
	d, err := readLeashDisk(e.configPath())
	if err != nil {
		e.suspendForConfig(leashUnreadable)
		return 503, errors.New(leashUnreadable)
	}
	// 同步锁内重新读原件。修复请求不能覆盖已恢复或被替换为另一份损坏内容的文件。
	if p.RepairSHA256 != nil && (!explicit || !d.damaged || *p.RepairSHA256 != d.repairSHA256()) {
		if d.damaged {
			e.suspendForConfig(leashDamaged)
		}
		return 409, errors.New("更新限速配置已变化，本次未覆盖，请重新核对")
	}
	if d.damaged && (!explicit || !p.full() || p.RepairSHA256 == nil) {
		e.suspendForConfig(leashDamaged)
		return 409, errors.New(leashDamaged)
	}
	next := p.apply(d.cfg)
	if err := d.commit(e.configPath(), next); err != nil {
		e.mu.Lock()
		e.loadConfigLocked()
		e.mu.Unlock()
		e.Wake()
		return 500, errors.New("更新限速配置写入或读回失败，请重新核对")
	}
	e.mu.Lock()
	e.cfg = next
	e.configError = ""
	e.dpStatus = "pending_sync"
	e.mu.Unlock()
	return 200, nil
}

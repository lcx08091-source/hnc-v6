package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// run 下的回执只承诺当前运行代次里最后一次脚本读回的目标，不代替内核实时采样。
// 在发布派生文件前标记 pending。即使进程在写 flat 后中断，下一轮仍能补执行。
// 不把 MAC / 域名复制进标记，摘要只用于检查配置或派生文件是否已经换代。
type filterSync struct {
	Iface        string            `json:"iface,omitempty"`
	ActiveApps   map[string]bool   `json:"active_apps,omitempty"`
	TimeBindings map[string]string `json:"time_bindings,omitempty"` // 当日时长规则摘要 → 设备归属摘要
	TimeHeld     bool              `json:"time_held,omitempty"`     // 本轮尚未核实，TimeBindings 仅保留此前已确认的限时
	Target       string            `json:"target"`
	Source       string            `json:"source"`
	State        string            `json:"state"`
	HadConfig    bool              `json:"config,omitempty"`
	HadApps      bool              `json:"app_controls,omitempty"`
	RetryDelete  string            `json:"retry_delete,omitempty"`
	Attempts     int               `json:"attempts,omitempty"`
	At           int64             `json:"ts,omitempty"`
}

const (
	seenConnBlocks uint32 = 1 << iota
	seenAppControls
	seenEncdns
	encdnsOutOfSync
	seenRMACPolicy
)

const (
	connSyncFile = "conn_blocks.sync"
	encSyncFile  = "encdns.sync"
)

func filterDigest(parts ...[]byte) string {
	h := sha256.New()
	for _, part := range parts {
		fmt.Fprintf(h, "%d:", len(part))
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}
func lastFilterSync(dir, name string) filterSync {
	raw, _, err := readBackupRegular(filepath.Join(dir, "run", name), 32<<10)
	var v filterSync
	if err != nil || json.Unmarshal(raw, &v) != nil {
		return filterSync{}
	}
	return v
}

func (v filterSync) store(dir, name string) error {
	run := filepath.Join(dir, "run")
	if err := backupDirCheck(run, false); err != nil {
		return err
	}
	path := filepath.Join(run, name)
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() || err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("同步记录不可用: %s", name)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFileAtomicWithPerm(path, raw, 0600)
}

func (v filterSync) finish(dir, name string, r actionResp) actionResp {
	v.State = r.stepState("firewall")
	v.At = time.Now().Unix()
	if v.State == actionStepVerified {
		v.Attempts = 0
		v.RetryDelete = ""
	}
	if err := v.store(dir, name); err != nil {
		r.OK = false
		r.Status = actionStatusPartial
		r.Error = "sync record failed"
		r.Detail = err.Error()
	}
	return r
}

// 明确部分支持的设备不要按轮询频率刷规则，待接口/配置改变或过冷却期。
// 一次真实失败后允许下一轮立刻补挂，连续失败最多退避五分钟。手动重试不退避。
func (v filterSync) cooling(now time.Time) bool {
	age := now.Sub(time.Unix(v.At, 0))
	// 同一轮的检查时间可能略早于刚写入的整秒回执。给它 5 秒容差，
	// 防止跨秒时重复执行。更大的回拨仍放行，避免受未来时间长期阻塞。
	if age < -5*time.Second {
		return false
	}
	if v.State == actionStepPending || v.State == actionStepPartial {
		return age < 5*time.Minute
	}
	if v.Attempts < 2 {
		return false
	}
	return age < min(5*time.Minute, (15*time.Second)<<min(v.Attempts-2, 5))
}

// 首装的缺文件有默认值。已经读回过的策略突然消失、恢复中间态和特殊文件
// 都不能当成空配置，否则一次无关保存或后台刷新就可能解除整机封锁。
func filterConfigBytes(dir, path string, known bool) ([]byte, error) {
	if err := checkConfigWriteTarget(dir); err != nil {
		return nil, err
	}
	b, _, err := readBackupRegular(path, v6BackupMaxSingleFile)
	if os.IsNotExist(err) && !known {
		return nil, nil
	}
	if err == nil && len(bytes.TrimSpace(b)) == 0 {
		return nil, fmt.Errorf("配置为空: %s", filepath.Base(path))
	}
	return b, err
}

// 仅用于持有跨进程 json 锁的调用者。重试相同策略不更新 ts 或重写用户文件。
func commitFilterConfig(dir, path string, old, data []byte) error {
	if len(data) > v6BackupMaxSingleFile {
		return errors.New("策略文件过大")
	}
	current, err := filterConfigBytes(dir, path, old != nil)
	if err != nil {
		return err
	}
	if !bytes.Equal(old, current) {
		return errors.New("策略在保存前发生变化")
	}
	if !bytes.Equal(old, data) {
		if err := writeFileAtomicWithPerm(path, data, 0600); err != nil {
			return err
		}
	}
	current, err = filterConfigBytes(dir, path, true)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, data) {
		return errors.New("策略写入后读回不匹配")
	}
	return nil
}

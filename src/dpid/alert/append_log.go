package alert

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"hnc.io/dpid/runfs"
)

// 调用方已持有进程内互斥锁和稳定旁路文件锁，检查末行和回滚均在锁内完成。
func appendAlertUnderLock(path string, line []byte) error {
	if len(line) > alertsMaxFileBytes {
		return errors.New("单条告警超过日志容量")
	}
	st, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if st != nil && !runfs.ValidRegular(st) {
		return errors.New("告警记录类型无效")
	}
	if st != nil && st.Size() > 0 {
		if st.Size()+int64(len(line)) > alertsMaxFileBytes {
			return rotateAndAppendAlertsLocked(path, st, line)
		}
		last, err := runfs.ReadRegularTail(path, st, 1)
		switch {
		case os.IsPermission(err):
			// 原文件仅可追加，无法查看末尾时先隔开记录。轮转仍要求可读。
			if st.Size()+int64(len(line))+1 > alertsMaxFileBytes {
				return err
			}
			line = append([]byte{'\n'}, line...)
		case err != nil:
			return err
		case last[0] != '\n':
			// 进程在上一次提交中断。保留完整 JSON，清除无法解析的残行，
			// 用原子替换保证修复失败后仍可重试。
			return rotateAndAppendAlertsLocked(path, st, line)
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0644)
	if err != nil {
		return err
	}
	before, err := f.Stat()
	if err != nil || !runfs.ValidRegular(before) || st != nil && !os.SameFile(before, st) || before.Size()+int64(len(line)) > alertsMaxFileBytes {
		_ = f.Close()
		return errors.New("告警文件已发生变化")
	}
	n, err := f.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return errors.Join(err, f.Truncate(before.Size()), f.Close())
	}
	return f.Close()
}

func rotateAndAppendAlertsLocked(path string, st os.FileInfo, line []byte) error {
	old, err := alertLogRows(path, st)
	if err != nil {
		return err
	}
	if len(old) > 0 && old[len(old)-1] != '\n' {
		start := bytes.LastIndexByte(old, '\n') + 1
		if json.Valid(old[start:]) {
			old = append(old, '\n')
		} else {
			old = old[:start]
		}
	}
	room := alertsMaxFileBytes - len(line)
	if len(old) <= room {
		return writeFileAtomic(path, append(old, line...))
	}

	cut := len(old) - min(room, alertsKeepBytes)
	// 只有读入点实际落在行中间才跳过，恰在行首必须保留该行。
	if old[cut-1] != '\n' {
		cut += bytes.IndexByte(old[cut:], '\n') + 1
	}
	tail := old[cut:]
	// 账本可能尚未提交。保留冷却中的设备告警和当日时长提醒，供重扫、重载补记。
	now := nowLocal()
	since, date := anomalySince(now), now.Format("20060102")
	var unknownSince int64
	// 非标准日志路径或配置暂不可读时保留记录，由扫描端按实际冷却期判断。
	cfg := NewConfig(filepath.Dir(filepath.Dir(path)))
	if cfg.AlertsJSONLPath == path && bytes.Contains(old[:cut], []byte("unknown_device")) {
		if prefs, _, err := ReadConfig(cfg.AlertsConfigPath); err == nil {
			unknownSince = now.Unix() - prefs.UnknownDevice.MinIntervalSec
		}
	}
	merged := make([]byte, 0, len(tail)+len(line))
	for row := range bytes.Lines(old[:cut]) {
		if !bytes.Contains(row, []byte("anomaly_traffic")) &&
			!bytes.Contains(row, []byte("unknown_device")) && !bytes.Contains(row, []byte("app_time_")) {
			continue
		}
		var a alertKey
		if json.Unmarshal(row, &a) != nil {
			continue
		}
		if a.Kind == "anomaly_traffic" && a.Ts >= since ||
			a.Kind == "unknown_device" && a.Ts >= unknownSince || a.appTimeOn(date) {
			merged = append(merged, row...)
		}
	}
	merged = append(merged, tail...)
	if len(merged) > room {
		excess := len(merged) - room
		if merged[excess-1] != '\n' {
			excess += bytes.IndexByte(merged[excess:], '\n') + 1
		}
		merged = merged[excess:]
	}
	return writeFileAtomic(path, append(merged, line...))
}

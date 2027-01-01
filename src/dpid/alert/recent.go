package alert

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"syscall"

	"hnc.io/dpid/runfs"
)

// 告警日志本身有硬上限。旧版超长日志多读一个字节，只跳过实际被切断的首行。
// 读取错误必须传给调用者，不能把不可读的记录当作尚未发过。
func alertLogRows(path string, st os.FileInfo) ([]byte, error) {
	raw, err := runfs.ReadRegularTail(path, st, alertsMaxFileBytes+1)
	if err != nil {
		return nil, err
	}
	if len(raw) > alertsMaxFileBytes {
		_, raw, _ = bytes.Cut(raw, []byte{'\n'})
	}
	return raw, nil
}

type alertKey struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	MAC  string `json:"mac"`
	Ts   int64  `json:"ts"`
}

// 只解码需要的标识字段，避免在启动时把所有详情和扩展对象展开到内存。
func walkAlertKeys(path, match string, accept func(alertKey)) error {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := alertLogRows(path, st)
	if err != nil {
		return err
	}
	for row := range bytes.Lines(raw) {
		var a alertKey
		if bytes.Contains(row, []byte(match)) && json.Unmarshal(row, &a) == nil {
			accept(a)
		}
	}
	return nil
}

func recentMACs(path, kind string, since int64) (map[string]bool, error) {
	out := make(map[string]bool)
	err := walkAlertKeys(path, kind, func(a alertKey) {
		if a.Kind == kind && a.Ts >= since {
			out[a.MAC] = true
		}
	})
	return out, err
}

func (a alertKey) appTimeOn(date string) bool {
	return (a.Kind == "app_time_warn" || a.Kind == "app_time_exhausted") && strings.HasSuffix(a.ID, "_"+date)
}

// AppTimeAlertIDs 供时长控制器恢复当日去重状态。按完整事件编号校对，
// 不能依赖界面最近一页记录，也不能根据“已读”推测是否成功追加。
func AppTimeAlertIDs(cfg Config, date string) (map[string]int64, error) {
	out := make(map[string]int64)
	err := walkAlertKeys(cfg.AlertsJSONLPath, "app_time_", func(a alertKey) {
		if a.appTimeOn(date) {
			out[a.ID] = a.Ts
		}
	})
	return out, err
}

// QuotaAlertIDs 只认还在日志里的设备和全局配额事件。已读标记与是否投递无关。
func QuotaAlertIDs(cfg Config) (map[string]bool, error) {
	ids := make(map[string]bool)
	err := walkAlertKeys(cfg.AlertsJSONLPath, "_quota", func(a alertKey) {
		if (a.Kind == "device_quota" || a.Kind == "monthly_quota") && a.MAC != "" &&
			strings.Contains(a.ID, "_"+strings.ReplaceAll(a.MAC, ":", "")+"_") {
			ids[a.ID] = true
		}
	})
	return ids, err
}

// QuotaBatch 只在同一轮内共用。换回旧账期时，账本标记可能已被新账期覆盖。
type QuotaBatch struct {
	ids               map[string]bool
	readErr, writeErr error
}

// AppendQuota 在首次缺少账本标记时回查一次有界日志。只在新增记录时返回 true，
// 已有的记录只补账本标记，读取或追加失败留给下轮重试。
func AppendQuota(cfg Config, q *QuotaBatch, a Alert) (bool, error) {
	if q.ids == nil && q.readErr == nil {
		q.ids, q.readErr = QuotaAlertIDs(cfg)
	}
	if q.readErr != nil || q.ids[a.ID] {
		return false, q.readErr
	}
	if err := Append(cfg.AlertsJSONLPath, a); err != nil {
		if q.writeErr == nil {
			q.writeErr = err
		}
		return false, err
	}
	q.ids[a.ID] = true
	return true, nil
}

// Issue 只保留操作和系统错误类别，路径、设备标识和告警详情不能写入诊断日志。
func (q *QuotaBatch) Issue() string {
	op, err := "写入", q.writeErr
	if q.readErr != nil {
		op, err = "读取", q.readErr
	}
	if err == nil {
		return ""
	}
	msg := "配额告警" + op + "失败"
	var errno syscall.Errno
	if errors.As(err, &errno) {
		msg += "（" + errno.Error() + "）"
	}
	return msg + "，稍后重试"
}

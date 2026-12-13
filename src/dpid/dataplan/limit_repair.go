package dataplan

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LimitRepairPending 用于现有健康轮询和手动体检。首次限速时若进程被杀，
// 未必有机会记录 tc_restore_pending，规则中也可能还没有启用限速。
// 按批读取文件名，不逐槽 stat，不打开标记目标，不派生额外定时任务。
func LimitRepairPending(run string) (bool, error) {
	d, err := os.Open(run)
	if err != nil {
		return false, err
	}
	defer d.Close()
	for {
		names, err := d.Readdirnames(128)
		for _, name := range names {
			s, ok := strings.CutPrefix(name, "tc_limit_repair_")
			if !ok || len(s) < 1 || len(s) > 2 || s[0] < '1' || s[0] > '9' ||
				len(s) == 2 && (s[1] < '0' || s[1] > '9') {
				continue
			}
			// 优先给尚在执行的写者留出窗口。过期的锁仍由实际写者在
			// 互斥协议中判断 PID 和归属，此处仅请求核验，绝不清锁或删文件。
			lock, e := os.Lstat(filepath.Join(run, "tc_action.lock"))
			if e != nil && !os.IsNotExist(e) {
				return false, e
			}
			if e == nil && lock.IsDir() {
				if age := time.Since(lock.ModTime()); age >= 0 && age < 25*time.Second {
					return false, nil
				}
			}
			return true, nil
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}

// RestorePending 同时识别等待领取和已领取但尚未确认的全量恢复。
// 后者可能来自上一次进程中断。只检查存在性，实际接手由 TC 锁内的脚本完成。
func RestorePending(run string) (bool, error) {
	for _, name := range []string{"tc_restore_pending", "tc_restore_pending.working"} {
		if _, err := os.Lstat(filepath.Join(run, name)); !os.IsNotExist(err) {
			return err == nil, err
		}
	}
	return false, nil
}

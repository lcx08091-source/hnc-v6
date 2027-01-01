package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
)

// 动作返回码保留原值。调度和统计只消费同一次核验的结果，避免两次读回
// 之间接口换代或待办变化，让已接受的降级被记成失败。
type actionVerdict struct {
	result string
	reason string
}

func (v actionVerdict) completed() bool {
	return v.result == "completed" || v.result == "degraded"
}

func classifyAction(name string, args []string, res actionResult) actionVerdict {
	failed := func(reason string) actionVerdict { return actionVerdict{"failed", reason} }
	if errors.Is(res.err, context.DeadlineExceeded) {
		return failed("timeout")
	}
	if errors.Is(res.err, context.Canceled) {
		return failed("canceled")
	}
	if res.err != nil || res.exitCode < 0 {
		return failed("execution")
	}
	n := len(args)
	var iface string
	switch name {
	case "full_init", "migrate", "full_restore", "restore_rules", "restore_aux":
		if res.exitCode != 0 && res.exitCode != 8 {
			return failed("exit")
		}
		if name == "full_init" || name == "migrate" {
			if n < 3 || !activated(res, args[n-3]) {
				return failed("activation")
			}
			iface = args[n-3]
		} else {
			if n < 2 {
				return failed("generation")
			}
			iface = args[n-2]
		}
		idx, err := strconv.Atoi(args[n-1])
		if err != nil || !validWDInterface(iface) || !activeGeneration(iface, idx) {
			return failed("generation")
		}
		if _, err := os.Lstat(filepath.Join(natRunDir, "watchdog_restore_pending")); !os.IsNotExist(err) {
			return failed("pending")
		}
		if res.exitCode == 8 {
			return actionVerdict{result: "degraded"}
		}
	default:
		if actionFailed(name, res.exitCode, nil) {
			return failed("exit")
		}
	}
	return actionVerdict{result: "completed"}
}

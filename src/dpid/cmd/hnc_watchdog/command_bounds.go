package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"hnc.io/dpid/safeexec"
)

const (
	// tc 和 xtables 的完整输出可能涵盖 IPv4 和 IPv6。
	// 截断的输出不能用来判定规则正常或异常。
	wdDumpLimit    = 1 << 20
	wdControlLimit = 64 << 10
)

// Root 探测不搜索继承的 PATH。与 ./bin/tc_manager.sh 一样优先使用随模块提供的 tc。
// Android 系统工具允许使用指向 toybox 和 xtables 多调用程序的符号链接。
// 模块自带的工具必须是可执行的普通文件。
func resolveSysBinPath(name string) string {
	if name == "" {
		return ""
	}
	if filepath.IsAbs(name) && name == shellPath() {
		return name
	}
	base := filepath.Base(name)
	switch base {
	case "tc", "iptables", "ip6tables":
	default:
		return ""
	}
	explicit := strings.ContainsRune(name, '/')
	usable := func(path string) bool {
		if explicit && name != path {
			return false
		}
		stat := os.Stat
		if filepath.Dir(path) == binDir {
			stat = os.Lstat
		}
		st, err := stat(path)
		return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0
	}
	if base == "tc" {
		for _, path := range []string{binDir + "/hnc_tc", binDir + "/tc"} {
			if usable(path) {
				return path
			}
		}
	}
	for _, dir := range []string{"/system/bin", "/system/xbin", "/vendor/bin", "/product/bin", "/system_ext/bin", binDir, "/sbin", "/usr/sbin", "/bin", "/usr/bin"} {
		if path := dir + "/" + base; usable(path) {
			return path
		}
	}
	return ""
}

// 调用方已通过 safeexec.Harden 隔离命令。仅在进程正常退出且输出完整时
// 才使用其退出码和输出。
// 合并标准错误后才能识别 xtables 等待选项不兼容和锁冲突。
func watchdogCapture(ctx context.Context, cmd *exec.Cmd, limit int, combined bool) ([]byte, int, error) {
	out, over, err := safeexec.Capture(ctx, cmd, limit, combined)
	if ctx.Err() != nil {
		return nil, -1, ctx.Err()
	}
	if over {
		return nil, -1, errors.New("watchdog command exceeded output limit")
	}
	if err == nil {
		return out, 0, nil
	}
	var ee *exec.ExitError
	if errors.Is(err, exec.ErrWaitDelay) || !errors.As(err, &ee) || ee.ExitCode() < 0 {
		return nil, -1, err
	}
	return out, ee.ExitCode(), err
}

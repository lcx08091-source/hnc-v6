package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"hnc.io/dpid/output"
)

const onlineRuleFile = "97-online-update.json"
const onlineRuleVersion = "dpi_rules_online.version"

var errDPIRulesBusy = errors.New("DPI 规则正在更新，请稍后重试")

// CLI 和 WebUI 共用一个进程间锁。它只串行规则更新，退出时内核自动解除。
// 下载期间不占用 actionMu 或影响其他配置写入的 JSON 锁。
func tryDPIRulesUpdateLock(dir string) (func(), error) {
	run := filepath.Join(dir, "run")
	if err := os.MkdirAll(run, 0700); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(filepath.Join(run, ".dpi_rules_update.lock"), syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_CREAT|syscall.O_RDWR|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = syscall.Close(fd)
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errDPIRulesBusy
		}
		return nil, err
	}
	return func() { _ = syscall.Close(fd) }, nil
}

// 只读取普通文件，过期链接、目录及超大标记均不能使检查入口宣称已更新。
func readDPIRulesFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s 不是有效的规则文件", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s 超过大小限制", filepath.Base(path))
	}
	return data, nil
}

// 先准备好规则文件，再更新小标记，最后单次 rename 发布规则。标记提前
// 写入后若意外掉电，检查时必须核验实际内容。发布失败时恢复原标记。
func installDPIRules(ctx context.Context, hncDir string, data []byte, version string) error {
	unlock, err := acquireCrossProcJSONLock(hncDir)
	if err != nil {
		return err
	}
	defer unlock()
	etc := filepath.Join(hncDir, "etc")
	dstDir := filepath.Join(etc, "dpi_rules.d")
	release, err := output.LockRuleDirectory(dstDir)
	if err != nil {
		return err
	}
	defer release()
	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return err
	}
	info, err := os.Lstat(dstDir)
	if err != nil || !info.IsDir() {
		return errors.New("规则目录无效")
	}
	dst := filepath.Join(dstDir, onlineRuleFile)
	marker := filepath.Join(etc, onlineRuleVersion)
	old, oldErr := readDPIRulesFile(marker, 256)
	if oldErr != nil && !os.IsNotExist(oldErr) {
		return oldErr
	}
	tmp, err := createSyncedTempFile(dst, data, 0644)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := writeFileAtomic(marker, []byte(version)); err != nil {
		return fmt.Errorf("写入规则版本失败: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		var restoreErr error
		if os.IsNotExist(oldErr) {
			restoreErr = os.Remove(marker)
		} else {
			restoreErr = writeFileAtomic(marker, old)
		}
		if restoreErr != nil {
			return fmt.Errorf("安装规则失败: %w，恢复旧标记失败: %v", err, restoreErr)
		}
		return fmt.Errorf("安装规则失败: %w", err)
	}
	return nil
}

// 在线标记只能指示下载意图。规则文件丢失、截断或未完成目录切换时，允许重新下载。
func dpiRulesCurrentVersion(hncDir string) string {
	etc := filepath.Join(hncDir, "etc")
	b, err := readDPIRulesFile(filepath.Join(etc, onlineRuleVersion), 256)
	if err != nil {
		return "builtin"
	}
	ver := strings.TrimSpace(string(b))
	if ver == "" {
		return "builtin"
	}
	raw, err := readDPIRulesFile(filepath.Join(etc, "dpi_rules.d", onlineRuleFile), dpiRulesMaxJSONBytes)
	if err != nil {
		return "builtin"
	}
	actual, err := validateOnlineDPIRulesJSON(raw, "")
	if err != nil || ver != actual {
		return "builtin"
	}
	return ver
}

// 只比较明确的模块版本。历史日期规则和不规范版本仍按原有的相等性验证。
// 已安装的有效在线规则和随模块提供的规则都不可被低版本稳定源覆盖。
func dpiRulesWouldDowngrade(dir, current, remote string) bool {
	parse := func(s string) ([3]int, bool) {
		var v [3]int
		s = strings.TrimPrefix(s, "rules-")
		s, _, _ = strings.Cut(s, "-")
		if n, err := fmt.Sscanf(s, "v%d.%d.%d", &v[0], &v[1], &v[2]); err != nil || n != 3 {
			return v, false
		}
		if v[0] < 0 || v[1] < 0 || v[2] < 0 {
			return v, false
		}
		return v, s == fmt.Sprintf("v%d.%d.%d", v[0], v[1], v[2])
	}
	next, ok := parse(remote)
	if !ok {
		return false
	}
	for _, ver := range []string{current, readModulePropField(dir, "version")} {
		v, ok := parse(ver)
		if !ok {
			continue
		}
		for i := range v {
			if v[i] > next[i] {
				return true
			}
			if v[i] < next[i] {
				break
			}
		}
	}
	return false
}

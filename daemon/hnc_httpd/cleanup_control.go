package main

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 与两种 watchdog 同步。只约束自动恢复，保留用户主动调整和手动修复。
// HTTPD 只读，不删除其他进程刚刚原子替换的标记。
func cleanupRulesSuppressed(hncDir string) bool {
	return cleanupRulesSuppressedAt(hncDir, time.Now())
}

func cleanupRulesSuppressedAt(hncDir string, now time.Time) bool {
	if hncDir == "" {
		return false
	}
	raw, _, err := readBackupRegular(filepath.Join(hncDir, "run", "cleanup_rules.marker"), 32)
	if err != nil {
		return false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	return err == nil && ts > 0 && ts <= now.Unix()+5 && ts > now.Unix()-600
}

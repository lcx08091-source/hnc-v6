package main

import (
	"errors"
	"os"
	"strings"
)

// 只重放本次恢复涉及的网络策略，避免在导入无关文件时重置统计。
// 旧开关为真、新备份省略开关时同样要核实撤销，不能只看新的正向设置。
type filterRestorePlan struct {
	whitelist, quic, conn, enc bool
	mode, block                bool
	members                    map[string]bool
}

func planFilterRestore(dir string, formatted map[string][]byte) filterRestorePlan {
	plan := filterRestorePlan{conn: formatted["conn_blocks.json"] != nil || formatted["app_controls.json"] != nil,
		enc: formatted["encdns.json"] != nil}
	if formatted["dpi_user_rules.json"] != nil || formatted["mac_aliases.json"] != nil {
		if _, err := os.Lstat(appControlsPath(dir)); err == nil || lastFilterSync(dir, connSyncFile).HadApps {
			plan.conn = true
		}
	}
	raw := formatted["rules.json"]
	if raw == nil {
		return plan
	}
	next, err := decodeRulesBytes(raw)
	if err != nil {
		return plan
	}
	plan.mode = next["whitelist_mode"] == true
	plan.block = next["quic_block"] == true
	plan.members = whitelistMembers(next)
	plan.whitelist, plan.quic = plan.mode, plan.block
	old, _, err := readBackupRegular(rulesFilePath(dir), controlRulesMaxBytes)
	if !os.IsNotExist(err) {
		before, decodeErr := decodeRulesBytes(old)
		plan.whitelist = plan.whitelist || decodeErr != nil || anyToRuleBool(before["whitelist_mode"])
		plan.quic = plan.quic || decodeErr != nil || anyToRuleBool(before["quic_block"])
	}
	return plan
}

// 事务已提交。网络设备未就绪、脚本失败或能力降级不会抹掉成功恢复的文件列表。
type filterRestoreWarnings []string

func (w filterRestoreWarnings) Error() string { return strings.Join(w, "；") }

func (p filterRestorePlan) apply(s *server) error {
	if s == nil || s.hncDir == "" {
		return nil
	}
	dir := s.hncDir
	var warnings filterRestoreWarnings
	check := func(name string, result actionResp) {
		if !result.OK {
			warnings = append(warnings, name+"已保存，执行未完全核实，请检查同步状态")
		} else if result.Status == actionStatusPendingSync {
			warnings = append(warnings, name+"已保存，等待热点恢复后同步")
		}
	}
	// 同时写 filter/FORWARD 与 xtables 的脚本不能并发执行。
	if p.whitelist {
		check("白名单", syncSavedWhitelist(dir, "", false, p.mode, p.members))
	}
	if p.quic {
		check("QUIC 回落", syncSavedQUIC(dir, p.block))
	}
	if p.conn {
		connBlockMu.Lock()
		result := s.connBlockApplyLocked(true)
		connBlockMu.Unlock()
		check("连接和应用封锁", result)
	}
	if p.enc {
		encdnsMu.Lock()
		old := lastFilterSync(dir, encSyncFile)
		c, b, err := s.readEncdns(old)
		if err == nil && b != nil {
			check("加密 DNS", s.applyEncdnsLocked(c, b, old))
		} else {
			warnings = append(warnings, "加密 DNS 已保存，重新读取失败")
		}
		encdnsMu.Unlock()
	}
	if len(warnings) > 0 {
		return warnings
	}
	return nil
}

func restoreCommitted(err error) bool {
	var warnings filterRestoreWarnings
	return errors.Is(err, errBackupWatchdog) || errors.As(err, &warnings)
}

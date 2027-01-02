package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

var errBackupAliasConflict = errors.New("mac_aliases.json 与本机设备绑定或用量移交记录冲突，未覆盖配置")

func decodeBackupAliases(dir string, raw []byte, now int64) (map[string]string, map[string]int64, error) {
	aliases, ts, err := decodeAliasTable(raw)
	if err != nil {
		return nil, nil, err
	}
	pruneMACAliasesMap(aliases, ts, now)
	host, _ := backupHotspotMAC(dir)
	for from, to := range aliases {
		for _, mac := range [...]string{from, to} {
			if isSimMACPrefix(mac) || protectedSpecialMACs[mac] || mac == host {
				return nil, nil, fmt.Errorf("mac_aliases.json 包含无法拆分的设备 %s", mac)
			}
		}
	}
	return aliases, ts, nil
}

// 持有配置锁。绑定归档和用量账本不随备份迁移，恢复不能替代合并、拆分事务。
func validateRestoredAliases(dir string, raw []byte, handoffs map[string]usageHandoff) error {
	now := time.Now().Unix()
	next, ts, err := decodeBackupAliases(dir, raw, now)
	if err != nil {
		return err
	}
	current, currentTS, err := checkedAliases(dir, now)
	if err != nil {
		return err
	}
	stored, _, err := backupPolicyState(dir, nil)
	if err != nil {
		return err
	}
	if !maps.EqualFunc(handoffs, stored.Handoffs, func(a, b usageHandoff) bool {
		return a.sameTransfer(b) && slices.Equal(a.Legacy, b.Legacy)
	}) {
		return fmt.Errorf("%w。移交记录已变化，请重新核对", errBackupAliasConflict)
	}

	// 按现有别名裁剪会漏掉恢复后重新生效的旧归档。
	macArchiveMu.Lock()
	history, err := readMergeArchivesUnlocked(dir)
	macArchiveMu.Unlock()
	if err != nil {
		return err
	}
	changed := func(mac string) bool {
		// 同一对设备可能已再次合并。恢复旧时间戳会提前清除新绑定。
		return current[mac] != next[mac] || currentTS[mac] != ts[mac] ||
			resolveMACAlias(current, mac) != resolveMACAlias(next, mac)
	}
	conflict := func(mac string) error {
		return fmt.Errorf("%w。请核对设备 %s 的绑定", errBackupAliasConflict, mac)
	}
	bySource := make(map[string]*macMergeArchive, len(history.Archives))
	// 逆序预演拆分。最终指向相同也可能缺少归档中的重定向记录。
	projected := maps.Clone(next)
	for i := len(history.Archives) - 1; i >= 0; i-- {
		a := history.Archives[i]
		from := a.FromMAC
		if current[from] == "" && next[from] == "" {
			continue
		}
		if changed(from) || unmergeAlias(projected, from, a.ToMAC, a) != nil {
			return conflict(from)
		}
		for _, old := range a.RedirectedAliases {
			if changed(old) {
				return conflict(old)
			}
		}
		bySource[from] = a
	}
	// 链式迁移的归档记直接接收者，别名则通常已压平到最后一台设备。
	owners, _ := handoffOwners(handoffs)
	for from, record := range handoffs {
		if current[from] == "" && next[from] == "" {
			continue
		}
		if record.To == "" {
			return fmt.Errorf("%w。设备 %s 已拆分，请使用拆分后的备份", errBackupAliasConflict, from)
		}
		if resolveMACAlias(next, from) != owners[from] || !record.matchesArchive(bySource[from], record.To) {
			return conflict(from)
		}
		for _, old := range record.Legacy {
			if changed(old) || next[old] != "" && projected[old] != from {
				return conflict(old)
			}
		}
	}
	return nil
}

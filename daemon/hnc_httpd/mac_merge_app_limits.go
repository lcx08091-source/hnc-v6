package main

import (
	"errors"
	"slices"
)

// 同一应用保留目标的位置。首次迁移的项目按来源顺序追加，不能在同一份
// 已发布的清单中短暂保留两端副本，否则满额迁移时会出现第 64 条。
func mergedAppLimits(current AppLimitFile, from, to string, force bool) AppLimitFile {
	next := AppLimitFile{Version: 1, Items: make([]AppLimitItem, 0, len(current.Items))}
	positions := make(map[string]int)
	for _, item := range current.Items {
		if item.MAC == from {
			continue
		}
		if item.MAC == to {
			positions[item.AppID] = len(next.Items)
		}
		next.Items = append(next.Items, item)
	}
	for _, item := range current.Items {
		if item.MAC != from {
			continue
		}
		if i, exists := positions[item.AppID]; exists {
			if force {
				next.Items[i].DownMbps = item.DownMbps
			}
			continue
		}
		item.MAC = to
		next.Items = append(next.Items, item)
	}
	return next
}

func unmergedAppLimits(current AppLimitFile, arch *macMergeArchive) AppLimitFile {
	next := AppLimitFile{Version: 1, Items: make([]AppLimitItem, 0, len(current.Items))}
	for _, item := range current.Items {
		if item.MAC != arch.FromMAC && item.MAC != arch.ToMAC {
			next.Items = append(next.Items, item)
		}
	}
	next.Items = append(next.Items, arch.ToBefore.AppLimits...)
	next.Items = append(next.Items, arch.FromSnap.AppLimits...)
	return next
}

// 预演两端的最终队列归属，不改变用于实际下发和回滚的原始快照。
func checkMergeQueues(apps AppLimitFile, states map[string]ruleState, from, to string, src, dst ruleState) error {
	exclusive := map[string]bool{}
	for mac, state := range states {
		if state.delay || state.sqm {
			exclusive[mac] = true
		}
	}
	exclusive[from], exclusive[to] = src.delay || src.sqm, dst.delay || dst.sqm
	if err := checkAppLimitPlan(apps, exclusive); err != nil {
		return err
	}
	if exclusive[from] && src.appQos || exclusive[to] && dst.appQos {
		return errors.New("按应用分优先级与弱网或 SQM 冲突，请先关闭其中一项")
	}
	return nil
}

// 调用方持有 appLimitMu。绑定发生变化前，不用旧的预演结果覆盖其它写入。
func checkMergeAppSource(dir string, expected AppLimitFile) error {
	current, err := readAppLimitConfig(dir, true)
	if err != nil {
		return err
	}
	if !slices.Equal(current.Items, expected.Items) {
		return errors.New("应用限速清单已更改，请重新操作")
	}
	return nil
}

func rollbackMergeAppLimits(dir string, expected AppLimitFile, jsonSnap, flatSnap fileSnap) error {
	appLimitMu.Lock()
	defer appLimitMu.Unlock()
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	if err := checkConfigWriteTarget(dir); err != nil {
		return err
	}
	if err := checkMergeAppSource(dir, expected); err != nil {
		return err
	}
	return errors.Join(jsonSnap.restore(), flatSnap.restore())
}

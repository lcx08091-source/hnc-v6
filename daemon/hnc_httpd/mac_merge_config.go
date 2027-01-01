package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"
)

func (tx *mergeTransaction) stageIdentity(in *mergeConfigInputs, a *macMergeArchive, force bool) {
	from, to := a.FromMAC, a.ToMAC
	if name := in.names[from]; name != "" && (in.names[to] == "" || force) && in.names[to] != name {
		tx.stageConfig("device_names", &deviceNamesWriteMu, func() (mergeWrite, error) {
			in.names[to] = name
			return writeMergeConfig(tx.dir, filepath.Join(tx.dir, deviceNamesRelPath), &in.nameData, in.names)
		})
	} else if name != "" {
		tx.migrated["device_names"] = true
	}
	if old := in.idents[from]; old != nil && (in.idents[to] == nil || force) {
		tx.stageConfig("ident_override", nil, func() (mergeWrite, error) {
			cp := cloneIdentMap(old)
			cp["ts"] = a.MergedAt
			in.idents[to] = cp
			return writeMergeConfig(tx.dir, identOverridePath(tx.dir), &in.identData, in.idents)
		})
	}
}

// 应用限速的 JSON 与 flat 同时替换。只有整表保存成功后才由合并事务负责恢复。
func (tx *mergeTransaction) stageAppLimits(before, after AppLimitFile) {
	h := tx.dir
	var sj, sf fileSnap
	tx.steps = append(tx.steps, mergeStep{name: "app_limits", do: func() error {
		appLimitMu.Lock()
		defer appLimitMu.Unlock()
		if err := checkMergeAppSource(h, before); err != nil {
			return err
		}
		jsonSnap, err := mergeSnapshot(filepath.Join(h, appLimitsJSONRelPath))
		if err != nil {
			return err
		}
		flatSnap, err := mergeSnapshot(filepath.Join(h, appLimitsFlatRelPath))
		if err != nil {
			return err
		}
		if err := saveAppLimits(h, after); err != nil {
			if errors.Is(err, errAppLimitRollback) {
				tx.warn("%v", err)
			}
			return err
		}
		sj, sf = jsonSnap, flatSnap
		tx.migrated["app_limits"] = true
		return tx.ops.syncAppLimits()
	}, undo: func() {
		if sj.path == "" {
			return
		}
		if err := errors.Join(rollbackMergeAppLimits(h, after, sj, sf), tx.ops.syncAppLimits()); err != nil {
			tx.warn("app_limits rollback: %v", err)
		}
	}})
}

// 只与原清单中的目标项比对。新增项延后追加，保留来源的顺序和旧版重复项。
func (a *macMergeArchive) mergeControls(f *appControlsFile, force bool) {
	var limits []appTimeLimit
	for _, old := range a.FromSnap.TimeLimits {
		found := false
		for i := range f.TimeLimits {
			item := &f.TimeLimits[i]
			if item.MAC == a.ToMAC && item.AppID == old.AppID {
				found = true
				if force {
					item.Minutes, item.Ts = old.Minutes, a.MergedAt
				}
			}
		}
		if !found {
			old.MAC, old.Ts = a.ToMAC, a.MergedAt
			limits = append(limits, old)
		}
	}
	f.TimeLimits = append(f.TimeLimits, limits...)
	var categories []categoryBlock
	for _, old := range a.FromSnap.CategoryBlocks {
		if !slices.ContainsFunc(a.ToBefore.CategoryBlocks, func(item categoryBlock) bool {
			return item.Category == old.Category
		}) {
			old.MAC, old.Ts = a.ToMAC, a.MergedAt
			categories = append(categories, old)
		}
	}
	f.CategoryBlocks = append(f.CategoryBlocks, categories...)
}

// 封锁项取并集。重复项沿用目标原有的标签和时间。
func (a *macMergeArchive) addedBlocks() []connBlock {
	var add []connBlock
	for _, old := range a.FromSnap.ConnBlocks {
		if !slices.ContainsFunc(a.ToBefore.ConnBlocks, func(item connBlock) bool {
			return item.Kind == old.Kind && item.Value == old.Value
		}) {
			old.MAC, old.Ts = a.ToMAC, a.MergedAt
			add = append(add, old)
		}
	}
	return add
}

// 连接封锁同步会展开派生项，因此时长上限和类别封锁必须先落盘。
// 即使本次不增加手动封锁项，也要同步应用控制产生的变更。
func (tx *mergeTransaction) stageFilters(src *connSources, a *macMergeArchive, force bool) {
	hasControls := a.FromSnap.hasControls()
	if hasControls {
		tx.stageConfig("app_controls", &appCtlMu, func() (mergeWrite, error) {
			// src 是预检时已完整解码的本次输入。归档已复制两端的设置，
			// 可以直接编辑清单，写入前仍须按原字节核对磁盘版本。
			a.mergeControls(&src.apps, force)
			return writeMergeConfig(tx.dir, appControlsPath(tx.dir), &src.appData, src.apps)
		})
	}
	if !hasControls && len(a.FromSnap.ConnBlocks) == 0 {
		return
	}
	tx.stageConfig("conn_blocks", &connBlockMu, func() (mergeWrite, error) {
		var change mergeWrite
		add := a.addedBlocks()
		if len(src.blocks.Items)+len(add) > connBlockMaxItems {
			return change, fmt.Errorf("封锁项将超过上限 %d", connBlockMaxItems)
		}
		if len(add) > 0 {
			src.blocks.Items = append(src.blocks.Items, add...)
			var err error
			change, err = writeMergeConfig(tx.dir, connBlocksPath(tx.dir), &src.blockData, src.blocks)
			if err != nil {
				return change, err
			}
		}
		if !src.unchanged(tx.dir) {
			return change, errors.New("连接或应用封锁配置有变化")
		}
		tx.rollbackConnSync = true
		return change, tx.ops.syncConnBlocks()
	})
}

func (s *macDeviceSnap) hasControls() bool {
	return len(s.TimeLimits) > 0 || len(s.CategoryBlocks) > 0
}

// 配额和时段策略在锁内重新取得原目标值，回滚时内存和文件一起恢复。
func (tx *mergeTransaction) stagePolicy(c *limitCtl, to string, oldPol *devicePolicy, force bool) {
	var prev *devicePolicy
	var hadPrev bool
	var snap fileSnap
	tx.steps = append(tx.steps, mergeStep{name: "limit_policies", do: func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		var snapErr error
		snap, snapErr = mergeSnapshot(c.policyPath())
		if snapErr != nil {
			return snapErr
		}
		prev, hadPrev = c.policies[to]
		np := &devicePolicy{}
		if prev != nil {
			np = clonePolicy(prev)
		}
		if oldPol.Quota != nil && (np.Quota == nil || force) {
			q := *oldPol.Quota
			np.Quota = &q
		}
		if len(oldPol.Schedule) > 0 && (len(np.Schedule) == 0 || force) {
			np.Schedule = append([]schedWindow(nil), oldPol.Schedule...)
		}
		c.policies[to] = np
		tx.migrated["limit_policies"] = true
		return c.savePoliciesLocked()
	}, undo: func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if snap.path == "" {
			return
		}
		if hadPrev {
			c.policies[to] = prev
		} else {
			delete(c.policies, to)
		}
		if err := snap.restore(); err != nil {
			tx.warn("%v", err)
		}
	}})
}

// 加密 DNS 先复制设备策略，提交后再删除旧项并同步，保留两次写入之间的版本校验。
func (tx *mergeTransaction) stageEncdns(s *server, in *mergeConfigInputs, a *macMergeArchive, force bool, now time.Time) {
	from, to := a.FromMAC, a.ToMAC
	old, ok := in.enc.Devices[from]
	if !ok {
		return
	}
	if _, exists := in.enc.Devices[to]; exists && !force {
		return
	}
	var change mergeWrite
	tx.steps = append(tx.steps, mergeStep{name: "encdns", do: func() error {
		snap, err := mergeSnapshot(encdnsPath(tx.dir))
		if err != nil {
			return err
		}
		b, _, err := s.migrateEncdns(in.encRaw, now, func(m map[string]string) { m[to] = old }, false)
		if err != nil {
			return err
		}
		change = mergeWrite{before: snap, written: b}
		in.encRaw = b
		tx.migrated["encdns"] = true
		return nil
	}, undo: func() {
		if change.before.path == "" {
			return
		}
		encdnsMu.Lock()
		defer encdnsMu.Unlock()
		if err := change.undo(tx.dir); err != nil {
			tx.warn("encdns: %v", err)
		}
		encdnsCountersInvalidate()
	}})
}

func (tx *mergeTransaction) clearSourceConfig(s *server, in *mergeConfigInputs, a *macMergeArchive, now time.Time) {
	h, from := tx.dir, a.FromMAC
	if in.names[from] != "" {
		deviceNamesWriteMu.Lock()
		delete(in.names, from)
		if _, err := writeMergeConfig(h, filepath.Join(h, deviceNamesRelPath), &in.nameData, in.names); err != nil {
			tx.warn("device_names: %v", err)
		}
		deviceNamesWriteMu.Unlock()
	}
	if in.idents[from] != nil {
		delete(in.idents, from)
		if _, err := writeMergeConfig(h, identOverridePath(h), &in.identData, in.idents); err != nil {
			tx.warn("ident_override: %v", err)
		} else {
			tx.migrated["ident_override"] = true
		}
	}
	// 阶段一已经发布最终清单。旧设备规则撤下后再次通知看门狗核对父类。
	if tx.migrated["app_limits"] {
		if err := tx.ops.syncAppLimits(); err != nil {
			tx.warn("app_limits: %v", err)
		}
	}
	if a.FromSnap.hasControls() {
		appCtlMu.Lock()
		f := in.src.apps
		f.TimeLimits = slices.DeleteFunc(f.TimeLimits, func(l appTimeLimit) bool { return l.MAC == from })
		f.CategoryBlocks = slices.DeleteFunc(f.CategoryBlocks, func(c categoryBlock) bool { return c.MAC == from })
		if _, err := writeMergeConfig(h, appControlsPath(h), &in.src.appData, f); err != nil {
			tx.warn("app_controls: %v", err)
		}
		appCtlMu.Unlock()
	}
	if len(a.FromSnap.ConnBlocks) > 0 || a.FromSnap.hasControls() {
		connBlockMu.Lock()
		f := in.src.blocks
		f.Items = slices.DeleteFunc(f.Items, func(it connBlock) bool { return it.MAC == from })
		if _, err := writeMergeConfig(h, connBlocksPath(h), &in.src.blockData, f); err != nil {
			tx.warn("conn_blocks: %v", err)
		} else if err := tx.ops.syncConnBlocks(); err != nil {
			tx.warn("conn_blocks sync: %v", err)
		}
		connBlockMu.Unlock()
	}
	if _, had := in.enc.Devices[from]; had {
		_, message, err := s.migrateEncdns(in.encRaw, now, func(m map[string]string) { delete(m, from) }, true)
		if err != nil {
			tx.warn("encdns: %v", err)
		} else if message != "" {
			tx.warn("%s", message)
		}
	}
}

// 拆分写入失败要保留重试信息。所有警告立即可见，成功项只有解除别名后才公布。
type unmergeWrites struct {
	result     *unmergeResult
	restored   []string
	incomplete bool
}

func (w *unmergeWrites) record(name string, err error) bool {
	if err != nil {
		w.incomplete = true
		w.result.warn("%s: %v", name, err)
		return false
	}
	w.restored = append(w.restored, name)
	return true
}

// 名称与加密 DNS 都按 MAC 存储，归档的空值代表此端原来没有该设置。
func (a *macMergeArchive) restoreStrings(m map[string]string, source, target string) {
	delete(m, a.FromMAC)
	delete(m, a.ToMAC)
	if target != "" {
		m[a.ToMAC] = target
	}
	if source != "" {
		m[a.FromMAC] = source
	}
}

func (w *unmergeWrites) restoreIdentity(h string, in *mergeConfigInputs, a *macMergeArchive) {
	deviceNamesWriteMu.Lock()
	a.restoreStrings(in.names, a.FromSnap.DeviceName, a.ToBefore.DeviceName)
	_, err := writeMergeConfig(h, filepath.Join(h, deviceNamesRelPath), &in.nameData, in.names)
	w.record("device_names", err)
	deviceNamesWriteMu.Unlock()

	delete(in.idents, a.ToMAC)
	delete(in.idents, a.FromMAC)
	if v := a.ToBefore.IdentOverride; v != nil {
		in.idents[a.ToMAC] = cloneIdentMap(v)
	}
	if v := a.FromSnap.IdentOverride; v != nil {
		in.idents[a.FromMAC] = cloneIdentMap(v)
	}
	if len(in.idents) > 0 || in.identData != nil {
		_, err := writeMergeConfig(h, identOverridePath(h), &in.identData, in.idents)
		w.record("ident_override", err)
	}
}

func (w *unmergeWrites) restoreAppLimits(h string, ops mergeOps, a *macMergeArchive, before, after AppLimitFile) {
	if !hasAppLimitFor(before, a.FromMAC) && !hasAppLimitFor(before, a.ToMAC) &&
		len(a.ToBefore.AppLimits) == 0 && len(a.FromSnap.AppLimits) == 0 {
		return
	}
	appLimitMu.Lock()
	err := checkMergeAppSource(h, before)
	if err == nil {
		err = saveAppLimits(h, after)
	}
	appLimitMu.Unlock()
	if w.record("app_limits", err) {
		if err := ops.syncAppLimits(); err != nil {
			w.result.warn("app_limits: %v", err)
		}
	}
}

// 原有的无关项保持顺序，随后依次追加目标、来源快照。空列表保持 []，不可写为 null。
func restoreMergeItems[T any](current, target, source []T, keep func(T) bool) []T {
	rows := make([]T, 0, len(current))
	for _, row := range current {
		if keep(row) {
			rows = append(rows, row)
		}
	}
	rows = append(rows, target...)
	return append(rows, source...)
}

func (w *unmergeWrites) restoreFilters(h string, ops mergeOps, src *connSources, a *macMergeArchive) {
	from, to := a.FromMAC, a.ToMAC
	appCtlMu.Lock()
	apps := src.apps
	hadControls := hasAppCtlFor(apps, from) || hasAppCtlFor(apps, to) || a.ToBefore.hasControls() || a.FromSnap.hasControls()
	if hadControls {
		apps.TimeLimits = restoreMergeItems(apps.TimeLimits, a.ToBefore.TimeLimits, a.FromSnap.TimeLimits,
			func(item appTimeLimit) bool { return item.MAC != from && item.MAC != to })
		apps.CategoryBlocks = restoreMergeItems(apps.CategoryBlocks, a.ToBefore.CategoryBlocks, a.FromSnap.CategoryBlocks,
			func(item categoryBlock) bool { return item.MAC != from && item.MAC != to })
		_, err := writeMergeConfig(h, appControlsPath(h), &src.appData, apps)
		w.record("app_controls", err)
	}
	appCtlMu.Unlock()

	connBlockMu.Lock()
	defer connBlockMu.Unlock()
	blocks := src.blocks
	if hasConnBlockFor(blocks, from) || hasConnBlockFor(blocks, to) ||
		len(a.ToBefore.ConnBlocks) > 0 || len(a.FromSnap.ConnBlocks) > 0 || hadControls {
		blocks.Items = restoreMergeItems(blocks.Items, a.ToBefore.ConnBlocks, a.FromSnap.ConnBlocks,
			func(item connBlock) bool { return item.MAC != from && item.MAC != to })
		if _, err := writeMergeConfig(h, connBlocksPath(h), &src.blockData, blocks); err != nil {
			w.record("conn_blocks", err)
		} else if err := ops.syncConnBlocks(); err != nil {
			// 配置已保存，未核实的派生封锁不列入恢复成功项，也不阻止解绑。
			w.result.warn("conn_blocks sync: %v", err)
		} else {
			w.record("conn_blocks", nil)
		}
	}
}

func (w *unmergeWrites) restoreEncdns(s *server, in *mergeConfigInputs, a *macMergeArchive, now time.Time) {
	if in.enc.Devices[a.ToMAC] == "" && in.enc.Devices[a.FromMAC] == "" && a.ToBefore.EncdnsPolicy == "" && a.FromSnap.EncdnsPolicy == "" {
		return
	}
	_, message, err := s.migrateEncdns(in.encRaw, now, func(m map[string]string) {
		a.restoreStrings(m, a.FromSnap.EncdnsPolicy, a.ToBefore.EncdnsPolicy)
	}, true)
	if w.record("encdns", err) && message != "" {
		w.result.warn("%s", message)
	}
}

package main

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// v1 解码固定数组会截断多余项、补齐短数组，并把 null 变成零。
// v2 检查长度和重复字段，两个指针额外区分未提供的方向和真实零值。
var puDayPairs = jsonv2.WithUnmarshalers(jsonv2.UnmarshalFunc(func(b []byte, out *[2]uint64) error {
	var pair [2]*uint64
	if err := jsonv2.Unmarshal(b, &pair); err != nil || pair[0] == nil || pair[1] == nil {
		return fmt.Errorf("流量必须是完整的收发字节对")
	}
	*out = [2]uint64{*pair[0], *pair[1]}
	return nil
}))

// 主账、旧 run 日账、待提交与冷启动副本只能通过这个解码入口。
// 旧版允许缺少按卡、小时等附加字段，但始终必须有蜂窝映射。
func (d *puDay) UnmarshalJSON(b []byte) error {
	type diskDay puDay
	x := diskDay(*newPuDay(""))
	x.Version, x.Cell = 0, nil
	if err := jsonv2.Unmarshal(b, &x, puDayPairs); err != nil {
		return err
	}
	if x.Version < 0 || x.Version > 1 || x.Checkpoint < 0 || x.Cell == nil || x.LocalSIM == nil || x.HsVia == nil || x.Hours == nil {
		return fmt.Errorf("流量账单版本、序号或必要映射无效")
	}
	if x.DayStart < 0 || x.DayEnd < 0 || (x.DayStart == 0) != (x.DayEnd == 0) || x.DayStart > 0 && x.DayStart >= x.DayEnd {
		return fmt.Errorf("流量账单日界无效")
	}
	if x.Version == 1 {
		var required struct {
			Wifi      *[2]uint64      `json:"wifi"`
			Hotspot   *[2]uint64      `json:"hotspot"`
			LocalCell *[2]uint64      `json:"local_cell"`
			LocalWifi *[2]uint64      `json:"local_wifi"`
			LocalSIM  json.RawMessage `json:"local_cell_by_sim"`
			Hours     map[string]struct {
				Cell    *[2]uint64 `json:"cell"`
				Wifi    *[2]uint64 `json:"wifi"`
				Hotspot *[2]uint64 `json:"hotspot"`
				Local   *[2]uint64 `json:"local"`
			} `json:"hours"`
		}
		if jsonv2.Unmarshal(b, &required) != nil || x.Date == "" || required.Wifi == nil || required.Hotspot == nil || required.LocalCell == nil || required.LocalWifi == nil || required.LocalSIM == nil {
			return fmt.Errorf("流量账单缺少日期或分类用量")
		}
		for _, h := range required.Hours {
			if h.Cell == nil || h.Wifi == nil || h.Hotspot == nil || h.Local == nil {
				return fmt.Errorf("流量账单缺少小时分类用量")
			}
		}
	}
	if x.Date != "" {
		if _, err := time.Parse("20060102", x.Date); err != nil {
			return fmt.Errorf("流量账单日期无效")
		}
	}
	for _, binding := range x.CellBindings {
		if binding.Slot < 1 || binding.Slot > 3 || binding.SubID <= 0 || binding.SubID >= 2147483647 {
			return fmt.Errorf("流量账单卡槽或订阅号无效")
		}
	}
	for k, h := range x.Hours {
		n, err := strconv.Atoi(k)
		if err != nil || n < 0 || n > 23 || strconv.Itoa(n) != k || h == nil {
			return fmt.Errorf("流量账单小时无效")
		}
	}
	*d = puDay(x)
	return nil
}

func (c *puCtr) UnmarshalJSON(raw []byte) error {
	type counter puCtr
	var fields struct {
		Rx *uint64 `json:"rx"`
		Tx *uint64 `json:"tx"`
	}
	if jsonv2.Unmarshal(raw, &fields) != nil || fields.Rx == nil || fields.Tx == nil {
		return fmt.Errorf("流量基线缺少收发计数")
	}
	return jsonv2.Unmarshal(raw, (*counter)(c))
}

// 计数器和同一批日账共享提交序号。正式状态优先于等序号的恢复项，
// 因为改名成功意味着该批日账已经提交。旧正式状态中的快照永不重放。
func puReadState(hncDir string) (*puState, error) {
	path := puStatePath(hncDir)
	run, err := puReadCheckpoint(path, false)
	if err != nil {
		return nil, err
	}
	pending, err := puReadCheckpoint(path+".pending", true)
	if err != nil {
		return nil, err
	}
	if pending != nil && (run == nil || pending.Checkpoint > run.Checkpoint) {
		run = pending
	}
	// 即使正式状态不再携带待恢复日账，也须核对最后一次采样所在的日期。
	// 若该日账已更新，不能再从更早的接口读数补差。
	if run != nil && run.Zone != nil && run.Coverage.Through > 0 && len(run.Days) == 0 {
		date := time.Unix(run.Coverage.Through, 0).In(run.Zone.loc).Format("20060102")
		if disk, ok := puLoadDay(hncDir, date); ok && disk.Checkpoint > run.Checkpoint {
			run.Counters = nil
			run.Checkpoint = disk.Checkpoint
		}
	}
	boot, err := puReadCheckpoint(puBootPath(hncDir), true)
	if err != nil {
		return nil, err
	}
	if boot != nil && (run == nil || boot.Checkpoint > run.Checkpoint) {
		// 仅告警去重更新时，标记不携带计数器，不可丢掉同次开机的有效基线。
		if run != nil && len(boot.Days) == 0 && boot.BootID == run.BootID {
			run.Fired, run.Checkpoint = boot.Fired, boot.Checkpoint
		} else {
			run = boot
		}
	}
	if run == nil || len(run.Days) == 0 {
		return run, nil
	}
	replay := run.Days[:0]
	latest := run.Checkpoint
	for _, d := range run.Days {
		disk, ok := puLoadDay(hncDir, d.Date)
		if disk == nil {
			return nil, fmt.Errorf("%s 主账不可读，不能恢复", d.Date)
		}
		version := d.Checkpoint
		if version == 0 {
			version = run.Checkpoint
		}
		if ok && disk.Checkpoint > version {
			latest = max(latest, disk.Checkpoint)
			// 文件集混代时不能将旧计数器与较新的日账配对，否则会跨期补差。
			run.Counters = nil
			continue
		}
		replay = append(replay, d)
	}
	run.Days, run.Checkpoint = replay, latest
	return run, nil
}

func puReadCheckpoint(path string, pending bool) (*puState, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st puState
	if err := jsonv2.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	if err := st.Zone.resolve(); err != nil {
		return nil, fmt.Errorf("无法读取流量计费时区：%w", err)
	}
	if st.Coverage.Through > 0 && len(st.Counters) == 0 {
		return nil, fmt.Errorf("流量采样状态缺少接口计数")
	}
	if st.Coverage.From < 0 || st.Coverage.From > st.Coverage.Through || st.Coverage.FromNsec < 0 || st.Coverage.FromNsec >= int(time.Second) {
		return nil, fmt.Errorf("无效的采样覆盖区间")
	}
	if st.At <= 0 || st.Checkpoint < 0 {
		return nil, fmt.Errorf("流量采样状态缺少时间")
	}
	if st.Checkpoint == 0 {
		st.Checkpoint = time.Unix(st.At, 0).UnixNano() // 兼容旧版秒级时间
	}
	if !pending {
		st.Days = nil
	}
	seen := map[string]bool{}
	for _, d := range st.Days {
		if d == nil || d.Date == "" || seen[d.Date] || d.Checkpoint > st.Checkpoint {
			return nil, fmt.Errorf("无效的待恢复账单日期或序号")
		}
		seen[d.Date] = true
	}
	return &st, nil
}

func puBootPath(hncDir string) string {
	return filepath.Join(hncDir, "data", "phone_usage_boot.json")
}

// 保持每分钟的状态写在 run，不把网卡计数长期复制到闪存。
// 若日账替换失败而 data 仍可写，临时保留待恢复日账，重试成功后缩回启动标记。
func (e *puEngine) recordBootLocked(now time.Time) error {
	uncommitted := len(e.pendingDays) > 0 || e.dirty
	if e.bootRecorded && !uncommitted {
		return nil
	}
	e.bootRecorded = false
	marker := puState{Zone: e.zone, Checkpoint: e.checkpoint, BootID: e.bootID, Fired: e.fired, At: now.Unix()}
	if uncommitted {
		marker.Days = e.unsavedDaysLocked()
		for _, d := range marker.Days {
			d.Checkpoint = e.checkpoint
		}
		marker.Counters, marker.Coverage = e.prev, e.coverage
	}
	b, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	if err = writeFileAtomicWithPerm(puBootPath(e.hncDir), b, 0600); err != nil {
		return err
	}
	e.bootRecorded = !uncommitted
	return nil
}

func (e *puEngine) unsavedDaysLocked() []*puDay {
	snaps := e.snapshotPendingDaysLocked()
	if e.day != nil && e.dirty {
		snaps = append(snaps, e.day.clone())
	}
	return snaps
}

// 调用者持 e.mu。告警只更新去重标志时也要保存未提交的日账，不能
// 单独推进计数器。返回的快照由 persist 在查询锁外写入各自的日期文件。
func (e *puEngine) saveStateLocked(now time.Time) ([]*puDay, error) {
	cut := now.AddDate(0, -3, 0).Unix()
	for k, ts := range e.fired {
		if ts < cut {
			delete(e.fired, k)
		}
	}
	snaps := e.unsavedDaysLocked()
	// 同一秒的日账保存与告警保存也要有明确次序。仅在既有写入中带上序号。
	e.checkpoint = max(e.checkpoint+1, now.UnixNano())
	for _, d := range snaps {
		d.Checkpoint = e.checkpoint
	}
	st := puState{Zone: e.zone, Coverage: e.coverage, Checkpoint: e.checkpoint, BootID: e.bootID, At: now.Unix(), Counters: e.prev, Fired: e.fired, Days: snaps}
	b, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	path := puStatePath(e.hncDir)
	if err = puWriteAtomic(path+".pending", b); err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		err = os.Rename(path+".pending", path)
	}
	return snaps, err
}

func (e *puEngine) persist(now time.Time) (result error) {
	e.mu.Lock()
	if !e.loaded.Load() {
		e.mu.Unlock()
		return fmt.Errorf("流量基线未就绪")
	}
	defer func() {
		e.mu.Lock()
		bootErr := e.recordBootLocked(now)
		e.mu.Unlock()
		if result == nil {
			result = bootErr
		}
	}()
	snaps, err := e.saveStateLocked(now)
	e.mu.Unlock()
	if err != nil || len(snaps) == 0 {
		return err
	}
	for _, snap := range snaps {
		if saveErr := puSaveDay(e.hncDir, snap); saveErr != nil {
			if err == nil {
				err = saveErr
			}
			continue
		}
		e.mu.Lock()
		if reflectDayEqual(e.day, snap) {
			e.dirty = false
		}
		delete(e.pendingDays, snap.Date)
		e.mu.Unlock()
	}
	if err != nil {
		return err
	}
	path := puStatePath(e.hncDir)
	return os.Rename(path+".pending", path)
}

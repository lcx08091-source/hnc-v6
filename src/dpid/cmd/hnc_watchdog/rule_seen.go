package main

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hnc.io/dpid/clockhwm"
	"hnc.io/dpid/ruleseen"
	"hnc.io/dpid/runfs"
	"hnc.io/dpid/shm"
)

// m4WriteMu 串行化设备表及过期保护的写者。热更新只查规则的文件身份，
// 已见设备的时间每小时至多刷新一次。清理使用额外一小时保护补足节流差。
var m4Seen seenGuard

type seenGuard struct {
	data, run          string
	rules, source      os.FileInfo
	owned              map[string]bool
	saved              ruleseen.Snapshot
	lastWall, lastBoot int64
	uncertain          bool
	retryAfter         int64
}

func (g *seenGuard) paths(data, run string) {
	if g.data != data || g.run != run {
		*g = seenGuard{data: data, run: run}
	}
}

func seenBootSec() int64 { return shm.MonotonicNs() / int64(time.Second) }

// 读取失败时优先保护所有规则。即使运行目录已满不能创建标记，
// 本进程仍会在开始清理之前先确保持久化恢复成功。
func (g *seenGuard) suspend(boot int64, cause error) {
	if !g.uncertain || boot >= g.retryAfter {
		logf("暂缓离线清理，最近在线时间未核实: %v", cause)
		path := filepath.Join(g.run, ruleseen.Pending)
		if d, err := os.Lstat(g.run); err == nil && d.IsDir() {
			if _, err := os.Lstat(path); os.IsNotExist(err) {
				if err = runfs.WriteAtomic(path, []byte("v1\n"), 0600, false); err != nil {
					logf("无法写入离线清理保护标记: %v", err)
				}
			}
		}
		g.retryAfter = boot + 60
	}
	g.uncertain = true
}

func (g *seenGuard) loadRules(st os.FileInfo) error {
	path := filepath.Join(g.data, "rules.json")
	b, err := runfs.ReadRegular(path, 16<<20)
	if err != nil {
		return err
	}
	var rules struct {
		Devices map[string]struct{} `json:"devices"`
	}
	if json.Unmarshal(b, &rules) != nil || bytes.Equal(bytes.TrimSpace(b), []byte("null")) ||
		len(rules.Devices) > ruleseen.MaxRows || !runfs.StillSource(path, st) {
		return errors.New("规则清单无效、超限或已变化")
	}
	owned := make(map[string]bool, len(rules.Devices))
	for key := range rules.Devices {
		mac := strings.ToLower(key)
		if !ruleseen.ValidMAC(mac) || owned[mac] {
			return errors.New("规则设备标识重复或无效")
		}
		owned[mac] = true
	}
	g.rules, g.owned = st, owned
	return nil
}

func seenFileEqual(a, b os.FileInfo) bool {
	return runfs.ValidRegular(a) && runfs.ValidRegular(b) && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// update 只接收权威设备表的时间。maintenance 由已有的六小时清理任务调用，
// 在无新设备事件时也检查升级、时钟跳变和上一次写入中断。
func (g *seenGuard) update(now, boot int64, online map[string]int64, maintenance bool) (err error) {
	if !maintenance && g.uncertain && boot < g.retryAfter {
		return errors.New("活动记录恢复退避中")
	}
	defer func() {
		if err != nil {
			g.suspend(boot, err)
		}
	}()
	for _, dir := range []string{g.data, g.run} {
		if d, e := os.Lstat(dir); e != nil || !d.IsDir() {
			return errors.New("设备记录目录不可用")
		}
	}
	rulesPath := filepath.Join(g.data, "rules.json")
	st, e := os.Lstat(rulesPath)
	if os.IsNotExist(e) && g.rules == nil && !g.uncertain {
		return nil
	}
	if e != nil {
		return e
	}
	changed := !seenFileEqual(g.rules, st)
	if changed || maintenance {
		if err = g.loadRules(st); err != nil {
			return err
		}
	}

	if !clockhwm.Sane(now, 0) {
		return errors.New("当前时间不可信")
	}
	record := filepath.Join(g.data, ruleseen.Name)
	before, e := os.Lstat(record)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if before != nil && !runfs.ValidRegular(before) {
		return ruleseen.ErrInvalid
	}
	if before == nil && len(g.owned) == 0 && !g.uncertain {
		return nil
	}
	jump, err := g.checkClock(now, boot)
	if err != nil {
		return err
	}
	if g.lastWall == 0 || jump || maintenance {
		defer func() {
			if err == nil {
				err = g.commitClock(now, boot)
			}
		}()
	}
	if g.source == nil && len(g.owned) != 0 {
		prev, readErr := g.previousOnline(now)
		if readErr != nil {
			return readErr
		}
		if len(prev) != 0 {
			for key, ts := range online {
				prev[key] = max(ts, prev[key])
			}
			online = prev
		}
	}
	refresh := maintenance || g.uncertain || !seenFileEqual(g.source, before)
	dirty := g.uncertain || jump
	if refresh {
		old, loadErr := ruleseen.Load(g.data)
		switch {
		case os.IsNotExist(loadErr) && before == nil, errors.Is(loadErr, ruleseen.ErrInvalid):
			// 这是派生表，首次启用或损坏时重新给予整个离线期限，绝不修改配置。
			old = ruleseen.Snapshot{Since: now, Written: now, Last: make(map[string]int64)}
			dirty = true
		case loadErr != nil:
			return loadErr
		case before == nil || !runfs.StillSource(record, before):
			return errors.New("活动记录读取时已换代")
		}
		if g.source != nil && !seenFileEqual(g.source, before) {
			dirty = true
		}
		g.saved, g.source = old, before
	}
	pending := filepath.Join(g.run, ruleseen.Pending)
	marker, e := os.Lstat(pending)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if marker != nil {
		v, readErr := runfs.ReadRegular(pending, 8)
		if readErr != nil || !bytes.Equal(v, []byte("v1\n")) {
			return errors.New("未知的活动保护标记")
		}
		dirty = true
	}
	if dirty || g.saved.Written > now {
		g.saved.Since = now
		dirty = true
	}
	if changed || refresh || dirty {
		for mac, ts := range g.saved.Last {
			if !g.owned[mac] || ts > now {
				delete(g.saved.Last, mac)
				dirty = true
			}
		}
	}
	for mac, ts := range online {
		if !g.owned[mac] {
			continue
		}
		if ts > now || ts < clockhwm.MinUnix {
			return errors.New("设备时间不可信")
		}
		if last := g.saved.Last[mac]; last == 0 || ts-last >= ruleseen.Interval {
			g.saved.Last[mac] = ts
			dirty = true
		}
	}
	if !dirty && !maintenance {
		return nil
	}
	if !clockhwm.FileSane(filepath.Join(g.data, "clock_hwm"), now) {
		return errors.New("无法确认时钟高水位")
	}
	if !dirty {
		return nil
	}
	g.saved.Written = now
	raw, err := g.saved.Encode()
	if err != nil {
		return err
	}
	if !runfs.StillSource(rulesPath, st) {
		return errors.New("提交前规则清单已变化")
	}
	if before == nil {
		if _, e := os.Lstat(record); !os.IsNotExist(e) {
			return errors.New("活动记录已出现")
		}
	} else if !runfs.StillSource(record, before) {
		return errors.New("活动记录已变化")
	}
	if err = runfs.WriteAtomic(record, raw, 0600, true); err != nil {
		return err
	}
	info, err := os.Lstat(record)
	if err != nil {
		return err
	}
	after, err := runfs.ReadRegularTail(record, info, int64(len(raw)))
	if err != nil || info.Size() != int64(len(raw)) || !bytes.Equal(raw, after) {
		return fmt.Errorf("最近在线时间未写实: %v", err)
	}
	if marker != nil {
		if !runfs.StillSource(pending, marker) {
			return errors.New("活动保护标记已变化")
		}
		if err = os.Remove(pending); err != nil {
			return err
		}
	}
	g.uncertain, g.retryAfter, g.source = false, 0, info
	return nil
}

func prepareRuleCleanup(root string) error {
	m4WriteMu.Lock()
	defer m4WriteMu.Unlock()
	m4Seen.paths(filepath.Join(root, "data"), filepath.Join(root, "run"))
	return m4Seen.update(time.Now().Unix(), seenBootSec(), nil, true)
}

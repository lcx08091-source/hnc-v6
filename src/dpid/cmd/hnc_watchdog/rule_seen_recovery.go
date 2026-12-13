package main

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"hnc.io/dpid/clockhwm"
	"hnc.io/dpid/ruleseen"
	"hnc.io/dpid/runfs"
)

// run 中只存一对时钟读数。post-fs-data 仅在冷启动移除此文件，
// 同次开机的进程重启、升级和深度休眠都能继续使用原来的参照。
const seenClockFile = "rule_seen.clock"

func seenClockBytes(wall, boot int64) []byte {
	return []byte(fmt.Sprintf("v1\t%d\t%d\n", wall, boot))
}

func (g *seenGuard) checkClock(now, boot int64) (bool, error) {
	if !clockhwm.Sane(now, 0) || boot < 0 || boot > now {
		return false, errors.New("当前时间不可信")
	}
	wall, up := g.lastWall, g.lastBoot
	if wall == 0 {
		b, err := runfs.ReadRegular(filepath.Join(g.run, seenClockFile), 64)
		if os.IsNotExist(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		fields := strings.Split(strings.TrimSuffix(string(b), "\n"), "\t")
		if len(fields) != 3 {
			return true, nil
		}
		wall, a := strconv.ParseInt(fields[1], 10, 64)
		elapsed, z := strconv.ParseInt(fields[2], 10, 64)
		if a != nil || z != nil || !clockhwm.Sane(wall, 0) || elapsed < 0 || elapsed > wall ||
			!bytes.Equal(b, seenClockBytes(wall, elapsed)) {
			return true, nil
		}
		return clockMoved(wall, elapsed, now, boot), nil
	}
	return clockMoved(wall, up, now, boot), nil
}
func clockMoved(wall, up, now, boot int64) bool {
	delta := (now - wall) - (boot - up)
	return boot < up || delta > clockhwm.BackTolerance || delta < -clockhwm.BackTolerance
}

// 先写实保护起点，再发布新参照。相反的顺序在两个文件之间崩溃时会漏掉前跳。
func (g *seenGuard) commitClock(now, boot int64) error {
	path := filepath.Join(g.run, seenClockFile)
	if info, err := os.Lstat(path); err == nil && !runfs.ValidRegular(info) || err != nil && !os.IsNotExist(err) {
		return errors.New("无法确认离线清理时钟文件")
	}
	b := seenClockBytes(now, boot)
	if err := runfs.WriteAtomic(path, b, 0600, false); err != nil {
		return err
	}
	got, err := runfs.ReadRegular(path, 64)
	if err != nil || !bytes.Equal(got, b) {
		return errors.New("离线清理时钟写后核对失败")
	}
	g.lastWall, g.lastBoot = now, boot
	return nil
}

// 接管旧数据时先核对一次旧看门狗已提交的在线表。只用真实的记录时间，
// 不能把启动时间、文件时间或模拟设备写进离线保护表。
func (g *seenGuard) previousOnline(now int64) (map[string]int64, error) {
	b, err := runfs.ReadRegular(filepath.Join(g.data, "devices.json"), m4DevicesLimit)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rows map[string]struct {
		MAC    string `json:"mac"`
		Status string `json:"status"`
		Last   int64  `json:"last_seen"`
		Sim    bool   `json:"sim"`
		Online *bool  `json:"online"`
	}
	if json.Unmarshal(b, &rows) != nil || rows == nil || len(rows) > ruleseen.MaxRows {
		return nil, errors.New("上次在线表不完整")
	}
	prev := make(map[string]int64)
	for key, d := range rows {
		mac := strings.ToLower(key)
		if !g.owned[mac] || !strings.EqualFold(d.MAC, mac) || d.Sim || strings.HasPrefix(mac, "02:5e:00:") ||
			(d.Online != nil && !*d.Online) || (d.Status != "allowed" && d.Status != "blocked") ||
			d.Last > now || !clockhwm.Sane(d.Last, 0) {
			continue
		}
		prev[mac] = max(prev[mac], d.Last)
	}
	return prev, nil
}

package main

import (
	"fmt"
	"os"
	"strings"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/runfs"
)

// 兼容已有的 16 MiB 表。预算内整份读取，内容和修改时间须对应
// 同一个普通文件，不能把新文件的时间套给原地址。读取期间换代留给下一轮。
func readWDTable(path string) ([]byte, os.FileInfo, error) {
	const limit = 16 << 20
	if err := checkOnlineParent(path); err != nil {
		return nil, nil, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if st.Size() > limit {
		return nil, nil, fmt.Errorf("table exceeds %d bytes", limit)
	}
	b, err := runfs.ReadRegularTail(path, st, limit)
	return b, st, err
}

// 解码或生成计划期间可能已换代。热点刚启动时允许没有设备表，
// 但下发前必须确认仍然缺失。检查不能把读到一半被删除误作从未存在。
func wdTableCurrent(path string, source os.FileInfo) bool {
	if checkOnlineParent(path) != nil {
		return false
	}
	if source == nil {
		_, err := os.Lstat(path)
		return os.IsNotExist(err)
	}
	return runfs.StillSource(path, source)
}

// 文件时间只限制旧表的有效期，绝不覆盖逐条观测，也不为坏时间补值。
func wdLegacyCurrent(source os.FileInfo, now int64) bool {
	if source == nil {
		return false
	}
	stamp := source.ModTime().Unix()
	return stamp > 0 && stamp >= now-onlineWindowSec && stamp <= now+5
}

func wdClientPresence(row map[string]any, now int64, allowLegacy bool) (online, known bool) {
	if _, stamped := row["last_seen"]; (!stamped && !allowLegacy) || row["status"] == "blocked" || row["sim"] == true {
		return false, true
	}
	return activity.ClientPresence(row, now, onlineWindowSec)
}

// 仅对设备表应用真实用户约束。旧版模拟设备可能没有 sim 标记。
func wdRealClient(mac string) bool {
	id := strings.ToLower(mac)
	return isValidClientMAC(id) && !strings.HasPrefix(id, "02:5e:00:")
}

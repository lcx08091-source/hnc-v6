package main

import (
	"net"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hnc.io/dpid/devscan"
)

// devices.json 只含扫描器当前看见的设备，90 秒未活动时退表。
// 短期随机 MAC 最早 5 分钟才可回收。只保留本进程确实看见过的 IPv4 绑定，
// 最多两批设备。不写盘，不另开轮询，也不把这些地址用于规则或在线状态。
const rmacObservationLimit = 2 * devscan.MaxDevices

func (s *server) rmacRows(now int64) map[string]any {
	rows, ok, err := s.jsonCache.readDeviceListing(filepath.Join(s.hncDir, "data/devices.json"), now)
	if !ok || err != nil {
		return nil
	}
	return rows
}

func rmacClaims(rows map[string]any) (map[string]int, map[string]int) {
	macs, ips := make(map[string]int), make(map[string]int)
	for key, val := range rows {
		row, _ := val.(map[string]any)
		macs[strings.ToLower(strings.TrimSpace(key))]++
		for _, field := range []string{"ip", "ipv6"} {
			if addr := rmacNeighborIP(row[field]); addr != "" {
				ips[addr]++
			}
		}
	}
	return macs, ips
}

func (s *server) rmacTrackRows(rows map[string]any, targets map[string]rmacNeighbor, ap string, index int, now, before int64) {
	macs, ips := rmacClaims(rows)
	// 先撤旧归属，再接受本轮新观察。地址或设备重新出现都必须重算。
	observed := s.rmacGC.observed
	for mac, n := range observed {
		if n.index != index || n.iface != ap || n.seen > now+5 || n.seen < before-1800 || macs[mac] != 0 || ips[n.addr] != 0 {
			delete(observed, mac)
		} else if n.seen <= before {
			targets[n.addr] = n
		}
	}
	if observed == nil {
		observed = make(map[string]rmacNeighbor)
	}
	for key, val := range rows {
		row, _ := val.(map[string]any)
		mac := strings.ToLower(strings.TrimSpace(key))
		if !validMAC(mac) || !isRandomizedMAC(mac) || simulatedListingRow(mac, row) || row["iface"] != ap || !strings.EqualFold(asString(row["mac"]), mac) {
			continue
		}
		seen, ok := toInt64(row["last_seen"])
		if !ok || seen <= 0 || seen <= before || seen > now+5 || row["online"] == false {
			continue
		}
		addr := rmacNeighborIP(row["ip"])
		if macs[mac] != 1 || ips[addr] != 1 || net.ParseIP(addr).To4() == nil {
			continue
		}
		observed[mac] = rmacNeighbor{mac: mac, addr: addr, iface: ap, index: index, seen: seen, evicted: true}
	}
	if len(observed) > rmacObservationLimit {
		keys := make([]string, 0, len(observed))
		for mac := range observed {
			keys = append(keys, mac)
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := observed[keys[i]], observed[keys[j]]
			if a.seen == b.seen {
				return a.mac < b.mac
			}
			return a.seen > b.seen
		})
		for _, mac := range keys[rmacObservationLimit:] {
			delete(targets, observed[mac].addr)
			delete(observed, mac)
		}
	}
	s.rmacGC.observed = observed
}

func (s *server) rmacStillUnclaimed(n rmacNeighbor, now int64, age time.Duration) bool {
	rows := s.rmacRows(now)
	if !n.evicted {
		return rmacIdleTargets(rows, n.iface, n.index, now-int64(age/time.Second))[n.addr] == n
	}
	macs, ips := rmacClaims(rows)
	if rows == nil || macs[n.mac] != 0 || ips[n.addr] != 0 {
		delete(s.rmacGC.observed, n.mac)
		return false
	}
	return s.rmacGC.observed[n.mac] == n
}

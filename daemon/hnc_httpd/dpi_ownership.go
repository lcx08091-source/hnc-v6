package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/shm"
)

// 旧版反查文件没有逐条过期时间，仅在文件仍新鲜时兼容读取。
// 允许文件原子切换与读者之间极小的时钟偏差，不接受远期时间。
func freshDPIObservation(ts, now int64) bool {
	return ts > 0 && ts >= now-output.ClientIPWindowSec && ts <= now+5
}
func freshDPIFile(path string, now int64) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && freshDPIObservation(info.ModTime().Unix(), now)
}
func currentDPIName(m map[string]interface{}, now int64, legacyFresh bool) bool {
	if dpJSONBool(m["ambiguous"]) || dpJSONBool(m["inferred"]) {
		return false
	}
	if _, found := m["exp"]; !found {
		return legacyFresh
	}
	exp, ok := toInt64(m["exp"])
	if !ok || exp <= now {
		return false
	}
	ts, _ := toInt64(m["ts"])
	return ts <= now+5
}
func currentDPIApp(m map[string]interface{}, now int64, legacyFresh, hasEpoch bool) bool {
	if dpJSONBool(m["ambiguous"]) || dpJSONBool(m["inferred"]) {
		return false
	}
	if !hasEpoch {
		return legacyFresh
	}
	seen, ok := toInt64(m["last_seen"])
	return ok && freshDPIObservation(seen, now)
}

type deviceAddressClaim struct {
	mac       string
	rank      int
	seen      int64
	ambiguous bool
}

func (s *server) currentDeviceIPs(now time.Time) map[string][]string {
	n := now.Unix()
	claims := make(map[string]deviceAddressClaim)
	offline := make(map[string]bool)
	add := func(mac, ip string, rank int, ts int64) {
		mac = strings.ToLower(strings.TrimSpace(mac))
		if !validMAC(mac) || offline[mac] {
			return
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
			return
		}
		ip = addr.Unmap().String()
		old, found := claims[ip]
		if !found || rank > old.rank || rank == old.rank && ts > old.seen {
			claims[ip] = deviceAddressClaim{mac: mac, rank: rank, seen: ts}
		} else if rank == old.rank && ts == old.seen && mac != old.mac {
			// 同级同时冲突时保留歧义，禁止由 Go map 的遍历顺序决定设备。
			old.ambiguous = true
			claims[ip] = old
		}
	}
	live := make(map[string]bool)
	if vector := s.readDpiShmSnapshotReadonly(now); vector.Valid && !vector.Stale {
		for mac, d := range vector.ByMAC {
			if d.Flags&shm.FlagOnline == 0 && d.ActiveFlows == 0 {
				continue
			}
			mac = strings.ToLower(strings.TrimSpace(mac))
			live[mac] = true
			add(mac, d.IPv4, 4, n)
			add(mac, d.IPv6, 4, n)
		}
	}
	if raw, err := s.jsonCache.read(filepath.Join(s.hncDir, "data", "devices.json")); err == nil {
		devices, _ := raw.(map[string]interface{})
		for mac, v := range devices {
			d, _ := v.(map[string]interface{})
			mac = strings.ToLower(strings.TrimSpace(mac))
			online, known := d["online"].(bool)
			if known && !online && !live[mac] {
				offline[mac] = true
				continue
			}
			ts, _ := toInt64(d["last_seen"])
			if ts > n+5 || !isDeviceEntryOnline(d, asString(d["ip"]), n, false) {
				continue
			}
			rank := 1
			if online {
				rank = 3
			}
			add(mac, asString(d["ip"]), rank, ts)
		}
	}
	path := filepath.Join(s.hncDir, "run", "dpi_state.json")
	if raw, err := s.jsonCache.read(path); err == nil {
		root, _ := raw.(map[string]interface{})
		generated, stamped := toInt64(root["generated_at"])
		fresh := freshDPIObservation(generated, n) && n-generated <= 90 || !stamped && freshDPIFile(path, n)
		mode := asString(root["mode"])
		if fresh && (mode == "" || mode == "ok") {
			clients, _ := root["clients"].(map[string]interface{})
			for _, v := range clients {
				c, _ := v.(map[string]interface{})
				mac := asString(c["client_mac"])
				ts, _ := toInt64(c["last_seen"])
				if ts != 0 && !freshDPIObservation(ts, n) {
					continue
				}
				add(mac, asString(c["client_ip"]), 2, ts)
				ips, _ := c["client_ips"].([]interface{})
				for _, ip := range ips {
					add(mac, asString(ip), 2, ts)
				}
			}
		}
	}
	if s.simActive() {
		views, _ := s.simViews(now)
		for i := range views {
			if !views[i].D.Offline {
				// 模拟设备不能抢占物理地址。
				add(views[i].D.MAC, views[i].D.IP, 0, n)
			}
		}
	}
	out := make(map[string][]string)
	for ip, c := range claims {
		if !c.ambiguous && !offline[c.mac] {
			out[c.mac] = append(out[c.mac], ip)
		}
	}
	for mac := range out {
		sort.Strings(out[mac])
	}
	return out
}

const selfDPIClient = output.SelfCaptureScope

// 没有 scope 的旧文件仍按原语义读取。临时地址只能用于对应设备的会话，
// 不可用作本机域名或按 MAC 生效的策略。
func dpiOwnerMatches(owner, mac, clientIP string) bool {
	return owner == "" || (mac != "" && strings.EqualFold(mac, owner)) ||
		(mac != selfDPIClient && clientIP != "" && strings.HasPrefix(owner, "ip:") && owner[3:] == clientIP)
}

// 仅对指定远端使用。返回原只读表或 nil，免去每条连接复制数千条反查记录。
// 单独的用户纠正与带五元组的证据仍可独立生效。
func dpiFlowEvidence(mac, clientIP, remoteIP string, apps map[string]ipApp, names map[string]ipName) (map[string]ipApp, map[string]ipName) {
	if !dpiOwnerMatches(apps[remoteIP].Client, mac, clientIP) {
		apps = nil
	}
	if !dpiOwnerMatches(names[remoteIP].Client, mac, clientIP) {
		names = nil
	}
	a, n := apps[remoteIP], names[remoteIP]
	if a.ID != "" && n.App != "" && a.ID != n.App && appTier(a.Category) == tierApp && appTier(n.Category) == tierApp {
		return nil, nil
	}
	return apps, names
}

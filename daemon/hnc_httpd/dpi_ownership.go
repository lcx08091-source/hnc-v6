package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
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
	_, stamped := m["ts"]
	ts, valid := evidenceInteger(m["ts"])
	if stamped && (!valid || ts <= 0 || ts > now+5) {
		return false
	}
	if _, found := m["exp"]; !found {
		return legacyFresh && (!stamped || freshDPIObservation(ts, now))
	}
	// DNS 可按 TTL 或连接续期保留更久，不要用设备在线窗口截短它。
	exp, ok := evidenceInteger(m["exp"])
	return ok && exp > now && exp > ts
}
func currentDPIApp(m map[string]interface{}, now int64, legacyFresh, hasEpoch bool) bool {
	if dpJSONBool(m["ambiguous"]) || dpJSONBool(m["inferred"]) {
		return false
	}
	if !hasEpoch {
		if _, stamped := m["last_seen"]; !stamped || !legacyFresh {
			return legacyFresh
		}
	}
	seen, ok := evidenceInteger(m["last_seen"])
	return ok && freshDPIObservation(seen, now)
}

type deviceAddressClaim struct {
	mac       string
	rank      int
	seen      int64
	ambiguous bool
}

// 只判断是否能采纳目录中的近期地址证据。链路本身能否观测流量由
// CaptureObservation 单独判断。无时间戳的历史快照必须有新鲜的文件时间。
func currentDPIClientSource(root map[string]any, path string, now int64) bool {
	return dpiClientSourceMatches(root, path, now, readLiveHotspotState(filepath.Dir(filepath.Dir(path))))
}

func dpiClientSourceMatches(root map[string]any, path string, now int64, state liveHotspotState) bool {
	if root == nil || !dpiInterfaceMatches(state, root) || !sessionMatches(runfs.HotspotSession(filepath.Dir(path)), root["hotspot_session_ns"]) {
		return false
	}
	if raw, has := root["mode"]; has && raw != "" && raw != "ok" {
		return false
	}
	if root["health"] == "degraded" {
		return false
	}
	if raw, has := root["generated_at"]; has {
		ts, ok := evidenceInteger(raw)
		return ok && ts > 0 && ts >= now-activityOnlineWindow && ts <= now+5
	}
	return freshDPIFile(path, now)
}

func (s *server) currentDeviceIPs(now time.Time) map[string][]string {
	n := now.Unix()
	claims := make(map[string]deviceAddressClaim)
	offline := make(map[string]bool)
	add := func(mac, ip string, rank int, ts int64) {
		mac = strings.ToLower(strings.TrimSpace(mac))
		if !validMAC(mac) || offline[mac] || rank > 0 && strings.HasPrefix(mac, simMACPrefix) {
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
	state := readLiveHotspotState(s.hncDir)
	if !state.invalid && state.off == "" {
		s.addRealDeviceIPs(now, state, offline, add)
	}
	if s.simActive() {
		views, _ := s.simViews(now)
		for i := range views {
			if !views[i].D.Offline {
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

// 地址进入同一份候选表。附加 IPv6、旧版多地址字段也必须经过时间、
// 显式离线和同代冲突判断，目录调用方不能再次从原文件复活已排除的地址。
func (s *server) addRealDeviceIPs(now time.Time, state liveHotspotState, offline map[string]bool, add func(string, string, int, int64)) {
	n := now.Unix()
	live := make(map[string]bool)
	path := filepath.Join(s.hncDir, "run", "dpi_state.json")
	raw, _ := s.jsonCache.read(path)
	root, _ := raw.(map[string]any)
	// SHM 不带接口名。只在同一代的状态明确来自另一接口时屏蔽该批地址，
	// 换代后的新帧仍可独立生效，不能让尚未刷新的旧 JSON 阻塞它。
	oldInterface := !dpiInterfaceMatches(state, root) && sessionMatches(dpiSession(s.hncDir), root["hotspot_session_ns"])
	if vector := s.readDpiShmSnapshotReadonly(now); !oldInterface && vector.Valid && !vector.Stale {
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
	devPath := filepath.Join(s.hncDir, "data", "devices.json")
	if raw, file, err := s.jsonCache.readSnapshot(devPath, false); err == nil {
		// 名单无逐条时间时，用同一快照的文件时间核实在线窗。
		// DPI 的地址证据保留得更久，不能用作设备名单的在线期限。
		legacyFresh := freshDeviceListing(file, n)
		devices, _ := raw.(map[string]any)
		for mac, v := range devices {
			d, _ := v.(map[string]any)
			mac = canonMAC(mac)
			if d == nil || mac == "" || d["sim"] == true || strings.HasPrefix(mac, simMACPrefix) {
				continue
			}
			if id := asString(d["mac"]); id != "" && canonMAC(id) != mac {
				continue
			}
			if iface := asString(d["iface"]); state.iface != "" && iface != "" && iface != state.iface {
				continue
			}
			rawOnline, known := d["online"]
			online := dpJSONBool(rawOnline)
			if known && !online {
				if !live[mac] {
					offline[mac] = true
				}
				continue
			}
			ts, _ := toInt64(d["last_seen"])
			if !isDeviceEntryOnline(d, asString(d["ip"]), n, false) || ts == 0 && !legacyFresh {
				continue
			}
			rank := 1
			if online {
				rank = 3
			}
			add(mac, asString(d["ip"]), rank, ts)
			for _, key := range []string{"ipv6", "ip6", "ips", "client_ips"} {
				switch ips := d[key].(type) {
				case string:
					add(mac, ips, rank, ts)
				case []any:
					for _, ip := range ips {
						if v, ok := ip.(string); ok {
							add(mac, v, rank, ts)
						}
					}
				}
			}
		}
	}
	if !dpiClientSourceMatches(root, path, n, state) {
		return
	}
	clients, _ := root["clients"].(map[string]any)
	for _, v := range clients {
		c, _ := v.(map[string]any)
		if online, known := activity.ClientPresence(c, n, output.ClientIPWindowSec); known && !online {
			continue
		}
		mac := asString(c["client_mac"])
		ts, _ := toInt64(c["last_seen"])
		add(mac, asString(c["client_ip"]), 2, ts)
		ips, _ := c["client_ips"].([]any)
		for _, ip := range ips {
			add(mac, asString(ip), 2, ts)
		}
	}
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

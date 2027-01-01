package main

import (
	"maps"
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

type ipv4Lease struct {
	mac, iface, identity string
	index, generation    int64
}
type deviceAddressClaim struct {
	mac       string
	rank      int
	seen      int64
	ambiguous bool
}

// 只判断是否能采纳目录中的近期地址证据。链路本身能否观测流量由
// CaptureObservation 单独判断。无时间戳的历史快照必须有新鲜的文件时间。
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

const (
	addressSim = iota
	addressLegacy
	addressDPI
	addressOnline
	addressFrame
	addressConfirmed
)

type deviceAddressBook struct {
	claims       map[string]deviceAddressClaim
	withdrawn    map[string]bool
	priorSession map[string]bool
	secondary    map[string]bool
	portsChecked bool
	leases       map[string]ipv4Lease
}

func (b deviceAddressBook) add(mac, ip string, rank int, ts int64) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !validMAC(mac) || rank != addressSim && strings.HasPrefix(mac, simMACPrefix) {
		return
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return
	}
	addr = addr.Unmap()
	if addr.Is4() && b.withdrawn[mac] {
		return
	}
	ip = addr.String()
	old, found := b.claims[ip]
	if !found || rank > old.rank || rank == old.rank && ts > old.seen {
		b.claims[ip] = deviceAddressClaim{mac: mac, rank: rank, seen: ts}
	} else if rank == old.rank && ts == old.seen && mac != old.mac {
		// 同级同时冲突时保留歧义，禁止由 Go map 的遍历顺序决定设备。
		old.ambiguous = true
		b.claims[ip] = old
	}
}

func newDeviceAddressBook() deviceAddressBook {
	return deviceAddressBook{claims: make(map[string]deviceAddressClaim), withdrawn: make(map[string]bool), leases: make(map[string]ipv4Lease)}
}

func (s *server) realDeviceAddresses(now time.Time) deviceAddressBook {
	state := readLiveHotspotState(s.hncDir)
	if state.invalid || state.off != "" {
		return newDeviceAddressBook()
	}
	path := filepath.Join(s.hncDir, "data", "devices.json")
	devices, _, _ := s.jsonCache.readDeviceListing(path, now.Unix())
	scope := deviceListingScope{state: state, dir: s.hncDir}
	book, _, _ := s.resolveDeviceAddresses(now, devices, s.readDpiShmSnapshotReadonly(now), scope)
	return book
}

// 只有显式预览的查询可叠加模拟 IP。采样直接取 realDeviceAddresses。
func (s *server) currentDeviceIPs(now time.Time) map[string][]string {
	return s.deviceIPsFromBook(s.realDeviceAddresses(now), now)
}

func (s *server) deviceIPsFromBook(b deviceAddressBook, now time.Time) map[string][]string {
	if s.simActive() {
		views, _ := s.simViews(now)
		for i := range views {
			if !views[i].D.Offline {
				b.add(views[i].D.MAC, views[i].D.IP, addressSim, now.Unix())
			}
		}
	}
	out := make(map[string][]string)
	for ip, c := range b.claims {
		if !c.ambiguous {
			out[c.mac] = append(out[c.mac], ip)
		}
	}
	for mac := range out {
		sort.Strings(out[mac])
	}
	return out
}

// 采样和设备页共用同一轮名单、同一份共享帧和同一套地址裁决。
// 共享帧只能证明设备活跃。IPv4 转租后，已撤销的绑定不能被旧帧或 DNS 记录复活。
func (s *server) resolveDeviceAddresses(now time.Time, devices map[string]any, vector dpiShmReadResult, scope deviceListingScope) (deviceAddressBook, map[string]any, bool) {
	b := newDeviceAddressBook()
	n := now.Unix()
	state := scope.state
	if state.invalid || state.off != "" {
		return b, nil, false
	}
	path := filepath.Join(s.hncDir, "run", "dpi_state.json")
	raw, _ := s.jsonCache.read(path)
	root, _ := raw.(map[string]any)
	session := dpiSession(s.hncDir)
	shared := vector.Valid && !vector.Stale && state.acceptsHotspotIface(vector.Interface)
	offline := make(map[string]bool)
	for mac, v := range devices {
		d, _ := v.(map[string]any)
		mac = canonMAC(mac)
		if d == nil || mac == "" || simulatedListingRow(mac, d) {
			continue
		}
		if id := asString(d["mac"]); id != "" && canonMAC(id) != mac {
			continue
		}
		if !scope.accepts(mac, d, n) {
			continue
		}
		if !state.acceptsHotspotIface(asString(d["iface"])) {
			if b.secondary == nil {
				b.secondary = make(map[string]bool)
			}
			b.secondary[mac] = true
		}
		// 旧会话的地址和撤回都不能影响新会话内的实时观测。
		if stamp := asString(d["ipv4_session"]); stamp != "" && session != "" && !sessionMatches(session, stamp) {
			if b.priorSession == nil {
				b.priorSession = make(map[string]bool)
			}
			b.priorSession[mac] = true
			continue
		}
		if raw, known := d["online"]; known && !dpJSONBool(raw) {
			frame := vector.ByMAC[mac]
			if !shared || frame.Flags&shm.FlagOnline == 0 && frame.ActiveFlows == 0 {
				offline[mac] = true
			}
			continue
		}
		ts, _ := toInt64(d["last_seen"])
		ip := asString(d["ip"])
		if !isDeviceEntryOnline(d, ip, n, false) {
			continue
		}
		// 旧名单没有独立的 IPv4 时间，兼容其显式在线和时序证据。
		rank := addressLegacy
		if ts > 0 {
			rank = addressDPI
		}
		if dpJSONBool(d["online"]) {
			rank = addressOnline
		}
		if _, stamped := d["ipv4_generation"]; stamped {
			confirmed, epoch, ok := currentIPv4Confirmation(d, n)
			if !ok {
				b.withdrawn[mac] = true
			} else {
				b.add(mac, ip, addressConfirmed, confirmed)
				if claim := b.claims[ip]; claim.mac == mac && !claim.ambiguous && claim.rank == addressConfirmed {
					index, _ := evidenceInteger(d["ipv4_ifindex"])
					b.leases[ip] = ipv4Lease{mac: mac, iface: asString(d["iface"]), index: index, generation: epoch, identity: asString(d["stats_binding"])}
				} else if claim.ambiguous {
					delete(b.leases, ip)
				}
			}
		} else {
			b.add(mac, ip, rank, ts)
		}
		for _, key := range []string{"ipv6", "ip6", "ips", "client_ips"} {
			switch ips := d[key].(type) {
			case string:
				b.add(mac, ips, rank, ts)
			case []any:
				for _, ip := range ips {
					if v, ok := ip.(string); ok {
						b.add(mac, v, rank, ts)
					}
				}
			}
		}
	}
	b.portsChecked = scope.ports.names != nil
	if shared {
		for mac, d := range vector.ByMAC {
			if b.secondary[mac] || d.Flags&shm.FlagOnline == 0 && d.ActiveFlows == 0 {
				continue
			}
			b.add(mac, d.IPv4, addressFrame, n)
			b.add(mac, d.IPv6, addressFrame, n)
		}
	}
	if !dpiClientSourceMatches(root, path, n, state) {
		return b, nil, shared
	}
	clients, _ := root["clients"].(map[string]any)
	for _, v := range clients {
		c, _ := v.(map[string]any)
		if online, known := activity.ClientPresence(c, n, output.ClientIPWindowSec); known && !online {
			continue
		}
		mac := canonMAC(asString(c["client_mac"]))
		if offline[mac] || b.secondary[mac] {
			continue
		}
		ts, _ := toInt64(c["last_seen"])
		b.add(mac, asString(c["client_ip"]), addressDPI, ts)
		ips, _ := c["client_ips"].([]any)
		for _, ip := range ips {
			b.add(mac, asString(ip), addressDPI, ts)
		}
	}
	return b, root, shared
}

// 只修正响应副本。在一个地址已被另一台设备认领或同时冲突时，
// 保留设备名称、规则及 IPv6 活跃信息，不让两个设备同时展示同一 IPv4。
func (b deviceAddressBook) filterDisplay(rows map[string]any) map[string]any {
	// 旧帧还可能同时携带换主前两台设备各自的地址，纠正冲突时仍须
	// 恢复名册已经确认的主地址。旧会话的行则只可使用本轮重新确认的地址。
	preferred := make(map[string]string, len(b.leases))
	for ip, c := range b.claims {
		if c.ambiguous || c.rank != addressConfirmed && !b.priorSession[c.mac] {
			continue
		}
		if addr, err := netip.ParseAddr(ip); err != nil || !addr.Is4() {
			continue
		}
		key := preferred[c.mac]
		prev := b.claims[key]
		if key == "" || c.rank > prev.rank || c.rank == prev.rank && (c.seen > prev.seen || c.seen == prev.seen && ip < key) {
			preferred[c.mac] = ip
		}
	}
	var out map[string]any
	for key, v := range rows {
		row, _ := v.(map[string]any)
		if row == nil {
			continue
		}
		current := asString(row["ip"])
		mac := canonMAC(key)
		want := preferred[mac]
		if want == current {
			continue
		}
		if want == "" {
			ip, err := netip.ParseAddr(current)
			if err != nil || !ip.Unmap().Is4() {
				continue
			}
			c, known := b.claims[ip.Unmap().String()]
			if !b.priorSession[mac] && !b.withdrawn[mac] && (!known || !c.ambiguous && c.mac == mac) {
				continue
			}
		}
		if out == nil {
			out = maps.Clone(rows)
		}
		row = maps.Clone(row)
		row["ip"] = want
		out[key] = row
	}
	if out == nil {
		return rows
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

func dpiClientApps(mac, clientIP, remoteIP string, apps map[string]ipApp) map[string]ipApp {
	a := apps[remoteIP]
	if a.byClient == nil {
		if dpiOwnerMatches(a.Client, mac, clientIP) {
			return apps
		}
		return nil
	}
	if direct := a.byClient[strings.ToLower(mac)]; direct[remoteIP].ID != "" {
		return direct
	}
	if mac != selfDPIClient && clientIP != "" {
		if temporary := a.byClient["ip:"+clientIP]; temporary[remoteIP].ID != "" {
			return temporary
		}
	}
	return nil
}

// 仅对指定远端使用。复用只读表，免去每条连接复制数千条反查记录。
// 单独的用户纠正与带五元组的证据仍可独立生效。
func dpiFlowEvidence(mac, clientIP, remoteIP string, apps map[string]ipApp, names map[string]ipName) (map[string]ipApp, map[string]ipName) {
	apps = dpiClientApps(mac, clientIP, remoteIP, apps)
	if !dpiOwnerMatches(names[remoteIP].Client, mac, clientIP) {
		names = nil
	}
	a, n := apps[remoteIP], names[remoteIP]
	if a.ID != "" && n.App != "" && a.ID != n.App && appTier(a.Category) == tierApp && appTier(n.Category) == tierApp {
		return nil, nil
	}
	return apps, names
}

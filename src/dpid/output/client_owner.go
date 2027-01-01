package output

import (
	"net/netip"
	"strings"
)

// 与 SHM 的在线窗口保持一致。累计历史按 MAC 保留，IP 只是临时租约。
const ClientIPWindowSec int64 = 300

func clientAddress(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() || addr.Zone() != "" {
		return ""
	}
	return addr.Unmap().String()
}

func (w *Writer) clientLocked(mac, ip string, now int64) *clientAgg {
	mac = strings.ToLower(strings.TrimSpace(mac))
	ip = clientAddress(ip)
	owner := w.ipIndex[ip]
	if owner != nil && now-owner.ClientIPs[ip] > ClientIPWindowSec {
		w.releaseClientIPLocked(owner, ip)
		owner = nil
	}
	if mac == "" && owner != nil {
		if owner.ClientMAC == "" {
			w.touchClientIPLocked(owner, ip, now)
		}
		return owner
	}
	key := mac
	if key == "" {
		key = ip
	}
	if key == "" {
		key = "unknown"
	}
	c := w.clients[key]
	// 首次拿到 MAC 时承接同一地址的近期匿名记录。已有另一 MAC 的
	// 记录绝不合并。将匿名索引移到 MAC，避免把原始 IP 键永久固定。
	if c == nil && mac != "" && owner != nil && owner.ClientMAC == "" && now >= owner.ClientIPs[ip] {
		delete(w.clients, ip)
		c = owner
		c.ClientMAC = mac
		w.clients[key] = c
	}
	if c == nil {
		if len(w.clients) >= maxClients {
			w.evictOldestClientLocked()
		}
		c = &clientAgg{
			ClientMAC: mac, ClientIPs: make(map[string]int64),
			FirstSeen: now, LastSeen: now,
			Hostnames: make(map[string]*nameStat), SNI: make(map[string]*nameStat),
			Apps: make(map[string]*labelStat), Categories: make(map[string]*labelStat),
			JA4: make(map[string]*fpStat), RemoteIPs: make(map[string]int64),
		}
		w.clients[key] = c
	}
	w.touchClientIPLocked(c, ip, now)
	return c
}

func (w *Writer) touchClientIPLocked(c *clientAgg, ip string, now int64) {
	if ip == "" {
		return
	}
	if owner := w.ipIndex[ip]; owner != nil {
		if owner.ClientIPs[ip] > now {
			return
		}
		if owner != c {
			w.releaseClientIPLocked(owner, ip)
		}
	}
	if _, exists := c.ClientIPs[ip]; !exists && len(c.ClientIPs) >= maxIPsPerClient {
		old := evictOldestIP(c.ClientIPs)
		delete(w.ipIndex, old)
		if c.ClientIP == old {
			c.selectPrimaryIP()
		}
	}
	w.ipIndex[ip] = c
	c.ClientIPs[ip] = now
	if c.ClientIP == "" || now-c.ClientIPs[c.ClientIP] > ClientIPWindowSec ||
		newerPrimaryIP(ip, now, c.ClientIP, c.ClientIPs[c.ClientIP]) {
		c.ClientIP = ip
	}
}

func newerPrimaryIP(ip string, seen int64, other string, otherSeen int64) bool {
	if other == "" {
		return true
	}
	v4, otherV4 := strings.Contains(ip, "."), strings.Contains(other, ".")
	if v4 != otherV4 {
		return v4
	}
	return seen >= otherSeen
}

func (c *clientAgg) selectPrimaryIP() {
	c.ClientIP = ""
	for ip, seen := range c.ClientIPs {
		if newerPrimaryIP(ip, seen, c.ClientIP, c.ClientIPs[c.ClientIP]) {
			c.ClientIP = ip
		}
	}
}

func (w *Writer) releaseClientIPLocked(c *clientAgg, ip string) {
	if w.ipIndex[ip] == c {
		delete(w.ipIndex, ip)
	}
	delete(c.ClientIPs, ip)
	if c.ClientIP == ip {
		c.selectPrimaryIP()
	}
	if c.ClientMAC == "" && len(c.ClientIPs) == 0 && w.clients[ip] == c {
		w.removeClientLocked(ip)
	}
}

func (w *Writer) expireClientIPsLocked(c *clientAgg, now int64) {
	for ip, ts := range c.ClientIPs {
		if now-ts > ClientIPWindowSec || ts > now+5 {
			w.releaseClientIPLocked(c, ip)
		}
	}
}

// 流事件不能单独创建设备。拿到 MAC 时禁止回退到另一 MAC 的 IP 记录。
func (w *Writer) clientLookupLocked(mac, ip string, now int64) (*clientAgg, bool) {
	if mac = strings.ToLower(strings.TrimSpace(mac)); mac != "" {
		c := w.clients[mac]
		return c, c != nil
	}
	addr := clientAddress(ip)
	c := w.ipIndex[addr]
	if c == nil || now < c.ClientIPs[addr] || now-c.ClientIPs[addr] > ClientIPWindowSec {
		return nil, false
	}
	return c, true
}

func (w *Writer) removeClientLocked(key string) {
	c := w.clients[key]
	if c == nil {
		return
	}
	for ip := range c.ClientIPs {
		if w.ipIndex[ip] == c {
			delete(w.ipIndex, ip)
		}
	}
	if c.Flows != nil {
		w.totalActiveFlows -= len(c.Flows.flows)
		if w.totalActiveFlows < 0 {
			w.totalActiveFlows = 0
		}
	}
	if c.ClientMAC != "" && w.history.loc != nil {
		for _, app := range c.Apps {
			w.history.seal(c.ClientMAC, app)
		}
	}
	delete(w.clients, key)
}

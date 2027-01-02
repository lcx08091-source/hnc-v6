// sim_merge.go — 模拟环境: 把模拟设备合并进各只读接口(字段形状与真实条目一致,
// 额外带 "sim":true)。每个入口先看 simActive()(一个 atomic 读), 关闭时原样返回。
//
// 合并点: /api/devices, /api/live(含 ?devices=1), /api/events(SSE 定时推 changed),
// /api/connections(汇总 counts 与 ?mac= 明细), /api/app_usage, /api/stats(legacy),
// /api/usage_month, /api/online_hours, /api/dpi_history, /api/dpi_state(clients),
// /api/app_limits, /api/app_time(使用时长 + 时长上限的已用量), /api/dpi_unknown,
// /api/phone_usage(热点 + 上游蜂窝, 只加在今天的内存副本上, 不落盘),
// 以及 limit_policy.go 控制器的配额/时段视图(用量取模拟积分, 永不 apply)。

package main

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *server) simViews(now time.Time) ([]simView, int64) {
	if !s.simActive() {
		return nil, 0
	}
	return simFor(s.hncDir).snapshot(now)
}

func simAppIDName(d *simDevice) (id, name, cat string) {
	if d.AppID == "" {
		return appUnknownID, "未识别", ""
	}
	name = d.AppName
	if name == "" {
		name = d.AppID
	}
	return d.AppID, name, d.Category
}

// simDeviceMap 生成与 buildDevicesPayload 真实条目同形的设备行
func simDeviceMap(v *simView, now int64) map[string]interface{} {
	d := &v.D
	hn, src := d.Hostname, "dhcp"
	if d.Name != "" {
		hn, src = d.Name, "manual"
	}
	status := "allowed"
	if d.Blocked {
		status = "blocked"
	}
	lastSeen := now
	if d.Offline {
		lastSeen = now - 600
	}
	m := map[string]interface{}{
		"mac":           d.MAC,
		"ip":            d.IP,
		"hostname":      hn,
		"hostname_src":  src,
		"iface":         "sim",
		"vendor":        d.Vendor,
		"rx_bytes":      v.Down,
		"tx_bytes":      v.Up,
		"status":        status,
		"last_seen":     lastSeen,
		"online":        !d.Offline,
		"down_mbps":     d.LimitDownMbps,
		"up_mbps":       d.LimitUpMbps,
		"limit_enabled": d.LimitDownMbps > 0 || d.LimitUpMbps > 0,
		"delay_ms":      d.DelayMs,
		"jitter_ms":     d.JitterMs,
		"loss_pct":      d.LossPct,
		"delay_enabled": d.DelayMs > 0 || d.JitterMs > 0 || d.LossPct > 0,
		"sqm_enabled":   d.SQM,
		"app_qos":       d.AppQoS,
		"whitelist":     d.Whitelist,
		"rx_bps":        v.Rx,
		"tx_bps":        v.Tx,
		"sim":           true,
		"sim_type":      d.Type,
	}
	ident := map[string]interface{}{
		"type":         simIdentType(d.Type),
		"brand":        d.Vendor,
		"confidence":   90,
		"hostname":     d.Hostname,
		"hostname_src": "dhcp",
		"last_seen":    lastSeen,
	}
	if os := simOS(d.Type, d.Vendor); os != "" {
		ident["os"] = os
	}
	if len(d.Ident) > 0 {
		for _, k := range []string{"type", "os", "os_ver", "brand", "model"} {
			if val, set := d.Ident[k]; set {
				if val == "" {
					delete(ident, k)
				} else {
					ident[k] = val
				}
			}
		}
		ident["confidence"] = 100
		ident["manual"] = true
	}
	m["ident"] = ident
	id, name, cat := simAppIDName(d)
	if d.AppID != "" {
		m["dpi_apps"] = []map[string]interface{}{{
			"name": name, "category": cat, "confidence": "high", "id": id,
			"count": 20 + int(v.Down/(1<<20))%500, "last_seen": lastSeen,
		}}
	}
	if bps := v.Rx + v.Tx; d.AppID != "" && bps >= liveAppMinBps/8 {
		m["live_apps"] = []map[string]interface{}{{
			"id": id, "name": name, "bps": bps, "category": cat, "share": 1.0, "system": appTier(cat) == tierSystem,
		}}
	}
	return m
}

// simAppendDevices 追加模拟设备到 /api/devices 列表(与真实 MAC 重复的跳过);
// 当 !s.simOn() 时主动过滤剔除任何意外混入的 02:5e:00:* 模拟条目。
func (s *server) simAppendDevices(out []map[string]interface{}, seen map[string]bool) []map[string]interface{} {
	if !s.simOn() {
		hasStray := false
		for _, item := range out {
			mac := strings.ToLower(strings.TrimSpace(asString(item["mac"])))
			if strings.HasPrefix(mac, simMACPrefix) || item["sim"] == true {
				hasStray = true
				break
			}
		}
		if !hasStray {
			return out
		}
		filtered := make([]map[string]interface{}, 0, len(out))
		for _, item := range out {
			mac := strings.ToLower(strings.TrimSpace(asString(item["mac"])))
			if strings.HasPrefix(mac, simMACPrefix) || item["sim"] == true {
				delete(seen, mac)
				continue
			}
			filtered = append(filtered, item)
		}
		return filtered
	}
	now := time.Now()
	views, _ := s.simViews(now)
	for i := range views {
		if seen[views[i].D.MAC] {
			continue
		}
		seen[views[i].D.MAC] = true
		out = append(out, simDeviceMap(&views[i], now.Unix()))
	}
	return out
}

// ─── 连接 ─────────────────────────────────────────────────────────────

var simIPFirstOctets = []int{36, 39, 42, 47, 58, 59, 60, 101, 106, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119,
	120, 121, 122, 123, 124, 125, 180, 182, 183, 202, 203, 210, 211, 218, 219, 220, 221, 222, 223}

// simFakeIP 按 (seed, 域名) 稳定生成一个公网样子的 IPv4
func simFakeIP(seed int64, key string) string {
	h := func(i int64) int { return int(simHash(seed, key, "ip", i) * 256) }
	a := simIPFirstOctets[int(simHash(seed, key, "ip0", 0)*float64(len(simIPFirstOctets)))]
	return fmt.Sprintf("%d.%d.%d.%d", a, h(1), h(2), 1+h(3)%254)
}

type simConn struct {
	proto, host, ip, nameSrc string
	dport, sport             int
	weight                   float64
	app                      bool
	age                      float64 // 连接已存在秒数(决定累计字节)
}

func simConnsFor(v *simView, seed int64, lib func(id string) (simApp, bool)) []simConn {
	d := &v.D
	var doms []string
	if a, ok := lib(d.AppID); ok {
		doms = a.Domains
	} else if d.AppID != "" {
		doms = []string{d.AppID + ".com"}
	}
	video := d.Category == "video" || d.Category == "live"
	game := d.Category == "game"
	var out []simConn
	wsum := 0.0
	for i, dom := range doms {
		c := simConn{proto: "tcp", host: dom, dport: 443, nameSrc: "sni", app: true}
		if i > 0 && !strings.HasPrefix(dom, "api.") && strings.Count(dom, ".") == 1 {
			c.host = []string{"api.", "img.", "v.", "cdn."}[i%4] + dom
		}
		if i == 0 && video {
			c.proto, c.nameSrc = "udp", "dns" // QUIC 看不到 SNI, 走 DNS 关联
		}
		if i == 0 && game {
			c.proto, c.nameSrc = "udp", "dns"
			c.dport = 10000 + int(simHash(seed, d.MAC, "gport", 0)*20000)
		}
		c.weight = 1 / float64(i+1) * (0.6 + 0.8*simHash(seed, d.MAC+dom, "w", 0))
		wsum += c.weight
		c.ip = simFakeIP(seed, c.host)
		out = append(out, c)
	}
	for i := range out {
		if wsum > 0 {
			out[i].weight = out[i].weight / wsum * 0.97
		}
	}
	// 背景连接: DNS / NTP(几乎没流量)
	out = append(out,
		simConn{proto: "udp", host: "dns.alidns.com", ip: "223.5.5.5", dport: 53, nameSrc: "dns", weight: 0.02},
		simConn{proto: "udp", host: "ntp.aliyun.com", ip: simFakeIP(seed, "ntp.aliyun.com"), dport: 123, nameSrc: "dns", weight: 0.01},
	)
	for i := range out {
		out[i].sport = 32768 + int(simHash(seed, d.MAC+out[i].host, "sport", 0)*28000)
		out[i].age = 30 + simHash(seed, d.MAC+out[i].host, "age", 0)*1800
	}
	return out
}

func simConnBlocked(blocks []connBlock, host, ip string) bool {
	for _, b := range blocks {
		switch b.Kind {
		case "ip":
			if b.Value == ip {
				return true
			}
		case "domain":
			if host == b.Value || strings.HasSuffix(host, "."+b.Value) {
				return true
			}
		}
	}
	return false
}

// simConnections /api/connections?mac=<模拟 MAC> 的完整响应; 不是模拟设备返回 false
func (s *server) simConnections(mac string) (map[string]interface{}, bool) {
	if !isSimMAC(mac) {
		return nil, false
	}
	now := time.Now()
	views, seed := s.simViews(now)
	var v *simView
	for i := range views {
		if views[i].D.MAC == mac {
			v = &views[i]
		}
	}
	if v == nil {
		return nil, false
	}
	d := &v.D
	lib := func(id string) (simApp, bool) { return simFindApp(s.hncDir, id) }
	type grp struct {
		n   int
		b   uint64
		bps int64
	}
	groups := map[string]*grp{}
	list := []map[string]interface{}{}
	var totUp, totDn uint64
	var totBps int64
	if !d.Blocked && !d.Offline {
		_, appName, _ := simAppIDName(d)
		for _, c := range simConnsFor(v, seed, lib) {
			blocked := simConnBlocked(d.ConnBlocks, c.host, c.ip)
			up, dn := int64(float64(v.Tx)*c.weight), int64(float64(v.Rx)*c.weight)
			if blocked {
				up, dn = 0, 0
			}
			avg := float64(d.RxBps+d.TxBps) * c.weight
			dnB := uint64(avg * c.age * 0.9)
			upB := uint64(float64(d.TxBps) * c.weight * c.age)
			if c.dport == 53 || c.dport == 123 {
				dnB, upB = uint64(200+c.sport%800), uint64(80+c.sport%300)
			}
			item := map[string]interface{}{
				"proto": c.proto, "src": d.IP, "dst": c.ip, "dport": c.dport, "sport": c.sport,
				"up_bytes": upB, "down_bytes": dnB, "up_bps": up, "down_bps": dn,
				"v6": false, "name": c.host, "name_src": c.nameSrc, "sim": true,
			}
			if c.proto == "tcp" {
				item["state"] = "ESTABLISHED"
				item["ttl"] = 431000 + c.sport%999
			} else {
				item["ttl"] = 30 + c.sport%150
			}
			label := ""
			if c.app && d.AppID != "" {
				item["app"], item["app_id"] = appName, d.AppID
				label = appName
			}
			if svc := wellKnownSvc(c.proto, c.dport); svc != "" {
				item["svc"] = svc
				if label == "" {
					label = svc
				}
			}
			if blocked {
				item["blocked"] = true
			}
			if label == "" {
				label = "未识别"
			}
			g := groups[label]
			if g == nil {
				g = &grp{}
				groups[label] = g
			}
			g.n++
			g.b += upB + dnB
			g.bps += up + dn
			totUp += upB
			totDn += dnB
			totBps += up + dn
			list = append(list, item)
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		bi := list[i]["up_bps"].(int64) + list[i]["down_bps"].(int64)
		bj := list[j]["up_bps"].(int64) + list[j]["down_bps"].(int64)
		return bi > bj
	})
	gl := make([]map[string]interface{}, 0, len(groups))
	for label, g := range groups {
		gl = append(gl, map[string]interface{}{"label": label, "n": g.n, "bytes": g.b, "bps": g.bps})
	}
	sort.Slice(gl, func(i, j int) bool {
		bi, bj := gl[i]["bps"].(int64), gl[j]["bps"].(int64)
		if bi != bj {
			return bi > bj
		}
		return gl[i]["bytes"].(uint64) > gl[j]["bytes"].(uint64)
	})
	var blocks []connBlock
	if len(d.ConnBlocks) > 0 {
		blocks = d.ConnBlocks
	}
	return map[string]interface{}{
		"ok": true, "ts": now.Unix(), "readable": true, "acct": true,
		"mac": mac, "ips": []string{d.IP}, "blocks": blocks,
		"total": len(list), "conns": list, "groups": gl,
		"up_bytes": totUp, "down_bytes": totDn, "bps": totBps, "sim": true,
	}, true
}

// simMergeConnCounts /api/connections 汇总模式: counts[mac] = {n, bps}
func (s *server) simMergeConnCounts(counts map[string]map[string]interface{}) {
	views, seed := s.simViews(time.Now())
	lib := func(id string) (simApp, bool) { return simFindApp(s.hncDir, id) }
	for i := range views {
		v := &views[i]
		if v.D.Blocked || v.D.Offline {
			continue
		}
		n := len(simConnsFor(v, seed, lib))
		counts[v.D.MAC] = map[string]interface{}{"n": n, "bps": float64(v.Rx + v.Tx), "sim": true}
	}
}

// simActiveConnCount 汇总当前在线未拉黑模拟设备的活跃连接总数; 关闭模拟时单次原子读即返 0(零开销)。
func (s *server) simActiveConnCount(now time.Time) uint32 {
	if s == nil || !s.simActive() {
		return 0
	}
	views, seed := s.simViews(now)
	if len(views) == 0 {
		return 0
	}
	lib := func(id string) (simApp, bool) { return simFindApp(s.hncDir, id) }
	var total uint32
	for i := range views {
		v := &views[i]
		if v.D.Blocked || v.D.Offline {
			continue
		}
		total += uint32(len(simConnsFor(v, seed, lib)))
	}
	return total
}

// liveFlowCountsWithSim 在真实双域连接计数之上无重复合并模拟连接数; 关闭模拟时零额外开销。
func (s *server) liveFlowCountsWithSim(directory liveFlowDirectory) (uint32, uint32) {
	hs, hf, _ := scalpelLiveFlowObservation(s, directory)
	if s != nil && s.simActive() && directory.active && directory.online > 0 && hs == 0 {
		hs = s.simActiveConnCount(time.Now())
	}
	return hs, hf
}

// ─── 统计类 ───────────────────────────────────────────────────────────

func (b *Bucket) addSimulation(rx, tx int64) error {
	sampled := b.Sampled
	if err := b.add(rx, tx); err != nil {
		return err
	}
	if b.StatsPreview == nil {
		b.StatsPreview = &StatsPreview{SimIncluded: true, Sim: !sampled}
	}
	b.SimRX += rx
	b.SimTX += tx
	return nil
}

// simMergeStats /api/stats(legacy): today → 按小时叠加; 其它 range → 今日那一格叠加今日合计
func simMergeStats(views []simView, now time.Time, rangeParam, macFilter string, buckets []Bucket) error {
	if len(views) == 0 {
		return nil
	}
	todayLabel := now.Format("01-02")
	for i := range views {
		v := &views[i]
		if macFilter != "" && macFilter != v.D.MAC || v.SampleAt == ([24]int64{}) {
			continue
		}
		if rangeParam == "today" {
			for h, stamp := range v.SampleAt {
				if stamp != 0 && h < len(buckets) {
					if err := buckets[h].addSimulation(int64(v.Hours[h][0]), int64(v.Hours[h][1])); err != nil {
						return err
					}
				}
			}
			continue
		}
		for j := len(buckets) - 1; j >= 0; j-- {
			if buckets[j].Label == todayLabel {
				if err := buckets[j].addSimulation(int64(v.Down), int64(v.Up)); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}

// 旧版采样曾把尚无真实归属的连接归给同址模拟 MAC。日表只读副本先去掉
// 这些行，再按当前开关叠加预览。不能修改磁盘和仍在采样的日表。
func dropStoredSimRows[T any](cells map[string]T) {
	for key := range cells {
		mac, _, _ := strings.Cut(key, "|")
		if isSimMAC(mac) {
			delete(cells, key)
		}
	}
}

func dropStoredSimHours[T any](hours map[string]map[string]T) {
	for hour, cells := range hours {
		if len(cells) > 0 {
			dropStoredSimRows(cells)
			if len(cells) == 0 {
				delete(hours, hour)
			}
		}
	}
}

func (d *appUsageDay) dropStoredSimulation() {
	d.dropStoredSimDestinations()
	dropStoredSimHours(d.Hours)
	dropStoredSimHours(d.Active)
	dropStoredSimRows(d.Seen)
	dropStoredSimRows(d.Inferred)
	dropStoredSimRows(d.FP)
	dropStoredSimRows(d.FPW)
	dropStoredSimRows(d.User)
}

// 旧去向只留前八个 MAC。每个入列的 MAC 至少贡献一字节，满表且仍有余量时，
// 只有当天的模拟未识别字节都能在别处核对，才能排除第九台是模拟设备。
func (d *appUsageDay) dropStoredSimDestinations() {
	var capped []string
	var accounted, listed uint64
	var mixed bool
	for key, item := range d.Unknown {
		full := len(item.M) >= appUnknownMaxMACs && item.B > uint64(len(item.M))
		sim := countSimMACs(item.M)
		if sim == 0 {
			listed += item.B
			if full {
				capped = append(capped, key)
			}
			continue
		}
		delete(d.Unknown, key)
		if !full && sim == len(item.M) {
			accounted += item.B
		} else {
			accounted += uint64(sim) // 混合去向只认每台可确认的第一字节
			mixed = true
		}
	}
	if !mixed && len(capped) == 0 {
		return
	}
	real, unresolved := d.unknownLedger(accounted)
	if unresolved {
		for _, key := range capped {
			listed -= d.Unknown[key].B
			delete(d.Unknown, key)
			mixed = true
		}
	}
	// 八台都是模拟设备时也可能有第九台真实设备。真实字节已全列出就没有缺口。
	d.unknownGap = mixed && real > listed
}

func (d *appUsageDay) unknownLedger(accounted uint64) (real uint64, unresolved bool) {
	var simulated, anonymous bool
	for _, cells := range d.Hours {
		for key, pair := range cells {
			mac, app, _ := strings.Cut(key, "|")
			if app != appUnknownID || pair == [2]uint64{} {
				continue
			}
			if !isSimMAC(mac) {
				real += pair[0] + pair[1]
				anonymous = anonymous || mac == "" // 无 MAC 的字节也不在去向设备列表里
				continue
			}
			simulated = true
			for _, n := range pair {
				if n > accounted {
					unresolved = true
					break
				}
				accounted -= n
			}
		}
	}
	return real, unresolved || simulated && anonymous
}

// simMergeAppUsageDay 今天那一天叠加模拟设备: 字节 (小时, mac|app)、使用时长 Active/Seen、
// 未识别流量 Unknown(按目的聚合)。/api/app_usage、/api/app_time、/api/dpi_unknown 共用。
// d 为 nil(今天还没有真实数据)时新建一天; 调用方传入的都是副本, 不会写回内存/文件。
// 非今天 / 关闭时原样返回。
//
// 有主应用的模拟设备把 2%~5% 的字节记为「未识别」(和真机一样总有归不上的连接),
// 无主应用的设备全部记为未识别; 这些字节再按两个目的(一个域名 + 一个裸 IP)聚合。
func (s *server) simMergeAppUsageDay(d *appUsageDay, date, selected string) *appUsageDay {
	now := time.Now()
	if date != now.Format("20060102") || selected != "" && !isSimMAC(selected) {
		return d
	}
	views, seed := s.simViews(now)
	if len(views) == 0 {
		return d
	}
	if d == nil {
		d = &appUsageDay{Date: date}
	}
	if d.Hours == nil {
		d.Hours = map[string]map[string][2]uint64{}
	}
	d.simApps = map[string]appUsageMeta{}
	add := func(hk, mk string, up, dn uint64) {
		if up == 0 && dn == 0 {
			return
		}
		if d.Hours[hk] == nil {
			d.Hours[hk] = map[string][2]uint64{}
		}
		c := d.Hours[hk][mk]
		c[0] += up
		c[1] += dn
		d.Hours[hk][mk] = c
	}
	for i := range views {
		v := &views[i]
		mac := v.D.MAC
		if selected != "" && selected != mac {
			continue
		}
		id, name, cat := simAppIDName(&v.D)
		d.simApps[id] = appUsageMeta{Name: name, Category: cat}
		share := simUnknownShare(v, seed)
		var unk uint64
		for h := 0; h < 24; h++ {
			up, dn := v.Hours[h][1], v.Hours[h][0]
			if up == 0 && dn == 0 {
				continue
			}
			hk := strconv.Itoa(h)
			uu, ud := uint64(float64(up)*share), uint64(float64(dn)*share)
			if id != appUnknownID {
				add(hk, mac+"|"+id, up-uu, dn-ud)
			}
			add(hk, mac+"|"+appUnknownID, uu, ud)
			unk += uu + ud
		}
		if unk > 0 {
			d.simApps[appUnknownID] = appUsageMeta{Name: "未识别"}
			for _, u := range simUnknownDests(v, seed, unk) {
				appUnknownAdd(d, u.ip, u.name, mac, u.bytes)
			}
		}
		if !simCountsAppTime(&v.D) || v.ActiveSec() == 0 {
			continue
		}
		mk := mac + "|" + id
		if d.Active == nil {
			d.Active = map[string]map[string]uint32{}
		}
		for h := 0; h < 24; h++ {
			if v.Active[h] == 0 {
				continue
			}
			hk := strconv.Itoa(h)
			if d.Active[hk] == nil {
				d.Active[hk] = map[string]uint32{}
			}
			d.Active[hk][mk] += v.Active[h]
		}
		if d.Seen == nil {
			d.Seen = map[string][2]int64{}
		}
		sv := d.Seen[mk]
		if sv[0] == 0 || (v.ActFirst > 0 && v.ActFirst < sv[0]) {
			sv[0] = v.ActFirst
		}
		if v.ActLast > sv[1] {
			sv[1] = v.ActLast
		}
		d.Seen[mk] = sv
	}
	return d
}

// simUnknownShare 这台模拟设备今天有多少比例的字节归不上应用
func simUnknownShare(v *simView, seed int64) float64 {
	if v.D.AppID == "" {
		return 1
	}
	return 0.02 + 0.03*simHash(seed, v.D.MAC, "ushare", 0)
}

// 未识别目的的候选(看起来像真机里常见的「归不上」的连接: 上报/推送/图床/自建 CDN)
var simUnknownDomains = []string{
	"log-report.appsvc-cn.com", "push-gw.mobile-edge.net", "img.staticres-cdn.cn", "api.hwcloudsvc.cn",
	"stat.data-collect.net", "dl.update-mirror.cn", "conf.appcfg-center.com", "edge.vodcache-cn.net",
}

type simUnknownDest struct {
	name, ip string // name 为空 = 只有 IP(没有反查名)
	bytes    uint64
}

// simUnknownDests 把一台设备今天的未识别字节拆成两个目的: 一个有反查名的域名(约 70%)
// 和一个裸 IP(其余)。按 (seed, mac) 确定, 刷新不跳。
func simUnknownDests(v *simView, seed int64, total uint64) []simUnknownDest {
	if total == 0 {
		return nil
	}
	dom := simUnknownDomains[int(simHash(seed, v.D.MAC, "udom", 0)*float64(len(simUnknownDomains)))]
	a := uint64(float64(total) * 0.7)
	return []simUnknownDest{
		{name: dom, ip: simFakeIP(seed, dom), bytes: a},
		{ip: simFakeIP(seed, v.D.MAC+"/unk"), bytes: total - a},
	}
}

// simAddAppTimeUsed 把模拟设备今天的活跃秒数加进 appTimeUsedToday 的结果("mac|app" → 秒)。
// 只用于显示(appControlsByMAC); 时长上限的派生封锁/告警仍只看真实用量。
func (s *server) simAddAppTimeUsed(used map[string]int, now time.Time) {
	views, _ := s.simViews(now)
	for i := range views {
		v := &views[i]
		if simCountsAppTime(&v.D) {
			if n := v.ActiveSec(); n > 0 {
				used[v.D.MAC+"|"+v.D.AppID] += n
			}
		}
	}
}

// simKnownApp 模拟设备的时长上限: 规则库里没有、但模拟应用库/某台模拟设备的主应用是「真应用」也接受
func (s *server) simKnownApp(appID string) bool {
	if a, ok := simFindApp(s.hncDir, appID); ok && appTier(a.Cat) == tierApp {
		return true
	}
	st := simFor(s.hncDir)
	st.mu.Lock()
	defer st.mu.Unlock()
	for i := range st.f.Devices {
		if d := &st.f.Devices[i]; d.AppID == appID && simCountsAppTime(d) {
			return true
		}
	}
	return false
}

// simKnownCategory 模拟设备的类别封锁: 模拟应用库里有这个「真应用」类别也接受
func (s *server) simKnownCategory(c string) bool {
	if appTier(c) != tierApp {
		return false
	}
	for _, a := range simAppLibrary(s.hncDir) {
		if a.Cat == c {
			return true
		}
	}
	for _, a := range simBuiltinApps {
		if a.Cat == c {
			return true
		}
	}
	return false
}

// simHotspotHours /api/phone_usage: 模拟设备今天的热点流量, 客户端视角 [下载, 上传] 按小时
func (s *server) simHotspotHours(now time.Time) ([24][2]uint64, bool) {
	var out [24][2]uint64
	views, _ := s.simViews(now)
	if len(views) == 0 {
		return out, false
	}
	for i := range views {
		for h := 0; h < 24; h++ {
			out[h][0] += views[i].Hours[h][0]
			out[h][1] += views[i].Hours[h][1]
		}
	}
	return out, true
}

// simLimitInfo limit_policy.go 控制器用: 模拟设备的手动状态(基线)与今日/本计费周期用量
type simLimitInfo struct {
	Base       limitRule
	Day, Month uint64
}

// simLimitInfos 模拟设备 → 配额/时段视图的输入。今日 = 内存积分; 本周期此前每天按
// /api/usage_month 同一估算(simEstDayBytes)。关闭时 nil。
func simLimitInfos(hncDir string, now, periodStart time.Time) map[string]simLimitInfo {
	st := simFor(hncDir)
	views, seed := st.snapshot(now)
	if len(views) == 0 {
		return nil
	}
	out := make(map[string]simLimitInfo, len(views))
	for i := range views {
		v := &views[i]
		day := v.Down + v.Up
		rx, tx := simPeriodBytes(v, seed, periodStart, now)
		mon := rx + tx
		out[v.D.MAC] = simLimitInfo{
			Base: limitRule{DownKbit: mbpsToKbit(v.D.LimitDownMbps), UpKbit: mbpsToKbit(v.D.LimitUpMbps), Blocked: v.D.Blocked},
			Day:  day, Month: mon,
		}
	}
	return out
}

// 配额视图和本期用量共用计费日、逐日估算及取整规则。
func simPeriodBytes(v *simView, seed int64, start, now time.Time) (uint64, uint64) {
	rx, tx := v.Down, v.Up
	today := localDayStart(now)
	for t := start; t.Before(today); t = t.AddDate(0, 0, 1) {
		r, u := simEstDayBytes(v, seed, t)
		rx += uint64(r)
		tx += uint64(u)
	}
	return rx, tx
}

// simEstDayBytes 过去某一天的估算字节(基准速率 × 作息均值 × 1 天 × 日波动); 被拉黑/离线的设备 0
func simEstDayBytes(v *simView, seed int64, day time.Time) (rx, tx float64) {
	if v.D.Blocked || v.D.Offline {
		return 0, 0
	}
	var mean float64
	for _, w := range simDiurnal {
		mean += w
	}
	mean /= 24
	f := 0.6 + 0.7*simHash(seed, v.D.MAC, "day", int64(day.Day()))
	return float64(v.D.RxBps) * mean * 86400 * f, float64(v.D.TxBps) * mean * 86400 * f
}

// simHistRows /api/dpi_history: 每台模拟设备每小时一行(今天), 落在 [from, to] 内
func (s *server) simHistRows(fromTs int64, now time.Time, macFilter string) []histRow {
	toTs := now.Unix()
	views, _ := s.simViews(now)
	if len(views) == 0 {
		return nil
	}
	var rows []histRow
	for i := range views {
		v := &views[i]
		if macFilter != "" && macFilter != v.D.MAC {
			continue
		}
		id, name, cat := simAppIDName(&v.D)
		if v.D.AppID == "" {
			id, name, cat = "", "", ""
		}
		for h := 0; h < 24; h++ {
			if v.Hours[h][0] == 0 && v.Hours[h][1] == 0 {
				continue
			}
			ts := v.SampleAt[h]
			if ts < fromTs || ts > toTs {
				continue
			}
			rows = append(rows, histRow{Ts: ts, MAC: v.D.MAC, App: name, AppID: id, Cat: cat,
				RX: v.Hours[h][0], TX: v.Hours[h][1]})
		}
	}
	return rows
}

// simMergeUsageMonth /api/usage_month: 今日累计 + 本月此前每天的估算(基准速率 × 作息均值 × 1 天 × 日波动)。
// 不改动缓存里的原 map, 开启时返回拷贝。
func (s *server) simMergeUsageMonth(out map[string]interface{}, now, start time.Time) map[string]interface{} {
	views, seed := s.simViews(now)
	if len(views) == 0 {
		return out
	}
	devs := map[string]interface{}{}
	if b, err := json.Marshal(out["devices"]); err == nil {
		_ = json.Unmarshal(b, &devs)
	}
	for i := range views {
		v := &views[i]
		rx, tx := simPeriodBytes(v, seed, start, now)
		devs[v.D.MAC] = map[string]interface{}{"rx": uint64(rx), "tx": uint64(tx), "sim": true}
	}
	cp := make(map[string]interface{}, len(out)+1)
	for k, val := range out {
		cp[k] = val
	}
	cp["devices"] = devs
	if cp["data_status"] == "empty" {
		cp["data_status"] = "ok"
	}
	return cp
}

// simMergeOnlineMinutes /api/online_hours: 模拟时长从本地日首按已经过的小时估算，包含当前小时。
func (s *server) simMergeOnlineMinutes(h map[string]map[string]int, now time.Time) map[string]map[string]int {
	views, _ := s.simViews(now)
	day := now.Format("20060102")
	for i := range views {
		if views[i].D.Offline {
			continue
		}
		if h == nil {
			h = map[string]map[string]int{}
		}
		h[views[i].D.MAC] = map[string]int{day: min(onlineDayMaxMin, (int(now.Sub(localDayStart(now))/time.Hour)+1)*60)}
	}
	return h
}

// simMergeAppLimits /api/app_limits: 追加模拟设备的按应用限速
func (s *server) simMergeAppLimits(items []AppLimitItem) []AppLimitItem {
	if !s.simActive() {
		return items
	}
	st := simFor(s.hncDir)
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, d := range st.f.Devices {
		ids := make([]string, 0, len(d.AppLimits))
		for id := range d.AppLimits {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			items = append(items, AppLimitItem{MAC: d.MAC, AppID: id, DownMbps: d.AppLimits[id]})
		}
	}
	return items
}

func isSimDPIStateClientEntry(key string, val interface{}) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	if strings.HasPrefix(lk, "sim-") || strings.HasPrefix(lk, simMACPrefix) {
		return true
	}
	m, ok := val.(map[string]interface{})
	if !ok || m == nil {
		return false
	}
	if m["sim"] == true {
		return true
	}
	cm := strings.ToLower(strings.TrimSpace(asString(m["client_mac"])))
	if strings.HasPrefix(cm, simMACPrefix) {
		return true
	}
	dm := strings.ToLower(strings.TrimSpace(asString(m["mac"])))
	return strings.HasPrefix(dm, simMACPrefix)
}

func deepCopyDPIJSONValue(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		cp := make(map[string]interface{}, len(x))
		for k, val := range x {
			cp[k] = deepCopyDPIJSONValue(val)
		}
		return cp
	case []interface{}:
		cp := make([]interface{}, len(x))
		for i, val := range x {
			cp[i] = deepCopyDPIJSONValue(val)
		}
		return cp
	case []string:
		return append([]string(nil), x...)
	case []map[string]interface{}:
		cp := make([]map[string]interface{}, len(x))
		for i, m := range x {
			if m != nil {
				cp[i] = deepCopyDPIJSONValue(m).(map[string]interface{})
			}
		}
		return cp
	default:
		return v
	}
}

// simMergeDPIState /api/dpi_state: 深拷贝 clients map 追加模拟客户端, 严禁原地修改 jsonCache 返回的共享 map;
// 当 !s.simOn() 时主动过滤剔除任何意外混入的 02:5e:00: 模拟客户端条目。
func (s *server) simMergeDPIState(raw interface{}) interface{} {
	root, ok := raw.(map[string]interface{})
	if !ok {
		return raw
	}
	origClients, _ := root["clients"].(map[string]interface{})
	if !s.simOn() {
		hasSim := false
		for k, cv := range origClients {
			if isSimDPIStateClientEntry(k, cv) {
				hasSim = true
				break
			}
		}
		if !hasSim {
			return raw
		}
		cpRoot := make(map[string]interface{}, len(root))
		for k, v := range root {
			cpRoot[k] = v
		}
		cleanClients := make(map[string]interface{}, len(origClients))
		for k, cv := range origClients {
			if isSimDPIStateClientEntry(k, cv) {
				continue
			}
			cleanClients[k] = deepCopyDPIJSONValue(cv)
		}
		cpRoot["clients"] = cleanClients
		return cpRoot
	}

	now := time.Now()
	views, seed := s.simViews(now)
	if len(views) == 0 {
		hasSim := false
		for k, cv := range origClients {
			if isSimDPIStateClientEntry(k, cv) {
				hasSim = true
				break
			}
		}
		if !hasSim {
			return raw
		}
		cpRoot := make(map[string]interface{}, len(root))
		for k, v := range root {
			cpRoot[k] = v
		}
		cleanClients := make(map[string]interface{}, len(origClients))
		for k, cv := range origClients {
			if !isSimDPIStateClientEntry(k, cv) {
				cleanClients[k] = deepCopyDPIJSONValue(cv)
			}
		}
		cpRoot["clients"] = cleanClients
		return cpRoot
	}

	cpRoot := make(map[string]interface{}, len(root)+1)
	for k, v := range root {
		cpRoot[k] = v
	}
	clients := make(map[string]interface{}, len(origClients)+len(views))
	for k, cv := range origClients {
		if isSimDPIStateClientEntry(k, cv) {
			continue
		}
		clients[k] = deepCopyDPIJSONValue(cv)
	}
	lib := func(id string) (simApp, bool) { return simFindApp(s.hncDir, id) }
	for i := range views {
		v := &views[i]
		d := &v.D
		last := now.Unix()
		if d.Offline {
			last -= 600
		}
		var hosts []map[string]interface{}
		lastSNI := ""
		for _, c := range simConnsFor(v, seed, lib) {
			cnt := int(math.Max(1, c.weight*200))
			hosts = append(hosts, map[string]interface{}{"name": c.host, "count": cnt, "last_seen": last})
			if lastSNI == "" && c.nameSrc == "sni" {
				lastSNI = c.host
			}
		}
		cl := map[string]interface{}{
			"client_ip": d.IP, "client_mac": d.MAC, "client_ips": []string{d.IP},
			"first_seen": d.Created, "last_seen": last,
			"dns_events": 40 + len(hosts)*12, "tls_events": 25 + len(hosts)*9,
			"last_hostname": d.Hostname, "last_sni": lastSNI,
			"top_hostnames": hosts, "top_sni": hosts,
			"rx_bytes": v.Down, "tx_bytes": v.Up, "sim": true,
		}
		if d.AppID != "" {
			id, name, cat := simAppIDName(d)
			cl["top_apps"] = []map[string]interface{}{{"id": id, "name": name, "category": cat,
				"count": 30 + len(hosts)*5, "last_seen": last, "confidence": "high", "bytes": v.Down + v.Up}}
		}
		clients["sim-"+d.MAC] = cl
	}
	cpRoot["clients"] = clients
	return cpRoot
}

func countSimMACs(macs []string) int {
	var n int
	for _, m := range macs {
		if isSimMAC(m) {
			n++
		}
	}
	return n
}

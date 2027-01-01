package main

import (
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/devname"
	"hnc.io/dpid/ruleseen"
)

func simulatedListingRow(mac string, row map[string]any) bool {
	return row["sim"] == true || strings.HasPrefix(strings.ToLower(strings.TrimSpace(mac)), simMACPrefix)
}

// 设备页与实时简表共用本轮归属裁决。DPI 的地址保留期长于在线窗口。
type ipv6OnlyClients map[string]bool

func (b deviceAddressBook) ipv6OnlyClients(iface string, now int64) ipv6OnlyClients {
	if !appDownstreamName(iface) {
		return nil
	}
	clients := make(ipv6OnlyClients)
	for ip, c := range b.claims {
		if c.ambiguous || c.seen < now-activityOnlineWindow || c.seen > now+5 {
			continue
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil || !addr.IsGlobalUnicast() {
			continue
		}
		// 同一 MAC 只要还有 IPv4 归属，后续 IPv6 地址都不能覆盖它。
		if addr.Is4() {
			clients[c.mac] = false
		} else if _, seen := clients[c.mac]; !seen && c.mac != "02:00:00:00:00:00" && dnsClientMAC(c.mac) {
			clients[c.mac] = true
		}
	}
	return clients
}

func (clients ipv6OnlyClients) counterGap(mac string, row map[string]any) string {
	if !clients[mac] || row["sim"] == true || validLimitDeviceIPv4(asString(row["ip"])) {
		return ""
	}
	// 保留已测得的零值。共享帧的流量不能代替看门狗发布的计数。
	rx, hasRX := toInt64(row["rx_bytes"])
	tx, hasTX := toInt64(row["tx_bytes"])
	if hasRX && hasTX && rx >= 0 && tx >= 0 {
		if _, ok := readCounterParts(row, rx, tx); ok {
			return ""
		}
	}
	return "ipv6_without_ipv4"
}

// readDeviceListing 只校正没有逐条时间的旧版在线证据。内容和文件时间必须
// 属于同一快照。名单过期时仍返回历史行，但不能据此确认离线、执行清理。
// 空表、明确离线和自带时间的行保留原有语义。
func (c *jsonFileCache) readDeviceListing(path string, nowUnix int64) (map[string]any, bool, error) {
	raw, st, err := c.readSnapshot(path, false)
	if err != nil {
		return nil, false, err
	}
	rows, _ := raw.(map[string]any)
	available := deviceSnapshotAvailable(rows)
	if freshDeviceListing(st, nowUnix) {
		return rows, available, nil
	}
	var filtered map[string]any
	for mac, raw := range rows {
		d, _ := raw.(map[string]any)
		if _, stamped := d["last_seen"]; stamped || simulatedListingRow(mac, d) {
			continue
		}
		online, known := activity.ClientPresence(d, nowUnix, activityOnlineWindow)
		if !known {
			ip := strings.TrimSpace(asString(d["ip"]))
			online = ip != "" && ip != "-"
		}
		if !online {
			continue
		}
		// 缓存跨请求共享。仅复制受影响的行，保留名称、计数和持久规则。
		if filtered == nil {
			filtered = maps.Clone(rows)
		}
		row := maps.Clone(d)
		// 清掉旧地址以免覆盖独立实时来源。用无效时间阻止仅有地址的
		// 非活跃 SHM 槽位恢复在线，允许新观测填入真实时间和地址。
		delete(row, "online")
		row["ip"] = ""
		row["last_seen"] = float64(0)
		filtered[mac] = row
	}
	if filtered != nil {
		return filtered, false, nil
	}
	return rows, available, nil
}

// 每批名册共用一次拓扑核验。只有出现次口记录才探测，DPI 采集仍绑定主口。
type deviceListingScope struct {
	state   liveHotspotState
	dir     string
	ports   limitDevicePorts
	session string
}

func (scope *deviceListingScope) accepts(mac string, row map[string]any, now int64) bool {
	iface := asString(row["iface"])
	if scope.state.acceptsHotspotIface(iface) {
		return true
	}
	primary := scope.state.iface
	if primary == "" || scope.dir == "" || scope.state.invalid || scope.state.off != "" {
		return false
	}
	idx, ok := evidenceInteger(row["ipv4_ifindex"])
	if !ok || idx <= 0 || !validLimitDeviceIPv4(asString(row["ip"])) {
		return false
	}
	mac = canonMAC(mac)
	if id := asString(row["mac"]); mac == "" || id != "" && canonMAC(id) != mac {
		return false
	}
	if _, _, confirmed := currentIPv4Confirmation(row, now); !confirmed {
		return false
	}
	if scope.ports.names == nil {
		scope.ports = activeLimitPorts(scope.dir, primary)
		index := scope.ports.index[primary]
		if index > 0 && limitRootLive(scope.dir, primary, index) && readLiveHotspotState(scope.dir) == scope.state {
			scope.session = dpiSession(scope.dir)
		}
	}
	return scope.session != "" && scope.session == row["ipv4_session"] && int64(scope.ports.index[iface]) == idx
}

func currentIPv4Confirmation(row map[string]any, now int64) (int64, int64, bool) {
	confirmed, ok := evidenceInteger(row["ipv4_confirmed"])
	epoch, _ := evidenceInteger(row["ipv4_generation"])
	return confirmed, epoch, ok && epoch > 0 && row["ipv4_withdrawn"] != true && confirmed >= now-activityOnlineWindow && confirmed <= now+5
}

// 只在合并副本中撤下未核实接口的在线标志和地址。保留名称、用量和最近出现时间。
// 同一 MAC 在新接口出现时，不能让旧地址抢占实时地址，也不能继承旧的显式离线。
func (scope *deviceListingScope) currentDeviceListing(rows map[string]any, now int64) map[string]any {
	var out map[string]any
	for mac, raw := range rows {
		row, _ := raw.(map[string]any)
		if row == nil || simulatedListingRow(mac, row) || scope.accepts(mac, row, now) {
			continue
		}
		if out == nil {
			out = maps.Clone(rows)
		}
		copyRow := maps.Clone(row)
		for _, k := range []string{"iface", "online", "ipv6", "ip6", "ips", "client_ips"} {
			delete(copyRow, k)
		}
		copyRow["ip"] = "-"
		out[mac] = copyRow
	}
	if out != nil {
		return out
	}
	return rows
}

// 两种设备视图都要区分空表和坏表。清理版本与规则正文必须来自同一次读取。
type listingRules struct {
	root, devices map[string]any
	blocked       map[string]bool
	ready         bool
	revision      string
}

func (s *server) readListingRules(trimBlacklist bool) (rules listingRules) {
	raw, _, err := s.jsonCache.readSnapshotVersion(filepath.Join(s.hncDir, "data", "rules.json"), false, &rules.revision)
	if err != nil {
		return rules
	}
	rules.root, _ = raw.(map[string]any)
	rules.ready = ruleSnapshotAvailable(rules.root)
	rules.devices, _ = rules.root["devices"].(map[string]any)
	list, _ := rules.root["blacklist"].([]any)
	if len(list) == 0 {
		return rules
	}
	rules.blocked = make(map[string]bool, len(list))
	for _, item := range list {
		mac, ok := item.(string)
		if !ok {
			continue
		}
		// 历史简表兼容带空白的键，设备页只对原始键转小写。
		if trimBlacklist {
			mac = strings.TrimSpace(mac)
		}
		rules.blocked[strings.ToLower(mac)] = true
	}
	return rules
}

// 每个请求独占一份合并状态。规则、备注和识别表均来自只读快照，
// 本轮观测与持久配置补出的离线行共用同一套名称、执行状态和时间来源。
type deviceListing struct {
	dir                string
	now                int64
	rules              listingRules
	names              map[string]any
	ident              map[string]map[string]any
	inactive           bool
	observations       map[string]int64
	loadedObservations bool
}

func (l *deviceListing) merge(mac string, row, rule map[string]any, discovered bool) {
	mergeDeviceRule(l.dir, mac, row, rule, l.inactive)
	dropJunkHostname(row)
	// 备注表成功读回后，立即撤下看门狗尚未更新的手动名称。
	name := asString(l.names[mac])
	cleared := l.names != nil && row["hostname_src"] == "manual" && name == ""
	if cleared {
		delete(row, "hostname")
		delete(row, "hostname_src")
	}
	if id := l.ident[mac]; id != nil {
		row["ident"] = id
		if hn := asString(id["hostname"]); hn != "" && asString(row["hostname"]) == "" {
			row["hostname"], row["hostname_src"] = hn, asString(id["hostname_src"])
		}
	}
	if name != "" {
		row["hostname"], row["hostname_src"] = name, "manual"
	} else if cleared && asString(row["hostname"]) == "" {
		row["hostname"], row["hostname_src"] = devname.MACFallback(mac), "mac"
	}
	switch {
	case l.rules.blocked[mac]:
		row["status"] = "blocked"
	case discovered && !l.rules.ready:
		row["status"] = "unknown"
	default:
		row["status"] = "allowed"
	}
	if row["online"] != true {
		l.setOfflineTime(mac, row, rule)
	}
}

func (l *deviceListing) setOfflineTime(mac string, row, rule map[string]any) {
	last := displayedRuleTime(row["last_seen"], l.now)
	if rule != nil {
		// 在线路径不查派生表。离线行只尝试一次，读取失败也不逐台重试。
		if !l.loadedObservations {
			l.loadedObservations = true
			if sample, err := ruleseen.Load(filepath.Join(l.dir, "data")); err == nil && sample.Written <= l.now {
				l.observations = sample.Last
			}
		}
		last = max(last, l.observations[mac])
	}
	if last != 0 {
		row["last_seen_source"] = "observed"
	} else if last = displayedRuleTime(rule["last_seen_persist"], l.now); last != 0 {
		row["last_seen_source"] = "rule"
	}
	row["last_seen"] = last
}

// 只有出现在名册或本轮观测中的设备才携带应用和流量视图。离线时保留
// 已识别的应用和历史累计，实时推断与瞬时速率必须撤下。
type deviceUsageView struct {
	dpiApps, liveApps map[string][]map[string]any
	liveCalls         map[string]map[string]any
	secondary         map[string]bool
	foreground        map[string]fgView
	traffic           map[string]trafficType
	vpn               map[string]vpnVerdict
	rates             map[string]rateOut
}

func (v *deviceUsageView) annotate(mac string, row map[string]any, online bool) {
	if apps := v.dpiApps[mac]; len(apps) > 0 && !v.secondary[mac] {
		row["dpi_apps"] = apps
	}
	if apps := v.liveApps[mac]; online && len(apps) > 0 {
		row["live_apps"] = apps
	}
	if call := v.liveCalls[mac]; online && call != nil {
		row["live_call"] = call
	}
	if fg, ok := v.foreground[mac]; online && ok {
		row["fg"] = fg
	}
	if verdict, ok := v.vpn[mac]; online && ok {
		row["vpn"] = verdict
	} else {
		row["vpn"] = vpnVerdict{Level: "none", WindowSec: int(identVPNWindow / time.Second)}
	}
	if tt, ok := v.traffic[mac]; online && ok {
		row["traffic_type"] = tt
	} else {
		row["traffic_type"] = trafficType{Type: ttUnknown, Label: trafficTypeLabels[ttUnknown]}
	}
	var rate rateOut
	if online {
		rate = v.rates[mac]
	}
	row["rx_bps"], row["tx_bps"] = rate.rxBps, rate.txBps
}

// 优先用规则补行，其他持久配置仅补充尚未出现的设备。模拟设备由模拟环境管理。
func (s *server) appendConfiguredDevices(out []map[string]any, seen map[string]bool, l *deviceListing, now time.Time) ([]map[string]any, bool, bool) {
	appendMissing := func(mac string, rule map[string]any) {
		mac = strings.ToLower(strings.TrimSpace(mac))
		if mac == "" || seen[mac] {
			return
		}
		seen[mac] = true
		row := map[string]any{"mac": mac, "ip": "-", "online": false, "rx_bps": int64(0), "tx_bps": int64(0)}
		if ip, ok := rule["ip"]; ok {
			row["ip"] = ip
		}
		l.merge(mac, row, rule, false)
		out = append(out, row)
	}
	for mac, raw := range l.rules.devices {
		rule, _ := raw.(map[string]any)
		appendMissing(mac, rule)
	}
	for mac := range l.rules.blocked {
		appendMissing(mac, nil)
	}
	for mac := range l.names {
		appendMissing(mac, nil)
	}
	for _, mac := range s.limitCtl.policyDeviceMACs() {
		appendMissing(mac, nil)
	}
	controls, available, pending := s.appControlsView(now)
	for mac := range controls {
		if !limitSkipMAC(mac) {
			appendMissing(mac, nil)
		}
	}
	out = s.simAppendDevices(out, seen)
	if len(controls) > 0 {
		for _, d := range out {
			if c := controls[strings.ToLower(asString(d["mac"]))]; c != nil {
				d["app_time_limits"], d["category_blocks"] = c["app_time_limits"], c["category_blocks"]
				d["app_controls_available"], d["app_controls_sync_pending"] = available, pending
			}
		}
	}
	return out, available, pending
}

func (s *server) finalizeDeviceListing(out []map[string]any, l *deviceListing) int {
	// 按 IPv4 各段的数值排序，保留旧版非 IPv4 地址的排序位置。
	ipKey := func(row map[string]any) [4]int {
		var key [4]int
		if parts := strings.Split(asString(row["ip"]), "."); len(parts) == 4 {
			for i := range key {
				key[i], _ = strconv.Atoi(parts[i])
			}
		}
		return key
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := ipKey(out[i]), ipKey(out[j])
		return slices.Compare(a[:], b[:]) < 0
	})
	s.limitCtl.annotateDevices(out, l.rules.ready)
	for _, row := range out {
		eff, _ := row["effective"].(map[string]any)
		if err := asString(eff["apply_error"]); err != "" {
			row["apply_error"] = err
		}
	}
	s.annotateMacMerge(out, l.names)
	entries := make(map[string]bool, len(l.rules.devices))
	for mac := range l.rules.devices {
		entries[strings.ToLower(mac)] = true
	}
	online := 0
	for _, row := range out {
		row["cleanup_has_entry"] = entries[strings.ToLower(asString(row["mac"]))]
		if row["online"] == true {
			online++
		}
	}
	return online
}

// 设备页和简表共用模拟过滤与速率快照。只在复制速率表时持锁。
func listedDevice(mac string, raw any, simOn bool) (string, map[string]any) {
	row, _ := raw.(map[string]any)
	key := strings.ToLower(strings.TrimSpace(mac))
	if row == nil || !simOn && simulatedListingRow(key, row) {
		return "", nil
	}
	return key, row
}

func (s *server) snapshotRates() map[string]rateOut {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	return maps.Clone(s.rates)
}

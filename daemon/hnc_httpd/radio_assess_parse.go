package main

import (
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"hnc_httpd/internal/qmibands"
)

// 仅解释当前的 Phone Id 段。不把运营商、全局小区标识、位置或原始 dump 发给 API。
type radioPhone struct {
	slot, sub                                 int
	connected, matched, hasState, activeSub   bool
	info, service, identity, physical, signal string
	standalone                                []string
}

var (
	radioPhoneStart   = regexp.MustCompile(`^Phone\s*Id\s*=\s*(\d+)\s*$`)
	radioPhoneLabel   = regexp.MustCompile(`(?i)^phone\s*id\b`)
	radioDataState    = regexp.MustCompile(`\bmDataRegState\s*=\s*([^,\s}]*)`)
	radioBearerState  = regexp.MustCompile(`(?i)\b(?:m?state|m?(?:data)?connectionstate)\s*[:=]\s*([a-z0-9_-]*)`)
	radioRegistration = regexp.MustCompile(`\bNetworkRegistrationInfo\s*:?\s*\{`)
	// 键已出现但内容截断或含杂项时仍匹配，以空捕获让各读取方拒绝本次归属。
	// 否则残缺记录可能被当成字段缺失，继而误用另一条记录或单卡推断。
	radioActiveSub     = regexp.MustCompile(`(?i)^(?:mActiveDataSubId|active\s*data\s*sub(?:scription)?\s*id)\s*[=:]\s*(?:(-?\d+)\s*|.*)$`)
	radioField         = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9_]*)\s*=\s*([^\s{},\[\]]+)`)
	radioDumpFailure   = regexp.MustCompile(`(?im)^\s*(?:DUMP (?:FAILED|TIMEOUT)|Unable to dump|Can't find service|Permission (?:Denied|Denial)|[a-z.]*SecurityException|\*+ SERVICE .*DUMP (?:FAILED|TIMEOUT))`)
	radioDumpException = regexp.MustCompile(`(?im)^\s*(?:Exception occurred while dumping\b|(?:java|android)\.[\w.]+(?:Exception|Error)\b|(?:Failure|Error) dumping service\b)`)
)

// Android 服务在写出部分有效内容后仍可能报错，dumpsys 进程本身却以 0 退出。
func radioSnapshotFailed(raw string) bool {
	return len(raw) > 4<<20 || strings.ContainsRune(raw, 0) || !utf8.ValidString(raw) ||
		radioDumpFailure.MatchString(raw) || radioDumpException.MatchString(raw)
}

func radioBalanced(s string) bool {
	var stack [64]byte
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{', '[':
			if depth == len(stack) {
				return false
			}
			stack[depth] = s[i]
			depth++
		case '}', ']':
			depth--
			if depth < 0 || s[i] == '}' && stack[depth] != '{' || s[i] == ']' && stack[depth] != '[' {
				return false
			}
		}
	}
	return depth == 0
}

// 连接总状态可能尚未随某条承载断开而更新。只复核目标接口前的连接状态，
// 避免把同一行其他 APN（例如 IMS）的断开当成数据口断开。
func radioBearerConnected(line, up string) bool {
	if !radioBalanced(line) {
		return false
	}
	start := 0
	for _, pos := range reDataIface.FindAllStringSubmatchIndex(line, -1) {
		if strings.TrimPrefix(line[pos[2]:pos[3]], "v4-") == up {
			for _, m := range radioBearerState.FindAllStringSubmatch(line[start:pos[0]], -1) {
				if m[1] != "2" && !strings.EqualFold(m[1], "CONNECTED") {
					return false
				}
			}
		}
		start = pos[1]
	}
	return true
}

func radioNumber(s string) int {
	v, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return v
}

// 上网卡的归属证据来自活跃订阅、热点实际数据承载接口和唯一已连接槽位。
// defaultPhoneId 只是缺省卡，双卡切换时不能据此给另一张卡的邻区排名。
// cached 只能用于交叉核对，不能在两张卡均连接时单独决定归属。
func selectRadioPhone(raw, up string, cached map[int]int) (*radioPhone, string) {
	if radioSnapshotFailed(raw) {
		return nil, "unavailable"
	}
	phones := [2]*radioPhone{}
	var cur *radioPhone
	active, lines, indent := 0, 0, 0
	for len(raw) > 0 {
		row, rest, _ := strings.Cut(raw, "\n")
		raw = rest
		lines++
		if len(row) > 512<<10 || lines > 2500 {
			return nil, "unavailable"
		}
		line := strings.TrimSpace(row)
		if puIsLocalLogsHeader(row) || strings.HasPrefix(line, "registrations:") || strings.HasPrefix(line, "mRecords:") {
			break
		}
		if m := radioPhoneStart.FindStringSubmatch(line); m != nil {
			i := radioNumber(m[1])
			if i < 0 || i >= len(phones) || phones[i] != nil {
				return nil, "ambiguous"
			}
			indent = sigLineIndent(row)
			cur = &radioPhone{slot: i + 1}
			phones[i] = cur
			continue
		}
		if radioPhoneLabel.MatchString(line) {
			return nil, "ambiguous"
		}
		if m := radioActiveSub.FindStringSubmatch(line); m != nil {
			id := radioNumber(m[1])
			if id <= 0 || id >= sigUnavailable || active != 0 {
				return nil, "ambiguous"
			}
			active = id
			continue
		}
		if line == "" {
			continue
		}
		if sigIsRegistryTopSection(line) || sigLineIndent(row) <= indent {
			cur = nil
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(line, "CellIdentityNr:") || strings.HasPrefix(line, "CellIdentityLte:") {
			cur.standalone = append(cur.standalone, line)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "mSubId":
			id := radioNumber(v)
			if cur.sub != 0 {
				return nil, "ambiguous"
			}
			if id <= 0 || id >= sigUnavailable {
				id = -1
			}
			cur.sub = id
		case "mDataConnectionState":
			if cur.hasState {
				return nil, "ambiguous"
			}
			cur.hasState = true
			cur.connected = v == "2" || v == "CONNECTED"
		case "mPreciseDataConnectionStates", "mDataConnectionLinkProperties", "mPreciseDataConnectionState":
			if up != "" {
				for _, name := range sigExtractNonVoiceDataIfaces(line) {
					if strings.TrimPrefix(name, "v4-") == up {
						if !radioBearerConnected(line, up) {
							return nil, "ambiguous"
						}
						cur.matched = true
						break
					}
				}
			}
		case "mCellInfo":
			cur.info = v
		case "mServiceState":
			cur.service = v
		case "mCellIdentity":
			cur.identity = v
		case "mPhysicalChannelConfigs", "mPhysicalChannelConfig", "mPhysicalChannelConfigList":
			cur.physical = v
		case "mSignalStrength":
			cur.signal = v
		}
	}
	if phones[0] == nil && phones[1] == nil {
		return nil, "unavailable"
	}
	var chosen, only *radioPhone
	online := 0
	for _, p := range phones {
		if p == nil {
			continue
		}
		if p.matched || (active > 0 && p.sub == active) {
			if chosen != nil && chosen != p {
				return nil, "ambiguous"
			}
			chosen = p
		}
		if p.connected {
			only = p
			online++
		}
	}
	if chosen == nil && online == 1 {
		chosen = only
	}
	if chosen == nil || !chosen.connected || chosen.sub < 0 {
		return nil, "ambiguous"
	}
	for _, m := range radioDataState.FindAllStringSubmatch(chosen.service, -1) {
		if m[1] != "0" && m[1] != "0(IN_SERVICE)" && m[1] != "IN_SERVICE" {
			return nil, "ambiguous"
		}
	}
	if active > 0 {
		if chosen.sub > 0 && chosen.sub != active {
			return nil, "ambiguous"
		}
		chosen.sub, chosen.activeSub = active, true
	}
	if chosen.sub > 0 {
		for slot, id := range cached {
			if slot == chosen.slot && id != chosen.sub || slot != chosen.slot && id == chosen.sub {
				return nil, "ambiguous"
			}
		}
	}
	return chosen, "ok"
}

// AOSP CellIdentity 带有内嵌的 PLMN 花括号。块边界必须匹配，截断不能借用
// 下一个小区的注册状态、频点或信号。只处理 LTE/NR，其他制式不混入。
func radioBlocks(value, tag string) []string {
	if n := strings.Count(value, tag); n == 0 || n > 128 {
		return nil
	}
	var out []string
	for _, b := range sigExtractBracedBlocks(value, tag) {
		if strings.Count(b, "{") == strings.Count(b, "}") && strings.Count(b, tag) == 1 && (strings.HasPrefix(tag, "CellIdentity") || strings.Count(b, "CellInfo") == 1) {
			out = append(out, b)
		}
	}
	return out
}

type radioFields map[string]string

func radioParseFields(s string) radioFields {
	f := make(radioFields)
	for _, m := range radioField.FindAllStringSubmatch(s, 128) {
		if prev, ok := f[m[1]]; ok && prev != m[2] {
			f[m[1]] = ""
		} else {
			f[m[1]] = m[2]
		}
	}
	return f
}
func (f radioFields) measure(key string, lo, hi int) *int {
	n, err := strconv.Atoi(f[key])
	if err != nil || n < lo || n > hi {
		return nil
	}
	return &n
}

func (f radioFields) level(rat string) radioLevel {
	if rat == "NR" {
		return radioLevel{RAT: rat, RSRP: f.measure("ssRsrp", -156, -31), RSRQ: f.measure("ssRsrq", -43, 20), SINR: f.measure("ssSinr", -23, 40)}
	}
	// 老基带的 LTE rssnr 和新版本单位不一致，不参与比较。
	return radioLevel{RAT: rat, RSRP: f.measure("rsrp", -140, -44), RSRQ: f.measure("rsrq", -34, 3)}
}

// ServiceState 可同时列出语音、蜂窝数据、IWLAN 和尚在搜网的记录。
// 存在分域注册表时，仅保留已注册的 WWAN 分组数据记录。
func radioRegisteredService(value string) string {
	if !radioRegistration.MatchString(value) {
		return value
	}
	value = radioRegistration.ReplaceAllString(value, "NetworkRegistrationInfo:{")
	var result strings.Builder
	for _, b := range sigExtractBracedBlocks(value, "NetworkRegistrationInfo") {
		f := radioParseFields(b)
		switch f["domain"] {
		case "PS", "CS_PS", "2", "3":
		default:
			continue
		}
		if t := f["transportType"]; t != "WWAN" && t != "1" {
			continue
		}
		registered := func(state string) bool {
			return state == "HOME" || state == "ROAMING" || state == "1" || state == "5"
		}
		if !registered(f["registrationState"]) {
			continue
		}
		if state, ok := f["networkRegistrationState"]; ok && !registered(state) {
			continue
		}
		result.WriteString(b)
	}
	return result.String()
}

// n77/n78 等频段有重叠。多值或矛盾的频段不能取第一项当作已确认。
func (f radioFields) band(block, prefix string) string {
	band := 0
	if v, ok := f["mBand"]; ok {
		band = radioNumber(v)
		if band < 0 || band >= 1000 {
			return ""
		}
	}
	if strings.Count(block, "mBands") > 1 {
		return ""
	}
	if m := reBandsArray.FindStringSubmatch(block); m != nil {
		for part := range strings.SplitSeq(m[1], ",") {
			n := radioNumber(strings.TrimSpace(part))
			if n <= 0 || n >= 1000 || band > 0 && band != n {
				return ""
			}
			band = n
		}
	}
	if band == 0 {
		return ""
	}
	return prefix + strconv.Itoa(band)
}

func (f radioFields) cell(level radioLevel, role, block string, physical bool) (radioCell, bool) {
	rat := level.RAT
	c := radioCell{radioLevel: level, Role: role, Samples: 1}
	channel, prefix := "mEarfcn", "B"
	if rat == "NR" {
		channel, prefix = "mNrArfcn", "n"
	}
	pci := "mPci"
	if physical {
		if f["mPhysicalCellId"] != "" {
			pci = "mPhysicalCellId"
		}
		channel = "mDownlinkChannelNumber"
		if f[channel] == "" {
			channel = "mChannelNumber"
		}
	}
	c.PCI, c.ARFCN = radioNumber(f[pci]), radioNumber(f[channel])
	if rat == "NR" && (!validNRPCI(c.PCI) || c.ARFCN <= 0 || c.ARFCN > 3279165) ||
		rat == "LTE" && (!validLTEPCI(c.PCI) || c.ARFCN < 0 || c.ARFCN > 262143) {
		return radioCell{}, false
	}
	c.Band = f.band(block, prefix)
	// CellIdentity 里的 NR 频点可能描述同步信号。只核对明确标为下行的
	// 主物理载波，不用频点反推频段，也不因查表失败而改变原始观测。
	if physical && role == "primary" && channel == "mDownlinkChannelNumber" && c.Band != "" {
		switch qmibands.CheckDownlink(rat, radioNumber(c.Band[1:]), c.ARFCN) {
		case qmibands.Observed:
			c.DownlinkCheck = "compatible"
		case qmibands.Invalid:
			c.DownlinkCheck = "conflict"
		default:
			c.DownlinkCheck = "unverified"
		}
	}
	// LTE B1 的 EARFCN 和 PCI 均可为 0。没有频段和电平时不能辨别全零占位。
	if c.Band == "" && c.ARFCN == 0 && c.PCI == 0 && c.RSRP == nil {
		return radioCell{}, false
	}
	return c, true
}

func (f radioFields) stamp() time.Duration {
	// CellInfo.getTimestampNanos() 与 Android elapsedRealtime 同一时基。
	// 不把无后缀数字当成秒或墙上时钟；无可信时基时不推荐。
	value, ok := strings.CutSuffix(f["mTimeStamp"], "ns")
	if !ok {
		return 0
	}
	ns, err := strconv.ParseInt(value, 10, 64)
	if err != nil || ns <= 0 {
		return 0
	}
	return time.Duration(ns)
}

func (f radioFields) role() string {
	switch f["mCellConnectionStatus"] {
	case "PrimaryServing", "PRIMARY_SERVING", "1":
		switch f["mRegistered"] {
		case "NO", "false", "0":
			return ""
		}
		return "primary"
	case "SecondaryServing", "SECONDARY_SERVING", "2":
		return "secondary"
	}
	switch f["mRegistered"] {
	case "YES", "true", "1":
		return "serving"
	case "NO", "false", "0":
		switch f["mCellConnectionStatus"] {
		case "0", "NONE", "CONNECTION_NONE":
			return "neighbor"
		}
	}
	return ""
}

// 注册状态、身份和电平分属不同片段，不能用相邻字段补齐残缺身份。
func radioInfoCell(block, rat, tag string) (radioCell, bool) {
	ids := radioBlocks(block, "CellIdentity"+tag)
	if len(ids) != 1 || strings.Count(block, "CellIdentity") != 1 {
		return radioCell{}, false
	}
	header, tail, _ := strings.Cut(block, ids[0])
	meta := radioParseFields(header)
	role := meta.role()
	if role == "" {
		return radioCell{}, false
	}
	level := radioLevel{RAT: rat}
	if n := strings.Count(block, "CellSignalStrength"); n > 0 {
		_, sig, ok := strings.Cut(tail, "CellSignalStrength"+tag+":")
		if n != 1 || !ok {
			return radioCell{}, false
		}
		level = radioParseFields(sig).level(rat)
	}
	c, ok := radioParseFields(ids[0]).cell(level, role, ids[0], false)
	c.stamp = meta.stamp()
	return c, ok
}

func findRadioCell(cells []radioCell, key radioKey) *radioCell {
	for i := range cells {
		if cells[i].key() == key {
			return &cells[i]
		}
	}
	return nil
}

// 先按制式、信道和 PCI 取同一小区最新的观测，再按角色分组。
// 同一时刻的冲突记录不按数组顺序决定主辅或频段，更新的观测可解除冲突。
func (a *radioAssessment) freshCells(info, rat, tag string, uptime time.Duration) []radioCell {
	var fresh []radioCell
	for _, b := range radioBlocks(info, "CellInfo"+tag) {
		c, ok := radioInfoCell(b, rat, tag)
		if !ok || c.stamp <= 0 || uptime < c.stamp {
			a.UnknownCount++
			continue
		}
		age := uptime - c.stamp
		if age > 15*time.Second {
			a.StaleCount++
			continue
		}
		seconds := int(age / time.Second)
		c.Age = &seconds
		old := findRadioCell(fresh, c.key())
		switch {
		case old == nil:
			fresh = append(fresh, c)
		case c.stamp > old.stamp:
			*old = c
		case c.stamp == old.stamp && (c.Role != old.Role || c.Band != old.Band):
			old.Role = ""
		}
	}
	return fresh
}

// 无时间戳的当前身份和物理载波不能靠 PCI 和频点拼接另一频段或角色的测量。
func (c radioCell) conflicts(known *radioCell) bool {
	if known == nil {
		return false
	}
	return known.Band != "" && c.Band != known.Band ||
		known.Role != "serving" && c.Role != "serving" && known.Role != c.Role
}

func addRadioCell(cells *[]radioCell, c radioCell) {
	if old := findRadioCell(*cells, c.key()); old != nil {
		if old.Role != c.Role && old.Role != "serving" {
			return
		}
		if c.stamp > old.stamp {
			*old = c
		}
		return
	}
	if len(*cells) < 32 {
		*cells = append(*cells, c)
	}
}

// 物理载波没有 CellInfo 时间戳。单独列出，不把它们当作测量样本。
// 优先使用当前身份，再使用服务状态片段，最后只用新鲜的注册记录补缺。
func (a *radioAssessment) cells(p *radioPhone, uptime time.Duration) {
	exclude := make(map[radioKey]bool)
	complete := func(value string) string {
		if radioBalanced(value) {
			return value
		}
		a.UnknownCount++
		return ""
	}
	for _, b := range rePhysChanEntry.FindAllString(complete(p.physical), 32) {
		f := radioParseFields(b)
		rat, role := f["mNetworkType"], ""
		switch rat {
		case "NR", "20":
			rat = "NR"
		case "LTE", "13":
			rat = "LTE"
		default:
			continue
		}
		switch f["mConnectionStatus"] {
		case "PrimaryServing", "1":
			role = "primary"
		case "SecondaryServing", "2":
			role = "secondary"
		default:
			continue
		}
		if c, ok := f.cell(radioLevel{RAT: rat}, role, b, true); ok {
			addRadioCell(&a.Carriers, c)
			exclude[c.key()] = true
		} else {
			a.UnknownCount++
		}
	}
	levels := radioParseFields(complete(p.signal))
	sources := []string{complete(p.identity)}
	for _, s := range p.standalone {
		sources = append(sources, complete(s))
	}
	sources = append(sources, radioRegisteredService(complete(p.service)))
	info := complete(p.info)
	for _, rat := range []string{"LTE", "NR"} {
		if v := levels.level(rat); v.RSRP != nil {
			a.Levels = append(a.Levels, v)
		}
		tag := "Lte"
		if rat == "NR" {
			tag = "Nr"
		}
		found := false
		for _, source := range sources {
			for _, b := range radioBlocks(source, "CellIdentity"+tag) {
				if c, ok := radioParseFields(b).cell(radioLevel{RAT: rat}, "serving", b, false); ok {
					exclude[c.key()] = true
					if !found {
						addRadioCell(&a.Serving, c)
						found = true
					}
				}
			}
		}
		var latest radioCell
		conflict := false
		for _, c := range a.freshCells(info, rat, tag, uptime) {
			if c.Role == "" {
				a.UnknownCount++
				continue
			}
			if c.Role == "neighbor" {
				addRadioCell(&a.Neighbors, c)
				continue
			}
			exclude[c.key()] = true
			current := findRadioCell(a.Serving, c.key())
			if c.conflicts(current) || c.conflicts(findRadioCell(a.Carriers, c.key())) {
				a.UnknownCount++
				continue
			}
			if c.Role == "secondary" {
				addRadioCell(&a.Carriers, c)
			} else if !found {
				// 注册列表未承诺按时间排序。最新时刻对应多个身份则不推断。
				if c.stamp > latest.stamp {
					latest, conflict = c, false
				} else if c.stamp == latest.stamp && (c.key() != latest.key() || c.Band != latest.Band) {
					conflict = true
				}
			} else if current != nil {
				addRadioCell(&a.Serving, c)
			} else {
				a.UnknownCount++
			}
		}
		if conflict {
			a.UnknownCount++
		} else if latest.stamp > 0 {
			addRadioCell(&a.Serving, latest)
		}
	}
	out := a.Neighbors[:0]
	for _, c := range a.Neighbors {
		if !exclude[c.key()] {
			out = append(out, c)
		}
	}
	a.Neighbors = out
}

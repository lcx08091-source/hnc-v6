package main

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 仅解释当前的 Phone Id 段。不把运营商、全局小区标识、位置或原始 dump 发给 API。
type radioPhone struct {
	slot, sub                                 int
	connected, matched, inactive              bool
	info, service, identity, physical, signal string
}

var (
	radioPhoneStart = regexp.MustCompile(`^Phone\s*Id\s*=\s*(\d+)\s*$`)
	// 键已出现但内容截断或含杂项时仍匹配，以空捕获让各读取方拒绝本次归属。
	// 否则残缺记录可能被当成字段缺失，继而误用另一条记录或单卡推断。
	radioActiveSub   = regexp.MustCompile(`(?i)^(?:mActiveDataSubId|active\s*data\s*sub(?:scription)?\s*id)\s*[=:]\s*(?:(-?\d+)\s*|.*)$`)
	radioField       = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9_]*)\s*=\s*([^\s{},\[\]]+)`)
	radioDumpFailure = regexp.MustCompile(`(?im)^\s*(?:DUMP (?:FAILED|TIMEOUT)|Unable to dump|Can't find service|Permission (?:Denied|Denial)|[a-z.]*SecurityException|\*+ SERVICE .*DUMP (?:FAILED|TIMEOUT))`)
)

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
	if len(raw) > 4<<20 || radioDumpFailure.MatchString(raw) {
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
		if strings.HasPrefix(line, "Phone Id") || strings.HasPrefix(line, "PhoneId=") {
			return nil, "ambiguous"
		}
		if m := radioActiveSub.FindStringSubmatch(line); m != nil {
			id := radioNumber(m[1])
			if !sigValidSubID(id) || (active != 0 && active != id) {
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
			cur.identity = line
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
			if cur.sub != 0 && cur.sub != id {
				return nil, "ambiguous"
			}
			if !sigValidSubID(id) {
				id = -1
			}
			cur.sub = id
		case "mDataConnectionState":
			connected := v == "2" || v == "CONNECTED"
			if (cur.connected || cur.inactive) && cur.connected != connected {
				return nil, "ambiguous"
			}
			cur.connected = connected
			cur.inactive = !cur.connected
		case "mPreciseDataConnectionStates", "mDataConnectionLinkProperties", "mPreciseDataConnectionState":
			if up != "" {
				for _, name := range sigExtractNonVoiceDataIfaces(line) {
					if strings.TrimPrefix(name, "v4-") == up {
						cur.matched = true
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
	if chosen == nil || chosen.inactive || chosen.sub < 0 {
		return nil, "ambiguous"
	}
	if active > 0 {
		if chosen.sub > 0 && chosen.sub != active {
			return nil, "ambiguous"
		}
		if chosen.sub == 0 {
			for slot, id := range cached {
				if (slot == chosen.slot && id != active) || (slot != chosen.slot && id == active) {
					return nil, "ambiguous"
				}
			}
			chosen.sub = active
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

func (f radioFields) cell(rat, role, block string, physical bool) (radioCell, bool) {
	c := radioCell{radioLevel: f.level(rat), Role: role, Samples: 1}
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
	if band := radioNumber(f["mBand"]); band > 0 && band < 1000 {
		c.Band = prefix + strconv.Itoa(band)
	} else if m := reBandsArray.FindStringSubmatch(block); m != nil {
		c.Band = parseBandsBracket(m[1], prefix)
	}
	if physical && c.Band == "" && c.ARFCN == 0 && c.PCI == 0 {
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

func addRadioCell(cells *[]radioCell, c radioCell) {
	for i, old := range *cells {
		if old.key() != c.key() {
			continue
		}
		if c.stamp > old.stamp {
			if c.Band == "" {
				c.Band = old.Band
			}
			(*cells)[i] = c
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
	for _, b := range rePhysChanEntry.FindAllString(p.physical, 32) {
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
		if c, ok := f.cell(rat, role, b, true); ok {
			addRadioCell(&a.Carriers, c)
			exclude[c.key()] = true
		} else {
			a.UnknownCount++
		}
	}
	levels := radioParseFields(p.signal)
	for _, rat := range []string{"LTE", "NR"} {
		if v := levels.level(rat); v.RSRP != nil {
			a.Levels = append(a.Levels, v)
		}
		tag := "Lte"
		if rat == "NR" {
			tag = "Nr"
		}
		found := false
		for _, source := range []string{p.identity, p.service} {
			for _, b := range radioBlocks(source, "CellIdentity"+tag) {
				if c, ok := radioParseFields(b).cell(rat, "serving", b, false); ok {
					exclude[c.key()] = true
					if !found {
						addRadioCell(&a.Serving, c)
						found = true
					}
				}
			}
		}
		for _, b := range radioBlocks(p.info, "CellInfo"+tag) {
			f := radioParseFields(b)
			role := f.role()
			c, ok := f.cell(rat, role, b, false)
			if !ok || role == "" {
				a.UnknownCount++
				continue
			}
			if role != "neighbor" {
				exclude[c.key()] = true
			}
			c.stamp = f.stamp()
			if c.stamp <= 0 || uptime < c.stamp {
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
			if role == "neighbor" {
				addRadioCell(&a.Neighbors, c)
			} else if role == "secondary" {
				addRadioCell(&a.Carriers, c)
			} else if !found || hasRadioCell(a.Serving, c.key()) {
				addRadioCell(&a.Serving, c)
				found = true
			} else {
				a.UnknownCount++
			}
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

func hasRadioCell(cells []radioCell, key radioKey) bool {
	for _, c := range cells {
		if c.key() == key {
			return true
		}
	}
	return false
}

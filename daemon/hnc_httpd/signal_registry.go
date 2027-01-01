package main

import (
	"regexp"
	"strconv"
	"strings"
)

func parseTelephonyRegistryDump(raw, wantIface string, nowUnix int64) hostSignalStatus {
	return parseTelephonyRegistryDumpWithSubMap(raw, wantIface, nowUnix, nil)
}

func parseTelephonyRegistryDumpWithSubMap(raw, wantIface string, nowUnix int64, slotSubIDs map[int]int) hostSignalStatus {
	wantIface = strings.TrimPrefix(strings.TrimSpace(wantIface), "v4-")
	registry := parseSignalRegistry(raw, wantIface)
	slot, ambiguous := registry.selectSlot(slotSubIDs)
	if ambiguous {
		return hostSignalStatus{
			Mode: "unknown", RAT: "Unknown", UpstreamIface: wantIface,
			Quality: "unknown", QualityCN: "上网卡待确认", RFCeilingFactor: 1,
			Diagnosis: "idle", DiagnosisCN: "上网卡槽待确认，请等待网络稳定后刷新。",
			UpdatedAt: nowUnix,
		}
	}
	if slot == nil {
		return hostSignalStatus{UpdatedAt: nowUnix}
	}
	if wantIface == "" {
		wantIface = slot.iface
	}
	radio := slot.parseRadio()
	return radio.status(slot, wantIface, nowUnix)
}

// 每个 Phone Id 段单独参与消歧。切卡时同一槽可能出现多段，不能按槽号覆盖。
// 保留段内行序，只有确认上网卡之后才解析小区、载波和电平。
type signalSlot struct {
	phoneID, subID, dataState     int
	sawSubID, linked              bool
	iface                         string
	alphaLong, alphaShort, mccmnc string
	rows                          []signalRegistryRow
}

// 频点有跨区重叠，推算时只用当行已知的 MCC。制式字段名大小写不固定，
// 分组时标出含制式字段的行，避免反复对长邻区列表做忽略大小写的正则搜索。
type signalRegistryRow struct {
	text, mccmnc          string
	hasTechnology, hasRIL bool
}

type signalRegistry struct {
	activeSub, defaultSub int
	defaultPhoneIDs       []int
	maxSlots              int
	slots                 []signalSlot
}

// 返回 -1 表示字段不存在、格式异常或越界。只用于非负整数字段，0 可能是有效值。
func signalFieldInt(re *regexp.Regexp, line string) int {
	if m := re.FindStringSubmatch(line); m != nil {
		return radioNumber(m[1])
	}
	return -1
}

func parseSignalRegistry(raw, iface string) signalRegistry {
	var reg signalRegistry
	var slot *signalSlot
	var indent, modems int
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if puIsLocalLogsHeader(lower) {
			break
		}
		// ROM 可能在段内的组合字段或末尾才给出全局订阅和硬件信息。
		if strings.Contains(lower, "active") {
			reg.readActiveSub(line, trimmed)
			if modems <= 0 {
				modems = signalFieldInt(puIsubModemCountRE, line)
			}
		}
		if strings.Contains(lower, "default") {
			if reg.defaultSub == 0 {
				if id := signalFieldInt(reDefaultSub, line); sigValidSubID(id) {
					reg.defaultSub = id
				}
			}
			if id := signalFieldInt(reDefaultPhone, line); id >= 0 && id < 3 {
				reg.defaultPhoneIDs = append(reg.defaultPhoneIDs, id)
			}
		}
		if m := rePhoneBlock.FindStringSubmatch(line); m != nil {
			slot = nil
			if id := radioNumber(m[1]); id >= 0 && id < 3 {
				reg.slots = append(reg.slots, signalSlot{phoneID: id, dataState: -1})
				slot = &reg.slots[len(reg.slots)-1]
				indent = sigLineIndent(line)
			}
			continue
		}
		if slot == nil {
			continue
		}
		if sigLineIndent(line) <= indent || sigIsRegistryTopSection(lower) {
			slot = nil
			continue
		}
		slot.readBinding(line, iface)
		slot.rows = append(slot.rows, signalRegistryRow{
			text:          line,
			mccmnc:        slot.mccmnc,
			hasTechnology: strings.Contains(lower, "technology"),
			hasRIL:        strings.Contains(lower, "rildataradio"),
		})
	}
	switch {
	case modems == 1:
		reg.maxSlots = 1
	case modems >= 3 && puIsubTripleSimRE.MatchString(raw):
		reg.maxSlots = 3
	default:
		reg.maxSlots = 2
	}
	return reg
}

func (r *signalRegistry) readActiveSub(line, trimmed string) {
	// -1 表示切卡中或同一份快照给出冲突订阅，0 表示 ROM 未提供。
	if m := radioActiveSub.FindStringSubmatch(trimmed); m != nil {
		id := radioNumber(m[1])
		if !sigValidSubID(id) || (r.activeSub != 0 && r.activeSub != id) {
			r.activeSub = -1
		} else {
			r.activeSub = id
		}
	} else if r.activeSub == 0 {
		if id := signalFieldInt(reActiveSub, line); sigValidSubID(id) {
			r.activeSub = id
		}
	}
}

func (s *signalSlot) readBinding(line, iface string) {
	if s.subID == 0 && strings.Contains(line, "mSubId") {
		if m := reSubIDField.FindStringSubmatch(line); m != nil {
			s.sawSubID = true
			if id := radioNumber(m[1]); sigValidSubID(id) {
				s.subID = id
			}
		}
	}
	if strings.Contains(line, "mDataConnectionState") {
		if m := reDataConnState.FindStringSubmatch(line); m != nil {
			if m[1] == "CONNECTED" {
				s.dataState = 2
			} else if state, err := strconv.Atoi(m[1]); err == nil {
				s.dataState = state
			}
		}
	}
	if s.alphaLong == "" {
		if m := reOperatorLong.FindStringSubmatch(line); m != nil {
			s.alphaLong = cleanOperatorToken(m[1])
		}
	}
	if s.alphaShort == "" {
		if m := reOperatorShrt.FindStringSubmatch(line); m != nil {
			s.alphaShort = cleanOperatorToken(m[1])
		}
	}
	if s.mccmnc == "" {
		if m := reOperatorNum.FindStringSubmatch(line); m != nil {
			s.mccmnc = m[1]
		} else if m := reMccMncPair.FindStringSubmatch(line); m != nil {
			s.mccmnc = m[1] + m[2]
		}
	}
	// 只需要判断上联网卡是否命中，未指定时取字典序最小的物理口。
	for _, name := range sigExtractNonVoiceDataIfaces(line) {
		phys := strings.TrimPrefix(name, "v4-")
		if iface != "" && (iface == name || iface == phys) {
			s.linked = true
		}
		if phys != "" && !strings.HasPrefix(phys, "v4-") && (s.iface == "" || phys < s.iface) {
			s.iface = phys
		}
	}
}

// mSubId 显式失效时不能用缓存补回。仅当字段缺失才按 isub、默认卡的顺序补齐。
func (s *signalSlot) bindSubscription(slotSubIDs map[int]int, defaultPhone, defaultSub int) bool {
	if s.sawSubID && s.subID <= 0 {
		return false
	}
	if !s.sawSubID {
		if id := slotSubIDs[s.phoneID+1]; sigValidSubID(id) {
			s.subID = id
		} else if s.phoneID == defaultPhone {
			s.subID = defaultSub
		}
	}
	mcc := ""
	if len(s.mccmnc) >= 3 {
		mcc = s.mccmnc[:3]
	}
	return !puIsCloudVirtualSim(mcc, "", s.alphaLong, s.alphaShort)
}

// 先确定数据卡再读信号。双卡切换时，缺少电平不能成为选另一槽的依据。
// 返回值中的 bool 表示本次归属尚未确定，供面板提示重试。
func (r *signalRegistry) selectSlot(slotSubIDs map[int]int) (*signalSlot, bool) {
	defaultPhone := -1
	for _, id := range r.defaultPhoneIDs {
		if id < r.maxSlots {
			defaultPhone = id
			break
		}
	}
	active := r.activeSub
	var linked, subscribed, connected, only *signalSlot
	var count, online int
	for i := range r.slots {
		s := &r.slots[i]
		if s.phoneID >= r.maxSlots || !s.bindSubscription(slotSubIDs, defaultPhone, r.defaultSub) {
			continue
		}
		count++
		only = s
		if s.linked {
			if linked != nil {
				return nil, true
			}
			linked = s
		}
		if active > 0 && s.subID == active {
			if subscribed != nil {
				return nil, true
			}
			subscribed = s
		}
		if s.dataState == 2 {
			connected = s
			online++
		}
	}
	if active < 0 && count > 1 {
		return nil, true
	}
	var chosen *signalSlot
	switch {
	case linked != nil:
		chosen = linked
	// 没有活动链路时，允许用明确的活动订阅与槽位映射查看待机信号。
	// 双卡都在线时，不能仅凭默认卡或缓存映射判定归属。
	case subscribed != nil && (subscribed.sawSubID || online == 0):
		chosen = subscribed
	case online > 1:
		return nil, true
	case online == 1:
		chosen = connected
	case count == 1:
		chosen = only
	default:
		return nil, count > 1
	}
	if (active > 0 && chosen.subID != 0 && chosen.subID != active) || (subscribed != nil && subscribed != chosen) ||
		(online == 1 && connected != chosen) || (online > 1 && chosen.dataState >= 0 && chosen.dataState != 2) {
		return nil, true
	}
	if chosen.subID == 0 && active > 0 {
		chosen.subID = active
	}
	return chosen, false
}

// RSRP、RSSI 的合法范围不含 0。RSRQ、SINR 可以为 0，需另记是否上报。
type signalLevel struct {
	rsrp, rsrq, sinr, rssi int
	hasRSRQ, hasSINR       bool
}

func (l *signalLevel) update(rsrp, rsrq, sinr, rssi string) {
	p := radioNumber(rsrp)
	if !validRSRP(p) {
		return
	}
	l.rsrp = p
	if v, err := strconv.Atoi(rsrq); err == nil && validRSRQ(v) {
		l.rsrq, l.hasRSRQ = v, true
	}
	if v, err := strconv.Atoi(sinr); err == nil && validSINR(v) {
		l.sinr, l.hasSINR = v, true
	}
	if rssi != "" {
		if v := radioNumber(rssi); validRSSI(v) {
			l.rssi = v
		}
	}
}

type signalLevels struct {
	nr, lte signalLevel
}

// 实时行逐字段更新。缓存只取各制式第一条 RSRP 有效的记录。
func (l *signalLevels) read(line string, cached bool) {
	if !cached || l.nr.rsrp == 0 {
		if m := reNrSignal.FindStringSubmatch(line); m != nil {
			l.nr.update(m[1], m[2], m[3], "")
		}
	}
	if !cached || l.lte.rsrp == 0 {
		if m := reLteSignal.FindStringSubmatch(line); m != nil {
			l.lte.update(m[2], m[3], m[4], m[1])
		}
	}
}

type slotRadio struct {
	levels                             signalLevels
	sa, explicitNSA, nrConnected, endc bool
	lte, lteCA, advanced               bool
	cells                              [signalNetworkCount]signalCellIdentity
	carriers                           []parsedServingCarrier
	widths                             []int
}

func (s *signalSlot) parseRadio() slotRadio {
	var r slotRadio
	var cached signalLevels
	for _, row := range s.rows {
		line := row.text
		if m := reCellBandwidths.FindStringSubmatch(line); m != nil {
			r.widths = parseCellBandwidthsMHz(m[1])
		}
		isCache := strings.Contains(line, "mCellInfo") || reCellInfoLineStart.MatchString(strings.TrimSpace(line))
		cellLine := line
		if isCache {
			// RMX5010 的已注册缓存电平可与实时值相差 9dB。邻区不参与电平或 PCI 回填。
			cellLine = sigStripUnregisteredCellInfo(line)
			if !strings.Contains(cellLine, "mRegistered") || reCellRegisteredYes.MatchString(cellLine) {
				cached.read(cellLine, true)
			}
		} else {
			r.levels.read(line, false)
		}
		r.readTechnology(row)
		for _, blk := range sigExtractBracedBlocks(cellLine, "CellIdentityNr") {
			r.readIdentity(blk, signalNR, isCache, row.mccmnc)
		}
		for _, blk := range sigExtractBracedBlocks(cellLine, "CellIdentityLte") {
			r.readIdentity(blk, signalLTE, isCache, row.mccmnc)
		}
		if strings.Contains(line, "mConnectionStatus") {
			// 缺 mNetworkType 的 ROM 只能按当时已有的电平推断，不能拿后来的 LTE 倒推。
			inferNR := (r.levels.nr.rsrp != 0 || (cached.nr.rsrp != 0 && r.levels.lte.rsrp == 0)) && !r.lte
			r.readChannels(line, inferNR, row.mccmnc)
		}
	}
	// NR 缓存是否可信必须按实时 LTE 判断，在 LTE 也用缓存补齐之前处理。
	if r.levels.nr.rsrp == 0 && cached.nr.rsrp != 0 && r.canUseCachedNR() {
		r.levels.nr = cached.nr
	}
	if r.levels.lte.rsrp == 0 {
		r.levels.lte = cached.lte
	}
	return r
}

func (r *slotRadio) readTechnology(row signalRegistryRow) {
	line := row.text
	if row.hasTechnology {
		for _, m := range reAccessTech.FindAllStringSubmatch(line, -1) {
			tech := strings.ToUpper(strings.TrimSpace(m[1]))
			tech = strings.ReplaceAll(strings.ReplaceAll(tech, " ", "_"), "-", "_")
			switch tech {
			case "NR", "NR_SA":
				r.sa = true
			case "NR_NSA":
				r.nrConnected, r.explicitNSA = true, true
			case "NR_ADVANCED", "NR_MMWAVE":
				r.sa, r.advanced = true, true
			default:
				if strings.Contains(tech, "LTE") {
					r.lte = true
					r.lteCA = r.lteCA || strings.Contains(tech, "CA")
				}
			}
		}
	}
	if row.hasRIL {
		if reRilDataRadioNSA.MatchString(line) {
			r.nrConnected, r.explicitNSA = true, true
		}
		r.sa = r.sa || reRilDataRadioSA.MatchString(line)
	}
	r.nrConnected = r.nrConnected || reNrConnected.MatchString(line)
	r.endc = r.endc || reEndcAvail.MatchString(line)
	for _, m := range reDispOverride.FindAllStringSubmatch(line, -1) {
		switch m[1] {
		case "NR_NSA":
			r.explicitNSA = true
		case "NR_ADVANCED", "NR_MMWAVE":
			// SA 下的 NR_ADVANCED (5G-A) 只改变显示，不能据此判成 NSA。
			r.advanced = true
		case "LTE_CA", "LTE_ADVANCED_PRO":
			r.lteCA = true
		}
	}
}

// 切回 LTE 后，已注册的 NR 小区仍可能留在 mCellInfo 缓存里。
// EN-DC 可用、5G 图标或基于缓存推定的载波制式，都不能证明当前仍连接 NR。
func (r *slotRadio) canUseCachedNR() bool {
	if (r.levels.lte.rsrp == 0 && !r.lte) || r.sa || r.nrConnected {
		return true
	}
	for _, c := range r.carriers {
		if c.reportedNR {
			return true
		}
	}
	return false
}

func (r *slotRadio) status(slot *signalSlot, iface string, nowUnix int64) hostSignalStatus {
	nr, lte := r.levels.nr, r.levels.lte
	if nr.rsrp == 0 && lte.rsrp == 0 {
		return hostSignalStatus{UpdatedAt: nowUnix}
	}
	out := hostSignalStatus{
		Available:     true,
		Mode:          "cellular",
		UpdatedAt:     nowUnix,
		Slot:          slot.phoneID + 1,
		SubID:         slot.subID,
		MCCMNC:        slot.mccmnc,
		UpstreamIface: iface,
		RSSIdBm:       lte.rssi,
		LTESINRdB:     lte.sinr,
		HasLTESINR:    lte.hasSINR,
		Diagnosis:     "ok",
		DiagnosisCN:   "蜂窝射频状态已同步",
	}
	// 优先有效 NR 指标，避免 mLteAsPrimaryInNrNsa=true 的强锚点掩盖弱 NR。
	level, network := lte, signalLTE
	if nr.rsrp != 0 {
		level, network = nr, signalNR
		out.LTERSRPdBm, out.LTERSRQdB = lte.rsrp, lte.rsrq
		if !level.hasSINR && lte.hasSINR {
			level.sinr, level.hasSINR = lte.sinr, true
		}
	}
	out.RSRPdBm = level.rsrp
	out.RSRQdB, out.HasRSRQ = level.rsrq, level.hasRSRQ
	out.SINRdB, out.HasSINR = level.sinr, level.hasSINR

	r.applyCarriers(&out, network)
	if network == signalNR {
		out.RAT = "5G NSA"
		if r.sa && !r.explicitNSA {
			out.RAT = "5G SA"
		}
		out.DisplayRAT = out.RAT
		if out.Is5GA {
			out.DisplayRAT = "5G-A"
		}
	} else {
		out.RAT, out.DisplayRAT = "4G LTE", "4G LTE"
		if r.lteCA || out.CACount >= 2 {
			out.DisplayRAT = "4G+"
		}
	}
	out.Carrier, out.CarrierShort, out.SharingMode = normalizeCarrierAndMOCN(
		slot.alphaLong, slot.alphaShort, slot.mccmnc, out.Band, out.BandCombo,
	)
	out.BandTrait = describeBandTrait(out.Band, out.BandCombo, out.TotalBWMHz, out.CACount, false)
	out.Bars, out.Quality, out.QualityCN, out.RFCeilingFactor = scoreCellularSignal4D(
		out.RSRPdBm, out.SINRdB, out.RSRQdB, out.HasSINR, out.HasRSRQ, network == signalNR, out.Is5GA,
	)
	out.RSRPLabel, out.SINRLabel, out.RSRQLabel, out.SpeedPotentialPct, out.SpeedPotentialText = build4DSignalLabels(
		out.RSRPdBm, out.SINRdB, out.RSRQdB, out.HasSINR, out.HasRSRQ, out.RFCeilingFactor, false, 0,
	)
	computeInterference4D(&out, autorateStatus{})
	return out
}

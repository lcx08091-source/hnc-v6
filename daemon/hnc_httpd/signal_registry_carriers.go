package main

import (
	"cmp"
	"strconv"
	"strings"
)

type signalNetwork uint8

const (
	signalLTE signalNetwork = iota
	signalNR
	signalNetworkCount
)

func (n signalNetwork) name() string {
	if n == signalNR {
		return "NR"
	}
	return "LTE"
}

func (n signalNetwork) bandPrefix() string {
	if n == signalNR {
		return "n"
	}
	return "B"
}

func (n signalNetwork) validPCI(pci int) bool {
	if n == signalNR {
		return validNRPCI(pci)
	}
	return validLTEPCI(pci)
}

func (n signalNetwork) bandFromChannel(arfcn int, mccmnc string) (string, int) {
	if n == signalNR {
		return nrBandFromARFCN(arfcn, mccmnc)
	}
	return lteBandFromEARFCN(arfcn)
}

func (n signalNetwork) frequency(band string, arfcn int, mccmnc string) int {
	mhz := lookupBandFreqMHz(band)
	if mhz == 0 && arfcn > 0 {
		_, mhz = n.bandFromChannel(arfcn, mccmnc)
	}
	return mhz
}

type signalCellIdentity struct {
	byChannel                  map[int]string
	explicitBand, inferredBand string
	arfcn, bwMHz, pci          int
	hasPCI                     bool
}

// CellInfo 只补缺项。其他行可更新明确上报的字段，不能让频点推算覆盖 mBands。
func (r *slotRadio) readIdentity(block string, net signalNetwork, cached bool, mccmnc string) {
	id := &r.cells[net]
	channelRE, maxBW := reEarfcnField, 100000
	if net == signalNR {
		channelRE, maxBW = reNrArfcnField, 400000
	}
	channel := signalFieldInt(channelRE, block)
	hasChannel := channel != sigUnavailable && (channel > 0 || net == signalLTE && channel == 0)
	if !hasChannel {
		channel = 0
	}
	pci := signalFieldInt(rePciField, block)
	hasPCI := net.validPCI(pci)
	if !hasPCI {
		pci = 0
	}
	var band string
	if m := reBandsArray.FindStringSubmatch(block); m != nil {
		band = parseBandsBracket(m[1], net.bandPrefix())
	}
	var bw int
	if khz := signalFieldInt(reLteBwField, block); khz >= 1000 && khz <= maxBW {
		bw = khz / 1000
	}
	// PCI=0 可以合法，但不能仅凭全零占位行建立小区。
	if pci == 0 && channel == 0 && band == "" && bw == 0 {
		return
	}
	if band != "" {
		if hasChannel && (!cached || id.byChannel[channel] == "") {
			if id.byChannel == nil {
				id.byChannel = make(map[int]string)
			}
			id.byChannel[channel] = band
		}
		if !cached || id.explicitBand == "" {
			id.explicitBand = band
		}
	}
	if hasChannel {
		if !cached || id.arfcn == 0 {
			id.arfcn = channel
		}
		if id.explicitBand == "" && id.inferredBand == "" {
			id.inferredBand, _ = net.bandFromChannel(channel, mccmnc)
		}
	}
	if hasPCI && (!cached || !id.hasPCI) {
		id.pci, id.hasPCI = pci, true
	}
	if net == signalLTE && bw > 0 && (!cached || id.bwMHz == 0) {
		id.bwMHz = bw
	}
}

func (id *signalCellIdentity) compatibleChannel(arfcn int) bool {
	return arfcn == 0 || id.arfcn == 0 || arfcn == id.arfcn
}

func (id *signalCellIdentity) matchingBand(arfcn int, primary bool) string {
	if arfcn > 0 && id.byChannel[arfcn] != "" {
		return id.byChannel[arfcn]
	}
	if primary && id.compatibleChannel(arfcn) {
		return id.explicitBand
	}
	return ""
}

type parsedServingCarrier struct {
	SignalCarrierInfo
	network                  signalNetwork
	reportedNR, inferredBand bool
}

// PhysicalChannelConfigList 包含主、辅载波。重复上报时只采信最后一个非空快照。
func (r *slotRadio) readChannels(line string, inferNR bool, mccmnc string) {
	entries := rePhysChanEntry.FindAllString(line, -1)
	if len(entries) == 0 {
		entries = []string{line}
	}
	var carriers []parsedServingCarrier
	for _, entry := range entries {
		status := reChanConnStatus.FindStringSubmatch(entry)
		if status == nil {
			continue
		}
		var c parsedServingCarrier
		c.IsPrimary = status[1] == "PrimaryServing" || status[1] == "1"
		if m := reChanNetType.FindStringSubmatch(entry); m != nil {
			if m[1] == "NR" || m[1] == "20" {
				c.network, c.reportedNR = signalNR, true
			}
		} else if inferNR {
			c.network = signalNR
		}
		if v := signalFieldInt(reChanDLArfcn, entry); v > 0 && v != sigUnavailable {
			c.ARFCN = v
		}
		if khz := signalFieldInt(reChanDLKhz, entry); khz >= 1000 && khz <= 400000 {
			c.BWMHz = khz / 1000
		}
		if v := signalFieldInt(rePhysCellId, entry); c.network.validPCI(v) {
			c.PCI, c.HasPCI = v, true
		}
		if n := signalFieldInt(reChanBand, entry); n > 0 && n < 1000 {
			c.Band = c.network.bandPrefix() + strconv.Itoa(n)
		}
		// 在回填频段之前剔除全零 PCI 占位，保留有频段、带宽或频点佐证的真实 PCI=0。
		if c.HasPCI && c.PCI == 0 && c.Band == "" && c.BWMHz == 0 && c.ARFCN == 0 {
			continue
		}
		if c.Band == "" {
			c.Band = r.cells[c.network].matchingBand(c.ARFCN, c.IsPrimary)
			if c.Band == "" && c.ARFCN > 0 {
				c.Band, _ = c.network.bandFromChannel(c.ARFCN, mccmnc)
				c.inferredBand = c.Band != ""
			}
		}
		if c.Band != "" || c.BWMHz > 0 || c.ARFCN > 0 || c.HasPCI {
			carriers = append(carriers, c)
		}
	}
	if len(carriers) > 0 {
		r.carriers = carriers
	}
}

// CellIdentity 可能晚于载波行。只修正缺失或按频点推算的频段，显式值保持原样。
func (c *parsedServingCarrier) info(id *signalCellIdentity, mccmnc string) SignalCarrierInfo {
	info := c.SignalCarrierInfo
	info.NetType = c.network.name()
	if c.inferredBand || c.Band == "" {
		info.Band = cmp.Or(id.matchingBand(c.ARFCN, c.IsPrimary), c.Band)
	}
	info.FreqMHz = c.network.frequency(info.Band, info.ARFCN, mccmnc)
	if !c.HasPCI && c.IsPrimary {
		info.PCI, info.HasPCI = id.pci, id.hasPCI
	}
	return info
}

func (r *slotRadio) applyCarriers(out *hostSignalStatus, network signalNetwork) {
	// 缺少注册信息时 RAT 沿用 NSA 显示，但合并 LTE 锚点仍需 NSA 证据。
	nsa := r.explicitNSA || !r.sa && (r.endc || r.nrConnected)
	primary, nrCount := -1, 0
	var combo strings.Builder
	var pci [signalNetworkCount]*parsedServingCarrier
	for i := range r.carriers {
		c := &r.carriers[i]
		if network == signalNR && c.network == signalLTE && !nsa {
			continue
		}
		if c.network == signalNR {
			nrCount++
		}
		// 汇总 PCI 优先取物理载波真值。分项给主载波补的 PCI 不能盖掉已上报的值。
		if c.HasPCI && (pci[c.network] == nil || c.IsPrimary) {
			pci[c.network] = c
		}
		// 部分 ROM 先列辅载波。保留原数组顺序，主载波依据角色选择。
		if c.IsPrimary && primary < 0 {
			primary = len(out.Carriers)
		}
		info := c.info(&r.cells[c.network], out.MCCMNC)
		out.Carriers = append(out.Carriers, info)
		if info.Band != "" {
			if combo.Len() > 0 {
				combo.WriteByte('+')
			}
			combo.WriteString(info.Band)
		}
	}

	id := &r.cells[network]
	out.PCI, out.HasPCI = id.pci, id.hasPCI
	if c := pci[network]; c != nil {
		out.PCI, out.HasPCI = c.PCI, true
	}
	if network == signalNR && r.levels.lte.rsrp != 0 {
		out.LTEPCI, out.HasLTEPCI = r.cells[signalLTE].pci, r.cells[signalLTE].hasPCI
		if c := pci[signalLTE]; c != nil {
			out.LTEPCI, out.HasLTEPCI = c.PCI, true
		}
	}

	if primary >= 0 {
		p := out.Carriers[primary]
		out.Band, out.BWMHz, out.ARFCN = p.Band, p.BWMHz, p.ARFCN
	}
	out.Band = cmp.Or(out.Band, id.explicitBand, id.inferredBand)
	out.ARFCN = cmp.Or(out.ARFCN, id.arfcn)
	if network == signalLTE && out.BWMHz == 0 && id.compatibleChannel(out.ARFCN) &&
		(out.Band == "" || id.explicitBand == "" || out.Band == id.explicitBand) {
		out.BWMHz = id.bwMHz
	}
	if out.Band == "" && out.ARFCN > 0 {
		out.Band, _ = network.bandFromChannel(out.ARFCN, out.MCCMNC)
	}
	out.BandCombo = cmp.Or(combo.String(), out.Band)
	out.FreqMHz = network.frequency(out.Band, out.ARFCN, out.MCCMNC)
	applySignalWidths(out, r.widths, primary)
	out.Is5GA = network == signalNR && (r.advanced || nrCount >= 2 || out.TotalBWMHz >= 140)
	if len(out.Carriers) == 0 && (out.Band != "" || out.ARFCN > 0 || out.HasPCI) {
		out.Carriers = []SignalCarrierInfo{{
			IsPrimary: true,
			NetType:   network.name(),
			Band:      out.Band,
			BWMHz:     out.BWMHz,
			ARFCN:     out.ARFCN,
			FreqMHz:   out.FreqMHz,
			PCI:       out.PCI,
			HasPCI:    out.HasPCI,
		}}
	}
}

func applySignalWidths(out *hostSignalStatus, widths []int, primary int) {
	// 只有等长时才逐项回填。宽度缺失保留原下标，不能把辅载波计入两次。
	if len(widths) == len(out.Carriers) {
		for i, bw := range widths {
			if out.Carriers[i].BWMHz == 0 {
				out.Carriers[i].BWMHz = bw
			}
		}
	} else if out.BWMHz == 0 && len(widths) > 0 {
		out.BWMHz = widths[0]
	}
	if primary >= 0 {
		p := &out.Carriers[primary]
		p.BWMHz = cmp.Or(p.BWMHz, out.BWMHz)
		out.BWMHz = p.BWMHz
	}
	out.BandwidthMHz = out.BWMHz

	// 按最终分项计算，避免只上报部分物理载波带宽时把刚补齐的数值漏掉。
	for _, c := range out.Carriers {
		out.TotalBWMHz += c.BWMHz
	}
	reported, serviceBW := 0, 0
	for _, bw := range widths {
		if bw > 0 {
			reported++
			serviceBW += bw
		}
	}
	out.CACount = max(len(out.Carriers), reported)
	if len(widths) > len(out.Carriers) {
		out.TotalBWMHz = max(out.TotalBWMHz, serviceBW)
	}
	out.TotalBWMHz = max(out.TotalBWMHz, out.BWMHz)
	if out.CACount == 0 && out.Band != "" {
		out.CACount = 1
	}
}

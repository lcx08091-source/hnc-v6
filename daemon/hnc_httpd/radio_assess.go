// 手动评估仅读本机电话服务缓存。不调用扫描、触发制式写入或把小区数据落盘。
package main

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type radioLevel struct {
	RAT  string `json:"rat"`
	RSRP *int   `json:"rsrp_dbm,omitempty"`
	RSRQ *int   `json:"rsrq_db,omitempty"`
	SINR *int   `json:"sinr_db,omitempty"`
}

type radioCell struct {
	radioLevel
	Band    string `json:"band"`
	ARFCN   int    `json:"arfcn"`
	PCI     int    `json:"pci"`
	Role    string `json:"role"`
	Age     *int   `json:"age_sec,omitempty"`
	Samples int    `json:"samples"`
	stamp   time.Duration

	// 仅说明明确物理下行载波与标注频段的栅格关系，不证明时效、驻留或锁定。
	DownlinkCheck string `json:"downlink_check,omitempty"`
}

type radioKey struct {
	rat        string
	arfcn, pci int
}

func (c radioCell) key() radioKey { return radioKey{c.RAT, c.ARFCN, c.PCI} }

type radioAssessment struct {
	Available      bool         `json:"available"`
	State          string       `json:"state"`
	Detail         string       `json:"detail"`
	Advice         string       `json:"advice"`
	TS             int64        `json:"ts"`
	Slot           int          `json:"slot"`
	Upstream       string       `json:"upstream"`
	Levels         []radioLevel `json:"levels"`
	Serving        []radioCell  `json:"serving"`
	Carriers       []radioCell  `json:"carriers"`
	Neighbors      []radioCell  `json:"neighbors"`
	Candidates     []radioCell  `json:"candidates"`
	StaleCount     int          `json:"stale_count"`
	UnknownCount   int          `json:"unknown_count"`
	HistorySamples int          `json:"history_samples"`
	Changes        int          `json:"changes"`
	SwingDB        int          `json:"swing_db"`
	sub            int
	link           string
}

func radioEmpty(state, upstream string) radioAssessment {
	a := radioAssessment{State: state, Upstream: upstream, TS: time.Now().Unix(), Levels: []radioLevel{}, Serving: []radioCell{}, Carriers: []radioCell{}, Neighbors: []radioCell{}, Candidates: []radioCell{}}
	switch state {
	case "wifi":
		a.Detail = "热点上游是 Wi-Fi 中继。"
		a.Advice = "优先检查上游 Wi-Fi 信号，调整蜂窝制式对这条链路无益。"
	case "ambiguous":
		a.Detail = "当前数据卡未能唯一确认，未合并不同卡的小区。"
		a.Advice = "请确认上网卡，待数据连接稳定后重试。"
	case "incomplete":
		a.Detail = "系统缓存中没有可核实的当前测量。"
		a.Advice = "请保持自动选网，稍后再试。"
	default:
		a.Detail = "当前无法读取电话服务缓存。"
		a.Advice = "请检查设备支持和系统授权，未切换网络。"
	}
	return a
}

// 对齐 Telephony 的 elapsedRealtime，不能用进程启动时间代替开机时刻。
func radioUptime() time.Duration {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f, _, _ := strings.Cut(string(b), " ")
	value, err := strconv.ParseFloat(f, 64)
	if err != nil || value <= 0 || value > 1e9 {
		return 0
	}
	return time.Duration(value * float64(time.Second))
}

func (s *server) radioDump(ctx context.Context) (string, error) {
	const timeout = 2500 * time.Millisecond
	ready := make(chan string, 1)
	err := s.CoreHub().AndroidBridgeBulkhead.Execute(ctx, timeout, func(parent context.Context) error {
		raw, err := androidRadioCmd(parent, "dumpsys", "-t", "2", "telephony.registry")
		if err != nil {
			return err
		}
		ready <- raw
		return nil
	})
	if err != nil {
		return "", err
	}
	select {
	case raw := <-ready:
		return raw, nil
	default:
		return "", errors.New("radio snapshot missing")
	}
}

func radioAssessmentUpstream(det ifaceDetect, now int64) (string, string) {
	if up, ok := qualityUpstream(det, now); ok {
		return "cellular", up
	}
	// 只有共享服务明确报告 Wi-Fi 上游才称为中继。缓存过期、VPN 下
	// 推测的物理出口及其他不确定情况仍可看按卡缓存，但不比较链路。
	up := strings.TrimPrefix(det.Upstream, "v4-")
	if radioUpstreamFresh(det, now) && up != "" && isWifiSTAUpstream(det, up) {
		tether := det.UpstreamSource == "tethering" && strings.TrimPrefix(det.TetherUpstream, "v4-") == up
		local := det.UpstreamSource == "route" && det.TetherUpstream == "" && strings.TrimPrefix(det.LocalUpstream, "v4-") == up
		if tether || local {
			return "wifi", ""
		}
	}
	return "unknown", ""
}

func (s *server) assessRadio(ctx context.Context) (radioAssessment, error) {
	if ctx.Err() != nil {
		return radioAssessment{}, ctx.Err()
	}
	if s.simActive() {
		a := radioEmpty("unavailable", "unknown")
		a.Detail = "模拟模式不读取本机蜂窝信息。"
		a.Advice = "请退出模拟模式后再评估。"
		return a, nil
	}
	if runtime.GOOS != "android" {
		return radioEmpty("unavailable", "unknown"), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	return assessRadioSamples(ctx, func(ctx context.Context) radioAssessment {
		det := readIfaceDetect(s.hncDir)
		mode, up := radioAssessmentUpstream(det, time.Now().Unix())
		if mode == "wifi" {
			a := radioEmpty("wifi", "wifi")
			if det.UpstreamSource == "route" {
				a.Detail = "本机当前通过 Wi-Fi 上网。"
			}
			return a
		}
		raw, err := s.radioDump(ctx)
		if err != nil {
			return radioEmpty("unavailable", mode)
		}
		a := parseRadioSample(raw, mode, up, sigCachedSlotSubIDs(s), radioUptime())
		a.history(s.signalCtl.PeekCached(nil))
		return a
	}, 1250*time.Millisecond)
}

func parseRadioSample(raw, mode, up string, cached map[int]int, uptime time.Duration) radioAssessment {
	p, state := selectRadioPhone(raw, up, cached)
	if p == nil {
		return radioEmpty(state, mode)
	}
	a := radioEmpty("incomplete", mode)
	a.Slot, a.sub = p.slot, p.sub
	if p.connected && p.matched {
		a.link = up
	}
	a.cells(p, uptime)
	if len(a.Levels)+len(a.Serving)+len(a.Carriers)+len(a.Neighbors) > 0 {
		a.Available = true
		a.State = "ok"
		a.Detail = "仅显示当前数据卡的缓存。邻区限最近 15 秒，未标时间的电平、服务与载波记录时效未知。"
	}
	return a
}

func assessRadioSamples(ctx context.Context, sample func(context.Context) radioAssessment, gap time.Duration) (radioAssessment, error) {
	if ctx.Err() != nil {
		return radioAssessment{}, ctx.Err()
	}
	a := sample(ctx)
	if ctx.Err() != nil {
		return radioAssessment{}, ctx.Err()
	}
	// 无邻区、卡归属不足等条件下只读一次。第二次也仅读缓存，不强制刷新。
	if len(a.Neighbors) > 0 && len(a.Serving) > 0 && a.sub > 0 && a.link != "" && a.Upstream == "cellular" {
		timer := time.NewTimer(gap)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return radioAssessment{}, ctx.Err()
		}
		b := sample(ctx)
		if ctx.Err() != nil {
			return radioAssessment{}, ctx.Err()
		}
		if b.Available && (b.Slot != a.Slot || b.sub != a.sub || a.Upstream != b.Upstream || a.link != b.link) {
			return radioEmpty("ambiguous", b.Upstream), nil
		}
		if b.Available {
			b.compare(a)
		}
		a = b
	}
	a.advise()
	return a, nil
}

func (a *radioAssessment) history(st hostSignalStatus) {
	if a.Upstream != "cellular" || a.link == "" || st.Mode != "cellular" || !st.Available || a.sub <= 0 || st.SubID != a.sub || st.Slot != a.Slot || st.UpdatedAt > a.TS || a.TS-st.UpdatedAt > 60 {
		return
	}
	if st.UpstreamIface != "" && a.link != strings.TrimPrefix(st.UpstreamIface, "v4-") {
		return
	}
	var prev SignalHistoryPoint
	low, high := 0, 0
	// 信号页可能 2.5 秒刷新一次，60 点曲线不足 5 分钟。若已轮转，
	// 用该快照的事件时间重新过滤，不能直接沿用采样时的合计值。
	for _, ts := range st.handoverEvents {
		if ts <= st.UpdatedAt && a.TS-ts <= sigHandoverWindowS {
			a.Changes++
		}
	}
	for _, p := range st.History {
		if !validRSRP(p.RSRPdBm) || p.Ts <= prev.Ts || p.Ts > st.UpdatedAt {
			continue
		}
		// 与信号页一致，按变化后一次读数的时间计数。窗外的前一条
		// 只能用于判断相邻变化，不能计入当前样本数或电平波动。
		if a.TS-p.Ts > sigHandoverWindowS {
			prev = p
			continue
		}
		if a.HistorySamples == 0 || p.RSRPdBm < low {
			low = p.RSRPdBm
		}
		if a.HistorySamples == 0 || p.RSRPdBm > high {
			high = p.RSRPdBm
		}
		if len(st.handoverEvents) == 0 && prev.Ts > 0 && p.Ts-prev.Ts <= sigHandoverWindowS {
			pciChanged := p.HasPCI && prev.HasPCI && p.PCI != prev.PCI
			bandChanged := p.Band != "" && prev.Band != "" && p.Band != prev.Band
			if pciChanged || bandChanged {
				a.Changes++
			}
		}
		prev = p
		a.HistorySamples++
	}
	a.SwingDB = high - low
	if len(a.Levels) == 0 && a.HistorySamples > 0 {
		a.Detail += " 上一次历史电平为 " + strconv.Itoa(prev.RSRPdBm) + " dBm（" + strconv.FormatInt(a.TS-prev.Ts, 10) + " 秒前）。"
	}
}

// 频点和 PCI 都可复用。主辅载波和频段也必须一致才能比较两次邻区读数。
func sameRadioCells(current, earlier []radioCell) bool {
	if len(current) != len(earlier) {
		return false
	}
	for _, c := range current {
		old := findRadioCell(earlier, c.key())
		if old == nil || old.Role != c.Role || c.Band == "" || old.Band != c.Band {
			return false
		}
	}
	return true
}

// 强度、质量和波动均需两次独立记录。对两次中较弱的 RSRP 排序，同分不区分优劣。
// 不比较两种制式的绝对优劣，不倒推出基站负载或实际吞吐量。
func (a *radioAssessment) compare(first radioAssessment) {
	if a.Slot != first.Slot || a.sub <= 0 || a.sub != first.sub || a.link == "" || a.link != first.link {
		return
	}
	if len(a.Serving) == 0 || !sameRadioCells(a.Serving, first.Serving) || !sameRadioCells(a.Carriers, first.Carriers) {
		return
	}
	good := func(c radioCell) bool {
		return c.RSRP != nil && *c.RSRP >= -105 && c.RSRQ != nil && *c.RSRQ >= -14 && (c.SINR == nil || *c.SINR >= 0)
	}
	// 跨制式时 RSRP 不直接比较，每种制式最多保留一个代表。
	score := map[radioKey]int{}
	for i := range a.Neighbors {
		c := &a.Neighbors[i]
		for _, old := range first.Neighbors {
			if old.key() != c.key() || c.stamp <= old.stamp || c.stamp-old.stamp > 15*time.Second || c.Band == "" || c.Band != old.Band {
				continue
			}
			c.Samples = 2
			if !good(*c) || !good(old) || !radioStable(*old.RSRP, *c.RSRP, 6) || !radioStable(*old.RSRQ, *c.RSRQ, 4) {
				continue
			}
			score[c.key()] = min(*old.RSRP, *c.RSRP)
			a.Candidates = append(a.Candidates, *c)
		}
	}
	sort.SliceStable(a.Candidates, func(i, j int) bool {
		if a.Candidates[i].RAT != a.Candidates[j].RAT {
			return a.Candidates[i].RAT < a.Candidates[j].RAT
		}
		return score[a.Candidates[i].key()] > score[a.Candidates[j].key()]
	})
	if len(a.Candidates) >= 2 {
		for _, c := range a.Candidates[1:] {
			if c.RAT != a.Candidates[0].RAT {
				a.Candidates[1] = c
				break
			}
		}
		a.Candidates = a.Candidates[:2]
	}
}

func radioStable(a, b, tolerance int) bool {
	return a-b <= tolerance && b-a <= tolerance
}

func (a *radioAssessment) advise() {
	if !a.Available {
		return
	}
	switch {
	case a.Upstream != "cellular":
		a.Advice = "尚未确认热点使用蜂窝上游。请先核实上游，再考虑切网。"
	case a.link == "":
		a.Advice = "未能核实这张卡与蜂窝出口的对应关系，暂不对比。"
	case a.HistorySamples >= 3 && (a.SwingDB >= 12 || a.Changes >= 3):
		a.Advice = "近期电平或小区参数变化较多。保持位置不变，对比两种制式的延迟与丢包后再决定。"
	case len(a.Candidates) > 0:
		a.Advice = "邻区中有可供对比的记录。信号强不代表更快，建议保持自动选网。"
	case len(a.Neighbors) > 0:
		a.Advice = "没有足够的新鲜稳定样本用于推荐。请保持自动选网。"
	case a.HistorySamples < 3:
		a.Advice = "尚无新鲜邻区，历史样本不足以判断稳定性。建议保持自动选网。"
	default:
		a.Advice = "本次未读到新鲜邻区，建议保持自动选网。"
	}
}

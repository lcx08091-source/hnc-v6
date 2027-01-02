// stats_calibration.go — v5.21 统计校准: 与系统 NetworkStats 对账 + 硬件分流漏计检测
//
// 为什么: HNC 的本机流量(phone_usage.go)来自 /proc/net/dev, 设备流量来自 iptables
// HNC_STATS。高通 IPA 硬件分流(rmnet_ipa0 / ipacm)把热点转发直接在 IPA 里做掉,
// 主机网卡与 iptables 都看不到这部分字节; 而系统 NetworkStatsService 会通过
// TetherOffload HAL / BPF provider 把分流字节补报进 Xt 统计和 UID_TETHERING(-5)。
// 所以系统统计(=设置里「流量使用」)是对账基准:
//
//   1. 每卡本计费周期总量: `dumpsys netstats --full` 的 Xt stats(uid=-1, MOBILE,
//      metered, 按 subId / subscriberId → 卡槽), 与 phone_usage 同窗口比较 → 漂移%。
//   2. 热点(UID_TETHERING)字节: `dumpsys netstats --uid`(只要开机以来明细, 比 --full
//      --uid 轻得多), 与热点口计数(/proc/net/dev)及 iptables FORWARD 计数在同一窗口
//      比较 → 分流漏计%。热点口也少 → 硬件(IPA)分流; 只有 iptables 少 → BPF 软件
//      分流绕过 iptables(热点口计数仍在)。
//
// 窗口对齐: HNC 装机当周期没有完整数据, 对账窗口从「HNC 有完整数据的第一个小时/
// 第一天」开始(calWindowStart); 每卡对比只在窗口起点是零点时做(按天存储)。
//
// 采样: 后台每 15 分钟一次(先 `dumpsys netstats --poll` 让系统把待入账字节落账),
// 同时记一份热点口/iptables 计数快照(内存环, 12 小时), 结果缓存给 /api/phone_usage
// 和 /api/stats_health。use_netstats=off 时不跑 dumpsys。
//
// use_netstats(phone_usage_set):
//   auto   默认: 对账结果放在 calibration 里, 主数值仍是 HNC 自采
//   prefer 系统统计可用时, by_sim[].cycle_used / used_pct 与套餐告警改用系统数值
//          (和系统设置显示一致), 原值保留在 hnc_cycle_used
//   off    不调用 dumpsys

package main

import (
	"bufio"
	"context"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/tzlocal"
)

const (
	calEvery          = 15 * time.Minute
	calFirstDelay     = 90 * time.Second
	calStaleAfter     = 2 * time.Hour
	calSnapKeep       = 12 * time.Hour
	calLiveMin        = time.Hour // 实时窗口至少 1 小时(UID 桶 2 小时, 太短折算误差大)
	calDriftPct       = 5.0
	calGapPct         = 10.0
	calMinCellBytes   = 32 << 20
	calMinLiveTether  = 16 << 20
	calMinCycleTether = 64 << 20
	calCmdTimeout     = 20 * time.Second
	calCmdMaxOut      = 48 << 20
)

// ─── SIM 映射 ─────────────────────────────────────────────────────

// calSub siminfo / isub 一行(比 puSubInfo 多 MCC/MNC/IMSI, 用于 netstats subscriberId 映射)
type calSub struct {
	excludedIMSI []string
	displayOnly  bool
	SubID        int
	SlotIndex    int // 0-based, -1 未插
	Name         string
	Carrier      string
	MCC, MNC     string
	IMSI         string
}

// 用户输入或来源未知的显示名只用于面板，不证明所属网络。
func calDisplayOnly(src string) bool {
	return src == "" || src == "0" || strings.HasSuffix(strings.ToUpper(src), "_UNKNOWN") || puIsUserDisplayNameSource(src)
}

// calSubsFromIsub 将原生 `dumpsys isub` 解析出的在位物理卡映射为 []calSub。
func calSubsFromIsub(snap puIsubSnapshot) []calSub {
	if len(snap.Subs) == 0 {
		return nil
	}
	out := make([]calSub, 0, len(snap.Subs))
	for _, e := range snap.Subs {
		out = append(out, calSub{
			SubID:       e.SubID,
			SlotIndex:   e.SlotIndex,
			Name:        e.Carrier,
			Carrier:     e.RawCarrierName,
			displayOnly: calDisplayOnly(e.DisplayNameSource),
			MCC:         e.MCC,
			MNC:         e.MNC,
			IMSI:        e.IMSI,
		})
	}
	return out
}

// calQuerySubs 优先通过原生 `dumpsys isub` 获取在位物理卡槽与 subId/IMSI 前缀映射(零 app_process);
// 当 `dumpsys isub` 返回空或无有效在位订阅时, 自动回退到原有的 `content query` 以保持全版本/单测兼容。
func calQuerySubs(run func(time.Duration, string, ...string) (string, error)) []calSub {
	if run == nil {
		return nil
	}
	snap := puIsubSnapshot{MaxSlots: 2}
	if out, err := run(5*time.Second, "dumpsys", "isub"); err == nil && strings.TrimSpace(out) != "" {
		snap = puParseIsubDump(out)
	}
	subs := calSubsFromIsub(snap)
	if len(subs) == 0 {
		if out, err := run(10*time.Second, "content", "query", "--uri", "content://telephony/siminfo"); err == nil && strings.TrimSpace(out) != "" {
			subs = calSubsFromSiminfo(puCurrentSiminfo(out, snap.MaxSlots, snap), snap.MaxSlots)
		}
	}
	for i := range subs {
		subs[i].excludedIMSI = snap.excludedIMSI
	}
	return subs
}

// calParseSiminfo `content query --uri content://telephony/siminfo`(不带 projection,
// 各版本列不同: mcc_string/mnc_string A10+, imsi A11+; 旧版只有 int mcc/mnc)
func calParseSiminfo(out string) []calSub {
	return calSubsFromSiminfo(puParseSiminfo(out), 2)
}

func calSubsFromSiminfo(rows []puSubInfo, maxSlots int) []calSub {
	var subs []calSub
	for _, s := range rows {
		subs = append(subs, calSub{
			SubID: s.SubID, SlotIndex: s.physicalIndex(maxSlots),
			Name: s.DisplayName, Carrier: s.CarrierName, MCC: s.MCC, MNC: s.MNC, IMSI: s.IMSI,
			displayOnly: calDisplayOnly(s.NameSource),
		})
	}
	return subs
}

// calPLMNFamily 国内运营商(按 MCC+MNC 前 5 位)
func calPLMNFamily(prefix string) string {
	if len(prefix) < 5 {
		return ""
	}
	switch prefix[:5] {
	case "46000", "46002", "46004", "46007", "46008", "46013":
		return "cmcc"
	case "46001", "46006", "46009", "46010":
		return "cu"
	case "46003", "46005", "46011", "46012":
		return "ct"
	case "46015":
		return "cbn"
	}
	return ""
}

func calNameFamily(name string) string {
	u := strings.ToUpper(name)
	switch {
	case strings.Contains(name, "移动") || strings.Contains(u, "CMCC") || strings.Contains(u, "CHINA MOBILE"):
		return "cmcc"
	case strings.Contains(name, "联通") || strings.Contains(u, "UNICOM") || strings.Contains(u, "CUCC"):
		return "cu"
	case strings.Contains(name, "电信") || strings.Contains(u, "TELECOM") || strings.Contains(u, "CTCC"):
		return "ct"
	case strings.Contains(name, "广电") || strings.Contains(u, "CBN"):
		return "cbn"
	}
	return ""
}

func (s calSub) label() string {
	if s.Name != "" {
		return s.Name
	}
	return s.Carrier
}

func calSamePrefix(a, b string) bool {
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

// 候选是在位卡，历史桶还须排除订阅号复用和旧卡的相同前缀。
func (s calSub) acceptsHistory(id nsIdent) bool {
	if id.Subscriber == "" {
		return true
	}
	if s.IMSI != "" && !calSamePrefix(s.IMSI, id.Subscriber) {
		return false
	}
	if id.SubID <= 0 {
		for _, excluded := range s.excludedIMSI {
			if calSamePrefix(excluded, id.Subscriber) {
				return false
			}
		}
	}
	return true
}

func (s calSub) operatorFamily() string {
	if family := calNameFamily(s.Carrier); family != "" || s.displayOnly {
		return family
	}
	return calNameFamily(s.Name)
}

func (s calSub) mayShareSubscriber(prefix string, hit calSub) bool {
	if s.IMSI != "" {
		return calSamePrefix(prefix, s.IMSI)
	}
	if s.MCC != "" && s.MNC != "" {
		return calSamePrefix(prefix, s.MCC+s.MNC)
	}
	if family := calPLMNFamily(prefix); family != "" {
		if carrier := s.operatorFamily(); carrier != "" {
			return family == carrier
		}
		if hit.operatorFamily() != "" {
			return true
		}
	}
	// 兼容没有运营商家族映射的原始网络名。自定义名称和槽位占位名不能排除另一张卡。
	return s.Carrier == "" || strings.HasPrefix(strings.ToUpper(s.Carrier), "SIM") || strings.EqualFold(s.Carrier, hit.Carrier)
}

// calMapSlot netstats ident → 卡槽(1/2, 0=未知)。依次: subId(A14+) → IMSI 前缀 →
// MCC+MNC → 运营商家族(名字)。多卡同时命中视为无法区分。
func calMapSlot(id nsIdent, subs []calSub) (int, string, string) {
	p := id.Subscriber
	if id.SubID <= 0 && (p == "" || puCleanIMSI(p) != p) {
		return 0, "none", ""
	}
	active := []calSub{}
	for _, s := range subs {
		if id.SubID <= 0 && s.IMSI != "" {
			if !calSamePrefix(s.IMSI, p) {
				continue
			}
			if s.SlotIndex < 0 {
				return 0, "none", ""
			}
		}
		if s.SlotIndex >= 0 {
			active = append(active, s)
		}
	}
	matches := func(match func(calSub) bool) (calSub, int) {
		var hit calSub
		n := 0
		for _, s := range active {
			if match(s) {
				hit = s
				n++
			}
		}
		return hit, n
	}
	// 有明确的订阅号时，同运营商、甚至相同的脱敏前缀都不能证明
	// 已拔出的历史卡属于新卡。旧格式没有订阅号才退回原来的匹配顺序。
	if id.SubID > 0 {
		if s, n := matches(func(s calSub) bool { return s.SubID == id.SubID }); n == 1 {
			return s.SlotIndex + 1, "sub_id", s.label()
		}
		return 0, "none", ""
	}
	// 只有一张卡可读到完整前缀时，另一张在位卡仍可能属于同一网络。
	prefixMatch := func(hit calSub, via string) (int, string, string) {
		for _, other := range active {
			if other.SlotIndex != hit.SlotIndex && other.mayShareSubscriber(p, hit) {
				return 0, "none", ""
			}
		}
		return hit.SlotIndex + 1, via, hit.label()
	}
	if s, n := matches(func(s calSub) bool { return len(s.IMSI) >= len(p) && strings.HasPrefix(s.IMSI, p) }); n == 1 {
		return prefixMatch(s, "imsi")
	} else if n > 1 {
		return 0, "none", ""
	}
	if s, n := matches(func(s calSub) bool {
		return s.MCC != "" && s.MNC != "" && strings.HasPrefix(p, s.MCC+s.MNC)
	}); n == 1 {
		return prefixMatch(s, "plmn")
	} else if n > 1 {
		return 0, "none", ""
	}
	if fam := calPLMNFamily(p); fam != "" {
		if s, n := matches(func(s calSub) bool {
			return s.operatorFamily() == fam
		}); n == 1 {
			return prefixMatch(s, "carrier_name")
		}
	}
	return 0, "none", ""
}

// ─── 结果结构(API 契约) ──────────────────────────────────────────

type calCellSim struct {
	mappedSubID     int
	buckets         []puPendingCell // 只供本地归属核验，不进入 API
	Slot            int             `json:"slot"`
	Carrier         string          `json:"carrier,omitempty"`
	SubID           int             `json:"sub_id,omitempty"`
	Subscriber      string          `json:"subscriber,omitempty"` // scrub 后前缀(460001)
	MapVia          string          `json:"map_via"`              // sub_id|imsi|plmn|carrier_name|none
	Rx              uint64          `json:"rx"`                   // 本计费周期(系统统计)
	Tx              uint64          `json:"tx"`
	Total           uint64          `json:"total"`
	TodayTotal      uint64          `json:"today_total,omitempty"`       // 当日本地零点以来系统计费蜂窝字节
	WindowTotal     uint64          `json:"window_total"`                // 对账窗口内(系统)
	AnchorAt        int64           `json:"anchor_at,omitempty"`         // 手动校准锚点设置时间戳(秒)
	PostAnchorTotal uint64          `json:"post_anchor_total,omitempty"` // AnchorAt 之后的系统增量字节
	HNCWindowTotal  *uint64         `json:"hnc_window_total,omitempty"`  // 对账窗口内(HNC), 窗口非整天时缺省
	Pct             *float64        `json:"hnc_vs_netstats_pct"`
}

type calHotspotCmp struct {
	WindowStart int64    `json:"window_start"`
	HNC         uint64   `json:"hnc"`      // 热点口计数(phone_usage 热点)
	Netstats    uint64   `json:"netstats"` // UID_TETHERING
	GapPct      *float64 `json:"gap_pct"`  // (系统 − HNC)/系统, 正 = HNC 少计
}

type calOffloadWin struct {
	From           int64    `json:"from"`
	To             int64    `json:"to"`
	NetstatsTether uint64   `json:"netstats_tether"`
	HotspotIface   string   `json:"hotspot_iface,omitempty"`
	HotspotBytes   *uint64  `json:"hotspot_iface_bytes"`
	HotspotGapPct  *float64 `json:"hotspot_gap_pct"`
	FwdV4Bytes     *uint64  `json:"iptables_fwd_v4_bytes"` // HNC_STATS 跳转规则计数(仅 IPv4)
	FwdV6Bytes     *uint64  `json:"ip6tables_fwd_bytes"`   // ip6tables mangle FORWARD 策略计数(近似)
	FwdGapPct      *float64 `json:"iptables_gap_pct"`
}

type calResult struct {
	Source      string `json:"source"`           // "netstats"
	Status      string `json:"status"`           // ok|drift|unavailable
	Reason      string `json:"reason,omitempty"` // unavailable / 窗口不足等原因
	CheckedAt   int64  `json:"checked_at"`
	TodayDate   string `json:"today_date,omitempty"`
	Stale       bool   `json:"stale,omitempty"`
	UseNetstats string `json:"use_netstats"`
	Primary     string `json:"primary"` // hnc|netstats(最终 by_sim 主数值来源)
	NetstatsOK  bool   `json:"netstats_available"`

	CycleStart  int64 `json:"cycle_start"`
	WindowStart int64 `json:"window_start,omitempty"` // HNC 与系统同窗口对账起点
	WindowFull  bool  `json:"window_full_cycle"`

	NetstatsCellBySim     []calCellSim `json:"netstats_cell_by_sim"`
	NetstatsCellTotal     uint64       `json:"netstats_cell_total"`           // 本周期, 计费(metered)
	NetstatsCellUnmetered uint64       `json:"netstats_cell_unmetered_total"` // 本周期, 不计费(IMS 等)
	NetstatsWifiTotal     uint64       `json:"netstats_wifi_total"`
	NetstatsTetherTotal   *uint64      `json:"netstats_tether_total"` // 本周期 ∩ 开机以来
	NetstatsTetherSince   int64        `json:"netstats_tether_since,omitempty"`
	NetstatsCellWindow    uint64       `json:"netstats_cell_window"`
	HNCCellWindow         uint64       `json:"hnc_cell_window"`
	HNCvsNetstatsPct      *float64     `json:"hnc_vs_netstats_pct"` // (HNC − 系统)/系统
	LowVolume             bool         `json:"low_volume,omitempty"`

	Hotspot          *calHotspotCmp `json:"hotspot_cmp,omitempty"`
	OffloadGapPct    *float64       `json:"offload_gap_pct"`
	OffloadGapSource string         `json:"offload_gap_source,omitempty"` // live_window|cycle_window|iptables
	OffloadKind      string         `json:"offload_kind,omitempty"`       // none|hw|bpf|unknown
	OffloadWindow    *calOffloadWin `json:"offload_window,omitempty"`
	TextCN           []string       `json:"text_cn,omitempty"`

	Parser map[string]interface{} `json:"parser,omitempty"`
}

func calPct(num, den float64) *float64 {
	if den <= 0 {
		return nil
	}
	v := math.Round(num*1000/den) / 10
	return &v
}

func u64p(v uint64) *uint64 { return &v }

// ─── HNC 侧窗口 ───────────────────────────────────────────────────

func calDayTime(date string, loc *time.Location) (time.Time, bool) {
	civil, err := time.Parse("20060102", date)
	if err != nil {
		return time.Time{}, false
	}
	y, m, d := civil.Date()
	start := tzlocal.DateStart(y, m, d, loc)
	// 整天不存在的旧日表不能代替下一天。
	return start, start.Format("20060102") == date
}

// 只有连续的采样基线才能证明覆盖全期。孤立的旧文件或零点后的第一笔
// 增量只能帮助缩小对账窗口，均不能证明账期首分钟已开始采样。
func calWindowStart(cycleStart time.Time, days []*puDay, earliest string, now time.Time, c puCoverage) (time.Time, bool, string) {
	if c.From > 0 {
		if c.Through < c.From || c.Through > now.Unix() || now.Unix()-c.Through > int64(puCoverageGap/time.Second) {
			return time.Time{}, false, "hnc_history_too_short"
		}
		from := time.Unix(c.From, int64(c.FromNsec)).In(cycleStart.Location())
		// 缺少应有的非空日时，只能比较缺口以后的数据。无增量的日子
		// 无日账文件，不因此中断。跨期字节无法精确分日时同样缩窗。
		startKey := cycleStart.Format("20060102")
		seen := make(map[string]bool, len(days))
		for _, d := range days {
			if !d.HistoryIncomplete {
				seen[d.Date] = true
			}
			if d.crossesCycleStart(cycleStart) {
				if day, ok := calDayTime(d.Date, cycleStart.Location()); ok {
					from = calLaterTime(from, tzlocal.DayStart(day, 1))
				}
			}
		}
		for date := range c.Recorded {
			if date >= startKey && !seen[date] {
				if lost, ok := calDayTime(date, cycleStart.Location()); ok {
					from = calLaterTime(from, tzlocal.DayStart(lost, 1))
				}
			}
		}
		if !from.After(cycleStart) {
			return cycleStart, true, ""
		}
		ws := calCeilHour(from)
		if now.Sub(ws) >= 24*time.Hour && !ws.Equal(puMidnight(ws)) {
			ws = tzlocal.DayStart(from, 1)
		}
		if now.Sub(ws) < time.Hour {
			return ws, false, "hnc_history_too_short"
		}
		return ws, false, ""
	}
	if earliest < cycleStart.Format("20060102") && len(days) > 0 {
		earliest = days[0].Date
	}
	et, ok := calDayTime(earliest, cycleStart.Location())
	if !ok || et.Before(cycleStart) {
		return time.Time{}, false, "hnc_no_data"
	}
	var first *puDay
	for _, d := range days {
		if d.Date == earliest {
			first = d
		}
	}
	h0 := -1
	if first != nil {
		for k := range first.Hours {
			if n, err := strconv.Atoi(k); err == nil && n >= 0 && n < 24 && (h0 < 0 || n < h0) {
				h0 = n
			}
		}
	}
	if h0 < 0 {
		h0 = et.Hour()
	}
	ws := tzlocal.HourStart(et, h0+1)
	if now.Sub(ws) >= 24*time.Hour {
		ws = tzlocal.DayStart(et, 1)
	}
	if now.Sub(ws) < time.Hour {
		return ws, false, "hnc_history_too_short"
	}
	return ws, false, ""
}

func calLaterTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}

// calHNCWindow HNC 在 [ws, 现在] 的蜂窝/热点合计; ws 是零点时还给出每卡合计。
func calHNCWindow(days []*puDay, ws time.Time) (cell, hs uint64, bySlot map[int]uint64, perSim bool) {
	midnight := ws.Equal(puMidnight(ws))
	wsDate := ws.Format("20060102")
	var inWin []*puDay
	for _, d := range days {
		if d.Date < wsDate {
			continue
		}
		if d.Date == wsDate && !midnight {
			for k, h := range d.Hours {
				if n, err := strconv.Atoi(k); err == nil && n >= ws.Hour() && h != nil {
					cell += h.Cell[0] + h.Cell[1]
					hs += h.Hotspot[0] + h.Hotspot[1]
				}
			}
			continue
		}
		inWin = append(inWin, d)
		for _, v := range d.Cell {
			cell += v[0] + v[1]
		}
		hs += d.Hotspot[0] + d.Hotspot[1]
	}
	if !midnight {
		return cell, hs, nil, false
	}
	bySlot = map[int]uint64{}
	for slot, a := range puAggSIM(inWin) {
		bySlot[slot] = a.Rx + a.Tx
	}
	return cell, hs, bySlot, true
}

// ─── 纯计算 ───────────────────────────────────────────────────────

type calInput struct {
	Now        time.Time
	CycleStart time.Time
	Xt         *nsDump // dumpsys netstats --full
	Uid        *nsDump // dumpsys netstats --uid(UID 段开机以来)
	Subs       []calSub
	Days       []*puDay // HNC cycleStart..now
	Earliest   string   // 旧版无连续基线时的最早日文件
	Coverage   puCoverage
	BootTime   int64
	AnchorAt   map[int]int64 // slot -> 手动校准锚点设置时刻 Unix 秒(可选)
}

func calCeilHour(t time.Time) time.Time {
	// 小时桶按本地钟点合并。若当前是重复钟点的第二次出现，该桶已含更早的流量。
	if tzlocal.HourStart(t, t.Hour()).Equal(t) {
		return t
	}
	return tzlocal.HourStart(t, t.Hour()+1)
}

// calCompute 纯函数: netstats + HNC 日数据 → 对账结果(不含实时分流窗口)
func calCompute(in calInput) calResult {
	now := in.Now.Unix()
	res := calResult{Source: "netstats", Status: "unavailable", CheckedAt: now,
		CycleStart: in.CycleStart.Unix(), NetstatsCellBySim: []calCellSim{}}
	parser := map[string]interface{}{}
	res.Parser = parser

	sec := "xt"
	if in.Xt == nil || !in.Xt.Sections["xt"] {
		sec = "dev"
	}
	if in.Xt == nil || !in.Xt.Sections[sec] {
		res.Reason = "netstats_parse_failed"
		return res
	}
	parser["cell_section"] = sec
	parser["xt_full"] = in.Xt.FullSec[sec]
	parser["lines"] = in.Xt.Lines
	mobile := in.Xt.nsSelect(sec, nsUIDAll, "MOBILE")
	wifi := in.Xt.nsSelect(sec, nsUIDAll, "WIFI")
	// 有些系统忽略 --full，只返回开机以来的历史。先核实它是否覆盖账期。
	// 如果开机时间不可读，账期开始前已有蜂窝桶也是覆盖依据。
	if !in.Xt.FullSec[sec] {
		since := in.BootTime
		if since <= 0 {
			since = nsEarliest(mobile)
		}
		if since <= 0 || since > in.CycleStart.Unix() {
			res.Reason = "netstats_incomplete_cycle"
			return res
		}
	}
	parser["mobile_keys"] = len(mobile)
	parser["wifi_keys"] = len(wifi)
	if e := nsEarliest(append(append([]*nsKey{}, mobile...), wifi...)); e > 0 {
		parser["netstats_since"] = e
	}
	res.NetstatsOK = true
	res.TodayDate = in.Now.Format("20060102")
	todayStart := localDayStart(in.Now).Unix()

	cs := in.CycleStart.Unix()
	ws, full, why := calWindowStart(in.CycleStart, in.Days, in.Earliest, in.Now, in.Coverage)
	res.WindowFull = full
	winOK := why == "" && !ws.IsZero()
	if !ws.IsZero() {
		res.WindowStart = ws.Unix()
	}

	// 每卡(按卡槽合并; 未识别的按 subscriber 前缀分开)
	type agg struct {
		calCellSim
		splitCycle                     bool
		rx, tx, today, win, postAnchor float64
	}
	groups := map[string]*agg{}
	order := []string{}
	// 未归属段存在时才保留用于核验的系统计数桶。
	hasPending := false
	for _, d := range in.Days {
		for _, h := range d.Hours {
			if h != nil && h.Pending != nil {
				hasPending = true
				break
			}
		}
	}
	subsBySlot := map[int]calSub{}
	for _, s := range in.Subs {
		if s.SlotIndex >= 0 {
			subsBySlot[s.SlotIndex+1] = s
		}
	}
	var nsCellWin float64
	for _, k := range mobile {
		// 空历史或仅有其他账期的桶不能把本期实测清零。跨期非空桶只可用于对比。
		inCycle, split := false, false
		for _, b := range k.Buckets {
			if b.St >= cs && b.St <= now {
				inCycle = true
			} else if b.St < cs && b.St+k.BucketSec > cs && (b.Rx > 0 || b.Tx > 0) {
				split = true
			}
		}
		if !inCycle && !split {
			continue
		}
		id := k.Primary()
		rx, tx := nsWindowBytes(k, cs, now+1, now)
		if id.Metered == 0 {
			res.NetstatsCellUnmetered += uint64(rx + tx)
			continue
		}
		slot, via, label := calMapSlot(id, in.Subs)
		s := subsBySlot[slot]
		if slot > 0 && !s.acceptsHistory(id) {
			slot, via, label = 0, "none", ""
		}
		gk := "s" + strconv.Itoa(slot)
		if slot == 0 {
			gk = "p" + id.Subscriber
		}
		g := groups[gk]
		if g == nil {
			// 个别系统没有脱敏。完整标识只用于内存中的一致性核对。
			prefix := puCleanIMSI(id.Subscriber)
			g = &agg{calCellSim: calCellSim{Slot: slot, Carrier: label, Subscriber: prefix[:min(len(prefix), 6)], MapVia: via, mappedSubID: s.SubID}}
			if id.SubID > 0 {
				g.SubID = id.SubID
			}
			if slot > 0 && in.AnchorAt != nil && in.AnchorAt[slot] > 0 {
				g.AnchorAt = in.AnchorAt[slot]
			}
			groups[gk] = g
			order = append(order, gk)
		}
		g.splitCycle = g.splitCycle || split
		if hasPending && slot > 0 && k.BucketSec > 0 {
			for _, b := range k.Buckets {
				if b.St < cs || b.St >= now || b.Rx == 0 && b.Tx == 0 {
					continue
				}
				g.buckets = append(g.buckets, puPendingCell{From: b.St, Until: min(now, b.St+k.BucketSec), Bytes: b.Rx + b.Tx})
			}
		}
		g.rx += rx
		g.tx += tx
		if todayStart <= now {
			trx, ttx := nsWindowBytes(k, todayStart, now+1, now)
			g.today += trx + ttx
		}
		if winOK {
			wrx, wtx := nsWindowBytes(k, res.WindowStart, now+1, now)
			g.win += wrx + wtx
			nsCellWin += wrx + wtx
		}
		if g.AnchorAt > 0 && g.AnchorAt <= now {
			for _, b := range k.Buckets {
				if b.St < g.AnchorAt && g.AnchorAt < min(b.St+k.BucketSec, now) && (b.Rx > 0 || b.Tx > 0) {
					// 桶内无法区分录入前后的用量。该卡改用录入时实采的本机差分。
					g.AnchorAt = 0
					break
				}
			}
			if g.AnchorAt > 0 {
				arx, atx := nsWindowBytes(k, g.AnchorAt, now+1, now)
				g.postAnchor += arx + atx
			}
		}
	}
	for _, k := range wifi {
		rx, tx := nsWindowBytes(k, cs, now+1, now)
		res.NetstatsWifiTotal += uint64(rx + tx)
	}

	var hncCell, hncHS uint64
	var bySlot map[int]uint64
	perSim := false
	if winOK {
		hncCell, hncHS, bySlot, perSim = calHNCWindow(in.Days, ws)
		_ = hncHS
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := groups[order[i]], groups[order[j]]
		if (a.Slot == 0) != (b.Slot == 0) {
			return a.Slot != 0
		}
		return a.Slot < b.Slot
	})
	for _, gk := range order {
		g := groups[gk]
		c := g.calCellSim
		if g.splitCycle {
			c.Slot, c.Carrier, c.MapVia, c.AnchorAt = 0, "", "none", 0
		}
		if len(c.buckets) > 1 {
			sort.Slice(c.buckets, func(i, j int) bool {
				a, b := c.buckets[i], c.buckets[j]
				return a.From < b.From || a.From == b.From && a.Until < b.Until
			})
		}
		c.Rx, c.Tx = uint64(g.rx), uint64(g.tx)
		c.Total = c.Rx + c.Tx
		c.TodayTotal = uint64(g.today)
		c.WindowTotal = uint64(g.win)
		if c.AnchorAt > 0 {
			c.PostAnchorTotal = uint64(g.postAnchor)
		}
		res.NetstatsCellTotal += c.Total
		if winOK && perSim && c.Slot > 0 {
			h := bySlot[c.Slot]
			c.HNCWindowTotal = u64p(h)
			if c.WindowTotal >= calMinCellBytes/4 {
				c.Pct = calPct(float64(h)-float64(c.WindowTotal), float64(c.WindowTotal))
			}
		}
		res.NetstatsCellBySim = append(res.NetstatsCellBySim, c)
	}

	// 热点(UID_TETHERING)
	var tether []*nsKey
	var tetherSince int64
	if in.Uid != nil && in.Uid.Sections["uid"] {
		tether = in.Uid.nsSelect("uid", nsUIDTethering, "")
		tetherSince = cs
		if !in.Uid.FullSec["uid"] && in.BootTime > cs {
			tetherSince = in.BootTime
		}
		var t float64
		for _, k := range tether {
			rx, tx := nsWindowBytes(k, tetherSince, now+1, now)
			t += rx + tx
		}
		res.NetstatsTetherTotal = u64p(uint64(t))
		res.NetstatsTetherSince = tetherSince
		parser["tether_keys"] = len(tether)
	}

	if !winOK {
		res.Reason = why
		return res
	}
	res.NetstatsCellWindow = uint64(nsCellWin)
	res.HNCCellWindow = hncCell
	res.HNCvsNetstatsPct = calPct(float64(hncCell)-nsCellWin, nsCellWin)
	res.Status = "ok"
	if nsCellWin < calMinCellBytes {
		res.LowVolume = true
	} else if res.HNCvsNetstatsPct != nil && math.Abs(*res.HNCvsNetstatsPct) >= calDriftPct {
		res.Status = "drift"
		res.TextCN = append(res.TextCN, "本机蜂窝流量与系统统计相差 "+calFmtPct(*res.HNCvsNetstatsPct))
	}

	// 周期窗口的热点对比: 起点 = max(对账窗口, 系统热点明细起点), 取整点(HNC 按小时存)
	if res.NetstatsTetherTotal != nil {
		tws := ws
		if ts := time.Unix(tetherSince, 0).In(ws.Location()); ts.After(tws) {
			tws = calCeilHour(ts)
		}
		if in.Now.Sub(tws) >= time.Hour {
			_, hhs, _, _ := calHNCWindow(in.Days, tws)
			var nt float64
			for _, k := range tether {
				rx, tx := nsWindowBytes(k, tws.Unix(), now+1, now)
				nt += rx + tx
			}
			hc := &calHotspotCmp{WindowStart: tws.Unix(), HNC: hhs, Netstats: uint64(nt)}
			if nt >= calMinCycleTether {
				hc.GapPct = calPct(nt-float64(hhs), nt)
			}
			res.Hotspot = hc
		}
	}
	return res
}

func calFmtPct(v float64) string {
	s := strconv.FormatFloat(math.Abs(v), 'f', 1, 64) + "%"
	if v < 0 {
		return "−" + s + "(HNC 偏少)"
	}
	return "+" + s + "(HNC 偏多)"
}

// ─── 实时分流窗口(快照) ──────────────────────────────────────────

type calSnap struct {
	T           int64
	HsIface     string
	HsIfindex   int
	HsBytes     uint64
	HsOK        bool
	HsMissing   bool // 已探测到无可信接口，区别于单次读取计数器失败。
	FwdV4       uint64
	FwdV4OK     bool
	FwdV6       uint64
	FwdV6OK     bool
	FwdV6Policy bool // FORWARD 默认策略与 HNC_STATS 跳转是两个不同的计数器
}

// calLiveWindow 在 12 小时范围内取至少 1 小时的连续热点窗口。
// pushSnap 按时间保留样本。从最近一拍往回查，不能跳过中间的换口、
// 重建或计数器复位。同一代不足 1 小时时仍可独立对照转发计数。
func calLiveWindow(snaps []calSnap, cur calSnap, uid *nsDump) *calOffloadWin {
	if uid == nil || !uid.Sections["uid"] {
		return nil
	}
	var base, hs *calSnap
	continuous, index, bytes := cur.HsOK, cur.HsIfindex, cur.HsBytes
	for i := len(snaps) - 1; i >= 0; i-- {
		s := &snaps[i]
		age := cur.T - s.T
		if age <= 0 || age > int64(calSnapKeep/time.Second) {
			continue
		}
		if s.HsMissing || s.HsIface != "" && s.HsIface != cur.HsIface {
			continuous = false
		}
		if continuous && s.HsOK {
			continuous = s.HsBytes <= bytes && (index == 0 || s.HsIfindex == 0 || s.HsIfindex == index)
			if index == 0 {
				index = s.HsIfindex
			}
			bytes = s.HsBytes
		}
		if age >= int64(calLiveMin/time.Second) {
			base = s
			if continuous && s.HsOK {
				hs = s
			}
		}
	}
	if hs != nil {
		base = hs
	}
	if base == nil {
		return nil
	}
	var nt float64
	for _, k := range uid.nsSelect("uid", nsUIDTethering, "") {
		rx, tx := nsWindowBytes(k, base.T, cur.T+1, cur.T)
		nt += rx + tx
	}
	w := &calOffloadWin{From: base.T, To: cur.T, NetstatsTether: uint64(nt)}
	enough := nt >= calMinLiveTether
	if hs != nil {
		d := cur.HsBytes - base.HsBytes
		w.HotspotIface = cur.HsIface
		w.HotspotBytes = u64p(d)
		if enough {
			w.HotspotGapPct = calPct(nt-float64(d), nt)
		}
	}
	// 可比窗口内每一拍都必须看到同一组协议族和计数器。短时缺读、
	// 归零后又追上首值都不能据此推断分流。始终只有一个协议族仍可比较。
	next := &cur
	for i := len(snaps) - 1; i >= 0; i-- {
		s := &snaps[i]
		if s.T >= cur.T {
			continue
		}
		if s.FwdV4OK != next.FwdV4OK || s.FwdV6OK != next.FwdV6OK ||
			s.FwdV4OK && s.FwdV4 > next.FwdV4 ||
			s.FwdV6OK && (s.FwdV6 > next.FwdV6 || s.FwdV6Policy != next.FwdV6Policy) {
			return w
		}
		if s == base {
			break
		}
		next = s
	}
	var fwd float64
	if cur.FwdV4OK {
		w.FwdV4Bytes = u64p(cur.FwdV4 - base.FwdV4)
		fwd += float64(*w.FwdV4Bytes)
	}
	if cur.FwdV6OK {
		w.FwdV6Bytes = u64p(cur.FwdV6 - base.FwdV6)
		fwd += float64(*w.FwdV6Bytes)
	}
	if enough && (cur.FwdV4OK || cur.FwdV6OK) {
		w.FwdGapPct = calPct(nt-fwd, nt)
	}
	return w
}

// calMergeOffload 选出 offload_gap_pct 与分流类型并写中文说明
func calMergeOffload(res *calResult, live *calOffloadWin) {
	res.OffloadWindow = live
	var hsGap, fwdGap *float64
	if live != nil {
		hsGap, fwdGap = live.HotspotGapPct, live.FwdGapPct
	}
	switch {
	case hsGap != nil:
		res.OffloadGapPct, res.OffloadGapSource = hsGap, "live_window"
	case res.Hotspot != nil && res.Hotspot.GapPct != nil:
		hsGap = res.Hotspot.GapPct
		res.OffloadGapPct, res.OffloadGapSource = hsGap, "cycle_window"
	case fwdGap != nil:
		res.OffloadGapPct, res.OffloadGapSource = fwdGap, "iptables"
	}
	big := func(p *float64) bool { return p != nil && *p >= calGapPct }
	switch {
	case big(hsGap):
		res.OffloadKind = "hw"
		res.TextCN = append(res.TextCN, "硬件分流导致漏计 ≈ "+strconv.FormatFloat(*hsGap, 'f', 0, 64)+"%")
	case big(fwdGap) && hsGap != nil:
		res.OffloadKind = "bpf"
		res.OffloadGapPct, res.OffloadGapSource = fwdGap, "iptables"
		res.TextCN = append(res.TextCN, "软件分流(BPF)绕过 iptables, 设备流量统计漏计 ≈ "+
			strconv.FormatFloat(*fwdGap, 'f', 0, 64)+"%(热点口计数正常)")
	case big(fwdGap):
		res.OffloadKind = "unknown"
		res.TextCN = append(res.TextCN, "转发计数与系统热点流量相差约 "+
			strconv.FormatFloat(*fwdGap, 'f', 0, 64)+"%，原因未确认")
	case res.OffloadGapPct != nil:
		res.OffloadKind = "none"
	}
}

// ─── 真机采集 ─────────────────────────────────────────────────────

type calCapWriter struct {
	b   []byte
	max int
	cut bool
}

func (w *calCapWriter) Write(p []byte) (int, error) {
	if room := w.max - len(w.b); room > 0 {
		if len(p) > room {
			w.b = append(w.b, p[:room]...)
			w.cut = true
		} else {
			w.b = append(w.b, p...)
		}
	} else if len(p) > 0 {
		w.cut = true
	}
	return len(p), nil
}

// calRunCmd 同 puRunCmd, 但超时/输出上限可控(dumpsys --full 可能几 MB);
// 统一使用 puSanitizedAndroidEnv() 保留 BOOTCLASSPATH 等 ART 变量并启用 Setpgid + 超时 -pgid SIGKILL。
func calRunCmd(timeout time.Duration, name string, args ...string) (string, error) {
	path, ok := puLookupSysBin(name)
	if !ok {
		return "", exec.ErrNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := puPrepareExecCmd(exec.CommandContext(ctx, path, args...))
	cmd.Env = puSanitizedAndroidEnv()
	cmd.WaitDelay = 400 * time.Millisecond
	w := &calCapWriter{max: calCmdMaxOut}
	cmd.Stdout = w
	err := cmd.Run()
	if err == nil && w.cut {
		err = errors.New("output truncated")
	}
	return string(w.b), err
}

// calParseIptForward `iptables -t mangle -L FORWARD -nvx`: 策略计数 + 跳 HNC_STATS 规则计数
func calParseIptForward(out string) (policy uint64, policyOK bool, jump uint64, jumpOK bool) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if m := calPolicyRE.FindStringSubmatch(line); m != nil {
			if v, err := strconv.ParseUint(m[1], 10, 64); err == nil {
				policy, policyOK = v, true
			}
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 3 && f[2] == "HNC_STATS" {
			if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				jump += v
				jumpOK = true
			}
		}
	}
	return
}

var calPolicyRE = regexp.MustCompile(`^Chain FORWARD \(policy \S+ \d+ packets, (\d+) bytes\)`)

func calParseBootTime(stat string) int64 {
	for _, line := range strings.Split(stat, "\n") {
		if strings.HasPrefix(line, "btime ") {
			n, _ := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64)
			return n
		}
	}
	return 0
}

// calEarliestDay data/ 与旧 run/ 下最早的 phone_usage 日文件
func calEarliestDay(hncDir string) string {
	best := ""
	for _, sub := range []string{"data", "run"} {
		files, _ := filepath.Glob(filepath.Join(hncDir, sub, "phone_usage.*.json"))
		for _, f := range files {
			d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "phone_usage."), ".json")
			if len(d) != 8 {
				continue
			}
			if _, err := strconv.Atoi(d); err != nil {
				continue
			}
			if best == "" || d < best {
				best = d
			}
		}
	}
	return best
}

// ─── 运行时 ───────────────────────────────────────────────────────

type calEnv struct {
	run          func(timeout time.Duration, name string, args ...string) (string, error)
	readNetDev   func() ([]byte, error)
	ifindex      func(name string) int
	hotspotIface func() string
	bootTime     func() int64
}

type calibrator struct {
	mu     sync.Mutex
	hncDir string
	env    calEnv
	last   *calResult
	snaps  []calSnap
	cur    calSnap // 最近一次计数快照(stats_health 复用)
	kick   chan struct{}
}

var calReg = struct {
	mu sync.Mutex
	m  map[string]*calibrator
}{m: map[string]*calibrator{}}

func calInstall(hncDir string, env calEnv) *calibrator {
	calReg.mu.Lock()
	defer calReg.mu.Unlock()
	c := &calibrator{hncDir: hncDir, env: env, kick: make(chan struct{}, 1)}
	calReg.m[hncDir] = c
	return c
}

func calGet(hncDir string) *calibrator {
	calReg.mu.Lock()
	defer calReg.mu.Unlock()
	return calReg.m[hncDir]
}

// calKick 配置变了(计费日 / use_netstats) -> 让后台尽快重算
func calKick(hncDir string) {
	if c := calGet(hncDir); c != nil {
		select {
		case c.kick <- struct{}{}:
		default:
		}
	}
}

func (c *calibrator) result() *calResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last == nil {
		return nil
	}
	r := *c.last
	return &r
}

func calIsIptWaitUnsupported(out string, err error) bool {
	if err == nil {
		return false
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode() == 2
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return errors.Is(err, os.ErrInvalid) || isXtablesWaitFlagError(out+" "+err.Error())
}

// calRunIptWithFallback 执行 iptables/ip6tables 三级兼容回退: `-w 2` -> `-w` -> 裸调(仅在 rc==2 参数不支持时剥离 -w, 严禁在 rc==4 锁竞争时裸奔)。
func calRunIptWithFallback(run func(time.Duration, string, ...string) (string, error), timeout time.Duration, bin string, args ...string) (string, error) {
	out, err := run(timeout, bin, append([]string{"-w", "2"}, args...)...)
	if !calIsIptWaitUnsupported(out, err) {
		return out, err
	}
	out2, err2 := run(timeout, bin, append([]string{"-w"}, args...)...)
	if !calIsIptWaitUnsupported(out2, err2) {
		return out2, err2
	}
	return run(timeout, bin, args...)
}

// takeSnap 读热点口 /proc/net/dev 与 iptables 计数
func (c *calibrator) takeSnap(now time.Time) calSnap {
	s := calSnap{T: now.Unix()}
	if c.env.hotspotIface != nil && c.env.readNetDev != nil {
		s.HsIface = c.env.hotspotIface()
		if s.HsIface == "" {
			s.HsMissing = true
		} else if raw, err := c.env.readNetDev(); err == nil {
			if v, ok := puParseNetDev(raw)[s.HsIface]; ok {
				s.HsBytes, s.HsOK = v[0]+v[1], true
				if c.env.ifindex != nil {
					s.HsIfindex = c.env.ifindex(s.HsIface)
				}
			} else {
				s.HsMissing = true
			}
		}
	}
	if c.env.run != nil {
		if out, err := calRunIptWithFallback(c.env.run, 5*time.Second, "iptables", "-t", "mangle", "-L", "FORWARD", "-nvx"); err == nil {
			_, _, j, ok := calParseIptForward(out)
			s.FwdV4, s.FwdV4OK = j, ok
		}
		if out, err := calRunIptWithFallback(c.env.run, 5*time.Second, "ip6tables", "-t", "mangle", "-L", "FORWARD", "-nvx"); err == nil {
			p, ok, j, jOK := calParseIptForward(out)
			if jOK {
				s.FwdV6, s.FwdV6OK = j, true
			} else {
				s.FwdV6, s.FwdV6OK, s.FwdV6Policy = p, ok, ok
			}
		}
	}
	return s
}

func (c *calibrator) pushSnap(s calSnap) {
	cut := s.T - int64(calSnapKeep/time.Second) - 3600
	keep := c.snaps[:0]
	for _, x := range c.snaps {
		if x.T >= cut && x.T < s.T {
			keep = append(keep, x)
		}
	}
	c.snaps = append(keep, s)
}

// 先输出 Dev 再输出 Xt 的系统被截断时，前缀本身仍能解析。
// 只有命令和解析均成功才能使用。个别系统在 0 退出时也会打印超时。
func (c *calibrator) readNetstats(flag string, keep func(string, int) bool) *nsDump {
	out, err := c.env.run(calCmdTimeout, "dumpsys", "netstats", flag)
	if err != nil || out == "" {
		return nil
	}
	dump, err := parseNetstatsDump(strings.NewReader(out), keep)
	if err != nil {
		return nil
	}
	// 服务可能在有效数据之后才返回错误，甚至继续输出堆栈。
	// 直接跳过占绝大多数的计数桶和身份行，不给整份大文件套正则。
	for raw := range strings.Lines(out) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "st=") || strings.HasPrefix(line, "ident=") || strings.HasPrefix(line, "NetworkStatsHistory:") {
			continue
		}
		if radioDumpFailure.MatchString(line) || radioDumpException.MatchString(line) {
			return nil
		}
	}
	return dump
}

// check 一轮对账(后台每 15 分钟)
func (c *calibrator) check(now time.Time, pu *puEngine) {
	if !clockSane(c.hncDir, now) {
		return
	}
	cfg := puLoadConfig(c.hncDir)
	mode := cfg.netstatsMode()
	now, zoneErr := puBillingAt(c.hncDir, pu, now)
	var cycleStart time.Time
	if cfg.BillingDay > 0 {
		cycleStart = puCycleStart(now, cfg.BillingDay)
	}
	var days []*puDay
	reason := ""
	if cfg.BillingDay == 0 {
		reason, mode = "config_unavailable", ""
	} else if mode == "off" {
		reason = "disabled"
	} else if zoneErr != nil {
		reason = "local_ledger_unavailable"
	} else if pu != nil {
		var err error
		days, err = pu.days(cycleStart, now)
		if err != nil {
			reason = "local_ledger_unavailable"
		}
	}
	if reason != "" {
		res := calResult{
			Source:            "netstats",
			Status:            "unavailable",
			Reason:            reason,
			CheckedAt:         now.Unix(),
			NetstatsCellBySim: []calCellSim{},
			UseNetstats:       mode,
		}
		if !cycleStart.IsZero() {
			res.CycleStart = cycleStart.Unix()
		}
		c.mu.Lock()
		c.last = &res
		c.mu.Unlock()
		return
	}

	snap := c.takeSnap(now)
	c.mu.Lock()
	prevSnaps := append([]calSnap(nil), c.snaps...)
	c.pushSnap(snap)
	c.cur = snap
	c.mu.Unlock()

	in := calInput{Now: now, CycleStart: cycleStart}
	if pu != nil {
		in.Coverage = pu.sampleCoverage()
	}
	if cfg.AnchorCycle == cycleStart.Format("20060102") && len(cfg.AnchorAt) > 0 {
		in.AnchorAt = map[int]int64{}
		for k, ts := range cfg.AnchorAt {
			if slot, err := strconv.Atoi(k); err == nil && slot > 0 && ts > 0 {
				in.AnchorAt[slot] = ts
			}
		}
	}
	_, _ = c.env.run(calCmdTimeout, "dumpsys", "netstats", "--poll")
	in.Xt = c.readNetstats("--full", func(sec string, uid int) bool {
		return (sec == "xt" || sec == "dev") && uid == nsUIDAll
	})
	if in.Xt != nil {
		in.Uid = c.readNetstats("--uid", func(sec string, uid int) bool {
			return sec == "uid" && uid == nsUIDTethering
		})
		in.Subs = calQuerySubs(c.env.run)
	}
	if c.env.bootTime != nil {
		in.BootTime = c.env.bootTime()
	}
	in.Days = days
	if in.Coverage.From == 0 {
		in.Earliest = calEarliestDay(c.hncDir)
	}
	res := calCompute(in)
	if res.NetstatsOK {
		calMergeOffload(&res, calLiveWindow(prevSnaps, snap, in.Uid))
	}
	res.UseNetstats = mode
	c.mu.Lock()
	c.last = &res
	c.mu.Unlock()
}

// StatsCalibrationLoop 后台对账(v5.21)
func (s *server) StatsCalibrationLoop(stop <-chan struct{}) {
	c := calInstall(s.hncDir, calEnv{
		run:        calRunCmd,
		readNetDev: func() ([]byte, error) { return os.ReadFile("/proc/net/dev") },
		ifindex: func(name string) int {
			b, err := os.ReadFile(filepath.Join("/sys/class/net", name, "ifindex"))
			if err != nil {
				return 0
			}
			n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			return n
		},
		hotspotIface: s.currentHotspotIface,
		bootTime: func() int64 {
			b, _ := os.ReadFile("/proc/stat")
			return calParseBootTime(string(b))
		},
	})
	t := time.NewTimer(calFirstDelay)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		case <-c.kick:
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
		}
		c.check(time.Now(), s.phoneUsage())
		// v5.22: 基准 calEvery(15m); 热点未开且熄屏无界面 60m(power_sched.go stats_calibration)
		d, why := powerInterval("stats_calibration", activityNow(), loopFlags{})
		powerRecord("stats_calibration", d, why, time.Now())
		t.Reset(d)
	}
}

// ─── 接到 /api/phone_usage 与套餐告警闭环 ─────────────────────────

// netstatsMode use_netstats 归一: auto|prefer|off
func (c puConfig) netstatsMode() string {
	switch c.UseNetstats {
	case "prefer", "off":
		return c.UseNetstats
	}
	return "auto"
}

// 单次报表或告警只取一次快照。后台刷新不能让未知归属与套餐选源使用两次不同的系统统计。
func calSnapshot(hncDir string) *calResult {
	if c := calGet(hncDir); c != nil {
		return c.result()
	}
	return nil
}

// 对账和采样各自刷新。卡槽已换订阅时，只撤销冲突行的归属，保留系统总量和另一张卡。
func (r *calResult) forSlots(maxSlots int, present map[int]puSIM, known bool, changed map[int]bool) *calResult {
	if r == nil {
		return nil
	}
	out := *r
	cloned := false
	for i, c := range r.NetstatsCellBySim {
		if c.Slot <= 0 {
			continue
		}
		s, here := present[c.Slot]
		subID := c.mappedSubID
		if subID == 0 {
			subID = c.SubID
		}
		stale := known && !here || subID > 0 && s.SubID > 0 && subID != s.SubID
		if !stale && !changed[c.Slot] && c.Slot <= maxSlots {
			continue
		}
		if !cloned {
			out.NetstatsCellBySim = append([]calCellSim(nil), r.NetstatsCellBySim...)
			cloned = true
		}
		c.Slot, c.Carrier, c.MapVia = 0, "", "none"
		c.AnchorAt, c.PostAnchorTotal, c.HNCWindowTotal, c.Pct = 0, 0, nil, nil
		out.NetstatsCellBySim[i] = c
	}
	return &out
}

func (r *calResult) forUsage(cfg puConfig, cycleStart, now time.Time) *calResult {
	if cfg.netstatsMode() == "off" || !calUsable(r, cycleStart, now) {
		return nil
	}
	return r
}

// calUsable 结果是否可用: 系统统计解析成功、未过期、周期一致
func calUsable(r *calResult, cycleStart time.Time, now time.Time) bool {
	return r != nil && r.NetstatsOK && r.CycleStart == cycleStart.Unix() &&
		r.CheckedAt <= now.Unix() && now.Unix()-r.CheckedAt <= int64(calStaleAfter/time.Second)
}

// calShouldAutoPromote 统一判定 auto 模式下是否自动采信系统 NetworkStats 作为该卡周期主数值:
//  1. 实时双快照窗口确认 IPA/MDDP 硬件加速分流漏计(OffloadKind=="hw" && OffloadGapSource=="live_window"); 或
//  2. HNC 未满整计费周期(!WindowFull)且系统统计比 HNC 多出超过 64MB。
//
// 注意: 当 WindowFull == true 且仅有单次 cycle_window 历史差值时不抢切, 保持 primary_source == "hnc"。
func calShouldAutoPromote(mode string, r *calResult, c calCellSim, hncUsed uint64) bool {
	if mode != "auto" || r == nil {
		return false
	}
	if r.OffloadKind == "hw" && r.OffloadGapSource == "live_window" {
		return true
	}
	if !r.WindowFull && c.Total > hncUsed+(64<<20) {
		return true
	}
	return false
}

// calApplyCarrierAnchor 计算运营商手动账单校准锚点生效后的周期用量, 消除与 autoPromote/prefer 同时开启时的重复累加:
//   - 当本卡处于 netstats 口径时: 优先使用设置锚点时的同源 AnchorNsBase 差分, 次选 AnchorAt 之后的系统增量窗口 PostAnchorTotal,
//     旧配置缺少系统基准时严格回退 HNC 同口径差分(hncUsed - AnchorBase), 绝不拿 netstats 总额减 HNC AnchorBase;
//   - 当本卡处于 HNC 口径时: 使用 HNC 同口径差分(hncUsed - AnchorBase)。
func calApplyCarrierAnchor(cfg puConfig, cycleStart time.Time, slot int, hncUsed uint64, usedNetstats bool, nsCell *calCellSim) (uint64, bool) {
	if slot <= 0 || cfg.AnchorCycle != cycleStart.Format("20060102") || len(cfg.AnchorGB) == 0 {
		return 0, false
	}
	sk := strconv.Itoa(slot)
	agb, hasAnchor := cfg.AnchorGB[sk]
	if !hasAnchor {
		return 0, false
	}
	anchorBytes := uint64(math.Round(agb * puGiB))
	var delta uint64
	if usedNetstats && nsCell != nil {
		if cfg.AnchorNsBase != nil {
			if nsBase, ok := cfg.AnchorNsBase[sk]; ok {
				delta = puSub(nsCell.Total, nsBase)
				return anchorBytes + delta, true
			}
		}
		if anchorAt := cfg.AnchorAt[sk]; anchorAt > 0 && nsCell.AnchorAt == anchorAt {
			delta = nsCell.PostAnchorTotal
			return anchorBytes + delta, true
		}
		delta = puSub(hncUsed, cfg.AnchorBase[sk])
		return anchorBytes + delta, true
	}
	delta = puSub(hncUsed, cfg.AnchorBase[sk])
	return anchorBytes + delta, true
}

// 月账和提醒共用选源与校准。输入为各自已核实的自采用量，
// 跨期量在报表中可见但未核实时不会用它触发告警。
type calSlotBill struct {
	raw, total uint64
	system     string
	anchored   bool
}

func (r *calResult) billSlot(cfg puConfig, start time.Time, slot int, hnc uint64, cell *calCellSim) calSlotBill {
	b := calSlotBill{raw: hnc}
	if cell != nil {
		mode := cfg.netstatsMode()
		switch {
		case mode == "prefer":
			b.system = "netstats"
		case calShouldAutoPromote(mode, r, *cell, hnc):
			b.system = "netstats_auto"
		}
		if b.system != "" {
			b.raw = cell.Total
		}
	}
	b.total, b.anchored = calApplyCarrierAnchor(cfg, start, slot, hnc, b.system != "", cell)
	if !b.anchored {
		b.total = b.raw
	}
	return b
}

// 两个调用方都只用本轮同一个可用快照。没有系统行的卡槽也可以保留手工校准。
func (r *calResult) billingCells(cfg puConfig, start, now time.Time) map[int]*calCellSim {
	cells := make(map[int]*calCellSim, 2)
	// 先为两张卡的手工锚点占位。没有系统统计时也能按本机差分提醒。
	if len(cfg.AnchorGB) > 0 && cfg.AnchorCycle == start.Format("20060102") {
		for i, key := range []string{"1", "2"} {
			if _, ok := cfg.AnchorGB[key]; ok {
				cells[i+1] = nil
			}
		}
	}
	if r = r.forUsage(cfg, start, now); r != nil {
		for i := range r.NetstatsCellBySim {
			s := &r.NetstatsCellBySim[i]
			if s.Slot > 0 {
				cells[s.Slot] = s
			}
		}
	}
	return cells
}

func puCalAttach(r *calResult, cfg puConfig, cycleStart, now time.Time, resp map[string]interface{}, bySim []map[string]interface{}) {
	mode := cfg.netstatsMode()
	switch {
	case mode == "off":
		r = &calResult{Source: "netstats", Status: "unavailable", Reason: "disabled", NetstatsCellBySim: []calCellSim{}}
	case r == nil:
		r = &calResult{Source: "netstats", Status: "unavailable", Reason: "pending", NetstatsCellBySim: []calCellSim{}}
	case r.CycleStart != cycleStart.Unix():
		r.Stale = true
		r.Reason = "cycle_changed"
	case r.CheckedAt > now.Unix() || now.Unix()-r.CheckedAt > int64(calStaleAfter/time.Second):
		r.Stale = true
	}
	r.UseNetstats = mode
	r.Primary = "hnc"

	cells := r.billingCells(cfg, cycleStart, now)
	for _, row := range bySim {
		slot, _ := row["slot"].(int)
		if slot <= 0 {
			continue
		}
		hnc, _ := row["cycle_used"].(uint64)
		cell := cells[slot]
		if cell != nil {
			row["netstats_cycle_used"] = cell.Total
		}
		b := r.billSlot(cfg, cycleStart, slot, hnc, cell)
		if b.system != "" {
			row["hnc_cycle_used"], row["cycle_used_source"] = hnc, b.system
			r.Primary = "netstats"
		}
		if b.anchored {
			row["raw_cycle_used"], row["cycle_used_source"] = b.raw, "carrier_anchor"
		}
		if b.system != "" || b.anchored {
			row["cycle_used"] = b.total
			if plan, _ := row["plan_bytes"].(uint64); plan > 0 {
				row["used_pct"] = puUsedPct(b.total, plan)
			}
		}
	}
	resp["primary_source"] = r.Primary
	resp["calibration"] = r
}

func puCalPreferUsed(r *calResult, cfg puConfig, cycleStart, now time.Time, used map[int]*puSimAgg) map[int]*puSimAgg {
	cells := r.billingCells(cfg, cycleStart, now)
	if len(cells) == 0 {
		return used
	}
	out := make(map[int]*puSimAgg, len(used))
	for slot, v := range used {
		if v != nil {
			a := *v
			out[slot] = &a
		}
	}
	for slot, cell := range cells {
		b := r.billSlot(cfg, cycleStart, slot, used[slot].billable(), cell)
		if !b.anchored && b.system == "" {
			continue
		}
		a := puSlotBucket(out, slot)
		if b.system != "" && a.Carrier == "" {
			a.Carrier = cell.Carrier
		}
		if b.anchored {
			a.Rx, a.Tx = b.total, 0
		} else {
			a.Rx, a.Tx = cell.Rx, cell.Tx
		}
		a.legacyIn, a.legacyOut = 0, 0
	}
	return out
}

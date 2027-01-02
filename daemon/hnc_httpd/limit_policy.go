// limit_policy.go — 设备流量配额(quota) + 分时段限速(schedule) 控制器。
//
// 设计要点
//   - 配置: data/limit_policies.json(本文件独占写, tmp+rename)。
//     {"version":1,"devices":{"<mac>":{"quota":{...},"schedule":[...]}}}
//   - 运行状态: data/limit_ctl_state.json(持久, 重启后按其重算, 不丢"手动基线")。
//   - 生效: 与 WebUI 完全同一条路径 —— actionRuleSet / actionRuleClear /
//     actionBLAdd / actionBLDel(→ apply_device_rule.sh → tc/iptables/rules.json),
//     并持有 s.actionMu, 与用户动作严格串行, tc/iptables/rules.json 三者一致。
//   - 同轮配额通知在释放 s.actionMu 和 c.mu 后合并为一个类别信号，异步执行由 notify 负责。
//   - 手动基线(base): 控制器不改 rules.json 以外的"真相"。每轮读 rules.json 的
//     当前规则(obs); 若 obs 与"控制器上次施加后观测到的"(LastObserved)不同,
//     按字段采纳外部修改。显式手动操作另经 manualResult 保存，覆盖中断后按预写记录恢复。
//     覆盖(配额/时段)结束时恢复到 base。
//   - 幂等: 目标或规则发生变化、上次执行未完成时才按需重试。
//   - 优先级: block(任何来源的封锁) > quota > schedule > manual base。
//     · 手动黑名单 reason=block; 配额 action=block reason=quota; 时段 block reason=schedule
//     · 配额 throttle: 在下层(时段/手动)结果上取更严(非 0 的较小值), 不会放宽
//     · 时段窗口: 替换手动限速(down/up=0 表示该时段不限速)
//     · 被封锁时限速字段保持 base 值(进/出封锁只动 iptables, 不动 tc)
//   - 用量: 每 60s 对 devices.json 的 rx_bytes/tx_bytes(HNC_STATS iptables 累计
//     计数器, 与 /api/stats legacy、RateLoop 同源)做差分累加。已确认换址或
//     换口时重建基线，同一归属内按协议族与方向分别结转复位前已见流量。
//     另每 15 分钟用 run/stats.YYYYMMDD.jsonl(DPI 15min 增量, /api/usage_month
//     同源)求同窗口合计作为下限: used = max(自有累加, DPI 合计),
//     补上 httpd 停机期间漏掉的量, 两者取 max 不会重复计。
//   - 周期: 日 = 本地零点; 月 = 与本月流量共用的结算日 billing_day(缺省 1, 超出当月
//     天数取月末)。本地时区由 main.go 的 tzlocal 设置到 time.Local。
//   - 模拟设备(MAC 前缀 02:5e:00)永不进入 apply / 用量统计。
package main

import (
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/alert"
	"hnc.io/dpid/notify"
	"hnc.io/dpid/tzlocal"
)

const (
	limitSimPrefix         = "02:5e:00" // 模拟设备(sim.go), 永不进 tc/iptables
	bytesPerGB             = 1 << 30    // 与 WebUI 月度配额换算(1073741824)一致
	quotaWarnPct           = 80
	limitHistEvery         = 15 * time.Minute
	limitStatePersist      = 5 * time.Minute
	maxScheduleWindows     = 16
	defThrottleDownKb      = 1000
	defThrottleUpKb        = 500
	limitAuditTID          = "limitctl"
	limitMaxTrackedDevices = 512 // v6.1 RC2: 设备跟踪表与日志表硬上限
	limitDeadDevPruneAge   = 30 * 24 * time.Hour
)

// limitUsageMonthKeep /api/usage_month 最近被请求后, DPI 下限保持计算多久(v5.26 T4)。必须长于
// limitHistEvery: 下限每 15 分钟才刷新一次, 窗口短于它会让刷新时刻多半已过期 → 接口一直走回退。
const limitUsageMonthKeep = 30 * time.Minute

// ── 纯数据类型 ────────────────────────────────────────────────

// limitRule 一台设备在 tc/iptables 层的规则。kbit, 0 = 该方向不限速。
type limitRule struct {
	DownKbit int  `json:"down_kbit"`
	UpKbit   int  `json:"up_kbit"`
	Blocked  bool `json:"blocked"`
}

func (r limitRule) sameLimit(o limitRule) bool {
	return r.DownKbit == o.DownKbit && r.UpKbit == o.UpKbit
}

type schedWindow struct {
	Days     []int   `json:"days"` // 0=周日 … 6=周六; 空 = 每天。跨零点窗口按"开始那天"匹配
	Start    string  `json:"start"`
	End      string  `json:"end"`
	DownMbps float64 `json:"down_mbps"`
	UpMbps   float64 `json:"up_mbps"`
	Block    bool    `json:"block"`
}

type quotaPolicy struct {
	Revision         string  `json:"revision,omitempty"`
	DailyGB          float64 `json:"daily_gb"`
	MonthlyGB        float64 `json:"monthly_gb"`
	Action           string  `json:"action"` // throttle | block
	ThrottleDownMbps float64 `json:"throttle_mbps"`
	ThrottleUpMbps   float64 `json:"throttle_up_mbps"`
}

type devicePolicy struct {
	Quota    *quotaPolicy  `json:"quota,omitempty"`
	Schedule []schedWindow `json:"schedule,omitempty"`
}

type policyFile struct {
	Version int                      `json:"version"`
	Devices map[string]*devicePolicy `json:"devices"`
}

// quotaVerdict effectiveRule 的配额输入。
type quotaVerdict struct {
	Exceeded         bool
	Action           string
	ThrottleDownKbit int
	ThrottleUpKbit   int
}

type effectiveResult struct {
	Rule                          limitRule
	Reason                        string // manual | schedule | quota | block
	WindowIndex                   int    // 当前命中的时段下标, -1 = 无
	ScheduleBlocked, QuotaBlocked bool
}

// ── 纯函数 ────────────────────────────────────────────────────

func mbpsToKbit(m float64) int {
	if m <= 0 || math.IsNaN(m) || math.IsInf(m, 0) {
		return 0
	}
	k := int(math.Round(m * 1000))
	if k < minRateKbit {
		k = minRateKbit
	}
	if k > maxRateKbit {
		k = maxRateKbit
	}
	return k
}

// stricterKbit 取更严的限速(0 = 不限)。
func stricterKbit(a, b int) int {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	case a < b:
		return a
	}
	return b
}

func hhmmToMin(s string) (int, bool) {
	if !hhmmRe.MatchString(s) {
		return 0, false
	}
	h, _ := strconv.Atoi(s[:2])
	m, _ := strconv.Atoi(s[3:])
	return h*60 + m, true
}

func windowDayOK(days []int, wd int) bool {
	if len(days) == 0 {
		return true
	}
	for _, d := range days {
		if d == wd {
			return true
		}
	}
	return false
}

// activeWindow 返回 now 命中的第一个窗口下标, 无则 -1。
// start==end 视为该日全天; start>end 为跨零点窗口(属于开始那天)。
func activeWindow(ws []schedWindow, now time.Time) int {
	m := now.Hour()*60 + now.Minute()
	wd := int(now.Weekday())
	yd := (wd + 6) % 7
	for i, w := range ws {
		s, ok1 := hhmmToMin(w.Start)
		e, ok2 := hhmmToMin(w.End)
		if !ok1 || !ok2 {
			continue
		}
		switch {
		case s == e:
			if windowDayOK(w.Days, wd) {
				return i
			}
		case s < e:
			if windowDayOK(w.Days, wd) && m >= s && m < e {
				return i
			}
		default: // 跨零点
			if (windowDayOK(w.Days, wd) && m >= s) || (windowDayOK(w.Days, yd) && m < e) {
				return i
			}
		}
	}
	return -1
}

// effectiveRule 纯函数: 由手动基线 + 配额判定 + 时段 + 时间算出期望规则。
// 优先级 block > quota > schedule > manual(见文件头)。
func effectiveRule(base limitRule, q quotaVerdict, ws []schedWindow, now time.Time) effectiveResult {
	idx := activeWindow(ws, now)
	r := limitRule{DownKbit: base.DownKbit, UpKbit: base.UpKbit}
	reason := "manual"
	schedBlock := false
	if idx >= 0 {
		w := ws[idx]
		r.DownKbit, r.UpKbit = mbpsToKbit(w.DownMbps), mbpsToKbit(w.UpMbps)
		schedBlock = w.Block
		reason = "schedule"
	}
	quotaBlock := false
	if q.Exceeded {
		if q.Action == "block" {
			quotaBlock = true
		} else {
			r.DownKbit = stricterKbit(r.DownKbit, q.ThrottleDownKbit)
			r.UpKbit = stricterKbit(r.UpKbit, q.ThrottleUpKbit)
		}
		reason = "quota"
	}
	switch {
	case base.Blocked:
		reason = "block"
	case quotaBlock:
		reason = "quota"
	case schedBlock:
		reason = "schedule"
	}
	if base.Blocked || quotaBlock || schedBlock {
		// 封锁期间限速字段保持 base: 进/出封锁只动 iptables 黑名单, 不碰 tc。
		r = limitRule{DownKbit: base.DownKbit, UpKbit: base.UpKbit, Blocked: true}
	}
	return effectiveResult{Rule: r, Reason: reason, WindowIndex: idx, ScheduleBlocked: schedBlock, QuotaBlocked: quotaBlock}
}

// 视图只显示一个超额周期，告警和凭据则需要分别知道日、月是否达限。
// 保留上次确认的限制不等于本轮实测超额，不能据此重复发告警。
type quotaDecision struct {
	usedDay, usedMonth           uint64
	overDay, overMonth           bool
	keepDay, keepMonth           bool
	state, period                string
	historyStatus, historyReason string
}

func (d *quotaDecision) preserved() bool {
	return !d.overDay && !d.overMonth && (d.keepDay || d.keepMonth)
}

func evalQuota(q *quotaPolicy, usedDay, usedMonth uint64) quotaDecision {
	d := quotaDecision{usedDay: usedDay, usedMonth: usedMonth, state: "ok", historyStatus: "ok"}
	if q == nil {
		return d
	}
	day, month := uint64(q.DailyGB*bytesPerGB), uint64(q.MonthlyGB*bytesPerGB)
	d.overDay = day > 0 && usedDay >= day
	d.overMonth = month > 0 && usedMonth >= month
	switch {
	case d.overDay:
		d.state, d.period = "exceeded", "daily"
	case d.overMonth:
		d.state, d.period = "exceeded", "monthly"
	case day > 0 && usedDay*100 >= day*quotaWarnPct, month > 0 && usedMonth*100 >= month*quotaWarnPct:
		d.state = "warn"
	}
	return d
}

func quotaVerdictOf(q *quotaPolicy, exceeded bool) quotaVerdict {
	if q == nil || !exceeded {
		return quotaVerdict{}
	}
	v := quotaVerdict{Exceeded: true, Action: q.Action}
	v.ThrottleDownKbit = mbpsToKbit(q.ThrottleDownMbps)
	v.ThrottleUpKbit = mbpsToKbit(q.ThrottleUpMbps)
	if v.ThrottleDownKbit == 0 {
		v.ThrottleDownKbit = defThrottleDownKb
	}
	if v.ThrottleUpKbit == 0 {
		v.ThrottleUpKbit = defThrottleUpKb
	}
	return v
}

func daysIn(y int, m time.Month) int {
	return time.Date(y, m+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// billingPeriodStart 当前计费月起点(本地零点)。billingDay 超出当月天数取月末。
func billingPeriodStart(now time.Time, billingDay int) time.Time {
	if billingDay < 1 || billingDay > 31 {
		billingDay = 1
	}
	y, m, _ := now.Date()
	// DateStart 与 daysIn 都由 time.Date 规范化月份。一月的上月自然回到上一年。
	start := func(month time.Month) time.Time {
		return tzlocal.DateStart(y, month, min(billingDay, daysIn(y, month)), now.Location())
	}
	current := start(m)
	if now.Before(current) {
		return start(m - 1)
	}
	return current
}

func dayStart(now time.Time) time.Time {
	return localDayStart(now)
}

// 旧账只保存本地日期。跳过午夜或重复午夜时，按新建账期相同的规则找日首。
func policyDateStart(label string, loc *time.Location) (time.Time, bool) {
	civil, err := time.Parse(time.DateOnly, label)
	if err != nil {
		return time.Time{}, false
	}
	y, m, d := civil.Date()
	start := tzlocal.DateStart(y, m, d, loc)
	return start, start.Format(time.DateOnly) == label
}

func limitSkipMAC(mac string) bool { return strings.HasPrefix(strings.ToLower(mac), limitSimPrefix) }

// ── 用量累加(计数器差分, 处理复位) ──────────────────────────

type usageAcc struct {
	HavePrev      bool         `json:"have_prev"`
	PrevSampleNS  int64        `json:"prev_sample_ns,omitempty"`
	PrevChecked   int64        `json:"prev_checked,omitempty"`
	PrevDayEnd    int64        `json:"prev_day_end,omitempty"`
	PrevBinding   string       `json:"prev_binding,omitempty"`
	PrevParts     counterParts `json:"prev_parts,omitzero"`
	DayGap        string       `json:"day_gap,omitempty"`
	MonthGap      string       `json:"month_gap,omitempty"`
	PrevIP        string       `json:"prev_ip,omitempty"`
	PrevIface     string       `json:"prev_iface,omitempty"`
	MonthMeasured bool         `json:"month_measured,omitempty"`
	PrevRx        int64        `json:"prev_rx"`
	PrevTx        int64        `json:"prev_tx"`
	DayKey        string       `json:"day_key"`
	DayBytes      uint64       `json:"day_bytes"`
	MonthKey      string       `json:"month_key"`
	MonthBytes    uint64       `json:"month_bytes"`
	// v5.26 T4: 月度 rx/tx 拆分, /api/usage_month 用。加字段不改旧字段:
	// 旧状态文件没有这两项时为 0(过渡月拆分缺失, MonthUsageSplit 会把
	// 合计记到 rx 上); MonthBytes 仍是配额判定的唯一口径。
	MonthRx uint64 `json:"month_rx,omitempty"`
	MonthTx uint64 `json:"month_tx,omitempty"`
	// 不并入差分计数，旧文件无值时从当前历史重建。
	HistDay     uint64 `json:"hist_day,omitempty"`
	HistMonthRx uint64 `json:"hist_month_rx,omitempty"`
	HistMonthTx uint64 `json:"hist_month_tx,omitempty"`
	HistSources string `json:"hist_sources,omitempty"`
	// 防火墙累计与 DPI 历史的实际时间范围分别核对。
	DayWindow      counterWindow  `json:"day_window,omitzero"`
	Evidence       *monthEvidence `json:"month_evidence,omitempty"`
	ImportedMonth  *monthEvidence `json:"imported_month,omitempty"`
	MonthWindow    counterWindow  `json:"month_window,omitzero"`
	HistDayStart   int64          `json:"hist_day_start,omitempty"`
	HistMonthStart int64          `json:"hist_month_start,omitempty"`
	HistMonthLast  int64          `json:"hist_month_last,omitempty"`
	HistEarlier    *monthEvidence `json:"hist_earlier,omitempty"`
	// 计数器缺失或不连续后，不能用旧分段证明新账期的数据完整。
	CounterSince int64          `json:"counter_since,omitempty"`
	ClosedMonth  *monthEvidence `json:"closed_month,omitempty"`
}

func (u usageAcc) hasBytes() bool {
	return u.DayBytes > 0 || u.MonthBytes > 0 || u.HistDay > 0 || u.HistMonthRx > 0 || u.HistMonthTx > 0 || u.HistEarlier != nil || u.ClosedMonth != nil
}

// rollover 进入新周期时清零对应累加。
func (u *usageAcc) rollover(dayKey, monthKey string, ds time.Time, month int64) {
	day := ds.Unix()
	// 只有跨期遗留的基线需要预先绑定新起点。初次建账而尚无增量时
	// 不写窗口凭据，否则旧版只有月总量的记录可能被误判为窗外。
	initial := func(start int64) counterWindow {
		if u.HavePrev && u.PrevSampleNS > 0 && u.PrevSampleNS/int64(time.Second) < start {
			return counterWindow{First: start}
		}
		return counterWindow{}
	}
	if u.DayKey != dayKey {
		// 换区可改变日期标签，但此前的增量仍全在新日内。按来源分别核实。
		u.DayKey = dayKey
		inside := func(at int64) bool {
			return day > 0 && at >= day && at < tzlocal.DayStart(ds, 1).Unix()
		}
		// 合并后的两端可能分属新日界前后，仍需让 dayAt 选取分界后的部分。
		if !inside(u.DayWindow.First) && !inside(u.DayWindow.Since) {
			u.DayBytes, u.DayWindow = 0, initial(day)
		}
		if !inside(u.HistDayStart) {
			u.HistDay, u.HistDayStart = 0, 0
		}
		if u.DayBytes == 0 && u.HistDay == 0 {
			u.DayGap = ""
		}
	}
	if u.MonthKey != monthKey {
		if u.MonthKey != "" {
			u.closeMonth(ds, month)
		}
		u.HistMonthLast = 0
		u.MonthKey, u.MonthBytes, u.MonthRx, u.MonthTx = monthKey, 0, 0, 0
		u.HistMonthRx, u.HistMonthTx, u.HistMonthStart = 0, 0, 0
		u.MonthMeasured = false
		u.MonthWindow = initial(month)
		u.Evidence, u.ImportedMonth = nil, nil
		u.MonthGap = ""
	}
}

// add 喂入一次累计计数器读数。首次只建基线; 计数器回退视为复位, 复位后
// 新增 = 当前值。
func (u *usageAcc) add(rx, tx int64, dayKey, monthKey string) {
	u.addObserved(devObs{rx: rx, tx: tx, parts: counterParts{Split: true, Values: [4]int64{rx, tx}}}, dayKey, monthKey, time.Unix(0, 0), 0, 0)
}

func (u *usageAcc) sameCounter(o devObs) bool {
	return u.PrevBinding == o.binding && (u.PrevIP == "" || o.ip == "" || u.PrevIP == o.ip) &&
		(u.PrevIface == "" || o.iface == "" || u.PrevIface == o.iface)
}

// 应用发生在零点前、读取发生在零点后时，旧快照只更新基线。
// 正常跨日的首次新样本仍按原口径结算；跨日但未跨月时不丢本月增量。
func (u *usageAcc) addObserved(o devObs, dayKey, monthKey string, ds time.Time, month, now int64) {
	u.rollover(dayKey, monthKey, ds, month)
	day := ds.Unix()
	rx, tx, stamp := o.rx, o.tx, o.fileStamp
	if rx < 0 || tx < 0 || o.observed < 0 {
		return
	}
	// 同一时钟范围内，已过账之前的整份旧快照不能当成计数器复位。
	// 没有逐行时间的旧版表仍保留历史差分语义。
	prev := u.PrevSampleNS / int64(time.Second)
	if prev > now+5 {
		prev = 0
	}
	// observed 只精确到秒。同一秒内仍要核对原采样时间的先后。
	if u.HavePrev && o.observed > 0 && o.observed <= prev && stamp < u.PrevSampleNS {
		return
	}
	// IPv4 计数按地址，IPv6 计数会随同一 MAC 转到新地址。换址后合计
	// 回退不能证明整份计数归零，增大也可能来自新地址之前的累计。
	// 旧快照没有归属字段时沿用原差分逻辑，不冲掉已知的地址或接口。
	changed := !u.sameCounter(o)
	if o.ip != "" || !u.HavePrev {
		u.PrevIP = o.ip
	}
	if o.iface != "" || !u.HavePrev {
		u.PrevIface = o.iface
	}
	if u.HavePrev && !changed && stamp != 0 && stamp == u.PrevSampleNS && rx == u.PrevRx && tx == u.PrevTx && o.parts == u.PrevParts {
		return
	}
	if u.DayGap == pendingCounter {
		u.DayGap = ""
	}
	if u.MonthGap == pendingCounter {
		u.MonthGap = ""
	}
	// 采样与计费并不同步。日界前最后一次调度已核实的读数可能比该轮早几秒。
	// 只记录新鲜样本的核实时刻，重复读旧文件不能人为缩短跨日缺口。
	checked := u.PrevChecked
	if checked > now+5 {
		checked = 0
	}
	// 记录当时所在时区的真实次日日首。换区后恰好落在新日界附近的旧样本，
	// 不能据此认定原计量也已经到达日界。
	lastEnd := u.PrevDayEnd
	u.PrevChecked, u.PrevDayEnd = 0, 0
	if o.observed >= day && o.observed > 0 && o.observed <= now+5 && now-o.observed <= 60 {
		u.PrevChecked = now
		end := tzlocal.DayStart(ds, 1).Unix()
		// 停采多日后恰在午夜前恢复的孤立读数，只能证明本次基线。
		if u.HavePrev && !changed && prev >= day && (prev < o.observed || lastEnd == end) &&
			o.observed < end && max(now, o.observed) >= end-60 {
			u.PrevDayEnd = end
		}
	} else if !changed && lastEnd == day && o.observed >= day-60 && o.observed < day {
		// 过零点后补到一份仍属于旧日的新鲜快照。
		u.PrevDayEnd = lastEnd
	}
	previousParts := u.PrevParts
	u.PrevSampleNS, u.PrevBinding, u.PrevParts = stamp, o.binding, o.parts
	if !u.HavePrev || changed {
		u.CounterSince = o.observed
		if rx > 0 || tx > 0 || o.parts.Carry != [4]int64{} {
			u.CounterSince++
		}
		if u.HavePrev && changed {
			u.DayGap, u.MonthGap = unverifiedCounter, unverifiedCounter
		} else if rx > 0 || tx > 0 || o.parts.Carry != [4]int64{} {
			// 首个读数已有存量，无法分给当前周期。只提示受影响的周期，旧值不参与扣量。
			if o.observed == 0 || o.observed >= day {
				u.DayGap = unverifiedCounter
			}
			if o.observed == 0 || o.observed >= month {
				u.MonthGap = unverifiedCounter
			}
		}
		u.HavePrev, u.PrevRx, u.PrevTx = true, rx, tx
		// 重启后第一份可信读数也可能来自前一周期。
		if o.observed > 0 && o.observed < day && u.DayBytes == 0 {
			u.DayWindow.First = day
		}
		if o.observed > 0 && o.observed < month && u.MonthBytes == 0 {
			u.MonthWindow.First = month
		}
		return
	}
	rxDelta, txDelta, gap := o.parts.delta(previousParts, rx-u.PrevRx, tx-u.PrevTx)
	if gap {
		u.DayGap, u.MonthGap = unverifiedCounter, unverifiedCounter
	}
	drx, dtx := uint64(rxDelta), uint64(txDelta)
	u.PrevRx, u.PrevTx = rx, tx
	delta := drx + dtx
	// 日界之前连最后一轮计量都缺失时，跨日长间隔没有可信的分割点。
	// 新日只用有时间戳的历史来补齐，未换期的月账仍可完整结算。
	missing := func(start int64) bool {
		return delta > 0 && start > 0 && o.observed >= start && prev > 0 && max(prev, checked) < start-int64(time.Minute/time.Second)
	}
	if missing(day) {
		u.DayGap = unverifiedPeriod
	} else if (o.observed == 0 || o.observed >= day) && delta <= math.MaxUint64-u.DayBytes {
		if delta != 0 {
			u.DayWindow.record(day, prev, u.DayBytes == 0, u.DayBytes, 0)
		}
		u.DayBytes += delta
	}
	// 已按原口径计入新日的首笔，日后把这一天设为月首时应得到相同结果。
	// 只给前后各一轮内、同一来源且日界未变的实测建立分段凭据。
	onBoundary := day > 0 && lastEnd == day && prev > 0 && prev < day && max(prev, checked) >= day-60 &&
		o.observed >= day && o.observed <= day+60 && u.PrevChecked > 0 && !gap && u.DayGap == "" && u.DayWindow.First == day
	monthMissing := missing(month)
	if o.observed == 0 {
		u.CounterSince = 0
	} else if gap || monthMissing || prev == 0 {
		u.CounterSince = o.observed + 1
	}
	if monthMissing {
		u.MonthGap = unverifiedPeriod
	} else if (o.observed == 0 || o.observed >= month) && delta <= math.MaxUint64-u.MonthBytes && drx <= math.MaxUint64-u.MonthRx && dtx <= math.MaxUint64-u.MonthTx {
		if delta != 0 {
			// 保留旧月凭据时，新日首笔已核实的跨界增量仍按正常换月计入。
			base := prev
			if day == month && prev > 0 && prev < month && o.observed >= month && u.DayWindow.First >= day {
				base = month
			}
			u.MonthWindow.record(month, base, u.MonthBytes == 0, u.MonthRx, u.MonthTx)
			if onBoundary {
				base = day
			}
			u.recordMonthSegment(day, base, o.observed, o.loc, drx, dtx)
		} else if day > 0 && (o.observed == day || onBoundary) && prev > 0 && (u.MonthBytes > 0 || u.ClosedMonth != nil) {
			// 日首实测零也是分界。首笔流量晚到时仍能核实从该日开始的账期。
			u.recordMonthSegment(day, day, o.observed, o.loc, 0, 0)
		}
		u.MonthMeasured = true
		u.MonthBytes += delta
		u.MonthRx += drx
		u.MonthTx += dtx
	}
	if u.MonthGap == unverifiedPeriod && u.counterCovers(month) && !u.monthFloorOutside(month) {
		u.MonthGap = ""
	}
}

// 两次定期落盘之间，连续累计可在重启后补差。跨日补到的旧读数、
// 换址或任一方向复位后就不能从旧基线重算，须把本次基线和已用量一起保存。
func (u *usageAcc) needsCheckpoint(before usageAcc, day int64) bool {
	if before.DayGap != unverifiedCounter && u.DayGap == unverifiedCounter || before.MonthGap != unverifiedCounter && u.MonthGap == unverifiedCounter {
		return true
	}
	if !u.HavePrev {
		return false
	}
	// 无设备级策略的零用量基线不会入盘。首笔实际增量需单独保存。
	if !before.hasBytes() && u.hasBytes() {
		return true
	}
	if before.PrevDayEnd == day && day > 0 && u.PrevSampleNS/int64(time.Second) >= day {
		return true
	}
	// 已结分段仍在时，本月的首笔不能等同于设备的首笔。
	if u.MonthBytes > 0 && (before.MonthBytes == 0 || before.MonthKey != u.MonthKey || u.MonthWindow.Since != before.MonthWindow.Since) {
		return true
	}
	if !before.HavePrev {
		return before.PrevSampleNS > 0 || before.hasBytes()
	}
	if u.PrevSampleNS != before.PrevSampleNS && u.PrevSampleNS/int64(time.Second) < day ||
		u.PrevBinding != before.PrevBinding || u.PrevIP != before.PrevIP || u.PrevIface != before.PrevIface ||
		u.PrevRx < before.PrevRx || u.PrevTx < before.PrevTx || u.PrevParts.Carry != before.PrevParts.Carry {
		return true
	}
	for i, value := range u.PrevParts.Values {
		if value < before.PrevParts.Values[i] {
			return true
		}
	}
	return false
}

// ── 控制器 ────────────────────────────────────────────────────

type ctlDevState struct {
	Adopted      bool      `json:"adopted"`
	Base         limitRule `json:"base"`
	LastDesired  limitRule `json:"last_desired"`
	LastObserved limitRule `json:"last_observed"`
	// 仅在执行中或执行后未能读回时保留，重启后仍可识别半写入的临时规则。
	Applying         *limitRule   `json:"applying,omitempty"`
	LastTargetUpKbit int          `json:"last_target_up_kbit,omitempty"`
	Usage            usageAcc     `json:"usage"`
	MergeBaseline    bool         `json:"merge_baseline,omitempty"`
	LastSeen         int64        `json:"last_seen,omitempty"`
	Receipt          quotaReceipt `json:"quota_receipt,omitzero"`
	AlertedDay       string       `json:"alerted_day,omitempty"`
	AlertedMonth     string       `json:"alerted_month,omitempty"`
	LastErr          string       `json:"last_err,omitempty"`
	// HNC-04: 触发 ≠ 目标 ≠ 下发 ≠ 核验。记录最近一次落地的结构化结论, 供视图区分
	// 「已下发 / 已核验 / 部分生效 / 待同步 / 失败」, 并驱动有上限的退避重试。
	LastApplyStatus string            `json:"last_apply_status,omitempty"`
	LastApplySteps  map[string]string `json:"last_apply_steps,omitempty"`
	LastApplyAt     int64             `json:"last_apply_at,omitempty"`
	LastTried       limitRule         `json:"last_tried"`
	RetryCount      int               `json:"retry_count,omitempty"`
	lastApplyMono   time.Duration
	lastApplyBoot   time.Duration
}

type ctlStateFile struct {
	Handoffs map[string]usageHandoff `json:"quota_handoffs,omitempty"`
	// 保留最近一次明确的计费来源。旧版没有该字段，默认允许首次安装缺省。
	BillingDay    int                     `json:"billing_day,omitempty"`
	BillingSource string                  `json:"billing_source,omitempty"`
	Version       int                     `json:"version"`
	Devices       map[string]*ctlDevState `json:"devices"`
	// v5.26 T4: 全局告警月度配额的每设备去重(mac → 已发档位的计费月 key)。
	// 加字段不改旧字段, 旧状态文件自动补 nil。
	GlobalAlertWarn map[string]string `json:"global_alert_warn,omitempty"`
	GlobalAlertOver map[string]string `json:"global_alert_over,omitempty"`
}

// limitView 发布给 /api/devices 的每设备视图。
type limitView struct {
	revisions     policyRevisions
	policyPending bool
	goal          limitRule
	observation   limitObservation
	manual        *limitRule             // 本次调度保存的手动值，独立于临时策略和内核读回
	Quota         map[string]interface{} `json:"quota,omitempty"`
	Schedule      map[string]interface{} `json:"schedule,omitempty"`
	Effective     map[string]interface{} `json:"effective"`
}

type devObs struct {
	ip, iface, binding string
	parts              counterParts
	fileStamp          int64
	loc                *time.Location
	observed           int64 // 秒。0 为旧表无时间，负值为时间损坏，计数可读但不能入账。
	online             bool
	rx, tx             int64
	hasCnt             bool
}

type limitCtl struct {
	emitNotify func(hncDir, category string)
	hncDir     string
	actionMu   sync.Locker // = &server.actionMu; 锁序: actionMu → mu

	mu           sync.Mutex
	policies     map[string]*devicePolicy
	st           ctlStateFile
	histDay      map[string]uint64
	histMon      map[string]uint64
	histMonSplit map[string]rxTxPair // v5.26 T4: 月度 DPI 合计的 rx/tx 拆分
	histOldest   int64               // v5.26 T4: 本计费月 DPI 数据最老一行(oldest_data)
	histMonKey   string              // 已计算 DPI 下限的计费月 key(空=没算过, usage_month 走回退)
	histAliases  map[string]string
	histCredits  map[string]quotaCredit
	histIssue    string
	histDayIssue bool
	histRevision uint64
	histAt       time.Time
	histDayStart int64
	histMonStart int64
	lastRollDay  string
	usageMonthAt time.Time  // v5.26 T4: /api/usage_month 最近一次被请求的时刻
	guard        clockGuard // v5.20: 时钟不可信/跳变检测(clock_guard.go)
	dirty        bool
	usageDirty   bool
	pendingZero  bool
	savedAt      time.Time
	logged       map[string]string
	quotaIssue   string
	stateLoaded  bool
	fileIssue    string

	viewMu    sync.RWMutex
	viewIssue string
	view      map[string]limitView
	blockUndo manualBlockChange

	poke chan struct{}
	// apply 把 obs → to 的差异落到系统; 测试注入。
	// HNC-04: 返回结构化结论(已下发 / 已核验 / 部分生效 / 待同步 / 失败), 不再只是一个 error。
	apply     func(mac string, from, to limitRule) applyResult
	jsonCache *jsonFileCache
}

func newLimitCtl(hncDir string, actionMu sync.Locker) *limitCtl {
	c := &limitCtl{
		emitNotify: notify.Emit,
		hncDir:     hncDir,
		actionMu:   actionMu,
		policies:   map[string]*devicePolicy{},
		st:         ctlStateFile{Version: 1, Devices: map[string]*ctlDevState{}},
		logged:     map[string]string{},
		view:       map[string]limitView{},
		poke:       make(chan struct{}, 1),
		jsonCache:  newJSONFileCache(),
	}
	c.apply = c.applyViaActions
	c.load()
	return c
}

func (c *limitCtl) policyPath() string { return filepath.Join(c.hncDir, "data", "limit_policies.json") }
func (c *limitCtl) statePath() string  { return filepath.Join(c.hncDir, "data", "limit_ctl_state.json") }

// ReloadPoliciesFromDisk 在整机备份恢复后从磁盘重新加载配额与分时段策略并尽快重算。
func (c *limitCtl) ReloadPoliciesFromDisk(replaceRules bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if replaceRules {
		forgetPolicyOverrides(&c.st)
		c.viewMu.Lock()
		c.blockUndo = manualBlockChange{}
		c.view = map[string]limitView{}
		c.viewMu.Unlock()
	}
	c.load()
	c.mu.Unlock()
	c.Poke()
}

func (c *limitCtl) isZeroPasserbyDevLocked(mac string, s *ctlDevState, globalOn bool) bool {
	if s == nil {
		return true
	}
	if c.policies[mac] != nil || s.Adopted || globalOn && s.Usage.HavePrev {
		return false
	}
	// 移交或归还后可能只剩差分基线。仍按每日离线清理和设备数上限回收。
	if s.Usage.HavePrev && s.Usage.PrevBinding != "" && (s.MergeBaseline || len(c.st.Handoffs[mac].Parts) != 0) {
		return false
	}
	// 缺少起点不能等同于到访但用量为零。即使没有单独策略，月账仍须保留缺口。
	return !s.Usage.hasBytes() && s.Usage.DayGap == "" && s.Usage.MonthGap == ""
}

func (c *limitCtl) isEvictableDevLocked(mac string, s *ctlDevState) bool {
	if s == nil {
		return true
	}
	managed := s.Adopted && (s.Base != (limitRule{}) || s.LastDesired != (limitRule{}))
	return c.policies[mac] == nil && !managed
}

func (c *limitCtl) pruneDailyRolloverLocked(p *policyPeriod, devs map[string]devObs) {
	if c.lastRollDay == p.dayKey {
		return
	}
	if c.lastRollDay != "" {
		c.logged = map[string]string{}
	}
	c.lastRollDay = p.dayKey

	for mac, s := range c.st.Devices {
		if s == nil {
			delete(c.st.Devices, mac)
			delete(c.logged, mac)
			c.dirty = true
			continue
		}
		if !c.isEvictableDevLocked(mac, s) || devs[mac].online {
			continue
		}
		stale := false
		if s.LastSeen > 0 {
			stale = p.now.Sub(time.Unix(s.LastSeen, 0)) > limitDeadDevPruneAge
		} else if s.Usage.DayKey != "" {
			if t, ok := policyDateStart(s.Usage.DayKey, p.now.Location()); ok {
				stale = p.day.Sub(t) > limitDeadDevPruneAge
			}
		}
		// 离线清理只针对设备状态。按实际结算日换期后才释放仍有本期用量的账目。
		currentMonth := s.Usage.MonthKey == p.monthKey && (s.Usage.MonthBytes > 0 || s.Usage.HistMonthRx > 0 || s.Usage.HistMonthTx > 0)
		if !stale {
			continue
		}
		if currentMonth {
			// 已经离线一个月的旧地址即使再次出现也不能继续作差。
			// 只保留本期账本和通知去重，设备重新出现后重新采纳其规则。
			if !s.pendingOverride() && (s.Usage.HavePrev || s.Adopted) {
				u := s.Usage
				u.HavePrev, u.PrevRx, u.PrevTx, u.PrevSampleNS, u.PrevChecked = false, 0, 0, 0, 0
				u.PrevDayEnd, u.CounterSince = 0, 0
				u.PrevIP, u.PrevIface, u.PrevBinding, u.PrevParts = "", "", "", counterParts{}
				*s = ctlDevState{Usage: u, LastSeen: s.LastSeen, AlertedDay: s.AlertedDay, AlertedMonth: s.AlertedMonth}
				delete(c.logged, mac)
				c.dirty = true
			}
			continue
		}
		delete(c.st.Devices, mac)
		delete(c.logged, mac)
		c.dirty = true
	}
	for _, alerts := range []map[string]string{c.st.GlobalAlertWarn, c.st.GlobalAlertOver} {
		for mac, key := range alerts {
			if key != p.monthKey {
				delete(alerts, mac)
				c.dirty = true
			}
		}
	}
}

func (c *limitCtl) enforceDeviceCapLocked(devs map[string]devObs, globalOn bool) {
	if devs != nil {
		for mac, s := range c.st.Devices {
			if c.isZeroPasserbyDevLocked(mac, s, globalOn) && !devs[mac].online {
				delete(c.st.Devices, mac)
				delete(c.logged, mac)
			}
		}
	}
	if len(c.logged) > limitMaxTrackedDevices {
		keptLog := make(map[string]string, len(c.policies))
		for mac := range c.policies {
			if msg, ok := c.logged[mac]; ok {
				keptLog[mac] = msg
			}
		}
		c.logged = keptLog
	}
	if len(c.st.Devices) <= limitMaxTrackedDevices {
		return
	}
	type evictCand struct {
		mac      string
		online   bool
		hasBytes bool
		lastSeen int64
	}
	cands := make([]evictCand, 0, len(c.st.Devices))
	for mac, s := range c.st.Devices {
		if !c.isEvictableDevLocked(mac, s) {
			continue
		}
		var ls int64
		var hasBytes bool
		if s != nil {
			ls = s.LastSeen
			hasBytes = s.Usage.hasBytes()
		}
		cands = append(cands, evictCand{
			mac:      mac,
			online:   devs[mac].online,
			hasBytes: hasBytes,
			lastSeen: ls,
		})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].online != cands[j].online {
			return !cands[i].online
		}
		if cands[i].hasBytes != cands[j].hasBytes {
			return !cands[i].hasBytes
		}
		if cands[i].lastSeen != cands[j].lastSeen {
			return cands[i].lastSeen < cands[j].lastSeen
		}
		return cands[i].mac < cands[j].mac
	})
	drop := len(c.st.Devices) - limitMaxTrackedDevices
	for i := 0; i < len(cands) && i < drop; i++ {
		delete(c.st.Devices, cands[i].mac)
		delete(c.logged, cands[i].mac)
		c.dirty = true
	}
}

func (c *limitCtl) savePoliciesLocked() error {
	if c.fileIssue != "" {
		return fmt.Errorf("%s", c.fileIssue)
	}
	release, err := acquireConfigWriteLock(c.hncDir)
	if err != nil {
		return err
	}
	defer release()
	if err := c.checkPolicyWrite(c.policyPath()); err != nil {
		return err
	}
	return writeJSONAtomic(c.policyPath(), policyFile{Version: 1, Devices: c.policies})
}

func (c *limitCtl) saveStateLocked(now time.Time, force bool) error {
	if c.fileIssue != "" {
		return fmt.Errorf("%s", c.fileIssue)
	}
	// 只在本地日界前最后一个落盘周期内随有效采样补存，不新增定时唤醒。
	if !force && !c.dirty && (!c.usageDirty || now.Sub(c.savedAt) < limitStatePersist && tzlocal.DayStart(now, 1).Sub(now) > limitStatePersist) {
		return nil
	}
	release, err := acquireConfigWriteLock(c.hncDir)
	if err != nil {
		return err
	}
	defer release()
	if err := c.checkPolicyWrite(c.statePath()); err != nil {
		return err
	}
	// 启用全局月度配额时，已见的零起点也是计费凭据。按原有容量上限随账本保存。
	globalOn := c.globalQuotaOnCached(true)
	var skippedZero bool
	persistedDevs := make(map[string]*ctlDevState, len(c.st.Devices))
	for mac, s := range c.st.Devices {
		if c.isZeroPasserbyDevLocked(mac, s, globalOn) {
			skippedZero = skippedZero || s != nil && s.Usage.HavePrev
			continue
		}
		persistedDevs[mac] = s
	}
	snap := c.st
	snap.Devices = persistedDevs
	if snap.Version == 0 {
		snap.Version = 1
	}
	// 计量状态是周期写入的内部文件，省去重复缩进，保留原子替换。
	raw, err := json.Marshal(snap)
	if err == nil {
		err = writeFileAtomic(c.statePath(), raw)
	}
	if err != nil {
		log.Printf("limitctl: save state: %v", err)
		return err
	}
	c.pendingZero = skippedZero
	c.dirty, c.usageDirty, c.savedAt = false, false, now
	return nil
}

// 告警配置已提交。响应前保存已知起点，避免在下一轮调度之前重启漏计。
func (c *limitCtl) savePendingZeroBaselines() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.pendingZero || !c.globalQuotaOnCached(true) {
		return nil
	}
	return c.saveStateLocked(time.Now(), true)
}

// 定时循环和服务收尾均可调用。仅补存已核实的账本，不在停止时重新结算或触发策略。
func (c *limitCtl) flushUsage(now time.Time, wait bool) {
	if c == nil {
		return
	}
	// 循环已纳入服务的限时等待，允许在当前操作结束后补存。若整个等待期
	// 已用尽，服务收尾只做一次非阻塞兜底，不延长关停期限。
	if wait {
		c.mu.Lock()
	} else if !c.mu.TryLock() {
		log.Printf("limitctl: 关停时仍在调度，无法确认用量补存")
		return
	}
	defer c.mu.Unlock()
	if c.usageDirty || c.dirty || c.pendingZero && c.globalQuotaOnCached(true) {
		if err := c.saveStateLocked(now, true); err != nil {
			log.Printf("limitctl: 关停用量补存失败 %v", err)
		}
	}
}

// Poke 让控制器尽快跑一轮(非阻塞)。nil 安全。
func (c *limitCtl) Poke() {
	if c == nil {
		return
	}
	select {
	case c.poke <- struct{}{}:
	default:
	}
}

// Loop 启动即跑一轮(重启后按持久状态重算), 之后对齐到每分钟 +1s。
func (c *limitCtl) Loop(stop <-chan struct{}) {
	if c == nil {
		return
	}
	defer func() { c.flushUsage(time.Now(), true) }()
	if limitSyncStopped(stop) {
		return
	}
	// 复用策略时钟，补挂不依赖 WebUI 请求，不另起后台协程或高频轮询。
	var pending pendingLimitQueue
	var vpn tun0CleanupQueue
	defer vpn.finish()
	c.runTick(time.Now)
	c.syncPendingLimits(stop, &pending, time.Now())
	vpn.poll(c.hncDir, stop, time.Now())
	for {
		now := time.Now()
		next := now.Truncate(time.Minute).Add(time.Minute + time.Second)
		t := time.NewTimer(next.Sub(now))
		select {
		case <-stop:
			t.Stop()
			return
		case <-t.C:
		case <-c.poke:
			t.Stop()
			debounce := time.NewTimer(300 * time.Millisecond)
			select {
			case <-stop:
				debounce.Stop()
				return
			case <-debounce.C:
			}
		}
		if limitSyncStopped(stop) {
			return
		}
		c.runTick(time.Now)
		c.syncPendingLimits(stop, &pending, time.Now())
		vpn.poll(c.hncDir, stop, time.Now())
		powerRecord("limit_policy", time.Minute, "执法: 每分钟对齐, 不随状态变化", time.Now())
	}
}

// 只补有明确策略的离线行。设备页不等待后台下发或读盘，亦不把
// 已取消策略、仅有历史账目或模拟环境的设备加入真实名册。
func (c *limitCtl) policyDeviceMACs() []string {
	if c == nil {
		return nil
	}
	c.viewMu.RLock()
	defer c.viewMu.RUnlock()
	var macs []string
	for mac, v := range c.view {
		if (v.Quota != nil || v.Schedule != nil) && !limitSkipMAC(mac) {
			macs = append(macs, mac)
		}
	}
	return macs
}

// 设备是否在线与设备页使用相同的活动窗口。热点关闭、明确离线或
// 过期的地址均不能触发限速补挂。历史计数器仍可用于增量结算。
func (c *limitCtl) readDevices(useCache bool, now time.Time) (map[string]devObs, bool) {
	var cache *jsonFileCache
	if useCache {
		cache = c.jsonCache
	}
	root, st := policyDeviceSnapshot(c.hncDir, cache)
	if root == nil {
		return nil, false
	}
	return c.deviceObservations(root, st, now), true
}

// 合并时也用这份不可变快照记录重连水位，避免前后两次读到不同的设备表。
func policyDeviceSnapshot(dir string, cache *jsonFileCache) (map[string]any, os.FileInfo) {
	raw, st, err := cache.readSnapshot(filepath.Join(dir, "data", "devices.json"), true)
	if err != nil {
		return nil, nil
	}
	root, _ := raw.(map[string]any)
	return root, st
}

func (c *limitCtl) deviceObservations(root map[string]any, st os.FileInfo, now time.Time) map[string]devObs {
	inactive := hotspotExplicitlyInactive(c.hncDir)
	// 文件时间与实际读取时刻比较；策略周期的 now 可能早于等待动作锁后的读取。
	legacyFresh := freshDeviceListing(st, time.Now().Unix())
	out := make(map[string]devObs, len(root))
	for mac, raw := range root {
		mac = strings.ToLower(mac)
		if !validMAC(mac) {
			continue
		}
		if _, duplicate := out[mac]; duplicate {
			// 大小写不同的同一地址存在多组计数，不能按 map 遍历顺序决定配额。
			out[mac] = devObs{}
			continue
		}
		d, _ := raw.(map[string]interface{})
		if d == nil || simulatedListingRow(mac, d) {
			continue
		}
		ip := strings.TrimSpace(asString(d["ip"]))
		_, stamped := d["last_seen"]
		o := devObs{online: !inactive && (stamped || legacyFresh) && isDeviceEntryOnline(d, ip, now.Unix(), false)}
		if validLimitDeviceIPv4(ip) {
			o.ip = ip
		}
		if iface := strings.TrimSpace(asString(d["iface"])); isValidHotspotIfaceName(iface) {
			o.iface = iface
		}
		if binding, exists := d["stats_binding"]; exists {
			o.binding, _ = binding.(string)
			if !validStatsBinding(o.binding) {
				continue
			}
		}
		rx, ok1 := toInt64(d["rx_bytes"])
		tx, ok2 := toInt64(d["tx_bytes"])
		if ok1 && ok2 && rx >= 0 && tx >= 0 {
			o.rx, o.tx = rx, tx
			o.parts, o.hasCnt = readCounterParts(d, rx, tx)
			stamp, stampOK := counterSampleTime(d, st.ModTime(), now)
			o.fileStamp, o.loc = stamp.UnixNano(), now.Location()
			// 旧版没有 last_seen 时沿用原口径。只有两个证据均早于周期
			// 才判为旧记录，不能单凭设备曾经离线就忽略实际新增计数。
			if seen, ok := toInt64(d["last_seen"]); !stampOK || stamped && (!ok || seen < 0 || seen > now.Unix()+5) {
				o.observed = -1
			} else if _, reused := d["stats_at_ms"]; reused {
				o.observed = stamp.Unix()
			} else if seen > 0 && stamp.Unix() > 0 {
				o.observed = max(seen, stamp.Unix())
			}
			// 看门狗可能在本轮取时后发布次日的表，本轮不结算下一日的读数。
			if o.observed > now.Unix() && dayStart(time.Unix(o.observed, 0).In(now.Location())).After(now) {
				o.observed = -1
			}
		}
		out[mac] = o
	}
	return out
}

func numOf(v interface{}) float64 {
	switch x := v.(type) {
	case json.Number:
		f, _ := x.Float64()
		return f
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	case bool:
		return 0
	}
	return 0
}

const (
	billingPhone = "phone_usage_config.json"
	billingRules = "rules.json"
)

type billingSnapshot struct {
	day    int // 0 表示读不到可靠的结算日
	source string
	rules  map[string]any
}

func checkedBillingDay(v any, max int) int {
	day := numOf(v)
	if day >= 1 && day <= float64(max) && math.Trunc(day) == day {
		return int(day)
	}
	return 0
}

// 结构体解码会把大小写不同的名字认作同一字段，规则表则按原名取值。
// 计费日只接受约定的字段名，防止设备和手机在同一配置下采用不同账期。
func validBillingDayKey[T any](fields map[string]T) bool {
	for k := range fields {
		if k != "billing_day" && strings.EqualFold(k, "billing_day") {
			return false
		}
	}
	return true
}

func readBillingObject(path string, cache *jsonFileCache) (map[string]any, bool) {
	raw, _, err := cache.readSnapshot(path, filepath.Base(path) == billingPhone)
	if os.IsNotExist(err) {
		return nil, true
	}
	m, ok := raw.(map[string]any)
	return m, err == nil && ok && m != nil && validBillingDayKey(m)
}

// 首装和没有计费选项的旧配置默认 1 日。曾经指定计费日的来源暂时消失时，
// 不得切换账期。返回值中的 bool 仅标明设备规则是否可读。
func inheritedBillingSnapshot(hncDir string, cache *jsonFileCache, previous string) (billingSnapshot, bool) {
	rules, ok := readBillingObject(rulesFilePath(hncDir), cache)
	if !ok || rules != nil && !validRuleContainers(rules) {
		return billingSnapshot{}, false
	}
	b := billingSnapshot{rules: rules}
	if previous == billingPhone {
		return b, true
	}
	if value, has := rules["billing_day"]; has {
		b.day, b.source = checkedBillingDay(value, 31), billingRules
	} else if previous != billingRules {
		b.day = 1
	}
	return b, true
}

func readBillingSnapshot(hncDir string, cache *jsonFileCache, previous string) billingSnapshot {
	b, ok := inheritedBillingSnapshot(hncDir, cache, previous)
	if !ok {
		return b
	}
	phone, ok := readBillingObject(puConfigPath(hncDir), cache)
	if !ok {
		return billingSnapshot{rules: b.rules}
	}
	if value, has := phone["billing_day"]; has {
		b.day, b.source = checkedBillingDay(value, 28), billingPhone
	}
	return b
}

// 首次加载和结算时在 mu → viewMu 下同步发布来源与加载状态。
// 只读请求取完这两个值即释放 viewMu，无需等待 mu 内的设备操作。
func (c *limitCtl) billingSource() (string, bool) {
	if c == nil {
		return "", false
	}
	c.viewMu.RLock()
	defer c.viewMu.RUnlock()
	return c.st.BillingSource, c.stateLoaded
}

func (c *limitCtl) readBillingDay() int {
	source, _ := c.billingSource()
	return readBillingSnapshot(c.hncDir, c.jsonCache, source).day
}

// 即使策略已经删除，控制器仍可能正在将暂时代替的配置还原为原始手动值。
func (s *ctlDevState) pendingOverride() bool {
	return s != nil && s.Adopted && (s.LastDesired != s.Base || s.LastObserved != s.Base || s.Applying != nil)
}

func (c *limitCtl) hasActivePolicyOrOverrideLocked() bool {
	if len(c.policies) > 0 {
		return true
	}
	for _, s := range c.st.Devices {
		if s.pendingOverride() {
			return true
		}
	}
	return false
}

// readObserved 读 rules.json 当前规则 + billing_day。读/解析失败返回 ok=false
// (调用方必须跳过 reconcile, 否则会把"读不到"误当"外部清空")。
func readObserved(hncDir string) (map[string]limitRule, int, bool) {
	obs, bd, ok := readPolicyRules(hncDir)
	if !ok {
		return nil, bd, false
	}
	out := make(map[string]limitRule, len(obs))
	for mac, o := range obs {
		out[mac] = o.Rule
	}
	return out, bd, true
}

// readPolicyRules 一次读取速率、待同步标记和黑名单，不混用两次读取的快照。
func readPolicyRules(hncDir string) (map[string]limitObservation, int, bool) {
	obs, day := readBillingSnapshot(hncDir, nil, "").policyRules()
	return obs, day, obs != nil
}

// 无规则文件时仍可按已知结算日计量。规则内容损坏时本轮账期也不可信。
func (snapshot billingSnapshot) policyRules() (map[string]limitObservation, int) {
	if snapshot.rules == nil {
		return nil, snapshot.day
	}
	out, ok := policyObservations(snapshot.rules)
	if !ok {
		return nil, 0
	}
	return out, snapshot.day
}

func policyObservations(root map[string]any) (map[string]limitObservation, bool) {
	if root == nil {
		return nil, false
	}
	out := map[string]limitObservation{}
	devs, isMap := root["devices"].(map[string]interface{})
	if _, has := root["devices"]; has && !isMap {
		return nil, false
	}
	for mac, raw := range devs {
		d, _ := raw.(map[string]interface{})
		mac = strings.ToLower(mac)
		_, duplicate := out[mac]
		if d == nil || duplicate {
			return nil, false
		}
		out[mac] = observedLimit(d, truthy(d["limit_enabled"]) || legacyDeviceLimit(d))
	}
	bl, isArray := root["blacklist"].([]interface{})
	if _, has := root["blacklist"]; has && !isArray {
		return nil, false
	}
	for _, raw := range bl {
		mac := strings.ToLower(strings.TrimSpace(asString(raw)))
		if mac == "" {
			return nil, false
		}
		o := out[mac]
		o.Rule.Blocked = true
		out[mac] = o
	}
	return out, true
}

func (c *limitCtl) devState(mac string) *ctlDevState {
	s := c.st.Devices[mac]
	if s == nil {
		s = &ctlDevState{}
		c.st.Devices[mac] = s
	}
	return s
}

func (c *limitCtl) logOnce(mac, msg string) {
	if c.logged[mac] != msg {
		c.logged[mac] = msg
		if msg != "" {
			log.Printf("limitctl: %s: %s", mac, msg)
		}
	}
}

// 本轮的日期标签和实际起点必须成对使用。换区后同名的日期可能覆盖不同的时段。
type policyPeriod struct {
	now, day, month  time.Time
	dayKey, monthKey string
	quotaAlerts      alert.QuotaBatch
}

// 动作锁和账本锁都可能等待到下个账期。拿到锁后取一次时间，设备和全局共用。
func (c *limitCtl) runTick(clock func() time.Time) {
	p, cached, deviceNotify := c.tickDevices(clock)
	if p.monthKey == "" { // 时钟或配置不可用，本轮没有可结算的账期。
		return
	}
	// 设备规则已落地并发布。全局告警无需占用动作锁，通知须等两把锁都释放。
	c.mu.Lock()
	globalNotify := c.checkGlobalQuotaCachedLocked(&p, cached)
	c.saveStateLocked(p.now, false)
	issue := p.quotaAlerts.Issue()
	report := issue != "" && issue != c.quotaIssue
	c.quotaIssue = issue
	c.mu.Unlock()

	if report {
		log.Printf("limitctl: %s", issue)
	}

	if (deviceNotify || globalNotify) && c.emitNotify != nil {
		c.emitNotify(c.hncDir, "quota")
	}
}

func (c *limitCtl) tickDevices(clock func() time.Time) (p policyPeriod, cached, notify bool) {
	if c.actionMu != nil {
		c.actionMu.Lock()
		defer c.actionMu.Unlock()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fileIssue != "" {
		c.load()
		if c.fileIssue != "" {
			return
		}
	}

	// 时钟不可信时保留上轮规则和视图。允许的小幅回拨也不能重开已结算的昨日。
	now := clock()
	c.guard.name = "limit_policy"
	verdict := c.guard.step(c.hncDir, now)
	if verdict == clockInsane {
		return
	}
	p.now, p.day = now, dayStart(now)
	p.dayKey = p.day.Format(time.DateOnly)
	sameDay := c.lastRollDay == p.dayKey
	if !sameDay {
		if high := clockHighWater(c.hncDir); high > now.Unix() && time.Unix(high, 0).In(now.Location()).Format(time.DateOnly) != p.dayKey {
			return
		}
	}
	idle := sameDay && !c.hasActivePolicyOrOverrideLocked()
	globalOn := c.globalQuotaOnCached(idle)
	if globalOn && c.pendingZero {
		c.dirty = true
	}
	cached = idle && !globalOn
	devs, _ := c.readDevices(cached, now) // 不可读时为 nil，有效空表为非 nil。
	var cache *jsonFileCache
	if cached {
		cache = c.jsonCache
	}
	billing := readBillingSnapshot(c.hncDir, cache, c.st.BillingSource)
	var obs map[string]limitObservation
	if !cached {
		obs, billing.day = billing.policyRules()
	}
	// 跳时只报告一次，结算日暂时不可读时也须作废基线并保存，避免重启后补收。
	if verdict == clockJump {
		for _, s := range c.st.Devices {
			c.invalidateBaselineLocked(&s.Usage)
		}
	}
	if billing.day == 0 {
		if c.dirty {
			c.saveStateLocked(now, false)
		}
		c.viewMu.Lock()
		if c.viewIssue == "" {
			c.viewIssue = "规则或结算日配置不可读，已暂停自动策略并保留上次用量"
			log.Printf("limitctl: %s", c.viewIssue)
		}
		c.viewMu.Unlock()
		return
	}

	p.month = billingPeriodStart(now, billing.day)
	p.monthKey = p.month.Format(time.DateOnly)
	c.settleUsageLocked(&p, billing, devs, globalOn)
	view := make(map[string]limitView, len(c.policies))
	// 锁内计量不会新增策略或手动覆盖。空闲时无需再次遍历整张设备表。
	if !idle {
		notify = c.applyPoliciesLocked(&p, devs, obs, view)
	}
	c.saveStateLocked(now, false)
	c.viewMu.Lock()
	c.viewIssue, c.view = "", view
	c.viewMu.Unlock()
	return
}

func (c *limitCtl) invalidateBaselineLocked(u *usageAcc) {
	if u.HavePrev {
		u.HavePrev = false
		u.DayGap, u.MonthGap = unverifiedCounter, unverifiedCounter
		c.dirty = true
	}
}

// 旧设备表没有绑定代次，只有明确换了归属的 IP 才能作废。
func (c *limitCtl) invalidateMovedIPsLocked(devs map[string]devObs) {
	owners := make(map[string]string, len(devs))
	for mac, o := range devs {
		if o.ip == "" || limitSkipMAC(mac) || o.observed < 0 {
			continue
		}
		if _, seen := owners[o.ip]; seen {
			owners[o.ip] = ""
		} else {
			owners[o.ip] = mac
		}
	}
	for mac, s := range c.st.Devices {
		u := &s.Usage
		if owner := owners[u.PrevIP]; u.PrevBinding == "" && owner != "" && owner != mac {
			c.invalidateBaselineLocked(u)
		}
	}
}

// 先结转旧账，再计入本轮实测。设备表不可读时 devs 为 nil，仍推进日月边界，跳过零用量过客回收。
func (c *limitCtl) settleUsageLocked(p *policyPeriod, billing billingSnapshot, devs map[string]devObs, globalOn bool) {
	day, month := p.day.Unix(), p.month.Unix()
	reprice := c.st.BillingDay != billing.day || c.histMonStart != month
	if reprice || c.histDayStart != day {
		key := newUsageMonthKey(p.month, billing.day)
		c.advanceHandoffs(p.day, key)
		if reprice {
			for _, s := range c.st.Devices {
				s.Usage.repriceMonth(key, c.st.BillingDay)
			}
		}
	}
	if c.st.BillingDay != billing.day || c.st.BillingSource != billing.source {
		c.viewMu.Lock()
		c.st.BillingDay, c.st.BillingSource = billing.day, billing.source
		c.viewMu.Unlock()
		c.dirty = true
	}
	// 换主的计数缺口比账期变动更具体，须在重算月账之后记录。
	if devs != nil {
		c.invalidateMovedIPsLocked(devs)
	}
	for mac, o := range devs {
		// 旧表没有行级时间。已知起点和新文件分居日界两侧时，
		// 把增量留给下一日，不用设备在线时限截断。首读只建立起点。
		if o.observed == 0 && o.fileStamp > p.now.UnixNano() {
			end := tzlocal.DayStart(p.now, 1).UnixNano()
			if s := c.st.Devices[mac]; s != nil && s.Usage.HavePrev && s.Usage.PrevSampleNS < end && o.fileStamp >= end {
				o.observed = -1
			}
		}
		missing := !o.hasCnt || o.observed < 0
		if limitSkipMAC(mac) || missing && (!o.online || o.binding == "") {
			continue
		}
		if !o.online && c.policies[mac] == nil && c.st.Devices[mac] == nil {
			continue
		}
		s := c.devState(mac)
		if o.online {
			s.LastSeen = p.now.Unix()
		}
		u := &s.Usage
		before := *u
		if missing {
			u.rollover(p.dayKey, p.monthKey, p.day, month)
			u.waitForCounter(o)
		} else {
			// 重启后可能仍是校时前的旧快照。已作废的基线只能由新实测重建。
			if !before.HavePrev && before.PrevSampleNS > 0 && o.observed > 0 && p.now.Unix()-o.observed > 60 {
				continue
			}
			u.addObserved(o, p.dayKey, p.monthKey, p.day, month, p.now.Unix())
		}
		if *u == before {
			continue
		}
		// 首轮零读数是差分的唯一起点。仅在首次建立时提交，不缩短常规写入间隔。
		first := !before.HavePrev && u.HavePrev
		if first && (globalOn || c.policies[mac] != nil) || u.needsCheckpoint(before, day) {
			c.dirty = true
		} else if first {
			c.pendingZero = true
		}
		// 换区时设备表可能暂缺，旧区间的首笔增量晚于历史刷新。
		if c.histIssue == "" && c.historyMonthCurrent(p.monthKey, p.month) && u.monthCounterUnverified(month) {
			if _, seen := c.histMonSplit[mac]; !seen {
				c.histIssue = unverifiedPeriod
			}
		}
		c.histRevision++
		c.usageDirty = true
	}
	for _, s := range c.st.Devices {
		before := s.Usage
		s.Usage.rollover(p.dayKey, p.monthKey, p.day, month)
		s.Usage.bindHistoryStarts(day, month)
		if s.Usage != before {
			c.usageDirty = true
		}
	}
	c.pruneDailyRolloverLocked(p, devs)
	c.enforceDeviceCapLocked(devs, globalOn)
	want := len(c.policies) > 0 || globalOn || p.now.Sub(c.usageMonthAt) < limitUsageMonthKeep
	c.refreshHistoryLocked(p, want)
}

// 调用前已对全表结转，存在策略时 refreshHistoryLocked 保证历史属于本轮账期。
// 此处只读同一账期的快照，未启用配额的设备无需再访问月账。
func (c *limitCtl) decideQuotaLocked(p *policyPeriod, mac string, s *ctlDevState, pol *devicePolicy, sim bool) quotaDecision {
	q := pol.Quota
	if q == nil {
		return quotaDecision{}
	}
	day, month := p.day.Unix(), p.month.Unix()
	u, credit := &s.Usage, c.histCredits[mac]
	history := quotaAmount{day: c.histDay[mac], month: c.histMon[mac]}
	used := credit.combined(u.quotaAt(p.day, month), history)
	d := evalQuota(q, used.day, used.month)
	if sim {
		return d
	}

	_, knownDay := c.histDay[mac]
	_, knownMonth := c.histMonSplit[mac]
	monthFailed := c.histIssue != "" && c.histIssue != unverifiedPeriod
	dayShift := credit.dayMissing || u.dayFloorOutside(day) || u.dayCounterOutside(day) && (!knownDay || c.histDayIssue)
	monthShift := credit.monthMissing || u.monthFloorOutside(month) || u.monthCounterUnverified(month) && (!knownMonth || monthFailed)
	dayIssue := q.DailyGB > 0 && (c.histDayIssue || dayShift || u.DayGap != "")
	monthIssue := q.MonthlyGB > 0 && (monthFailed || monthShift || u.MonthGap != "")
	if !dayIssue && !monthIssue {
		return d
	}

	d.historyStatus, d.historyReason = "unavailable", c.histIssue
	if d.historyReason == "" && q.DailyGB > 0 {
		d.historyReason = u.DayGap
	}
	if d.historyReason == "" && q.MonthlyGB > 0 {
		d.historyReason = u.MonthGap
	}
	if d.historyReason == "" {
		d.historyReason = unverifiedPeriod
	}
	if q.DailyGB > 0 && used.day > 0 || q.MonthlyGB > 0 && used.month > 0 {
		d.historyStatus = "partial"
	}
	d.keepDay, d.keepMonth = s.keepConfirmedQuota(p, pol,
		dayShift || c.histDayIssue && u.HistDay == 0,
		monthShift || monthFailed && u.HistMonthRx == 0 && u.HistMonthTx == 0)
	if d.preserved() || d.state == "ok" {
		d.state = "unknown"
	}
	return d
}

func (c *limitCtl) applyPoliciesLocked(p *policyPeriod, devs map[string]devObs, obs map[string]limitObservation, view map[string]limitView) bool {
	// 删除策略后尚未还原的设备也须参与本轮。
	keys := make([]string, 0, len(c.policies))
	for mac := range c.policies {
		keys = append(keys, mac)
	}
	for mac, s := range c.st.Devices {
		if !s.pendingOverride() {
			continue
		}
		if _, has := c.policies[mac]; !has {
			keys = append(keys, mac)
		}
	}
	sort.Strings(keys)
	var simInfo map[string]simLimitInfo
	if slices.ContainsFunc(keys, limitSkipMAC) {
		simInfo = simLimitInfos(c.hncDir, p.now, p.month)
	}

	var notify bool
	suppressed := len(keys) > 0 && cleanupRulesSuppressed(c.hncDir)
	for _, mac := range keys {
		pol := c.policies[mac]
		if pol == nil {
			pol = &devicePolicy{}
		}
		sim, online := limitSkipMAC(mac), devs[mac].online
		o := obs[mac]
		var s *ctlDevState
		if sim {
			// 模拟设备只用临时快照预览，不落状态、不执行、不通知。
			si := simInfo[mac]
			s = &ctlDevState{Base: si.Base, Usage: usageAcc{DayBytes: si.Day, MonthBytes: si.Month}}
		} else {
			s = c.devState(mac)
			if obs != nil && s.observeRule(o, "") {
				c.dirty = true
			}
		}

		d := c.decideQuotaLocked(p, mac, s, pol, sim)
		exceeded, preserved := d.overDay || d.overMonth, d.preserved()
		verdict := quotaVerdictOf(pol.Quota, exceeded || preserved)
		eff := effectiveRule(s.Base, verdict, pol.Schedule, p.now)
		if !sim {
			// 站内告警先于执行。规则暂缺仍可记账、告警，但不能采纳手动值或确认执行。
			if d.overDay && c.maybeAlert(mac, s, pol.Quota, p, &d, "daily") {
				notify = true
			}
			if d.overMonth && c.maybeAlert(mac, s, pol.Quota, p, &d, "monthly") {
				notify = true
			}
			if obs != nil {
				o = c.applyGoalLocked(mac, s, eff.Rule, o, online, suppressed, p.now)
				if s.updateQuotaReceipt(pol.Quota, eff, p, &d, o) {
					c.dirty = true
				}
			}
		}
		v := limitView{goal: eff.Rule, Effective: effView(eff)}
		v.setDefinition(pol)
		if q := v.Quota; q != nil {
			q["history_status"], q["history_reason"], q["preserved"] = d.historyStatus, d.historyReason, preserved
			q["used_today"], q["used_month"] = d.usedDay, d.usedMonth
			q["state"], q["exceeded_period"], q["triggered"] = d.state, d.period, exceeded && eff.Reason == "quota"
			q["billing_day"], q["month_start"] = c.st.BillingDay, p.month.Unix()
		}
		if v.Schedule != nil {
			v.Schedule["active_window_index"] = eff.WindowIndex
		}
		if sim {
			v.simulatedOutcome()
		} else {
			v.policyOutcome(s, o, obs != nil, online)
		}
		view[mac] = v
	}
	return notify
}

// 先取消已过期的失败重试，再区分真正需要下发的差异和等待补挂的手动上行目标。
func (c *limitCtl) applyGoalLocked(mac string, s *ctlDevState, goal limitRule, o limitObservation, online, suppressed bool, now time.Time) limitObservation {
	if !s.Adopted {
		return o
	}
	changed := goal != s.LastDesired || goal != s.LastObserved
	if !changed && s.LastTried != goal && s.LastApplyStatus != "" {
		s.resetAttempt()
		c.dirty = true
	}
	if o.TargetUpKbit > 0 {
		// 时段若仅需保留下行，也要撤掉旧上行目标，避免补挂覆盖时段。
		changed = goal != o.manualRule()
	}
	if changed && !suppressed && c.retryAllowed(s, goal, now) {
		return c.reconcile(mac, s, goal, o, online, now)
	}
	return o
}

func kbitToMbps(k int) float64 { return float64(k) / 1000 }

// effView 发布「计算目标」(策略想要的结果), 不是内核实测。
// HNC-04: 是否真的生效由调用方追加的 apply_state / applied / verified / pending_sync / observed 表达。
func effView(e effectiveResult) map[string]interface{} {
	return map[string]interface{}{
		"down_mbps":        kbitToMbps(e.Rule.DownKbit),
		"up_mbps":          kbitToMbps(e.Rule.UpKbit),
		"blocked":          e.Rule.Blocked,
		"reason":           e.Reason,
		"schedule_blocked": e.ScheduleBlocked,
		"quota_blocked":    e.QuotaBlocked,
	}
}

// 自动策略走与 WebUI 同一条动作链路; 抽成变量便于单测替换(生产路径不变)。
var (
	limitActRuleSet   = actionRuleSetForPolicy
	limitActRuleClear = actionRuleClear
	limitActBLAdd     = actionBLAdd
	limitActBLDel     = actionBLDel
)

// applyResult 一次策略落地的结构化结果(HNC-03/04/08)。
// 触发(超额) ≠ 目标(effectiveRule) ≠ 下发(apply) ≠ 核验(读回), 四层必须分开表达:
// 调用方不能只看「有没有报错」, 还要看是已下发 / 已核验 / 部分生效 / 待同步 / 不支持 / 失败。
type applyResult struct {
	Status string            // actionStatus*(applied|verified|partial|pending_sync|unsupported|failed)
	Steps  map[string]string // block / limit / up / down / v4_block / v6_block … → actionStep*
	Err    error             // 未满足目标时的原因(部分生效也算)
}

// applyStatusRank 结论严重度: 数字越大越「没完成」, 多个动作取最差。
func applyStatusRank(st string) int {
	switch st {
	case actionStatusVerified:
		return 1
	case actionStatusApplied:
		return 2
	case actionStatusPendingSync:
		return 3
	case actionStatusPartial:
		return 4
	case actionStatusUnsupported:
		return 5
	case actionStatusFailed:
		return 6
	default:
		return 0
	}
}

// stepsText 把步骤表拼成可读文本(日志 / 错误详情用)。
func stepsText(steps map[string]string) string {
	if len(steps) == 0 {
		return "unknown"
	}
	keys := make([]string, 0, len(steps))
	for k := range steps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+steps[k])
	}
	return strings.Join(parts, ",")
}

// 失败重试: 指数退避(30s 起, 15min 封顶); 快速重试有上限(limitApplyMaxRetries),
// 之后退到 15 分钟一次的慢速探测 —— 既不每轮都写内核, 也不永久放弃策略。
const (
	limitApplyMaxRetries = 5
	limitApplyRetryBase  = 30 * time.Second
	limitApplyRetryMax   = 15 * time.Minute
	limitApplyPendingGap = 30 * time.Second
	applyStateSimulated  = "simulated" // 模拟设备: 只算视图, 不下发
)

func applyRetryDelay(retryCount int) time.Duration {
	if retryCount <= 0 {
		return 0
	}
	d := limitApplyRetryBase
	for i := 1; i < retryCount; i++ {
		d *= 2
		if d >= limitApplyRetryMax {
			return limitApplyRetryMax
		}
	}
	return d
}

// retryAllowed 决定本轮是否还要为 desired 再下发一次。
// 目标变了立即重试; 待同步只做轻量节流; 失败按退避, 快速重试有上限, 之后慢速探测。
func (c *limitCtl) retryAllowed(s *ctlDevState, desired limitRule, now time.Time) bool {
	if s.LastApplyStatus == "" || appliedStatus(s.LastApplyStatus) || s.LastTried != desired || s.LastApplyAt <= 0 {
		return true
	}
	// 同一进程按经过时长退避，开机时长还计入休眠。重启后只用可信墙钟重建一次。
	since := max(c.guard.lastMono-s.lastApplyMono, c.guard.lastBoot-s.lastApplyBoot)
	if s.lastApplyMono == 0 && s.lastApplyBoot == 0 {
		since = max(0, now.Sub(time.Unix(s.LastApplyAt, 0)))
		s.lastApplyMono, s.lastApplyBoot = c.guard.lastMono-since, c.guard.lastBoot-since
	}
	if s.LastApplyAt > now.Unix() {
		s.LastApplyAt = now.Add(-since).Unix()
		c.dirty = true
	}
	if s.LastApplyStatus == actionStatusPendingSync {
		return since >= limitApplyPendingGap
	}
	if s.RetryCount >= limitApplyMaxRetries {
		return since >= limitApplyRetryMax
	}
	return since >= applyRetryDelay(s.RetryCount)
}

// reconcile 把 desired 落地。离线设备只做黑名单变化(apply_device_rule.sh limit
// 需要在线 IP), 限速部分待上线后下一轮再做。无论成败都刷新 LastObserved,
// 防止"半生效"被下一轮误判为外部修改。调用方持 actionMu + mu。
//
// HNC-04: 记录结构化结论; 未满足目标(失败 / 部分生效 / 待同步)时不刷新 LastDesired,
// 由 tick 的 retryAllowed 决定何时重试, 视图据此区分「策略触发了」和「目标真的生效了」。
func (c *limitCtl) reconcile(mac string, s *ctlDevState, desired limitRule, obs limitObservation, online bool, now time.Time) limitObservation {
	cur := s.LastObserved
	target := desired
	offlinePending := false
	if !online && !cur.sameLimit(desired) {
		target = limitRule{DownKbit: cur.DownKbit, UpKbit: cur.UpKbit, Blocked: desired.Blocked}
		offlinePending = true
	}
	res := applyResult{Status: actionStatusApplied}
	attempted := false
	// 配置可能已写入而内核只完成了一部分。失败方向从上一次成功值重新下发，
	// 否则 applyViaActions 会把同值配置当作无需操作。已确认成功的方向无需重写。
	from := cur
	retryLimitWhenOnline := false
	if s.LastTried == desired && (s.LastErr != "" || applyStatusRank(s.LastApplyStatus) >= applyStatusRank(actionStatusPartial) || s.LastApplySteps["retry_limit"] == actionStepPending) {
		completed := func(k string) bool {
			v := s.LastApplySteps[k]
			return v == actionStatusApplied || v == actionStatusVerified
		}
		if !completed("block") && cur.Blocked == target.Blocked {
			from.Blocked = s.LastDesired.Blocked
		}
		if !online && !completed("limit") && !s.LastDesired.sameLimit(desired) {
			// 设备离线时保留未完成的方向，不能因为配置落盘就把状态升级为已应用。
			offlinePending = true
			retryLimitWhenOnline = true
		}
		if online && !completed("limit") && cur.sameLimit(target) {
			from.DownKbit, from.UpKbit = s.LastDesired.DownKbit, s.LastDesired.UpKbit
		}
	}
	if offlinePending || (obs.Pending && cur.sameLimit(desired)) {
		// 限速规则尚未落实时不要先撤掉上一时段的封锁。
		if cur.Blocked && !desired.Blocked {
			target.Blocked = true
			from.Blocked = true
		}
	}
	if online && obs.TargetUpKbit > 0 && cur.sameLimit(target) && obs.TargetUpKbit != target.UpKbit {
		from.UpKbit = obs.TargetUpKbit
	}
	if target != from {
		// 先持久化手动基线、变更前的真实配置与目标。即使进程死在两次
		// 写入之间，重启时也能区分未完成的覆盖操作和用户手动编辑。
		s.Applying = &target
		s.LastTried, s.LastApplyStatus, s.LastApplySteps = desired, actionStatusPartial, nil
		s.LastApplyAt = now.Unix()
		c.dirty = true
		if err := c.saveStateLocked(now, true); err != nil {
			s.Applying = nil
			res = applyResult{Status: actionStatusFailed, Steps: map[string]string{"checkpoint": actionStepFailed}, Err: fmt.Errorf("未能保存手动基线，已暂停自动覆盖：%w", err)}
		} else {
			res = c.apply(mac, from, target)
			if fresh, _, ok := readPolicyRules(c.hncDir); ok {
				obs = fresh[mac]
				s.LastObserved = obs.Rule
				s.LastTargetUpKbit = obs.TargetUpKbit
				s.Applying = nil
				if res.Err == nil && res.Status != actionStatusPendingSync && res.Status != actionStatusPartial && obs.Rule != target {
					res.Status, res.Err = actionStatusPartial, fmt.Errorf("动作执行后规则与目标不一致")
				}
			} else {
				res.Status, res.Err = actionStatusPartial, fmt.Errorf("动作执行后未能读回设备规则")
			}
		}
		attempted = true
	}
	if res.Status == "" {
		res.Status = actionStatusApplied
	}
	if res.Err == nil && applyStatusRank(res.Status) >= applyStatusRank(actionStatusPartial) {
		res.Err = fmt.Errorf("incomplete apply: %s", res.Status)
	}
	if res.Err != nil && (res.Status == actionStatusApplied || res.Status == actionStatusVerified) {
		res.Status = actionStatusFailed
	}
	if (offlinePending || obs.Pending) && res.Err == nil {
		// 限速部分等上线后补挂, 或配置里仍是待同步预设: 目标没有完全落地, 不能当成功。
		res.Status = actionStatusPendingSync
		if res.Steps == nil {
			res.Steps = map[string]string{}
		}
		res.Steps["limit"] = actionStepPending
		if retryLimitWhenOnline {
			res.Steps["retry_limit"] = actionStepPending
		}
	}
	switch {
	case attempted:
		s.LastApplyStatus, s.LastApplySteps, s.LastApplyAt = res.Status, res.Steps, now.Unix()
		s.lastApplyMono, s.lastApplyBoot = c.guard.lastMono, c.guard.lastBoot
		s.LastTried = desired
	case res.Status == actionStatusPendingSync:
		if s.LastApplyStatus == actionStatusPendingSync && s.LastTried == desired && s.LastErr == "" && s.LastApplySteps["retry_limit"] == res.Steps["retry_limit"] {
			return obs
		}
		// 纯离线等待不更新时间戳。上线后可立即执行，等待期间不重复落盘。
		s.LastTried, s.LastApplyAt = desired, 0
		s.LastApplyStatus, s.LastApplySteps = actionStatusPendingSync, res.Steps
	default:
		// 本轮无需下发: 配置已等于目标, 按已下发处理(不把已核验降级)。
		if s.LastApplyStatus != actionStatusVerified {
			s.LastApplyStatus = actionStatusApplied
		}
	}
	switch {
	case res.Err != nil:
		s.LastErr = res.Err.Error()
		s.RetryCount++
		c.logOnce(mac, "apply failed: "+s.LastErr)
	case res.Status == actionStatusPendingSync:
		s.LastErr = ""
		s.RetryCount = 0
		if offlinePending {
			c.logOnce(mac, "device offline; limit change pending")
		} else {
			c.logOnce(mac, "apply pending sync: "+stepsText(res.Steps))
		}
	default:
		s.LastErr = ""
		s.RetryCount = 0
		s.LastDesired = desired
		c.logOnce(mac, "")
		log.Printf("limitctl: %s applied down=%dkbit up=%dkbit blocked=%v status=%s", mac, desired.DownKbit, desired.UpKbit, desired.Blocked, res.Status)
	}
	c.dirty = true
	// 本轮末统一保存结果，下个实际动作的预写也会包含之前的结果。
	return obs
}

func kbitRateStr(k int) string {
	if k <= 0 {
		return "0"
	}
	return strconv.Itoa(k) + "kbit"
}

// applyViaActions 与 WebUI 同一条链路(调用方已持 actionMu)。
// 顺序: 要封 → 先封再改速; 要解封 → 先改速再解封。
//
// HNC-03/04: 不再只看 ok —— 逐个动作消费 status/steps, 把「部分生效 / 待同步 / 不支持」
// 如实带回 reconcile, 避免自动策略把没落地的目标当成已完成。
func (c *limitCtl) applyViaActions(mac string, from, to limitRule) applyResult {
	p := map[string]string{"mac": mac}
	out := applyResult{Steps: map[string]string{}}
	var firstErr error
	okOps := 0
	worst := ""
	run := func(name, key string, f func(string, map[string]string) actionResp, params map[string]string) error {
		r := f(c.hncDir, params)
		auditLog(c.hncDir, limitAuditTID, name, params, map[bool]string{true: "ok", false: "error"}[r.OK], r.Error+" "+r.Detail)
		st := r.Status
		if st == "" {
			st = map[bool]string{true: actionStatusApplied, false: actionStatusFailed}[r.OK]
		}
		if applyStatusRank(st) > applyStatusRank(worst) {
			worst = st
		}
		if key != "" {
			out.Steps[key] = st
		}
		for k, v := range r.Steps {
			out.Steps[k] = v
		}
		if !r.OK {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %s %s", name, r.Error, strings.TrimSpace(r.Detail))
			}
			return firstErr
		}
		if st == actionStatusPartial {
			// ok=true 但只完成了一部分(例如上行不支持): 不能当成功。
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: partial (%s)", name, stepsText(r.Steps))
			}
			return firstErr
		}
		okOps++
		return nil
	}
	setLimit := func() error {
		if from.sameLimit(to) {
			return nil
		}
		if to.DownKbit == 0 && to.UpKbit == 0 {
			return run("rule_clear", "limit", limitActRuleClear, p)
		}
		return run("rule_set", "limit", limitActRuleSet, map[string]string{
			"mac": mac, "rate_down": kbitRateStr(to.DownKbit), "rate_up": kbitRateStr(to.UpKbit)})
	}
	switch {
	case to.Blocked && !from.Blocked:
		if err := run("bl_add", "block", limitActBLAdd, p); err != nil {
			break // 封锁没落地就不要再改速
		}
		_ = setLimit()
	case !to.Blocked && from.Blocked:
		if err := setLimit(); err != nil || (!from.sameLimit(to) && !appliedStatus(out.Steps["limit"])) {
			out.Steps["block"] = actionStepPending
			break
		}
		if !from.sameLimit(to) {
			// 只有动作回执与配置读回一致才可撤掉旧封锁。待补挂和策略
			// 尚未满足时继续断网，并保留原因供用户处理。
			obs, _, ok := readPolicyRules(c.hncDir)
			o := obs[mac]
			if !ok || !o.Rule.sameLimit(to) || o.Pending || o.TargetUpKbit > 0 {
				out.Steps["block"] = actionStepPending
				out.Steps["limit"] = actionStatusPartial
				firstErr = fmt.Errorf("限速尚未完整写入，暂时保留原封锁")
				break
			}
		}
		_ = run("bl_del", "block", limitActBLDel, p)
	default:
		_ = setLimit()
	}
	switch {
	case firstErr != nil:
		out.Err = firstErr
		switch {
		case okOps > 0 || worst == actionStatusPartial:
			out.Status = actionStatusPartial
		case worst == actionStatusUnsupported:
			out.Status = actionStatusUnsupported
		default:
			out.Status = actionStatusFailed
		}
	case worst == "":
		out.Status = actionStatusApplied
	default:
		out.Status = worst
	}
	// 补挂完成后可能只执行了解封；即使解封已经核验，也不能顺便
	// 把此前仅下发的限速说成已核验。
	if out.Status == actionStatusVerified && !to.Blocked && (to.DownKbit != 0 || to.UpKbit != 0) && out.Steps["limit"] != actionStatusVerified {
		out.Status = actionStatusApplied
	}
	return out
}

// maybeAlert 写入站内告警，成功时才请求锁外系统通知。详情不传给系统通知器。
func (c *limitCtl) maybeAlert(mac string, s *ctlDevState, q *quotaPolicy, p *policyPeriod, d *quotaDecision, period string) bool {
	key, alerted, used, limGB, label := p.dayKey, &s.AlertedDay, d.usedDay, q.DailyGB, "今日"
	if period == "monthly" {
		key, alerted, used, limGB, label = p.monthKey, &s.AlertedMonth, d.usedMonth, q.MonthlyGB, "本计费月"
	}
	if *alerted == key {
		return false
	}
	acfg := alert.NewConfig(c.hncDir)
	uc := alert.LoadConfig(acfg.AlertsConfigPath)
	if !uc.Enabled {
		return false
	}
	act := "限速"
	if q.Action == "block" {
		act = "断网"
	}
	a := alert.Alert{
		ID:     fmt.Sprintf("device_quota_%s_%s_%s", strings.ReplaceAll(mac, ":", ""), period, strings.ReplaceAll(key, "-", "")),
		Ts:     p.now.Unix(),
		Kind:   "device_quota",
		MAC:    mac,
		Detail: fmt.Sprintf("%s %s流量 %.2f GB 已超出配额 %.2f GB，策略目标为%s，执行结果见设备详情", mac, label, float64(used)/bytesPerGB, limGB, act),
		Extra: map[string]interface{}{
			"period":      period,
			"period_key":  key,
			"used_bytes":  used,
			"quota_bytes": uint64(limGB * bytesPerGB),
			"action":      q.Action,
		},
	}
	added, err := alert.AppendQuota(acfg, &p.quotaAlerts, a)
	if err != nil {
		return false
	}
	*alerted = key
	c.dirty = true
	return added
}

// ── actions ──────────────────────────────────────────────────

func parseNonNegFloat(s string, max float64) (float64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > max {
		return 0, fmt.Errorf("must be a number in [0, %g]", max)
	}
	return f, nil
}

// 历史文件与手动规则允许到 maxRateKbit。新增配额和时段仍遵循 API 的
// 十进制 10000 Mbps 上限，不因本次校验收紧丢弃既有配置。
func validRateMbps(f float64) bool {
	return f == 0 || (f*1000 >= minRateKbit && f*1000 <= maxRateKbit)
}

func policyMAC(hncDir string, p map[string]string) (string, *actionResp) {
	mac := strings.ToLower(strings.TrimSpace(p["mac"]))
	if !macRE.MatchString(mac) {
		return "", &actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	if isProtectedMAC(hncDir, mac) {
		return "", &actionResp{OK: false, Error: "protected mac", Detail: "cannot set policy on host/broadcast/null mac"}
	}
	return mac, nil
}

// actionQuotaSet params: mac, daily_gb, monthly_gb, action(throttle|block),
// throttle_mbps(默认 1), throttle_up_mbps(可选, 默认 throttle_mbps/2)。
func (c *limitCtl) actionQuotaSet(p map[string]string) actionResp {
	if c == nil {
		return actionResp{OK: false, Error: "unavailable"}
	}
	mac, bad := policyMAC(c.hncDir, p)
	if bad != nil {
		return *bad
	}
	daily, err := parseNonNegFloat(p["daily_gb"], 1e6)
	if err != nil {
		return actionResp{OK: false, Error: "bad params", Detail: "daily_gb " + err.Error()}
	}
	monthly, err := parseNonNegFloat(p["monthly_gb"], 1e7)
	if err != nil {
		return actionResp{OK: false, Error: "bad params", Detail: "monthly_gb " + err.Error()}
	}
	if !validQuotaSize(daily, monthly) {
		return actionResp{OK: false, Error: "bad params", Detail: "at least one quota must be enabled and any positive quota must be >= 1 byte"}
	}
	act := strings.TrimSpace(p["action"])
	if act == "" {
		act = "throttle"
	}
	if act != "throttle" && act != "block" {
		return actionResp{OK: false, Error: "bad params", Detail: "action must be throttle|block"}
	}
	tdn, err := parseNonNegFloat(p["throttle_mbps"], 10000)
	if err != nil || !validRateMbps(tdn) {
		return actionResp{OK: false, Error: "bad params", Detail: "throttle_mbps must be 0 or 0.064-10000"}
	}
	tup, err := parseNonNegFloat(p["throttle_up_mbps"], 10000)
	if err != nil || !validRateMbps(tup) {
		return actionResp{OK: false, Error: "bad params", Detail: "throttle_up_mbps must be 0 or 0.064-10000"}
	}
	if tdn == 0 {
		tdn = float64(defThrottleDownKb) / 1000
		if tup == 0 {
			tup = float64(defThrottleUpKb) / 1000
		}
	}
	if tup == 0 {
		// 先换算为整数 kbit/s，再按一半向最近整数取整，避免 1.001
		// 的二进制浮点值把 500.5 kbit/s 错误舍为 500。
		tup = kbitToMbps(max((mbpsToKbit(tdn)+1)/2, minRateKbit))
	}
	q := &quotaPolicy{
		DailyGB: daily, MonthlyGB: monthly, Action: act,
		ThrottleDownMbps: kbitToMbps(mbpsToKbit(tdn)), ThrottleUpMbps: kbitToMbps(mbpsToKbit(tup)),
	}
	return c.editPolicy(mac, p, true, devicePolicy{Quota: q})
}

func (c *limitCtl) actionQuotaClear(p map[string]string) actionResp {
	return c.clearPolicy(p, true)
}

func (c *limitCtl) actionScheduleClear(p map[string]string) actionResp {
	return c.clearPolicy(p, false)
}

func (c *limitCtl) clearPolicy(p map[string]string, quota bool) actionResp {
	if c == nil {
		return actionResp{OK: false, Error: "unavailable"}
	}
	mac := strings.ToLower(strings.TrimSpace(p["mac"]))
	if !macRE.MatchString(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	return c.editPolicy(mac, p, quota, devicePolicy{})
}

// 每次仅编辑配额或时段，传入空定义表示清除所选项。检查版本、保存、回滚和发布均在同一把锁下。
func (c *limitCtl) editPolicy(mac string, p map[string]string, quota bool, edit devicePolicy) actionResp {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear := edit.Quota == nil && edit.Schedule == nil
	if clear && c.fileIssue != "" {
		return actionResp{Error: "unavailable", Detail: c.fileIssue}
	}
	pol := c.policies[mac]
	versions := revisionsOf(pol)
	rev := versions.schedule
	if quota {
		rev = versions.quota
	}
	if bad := checkPolicyRevision(p, rev); bad != nil {
		return *bad
	}
	if pol == nil {
		if clear {
			return actionResp{OK: true, Detail: "nothing to clear"}
		}
		pol = &devicePolicy{}
	}
	saved := *pol
	if quota {
		pol.Quota = edit.Quota
	} else {
		pol.Schedule = edit.Schedule
	}
	if pol.Quota == nil && len(pol.Schedule) == 0 {
		delete(c.policies, mac)
	} else {
		c.policies[mac] = pol
	}

	var err error
	detail := "cleared"
	dropOnFailure := false
	if q := edit.Quota; q != nil {
		detail = "quota saved"
		dropOnFailure = saved.Quota == nil && len(saved.Schedule) == 0
		// 相同配置重存保持代次。删除后重建或改动限额、处置不得复用旧回执。
		if saved.Quota != nil {
			q.Revision = saved.Quota.Revision
		}
		if saved.Quota == nil || *saved.Quota != *q {
			q.Revision = rand.Text()
		}
		// 首次启用前的零读数可能只在内存中。带上待保存的策略才能保留这条基线。
		if s := c.st.Devices[mac]; saved.Quota == nil && s != nil && s.Usage.HavePrev && !s.Usage.hasBytes() {
			err = c.saveStateLocked(time.Now(), true)
		}
	} else if edit.Schedule != nil {
		detail = "schedule saved"
		dropOnFailure = saved.Schedule == nil && saved.Quota == nil
	}
	if err == nil {
		err = c.savePoliciesLocked()
	}
	if err != nil {
		*pol = saved
		if dropOnFailure {
			delete(c.policies, mac)
		} else {
			c.policies[mac] = pol
		}
		return actionResp{Error: "write failed", Detail: err.Error()}
	}
	published := c.policySavedLocked(mac)
	reply := actionResp{OK: true, Detail: detail}
	if quota {
		reply.QuotaRevision = editorRevision(published.quota)
	}
	return reply
}

// parseWindows 校验 schedule_set 的 windows JSON。
func parseWindows(raw string) ([]schedWindow, error) {
	var ws []schedWindow
	// 旧持久文件可能保存了 nil 的星期列表。新请求须省略 days 或使用数组。
	if err := jsonv2.Unmarshal([]byte(raw), &ws, scheduleJSON); err != nil {
		return nil, fmt.Errorf("windows must be a JSON array: %v", err)
	}
	for i, w := range ws {
		if w.DownMbps > 10000 || w.UpMbps > 10000 {
			return nil, fmt.Errorf("window %d: down_mbps/up_mbps must be <= 10000", i)
		}
	}
	return validateWindows(ws)
}

func validateWindows(ws []schedWindow) ([]schedWindow, error) {
	if len(ws) == 0 {
		return nil, fmt.Errorf("windows empty (use schedule_clear)")
	}
	if len(ws) > maxScheduleWindows {
		return nil, fmt.Errorf("at most %d windows", maxScheduleWindows)
	}
	for i := range ws {
		w := &ws[i]
		if !hhmmRe.MatchString(w.Start) || !hhmmRe.MatchString(w.End) {
			return nil, fmt.Errorf("window %d: start/end must be HH:MM", i)
		}
		seen := map[int]bool{}
		days := []int{}
		for _, d := range w.Days {
			if d < 0 || d > 6 {
				return nil, fmt.Errorf("window %d: days must be 0-6", i)
			}
			if !seen[d] {
				seen[d] = true
				days = append(days, d)
			}
		}
		sort.Ints(days)
		w.Days = days
		if !validRateMbps(w.DownMbps) || !validRateMbps(w.UpMbps) || w.DownMbps < 0 || w.UpMbps < 0 {
			return nil, fmt.Errorf("window %d: down_mbps/up_mbps must be 0 or 0.064-10000", i)
		}
		w.DownMbps = kbitToMbps(mbpsToKbit(w.DownMbps))
		w.UpMbps = kbitToMbps(mbpsToKbit(w.UpMbps))
	}
	return ws, nil
}

// actionScheduleSet params: mac, windows(JSON 数组字符串)。
func (c *limitCtl) actionScheduleSet(p map[string]string) actionResp {
	if c == nil {
		return actionResp{OK: false, Error: "unavailable"}
	}
	mac, bad := policyMAC(c.hncDir, p)
	if bad != nil {
		return *bad
	}
	ws, err := parseWindows(p["windows"])
	if err != nil {
		return actionResp{OK: false, Error: "bad params", Detail: err.Error()}
	}
	return c.editPolicy(mac, p, false, devicePolicy{Schedule: ws})
}

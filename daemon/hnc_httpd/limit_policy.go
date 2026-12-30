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
//     换口时重建基线，同一归属内计数器回退仍按“复位后新增 = cur”计。
//     另每 15 分钟用 run/stats.YYYYMMDD.jsonl(DPI 15min 增量, /api/usage_month
//     同源)求同窗口合计作为下限: used = max(自有累加, DPI 合计),
//     补上 httpd 停机期间漏掉的量, 两者取 max 不会重复计。
//   - 周期: 日 = 本地零点; 月 = 与本月流量共用的结算日 billing_day(缺省 1, 超出当月
//     天数取月末)。本地时区由 main.go 的 tzlocal 设置到 time.Local。
//   - 模拟设备(MAC 前缀 02:5e:00)永不进入 apply / 用量统计。
package main

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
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
	Rule        limitRule
	Reason      string // manual | schedule | quota | block
	WindowIndex int    // 当前命中的时段下标, -1 = 无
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
	return effectiveResult{Rule: r, Reason: reason, WindowIndex: idx}
}

// evalQuota 返回 state(ok|warn|exceeded)、是否超限、超限周期(daily|monthly)。
func evalQuota(q *quotaPolicy, usedDay, usedMonth uint64) (string, bool, string) {
	if q == nil {
		return "ok", false, ""
	}
	dayLim := uint64(q.DailyGB * bytesPerGB)
	monLim := uint64(q.MonthlyGB * bytesPerGB)
	if dayLim > 0 && usedDay >= dayLim {
		return "exceeded", true, "daily"
	}
	if monLim > 0 && usedMonth >= monLim {
		return "exceeded", true, "monthly"
	}
	if (dayLim > 0 && usedDay*100 >= dayLim*quotaWarnPct) ||
		(monLim > 0 && usedMonth*100 >= monLim*quotaWarnPct) {
		return "warn", false, ""
	}
	return "ok", false, ""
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
	loc := now.Location()
	y, m := now.Year(), now.Month()
	d := billingDay
	if n := daysIn(y, m); d > n {
		d = n
	}
	start := tzlocal.DateStart(y, m, d, loc)
	if now.Before(start) {
		py, pm := y, m-1
		if pm < time.January {
			py, pm = y-1, time.December
		}
		d = billingDay
		if n := daysIn(py, pm); d > n {
			d = n
		}
		start = tzlocal.DateStart(py, pm, d, loc)
	}
	return start
}

func dayStart(now time.Time) time.Time {
	return localDayStart(now)
}

func limitSkipMAC(mac string) bool { return strings.HasPrefix(strings.ToLower(mac), limitSimPrefix) }

// ── 用量累加(计数器差分, 处理复位) ──────────────────────────

type usageAcc struct {
	HavePrev      bool   `json:"have_prev"`
	PrevSampleNS  int64  `json:"prev_sample_ns,omitempty"`
	PrevIP        string `json:"prev_ip,omitempty"`
	PrevIface     string `json:"prev_iface,omitempty"`
	MonthMeasured bool   `json:"month_measured,omitempty"`
	PrevRx        int64  `json:"prev_rx"`
	PrevTx        int64  `json:"prev_tx"`
	DayKey        string `json:"day_key"`
	DayBytes      uint64 `json:"day_bytes"`
	MonthKey      string `json:"month_key"`
	MonthBytes    uint64 `json:"month_bytes"`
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
	DayWindow      counterWindow `json:"day_window,omitzero"`
	MonthWindow    counterWindow `json:"month_window,omitzero"`
	HistDayStart   int64         `json:"hist_day_start,omitempty"`
	HistMonthStart int64         `json:"hist_month_start,omitempty"`
}

func (u usageAcc) hasBytes() bool {
	return u.DayBytes > 0 || u.MonthBytes > 0 || u.HistDay > 0 || u.HistMonthRx > 0 || u.HistMonthTx > 0
}

// rollover 进入新周期时清零对应累加。
func (u *usageAcc) rollover(dayKey, monthKey string, day, month int64) {
	// 只有跨期遗留的基线需要预先绑定新起点。初次建账而尚无增量时
	// 不写窗口凭据，否则旧版只有月总量的记录可能被误判为窗外。
	initial := func(start int64) counterWindow {
		if u.HavePrev && u.PrevSampleNS > 0 && u.PrevSampleNS/int64(time.Second) < start {
			return counterWindow{First: start}
		}
		return counterWindow{}
	}
	if u.DayKey != dayKey {
		u.DayKey, u.DayBytes, u.HistDay, u.HistDayStart = dayKey, 0, 0, 0
		u.DayWindow = initial(day)
	}
	if u.MonthKey != monthKey {
		u.MonthKey, u.MonthBytes, u.MonthRx, u.MonthTx = monthKey, 0, 0, 0
		u.HistMonthRx, u.HistMonthTx, u.HistMonthStart = 0, 0, 0
		u.MonthMeasured = false
		u.MonthWindow = initial(month)
	}
}

// add 喂入一次累计计数器读数。首次只建基线; 计数器回退视为复位, 复位后
// 新增 = 当前值。
func (u *usageAcc) add(rx, tx int64, dayKey, monthKey string) {
	u.addObserved(devObs{rx: rx, tx: tx}, dayKey, monthKey, 0, 0, 0)
}

// 应用发生在零点前、读取发生在零点后时，旧快照只更新基线。
// 正常跨日的首次新样本仍按原口径结算；跨日但未跨月时不丢本月增量。
func (u *usageAcc) addObserved(o devObs, dayKey, monthKey string, day, month, now int64) {
	u.rollover(dayKey, monthKey, day, month)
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
	if u.HavePrev && o.observed > 0 && o.observed < prev && stamp < u.PrevSampleNS {
		return
	}
	// IPv4 计数按地址，IPv6 计数会随同一 MAC 转到新地址。换址后合计
	// 回退不能证明整份计数归零，增大也可能来自新地址之前的累计。
	// 旧快照没有归属字段时沿用原差分逻辑，不冲掉已知的地址或接口。
	changed := u.PrevIP != "" && o.ip != "" && u.PrevIP != o.ip ||
		u.PrevIface != "" && o.iface != "" && u.PrevIface != o.iface
	if o.ip != "" || !u.HavePrev {
		u.PrevIP = o.ip
	}
	if o.iface != "" || !u.HavePrev {
		u.PrevIface = o.iface
	}
	if u.HavePrev && !changed && stamp != 0 && stamp == u.PrevSampleNS && rx == u.PrevRx && tx == u.PrevTx {
		return
	}
	u.PrevSampleNS = stamp
	if !u.HavePrev || changed {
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
	d := func(cur, prev int64) uint64 {
		if cur >= prev {
			return uint64(cur - prev)
		}
		return uint64(cur) // 复位
	}
	drx, dtx := d(rx, u.PrevRx), d(tx, u.PrevTx)
	u.PrevRx, u.PrevTx = rx, tx
	delta := drx + dtx
	if (o.observed == 0 || o.observed >= day) && delta <= math.MaxUint64-u.DayBytes {
		if delta != 0 {
			u.DayWindow.record(day, prev, u.DayBytes == 0, u.DayBytes, 0)
		}
		u.DayBytes += delta
	}
	if (o.observed == 0 || o.observed >= month) && delta <= math.MaxUint64-u.MonthBytes && drx <= math.MaxUint64-u.MonthRx && dtx <= math.MaxUint64-u.MonthTx {
		if delta != 0 {
			u.MonthWindow.record(month, prev, u.MonthBytes == 0, u.MonthRx, u.MonthTx)
		}
		u.MonthMeasured = true
		u.MonthBytes += delta
		u.MonthRx += drx
		u.MonthTx += dtx
	}
}

// ── 控制器 ────────────────────────────────────────────────────

type ctlDevState struct {
	Adopted      bool      `json:"adopted"`
	Base         limitRule `json:"base"`
	LastDesired  limitRule `json:"last_desired"`
	LastObserved limitRule `json:"last_observed"`
	// 仅在执行中或执行后未能读回时保留，重启后仍可识别半写入的临时规则。
	Applying         *limitRule `json:"applying,omitempty"`
	LastTargetUpKbit int        `json:"last_target_up_kbit,omitempty"`
	Usage            usageAcc   `json:"usage"`
	LastSeen         int64      `json:"last_seen,omitempty"`
	AlertedDay       string     `json:"alerted_day,omitempty"`
	AlertedMonth     string     `json:"alerted_month,omitempty"`
	LastErr          string     `json:"last_err,omitempty"`
	// HNC-04: 触发 ≠ 目标 ≠ 下发 ≠ 核验。记录最近一次落地的结构化结论, 供视图区分
	// 「已下发 / 已核验 / 部分生效 / 待同步 / 失败」, 并驱动有上限的退避重试。
	LastApplyStatus string            `json:"last_apply_status,omitempty"`
	LastApplySteps  map[string]string `json:"last_apply_steps,omitempty"`
	LastApplyAt     int64             `json:"last_apply_at,omitempty"`
	LastTried       limitRule         `json:"last_tried"`
	RetryCount      int               `json:"retry_count,omitempty"`
}

type ctlStateFile struct {
	// 保留最近一次明确的计费来源。旧版没有该字段，默认允许首次安装缺省。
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
	goal        limitRule
	observation limitObservation
	manual      *limitRule             // 本次调度保存的手动值，独立于临时策略和内核读回
	Quota       map[string]interface{} `json:"quota,omitempty"`
	Schedule    map[string]interface{} `json:"schedule,omitempty"`
	Effective   map[string]interface{} `json:"effective"`
}

type devObs struct {
	ip, iface string
	fileStamp int64
	observed  int64 // 秒。0 为旧表无时间，负值为时间损坏，计数可读但不能入账。
	online    bool
	rx, tx    int64
	hasCnt    bool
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
	savedAt      time.Time
	logged       map[string]string
	stateLoaded  bool
	fileIssue    string

	viewMu    sync.RWMutex
	viewIssue string
	view      map[string]limitView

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
		c.view = map[string]limitView{}
		c.viewMu.Unlock()
	}
	c.load()
	c.mu.Unlock()
	c.Poke()
}

func (c *limitCtl) isZeroPasserbyDevLocked(mac string, s *ctlDevState) bool {
	if s == nil {
		return true
	}
	if c.policies[mac] != nil || s.Adopted {
		return false
	}
	return !s.Usage.hasBytes()
}

func (c *limitCtl) isEvictableDevLocked(mac string, s *ctlDevState) bool {
	if s == nil {
		return true
	}
	if c.policies[mac] != nil {
		return false
	}
	if s.Adopted && (s.Base != (limitRule{}) || s.LastDesired != (limitRule{})) {
		return false
	}
	return true
}

func (c *limitCtl) pruneDailyRolloverLocked(now, ds time.Time, dayKey, monKey string, devs map[string]devObs, devsOK bool) {
	if c.lastRollDay == dayKey {
		return
	}
	if c.lastRollDay != "" {
		c.logged = map[string]string{}
	}
	c.lastRollDay = dayKey

	for mac, s := range c.st.Devices {
		if s == nil {
			delete(c.st.Devices, mac)
			delete(c.logged, mac)
			c.dirty = true
			continue
		}
		if !c.isEvictableDevLocked(mac, s) || (devsOK && devs[mac].online) {
			continue
		}
		stale := false
		if s.LastSeen > 0 {
			stale = now.Sub(time.Unix(s.LastSeen, 0)) > limitDeadDevPruneAge
		} else if s.Usage.DayKey != "" {
			if t, err := time.ParseInLocation("2006-01-02", s.Usage.DayKey, now.Location()); err == nil {
				stale = ds.Sub(t) > limitDeadDevPruneAge
			}
		}
		if stale {
			delete(c.st.Devices, mac)
			delete(c.logged, mac)
			c.dirty = true
		}
	}
	for mac, mk := range c.st.GlobalAlertWarn {
		if mk != monKey {
			delete(c.st.GlobalAlertWarn, mac)
			c.dirty = true
		}
	}
	for mac, mk := range c.st.GlobalAlertOver {
		if mk != monKey {
			delete(c.st.GlobalAlertOver, mac)
			c.dirty = true
		}
	}
}

func (c *limitCtl) enforceDeviceCapLocked(devs map[string]devObs, devsOK bool) {
	if devsOK {
		for mac, s := range c.st.Devices {
			if c.isZeroPasserbyDevLocked(mac, s) && !devs[mac].online {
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
			online:   devsOK && devs[mac].online,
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
	if err := c.checkPolicyWrite(c.policyPath()); err != nil {
		return err
	}
	return writeJSONAtomic(c.policyPath(), policyFile{Version: 1, Devices: c.policies})
}

func (c *limitCtl) saveStateLocked(now time.Time, force bool) error {
	if c.fileIssue != "" {
		return fmt.Errorf("%s", c.fileIssue)
	}
	if !force && !c.dirty && !(c.usageDirty && now.Sub(c.savedAt) >= limitStatePersist) {
		return nil
	}
	if err := c.checkPolicyWrite(c.statePath()); err != nil {
		return err
	}
	persistedDevs := make(map[string]*ctlDevState, len(c.st.Devices))
	for mac, s := range c.st.Devices {
		if c.isZeroPasserbyDevLocked(mac, s) {
			continue
		}
		persistedDevs[mac] = s
	}
	snap := ctlStateFile{
		BillingSource:   c.st.BillingSource,
		Version:         c.st.Version,
		Devices:         persistedDevs,
		GlobalAlertWarn: c.st.GlobalAlertWarn,
		GlobalAlertOver: c.st.GlobalAlertOver,
	}
	if snap.Version == 0 {
		snap.Version = 1
	}
	if err := writeJSONAtomic(c.statePath(), snap); err != nil {
		log.Printf("limitctl: save state: %v", err)
		return err
	}
	c.dirty, c.usageDirty, c.savedAt = false, false, now
	return nil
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
	if c == nil || limitSyncStopped(stop) {
		return
	}
	// 复用策略时钟，补挂不依赖 WebUI 请求，不另起后台协程或高频轮询。
	var pending pendingLimitQueue
	var vpn tun0CleanupQueue
	defer vpn.finish()
	c.tick(time.Now())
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
		c.tick(time.Now())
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
	path := filepath.Join(c.hncDir, "data", "devices.json")
	var cache *jsonFileCache
	if useCache {
		cache = c.jsonCache
	}
	raw, st, err := cache.readSnapshot(path, true)
	if err != nil {
		return nil, false
	}
	root, _ := raw.(map[string]any)
	if root == nil {
		return nil, false
	}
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
		rx, ok1 := toInt64(d["rx_bytes"])
		tx, ok2 := toInt64(d["tx_bytes"])
		if ok1 && ok2 && rx >= 0 && tx >= 0 {
			o.rx, o.tx, o.hasCnt = rx, tx, true
			if validLimitDeviceIPv4(ip) {
				o.ip = ip
			}
			if iface := strings.TrimSpace(asString(d["iface"])); isValidHotspotIfaceName(iface) {
				o.iface = iface
			}
			stamp := st.ModTime()
			o.fileStamp = stamp.UnixNano()
			// 旧版没有 last_seen 时沿用原口径。只有两个证据均早于周期
			// 才判为旧记录，不能单凭设备曾经离线就忽略实际新增计数。
			if seen, ok := toInt64(d["last_seen"]); stamped && (!ok || seen < 0 || seen > now.Unix()+5) {
				o.observed = -1
			} else if seen > 0 && stamp.Unix() > 0 {
				o.observed = max(seen, stamp.Unix())
			}
		}
		out[mac] = o
	}
	return out, true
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

// 首装和没有计费选项的旧配置默认 1 日。曾经明确指定计费日的来源
// 若整个文件暂时消失，则保留旧用量，不能默认为切换账期。新配置显式
// 设置为 1 日仍然有效。规则中的旧版结算日支持 29 至 31 日按月末截断。
func readBillingSnapshot(hncDir string, cache *jsonFileCache, previous string) billingSnapshot {
	readObject := func(path string) (map[string]any, bool) {
		// 本机套餐文件也要拒绝重名字段，避免冲突的结算日切换账期。
		raw, _, err := cache.readSnapshot(path, filepath.Base(path) == billingPhone)
		if os.IsNotExist(err) {
			return nil, true
		}
		m, ok := raw.(map[string]any)
		return m, err == nil && ok && m != nil
	}
	rules, ok := readObject(rulesFilePath(hncDir))
	if !ok || rules != nil && !validRuleContainers(rules) {
		return billingSnapshot{}
	}
	b := billingSnapshot{rules: rules}
	phone, ok := readObject(puConfigPath(hncDir))
	if !ok {
		return b
	}
	if value, has := phone["billing_day"]; has {
		b.day, b.source = checkedBillingDay(value, 28), billingPhone
		return b
	}
	if previous == billingPhone {
		return b
	}
	if value, has := rules["billing_day"]; has {
		b.day, b.source = checkedBillingDay(value, 31), billingRules
		return b
	}
	if previous == billingRules {
		return b
	}
	b.day = 1
	return b
}

func (c *limitCtl) billingSource() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.BillingSource
}

func (c *limitCtl) readBillingDay() int {
	return readBillingSnapshot(c.hncDir, c.jsonCache, c.billingSource()).day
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
	snapshot := readBillingSnapshot(hncDir, nil, "")
	if snapshot.rules == nil {
		return nil, snapshot.day, false
	}
	out, ok := policyObservations(snapshot.rules)
	if !ok {
		return nil, 0, false
	}
	return out, snapshot.day, ok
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
		_, duplicate := out[strings.ToLower(mac)]
		if d == nil || duplicate {
			return nil, false
		}
		o := limitObservation{Pending: truthy(d["limit_pending_sync"])}
		if truthy(d["limit_enabled"]) || legacyDeviceLimit(d) {
			o.Rule.DownKbit = mbpsToKbit(numOf(d["down_mbps"]))
			o.Rule.UpKbit = mbpsToKbit(numOf(d["up_mbps"]))
			o.TargetUpKbit = mbpsToKbit(numOf(d["limit_target_up_mbps"]))
		}
		out[strings.ToLower(mac)] = o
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

// tick 一轮: 用量累加 → 配额判定 → 期望规则 → 必要时 apply → 发布视图 → 锁外异步通知。
func (c *limitCtl) tick(now time.Time) {
	actionLocked := false
	if c.actionMu != nil {
		c.actionMu.Lock()
		actionLocked = true
	}
	c.mu.Lock()
	muLocked := true
	unlockAll := func() {
		if muLocked {
			c.mu.Unlock()
			muLocked = false
		}
		if actionLocked {
			c.actionMu.Unlock()
			actionLocked = false
		}
	}
	defer unlockAll()
	if c.fileIssue != "" {
		c.load()
		if c.fileIssue != "" {
			return
		}
	}

	// v5.20: 时钟不可信(开机未对时 1970/2000、RTC 过期落后高水位)→ 整轮跳过:
	// dayKey/monthKey 会错 → rollover 把当日/当月配额用量清零并落盘; 分时段窗口
	// 也会按错的时间下发。保持上一轮已下发的规则与视图不动。
	c.guard.name = "limit_policy"
	verdict := c.guard.step(c.hncDir, now)
	if verdict == clockInsane {
		return
	}

	ds := dayStart(now)
	dayKey := ds.Format("2006-01-02")
	// 允许小幅回拨不代表可以把已结算的新日重新切回昨日。只在实际
	// 跨过日界时核对高水位，按当前时区比较，正常换区和重复午夜不受影响。
	sameDay := c.lastRollDay != "" && c.lastRollDay == dayKey
	if !sameDay {
		if high := clockHighWater(c.hncDir); high > now.Unix() && time.Unix(high, 0).In(now.Location()).Format(time.DateOnly) != dayKey {
			return
		}
	}
	hasPol := c.hasActivePolicyOrOverrideLocked()
	globalOn := c.globalQuotaOnCached(sameDay && !hasPol)
	useIdleCache := sameDay && !hasPol && !globalOn

	var (
		devs       map[string]devObs
		devsOK     bool
		obs        map[string]limitObservation
		billingDay int
		rulesOK    bool
	)
	devs, devsOK = c.readDevices(useIdleCache, now)
	var cache *jsonFileCache
	if useIdleCache {
		cache = c.jsonCache
	}
	billing := readBillingSnapshot(c.hncDir, cache, c.st.BillingSource)
	billingDay, rulesOK = billing.day, billing.rules != nil
	if !useIdleCache && rulesOK {
		obs, rulesOK = policyObservations(billing.rules)
		if !rulesOK {
			billingDay = 0
		}
	}
	if billingDay == 0 {
		c.viewMu.Lock()
		if c.viewIssue == "" {
			c.viewIssue = "规则或结算日配置不可读，已暂停自动策略并保留上次用量"
			log.Printf("limitctl: %s", c.viewIssue)
		}
		c.viewMu.Unlock()
		return
	}
	if c.st.BillingSource != billing.source {
		c.st.BillingSource = billing.source
		c.dirty = true
	}
	ms := billingPeriodStart(now, billingDay)
	monKey := ms.Format("2006-01-02")

	// v5.20: 墙钟跳变 → 各设备计数器重建基线(本轮读数只当新基线), 跨跳变的
	// 增量不记进任何一天; 之后按新时间正常 rollover / 判定分时段。
	if verdict == clockJump {
		for _, s := range c.st.Devices {
			s.Usage.HavePrev = false
		}
		c.dirty = true
	}
	// 1) 用量(所有非模拟在线设备都累加, 之后才设配额也有当日/当月数据; 纯离线无策略过客不入表)
	if devsOK {
		for mac, o := range devs {
			if limitSkipMAC(mac) || !o.hasCnt {
				continue
			}
			if !o.online && c.policies[mac] == nil && c.st.Devices[mac] == nil {
				continue
			}
			dsRec := c.devState(mac)
			if o.online {
				dsRec.LastSeen = now.Unix()
			}
			before := dsRec.Usage
			dsRec.Usage.addObserved(o, dayKey, monKey, ds.Unix(), ms.Unix(), now.Unix())
			if dsRec.Usage != before {
				// 换区时设备表可能暂缺，旧区间的首笔增量晚于历史刷新。
				if c.histIssue == "" && c.historyMonthCurrent(monKey, ms) && dsRec.Usage.monthCounterOutside(ms.Unix()) {
					if _, seen := c.histMonSplit[mac]; !seen {
						c.histIssue = unverifiedPeriod
					}
				}
				c.histRevision++
				c.usageDirty = true
			}
		}
	}
	for _, s := range c.st.Devices {
		before := s.Usage
		s.Usage.rollover(dayKey, monKey, ds.Unix(), ms.Unix())
		s.Usage.bindHistoryStarts(ds.Unix(), ms.Unix())
		if s.Usage != before {
			c.usageDirty = true
		}
	}
	c.pruneDailyRolloverLocked(now, ds, dayKey, monKey, devs, devsOK)
	c.enforceDeviceCapLocked(devs, devsOK)
	// 2) 历史下限(DPI 增量文件), 15 分钟 / 周期切换时刷新
	c.refreshHistoryLocked(now, ds, ms, dayKey, monKey, len(c.policies) > 0 || globalOn || now.Sub(c.usageMonthAt) < limitUsageMonthKeep)

	// 3) 需要 reconcile 的 MAC: 有策略的 + 仍有未恢复覆盖的
	macs := map[string]bool{}
	for m := range c.policies {
		macs[m] = true
	}
	for m, s := range c.st.Devices {
		if s.pendingOverride() {
			macs[m] = true
		}
	}
	keys := make([]string, 0, len(macs))
	for m := range macs {
		keys = append(keys, m)
	}
	sort.Strings(keys)

	// 模拟设备(sim.go): 有针对它的策略时才取快照; 模拟环境关闭 → nil
	var simInfo map[string]simLimitInfo
	for _, m := range keys {
		if limitSkipMAC(m) {
			simInfo = simLimitInfos(c.hncDir, now, ms)
			break
		}
	}

	var deviceNotify bool
	suppressed := len(keys) > 0 && cleanupRulesSuppressed(c.hncDir)
	view := map[string]limitView{}
	for _, mac := range keys {
		pol := c.policies[mac]
		sim := limitSkipMAC(mac)
		var s *ctlDevState
		if sim {
			// 模拟设备: 只算视图, 不落状态、不 apply。基线 = 模拟设备自己的限速/拉黑状态,
			// 用量 = 模拟积分(今日) + 估算(本周期此前), 这样界面能看到 warn/exceeded。
			s = &ctlDevState{}
			if si, ok := simInfo[mac]; ok {
				s.Adopted, s.Base = true, si.Base
				s.Usage = usageAcc{DayKey: dayKey, DayBytes: si.Day, MonthKey: monKey, MonthBytes: si.Month}
			}
		} else {
			s = c.devState(mac)
		}
		o := obs[mac]
		if rulesOK && !sim && s.observeRule(o, "") {
			c.dirty = true
		}
		var q *quotaPolicy
		var ws []schedWindow
		if pol != nil {
			q, ws = pol.Quota, pol.Schedule
		}
		var histDayBytes, histMonBytes uint64
		if c.histDayStart == ds.Unix() {
			histDayBytes = c.histDay[mac]
		}
		if c.historyMonthCurrent(monKey, ms) {
			histMonBytes = c.histMon[mac]
		}
		ownMonth, _, _ := s.Usage.monthAt(ms.Unix())
		usedDay := max(s.Usage.dayAt(ds.Unix()), histDayBytes)
		usedMon := max(ownMonth, histMonBytes)
		if s.Usage.DayKey != dayKey {
			usedDay = histDayBytes
		}
		if s.Usage.MonthKey != monKey {
			usedMon = histMonBytes
		}
		qState, exceeded, period := evalQuota(q, usedDay, usedMon)
		historyStatus, historyReason := "ok", ""
		preserved := false
		_, knownDay := c.histDay[mac]
		_, knownMonth := c.histMonSplit[mac]
		dayShift := s.Usage.dayFloorOutside(ds.Unix()) || s.Usage.dayCounterOutside(ds.Unix()) && (!knownDay || c.histDayIssue)
		monthShift := s.Usage.monthFloorOutside(ms.Unix()) || s.Usage.monthCounterOutside(ms.Unix()) && (!knownMonth || c.histIssue != "" && c.histIssue != unverifiedPeriod)
		dayIssue := c.histDayIssue || dayShift
		monthIssue := monthShift || c.histIssue != "" && c.histIssue != unverifiedPeriod
		if q != nil && !sim && (q.DailyGB > 0 && dayIssue || q.MonthlyGB > 0 && monthIssue) {
			historyStatus, historyReason = "unavailable", c.histIssue
			if historyReason == "" {
				historyReason = unverifiedPeriod
			}
			if q.DailyGB > 0 && usedDay > 0 || q.MonthlyGB > 0 && usedMon > 0 {
				historyStatus = "partial"
			}
			if !exceeded {
				preserved = keepConfirmedQuota(s, q, dayKey, monKey,
					dayIssue && (dayShift || s.Usage.HistDay == 0),
					monthIssue && (monthShift || s.Usage.HistMonthRx == 0 && s.Usage.HistMonthTx == 0), now)
				if preserved || qState == "ok" {
					qState = "unknown"
				}
			}
		}
		eff := effectiveRule(s.Base, quotaVerdictOf(q, exceeded || preserved), ws, now)

		if exceeded && !sim && c.maybeAlert(mac, s, q, period, dayKey, monKey, usedDay, usedMon, now) {
			deviceNotify = true
		}

		if !sim && rulesOK && s.Adopted {
			if eff.Rule == s.LastDesired && eff.Rule == s.LastObserved && s.LastTried != eff.Rule && s.LastApplyStatus != "" {
				// 还没执行的临时策略到期，原配置未变，不再等待或重试旧目标。
				s.resetAttempt()
				c.dirty = true
			}
			// 上行降级时，同一手动目标由统一补挂逻辑负责。若时段要求刚好与
			// 现有下行规则相同，仍需撤掉旧上行目标，避免后续补挂覆盖时段。
			needsAction := eff.Rule != s.LastDesired || eff.Rule != s.LastObserved
			if o.TargetUpKbit > 0 {
				needsAction = eff.Rule != o.manualRule()
			}
			if needsAction && !suppressed && c.retryAllowed(s, eff.Rule, now) {
				o = c.reconcile(mac, s, eff.Rule, o, devs[mac].online, now)
			}
		}

		v := limitView{goal: eff.Rule, Effective: effView(eff)}
		if !sim && rulesOK && s.Adopted && s.Applying == nil {
			base := s.Base
			v.manual = &base
		}
		triggered := exceeded && eff.Reason == "quota"
		if q != nil {
			v.Quota = map[string]interface{}{
				"daily_gb":         q.DailyGB,
				"monthly_gb":       q.MonthlyGB,
				"action":           q.Action,
				"throttle_mbps":    q.ThrottleDownMbps,
				"throttle_up_mbps": q.ThrottleUpMbps,
				"history_status":   historyStatus, "history_reason": historyReason, "preserved": preserved,
				"used_today":      usedDay,
				"used_month":      usedMon,
				"state":           qState,
				"exceeded_period": period,
				"triggered":       triggered,
				"billing_day":     billingDay,
				"month_start":     ms.Unix(),
			}
		}
		if len(ws) > 0 {
			v.Schedule = map[string]interface{}{
				"windows":             ws,
				"active_window_index": eff.WindowIndex,
			}
		}
		if !sim {
			st := s.LastApplyStatus
			if st == "" && s.LastErr != "" {
				st = actionStatusFailed
			}
			if appliedStatus(st) && s.LastDesired != eff.Rule {
				st = limitStateSaved
			}
			v.outcome(o, rulesOK && s.Applying == nil, devs[mac].online, st, s.LastErr, s.LastApplySteps)
		} else {
			// applied/reason 表示「真机上会怎样」; enforced=false 表示实际什么都没下发
			v.Effective["sim"], v.Effective["enforced"] = true, false
			v.Effective["apply_state"] = applyStateSimulated
			v.Effective["applied"], v.Effective["verified"], v.Effective["pending_sync"] = false, false, false
			delete(v.Effective, "observed")
			if v.Quota != nil {
				v.Quota["sim"], v.Quota["enforced"] = true, false
				// 模拟设备: applied 保留「真机上会怎样」的预览语义, 前端必须按预览展示, 不能声称真机已断网。
				v.Quota["applied"], v.Quota["apply_state"] = triggered, applyStateSimulated
				v.Quota["verified"], v.Quota["pending_sync"] = false, false
			}
			if v.Schedule != nil {
				v.Schedule["sim"] = true
			}
		}
		view[mac] = v
	}

	c.saveStateLocked(now, false)

	c.viewMu.Lock()
	c.viewIssue = ""
	c.view = view
	c.viewMu.Unlock()

	// v6.0/v6.1 锁解耦: 规则落地已完成, 立即释放 s.actionMu!
	// 全局配额检查仅持 c.mu 写持久化告警状态, 统一在 c.mu 锁外异步投递。
	unlockAll()

	c.mu.Lock()
	globalNotify := c.checkGlobalQuotaCachedLocked(monKey, ms, now, useIdleCache)
	c.saveStateLocked(now, false)
	c.mu.Unlock()

	if (deviceNotify || globalNotify) && c.emitNotify != nil {
		c.emitNotify(c.hncDir, "quota")
	}
}

func kbitToMbps(k int) float64 { return float64(k) / 1000 }

// effView 发布「计算目标」(策略想要的结果), 不是内核实测。
// HNC-04: 是否真的生效由调用方追加的 apply_state / applied / verified / pending_sync / observed 表达。
func effView(e effectiveResult) map[string]interface{} {
	return map[string]interface{}{
		"down_mbps": kbitToMbps(e.Rule.DownKbit),
		"up_mbps":   kbitToMbps(e.Rule.UpKbit),
		"blocked":   e.Rule.Blocked,
		"reason":    e.Reason,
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
	if s.LastApplyStatus == "" || s.LastTried != desired || s.LastApplyAt <= 0 {
		return true
	}
	since := now.Sub(time.Unix(s.LastApplyAt, 0))
	switch s.LastApplyStatus {
	case actionStatusApplied, actionStatusVerified:
		return true // 已满足: 交给 reconcile 走幂等分支(不会重复写)
	case actionStatusPendingSync:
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
func (c *limitCtl) maybeAlert(mac string, s *ctlDevState, q *quotaPolicy, period, dayKey, monKey string, usedDay, usedMon uint64, now time.Time) bool {
	key := dayKey
	alerted := &s.AlertedDay
	used, limGB := usedDay, q.DailyGB
	label := "今日"
	if period == "monthly" {
		key, alerted, used, limGB, label = monKey, &s.AlertedMonth, usedMon, q.MonthlyGB, "本计费月"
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
		Ts:     now.Unix(),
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
	if err := alert.Append(acfg.AlertsJSONLPath, a); err != nil { // v5.26 T7: 唯一权威(带 flock)
		log.Printf("limitctl: alert append: %v", err)
		return false
	}
	*alerted = key
	c.dirty = true
	return true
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
	c.mu.Lock()
	defer c.mu.Unlock()
	pol := c.policies[mac]
	if pol == nil {
		pol = &devicePolicy{}
	}
	nq := &quotaPolicy{DailyGB: daily, MonthlyGB: monthly, Action: act, ThrottleDownMbps: kbitToMbps(mbpsToKbit(tdn)), ThrottleUpMbps: kbitToMbps(mbpsToKbit(tup))}
	old := pol.Quota
	pol.Quota = nq
	c.policies[mac] = pol
	if err := c.savePoliciesLocked(); err != nil {
		pol.Quota = old
		if old == nil && len(pol.Schedule) == 0 {
			delete(c.policies, mac)
		}
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	c.Poke()
	return actionResp{OK: true, Detail: "quota saved"}
}

func (c *limitCtl) actionQuotaClear(p map[string]string) actionResp {
	return c.clearPolicy(p, func(d *devicePolicy) { d.Quota = nil })
}

func (c *limitCtl) actionScheduleClear(p map[string]string) actionResp {
	return c.clearPolicy(p, func(d *devicePolicy) { d.Schedule = nil })
}

func (c *limitCtl) clearPolicy(p map[string]string, f func(*devicePolicy)) actionResp {
	if c == nil {
		return actionResp{OK: false, Error: "unavailable"}
	}
	mac := strings.ToLower(strings.TrimSpace(p["mac"]))
	if !macRE.MatchString(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fileIssue != "" {
		return actionResp{OK: false, Error: "unavailable", Detail: c.fileIssue}
	}
	pol := c.policies[mac]
	if pol == nil {
		return actionResp{OK: true, Detail: "nothing to clear"}
	}
	saved := *pol
	f(pol)
	if pol.Quota == nil && len(pol.Schedule) == 0 {
		delete(c.policies, mac)
	}
	if err := c.savePoliciesLocked(); err != nil {
		*pol = saved
		c.policies[mac] = pol
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	c.Poke() // 下一轮恢复手动基线
	return actionResp{OK: true, Detail: "cleared"}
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
	c.mu.Lock()
	defer c.mu.Unlock()
	pol := c.policies[mac]
	if pol == nil {
		pol = &devicePolicy{}
	}
	old := pol.Schedule
	pol.Schedule = ws
	c.policies[mac] = pol
	if err := c.savePoliciesLocked(); err != nil {
		pol.Schedule = old
		if old == nil && pol.Quota == nil {
			delete(c.policies, mac)
		}
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	c.Poke()
	return actionResp{OK: true, Detail: "schedule saved"}
}

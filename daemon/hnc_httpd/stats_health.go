// stats_health.go — v5.21 GET /api/stats_health: 统计链路健康一览(缓存 30 秒)
//
// 汇总各统计口径是否可信, 便宜(只读 /proc、两次 iptables -L、原始采样尾部; 不跑 dumpsys,
// 系统统计相关字段取 stats_calibration.go 后台对账的缓存):
//   precise_mode               conntrack DESTROY 事件在线 且 nf_conntrack_acct=1
//   ct_destroy_events_per_min  最近 ≥1 分钟窗口的事件速率(进程内计数差分)
//   ct_poll_fallback           事件没订阅上/曾溢出丢失 → 按应用统计退回 10 秒轮询口径
//   iptables_stats_ok          mangle FORWARD 挂着 -j HNC_STATS, 且热点有流量时计数在涨
//   last_stats_sample_age      最近有效原始样本距今秒数，无法核实时为 null
//   stats_sample_status / stats_sample_reason  采样时效、可用性及原因
//   clock_sane                 clock_guard 判定
//   offload_guard_active       run/offload_guard.json fallback_active
//   offload_gap_pct / netstats_available  来自最近一次对账
//   issues[{id, level(info|warn|error), text_cn}]

package main

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/output"
)

const (
	shCacheTTL       = 30 * time.Second
	shStallMinBytes  = 8 << 20 // 热点口涨了 8MB 而 HNC_STATS 一字节不涨 → 判停滞
	shStallMinWindow = 60      // 秒
	shSampleStale    = 20 * 60 // stats_sample.sh 每 5 分钟一次, 20 分钟没更新算停
)

type shIssue struct {
	ID     string `json:"id"`
	Level  string `json:"level"` // info|warn|error
	TextCN string `json:"text_cn"`
}

// shInput 纯函数输入(测试直接构造)
type shInput struct {
	CtActive     bool
	CtSleeping   bool // 热点关闭待机态主动休眠 Netlink 订阅
	CtAcct       int  // -1 未知, 0 关, 1 开
	CtLostRecent bool
	IptChecked   bool // iptables 能跑
	IptJump      bool // FORWARD 里挂着 HNC_STATS
	IptStalled   bool
	HotspotUp    bool
	HsActive     bool  // 最近窗口热点口有流量
	SampleAge    int64 // -1 = 暂无可核实的年龄
	ClockSane    bool
	GuardKnown   bool
	GuardActive  bool
	GuardMode    string
	NetstatsMode string
	NetstatsOK   bool
	CalStatus    string
	CalReason    string
	DriftPct     *float64
	OffloadGap   *float64
	OffloadKind  string
}

func shFmt(p float64) string { return strconv.FormatFloat(p, 'f', 0, 64) }

// shIssues 纯函数: 状态 → 问题列表(按严重度: error → warn → info)
func shIssues(in shInput) []shIssue {
	var errs, warns, infos []shIssue
	add := func(level, id, text string) {
		x := shIssue{ID: id, Level: level, TextCN: text}
		switch level {
		case "error":
			errs = append(errs, x)
		case "warn":
			warns = append(warns, x)
		default:
			infos = append(infos, x)
		}
	}
	if !in.ClockSane {
		add("error", "clock_insane", "系统时钟不可信(未同步或刚跳变), 流量统计暂停记账, 等时间同步后自动恢复")
	}
	if in.IptChecked && !in.IptJump && !in.CtSleeping && in.HotspotUp {
		add("error", "iptables_chain_missing", "iptables 计数链 HNC_STATS 不存在或没挂到 FORWARD, 设备流量统计不会增长(重启热点或在设置里修复规则)")
	}
	if in.IptStalled {
		add("warn", "iptables_stalled", "热点口有流量但 HNC_STATS 计数不增长: 转发被分流绕过了 iptables, 或计数规则被清空")
	}
	if !in.CtActive && !in.CtSleeping {
		add("warn", "ct_events_off", "conntrack 连接销毁事件未订阅(内核不支持或被拒), 按应用流量退回 10 秒轮询, 短连接会少算")
	} else if in.CtActive && in.CtLostRecent {
		add("info", "ct_events_lost", "conntrack 事件曾溢出丢失, 最近的按应用流量可能略偏小")
	}
	if in.CtAcct == 0 {
		add("warn", "ct_acct_off", "nf_conntrack_acct 未开启, 连接字节数不可用, 按应用流量统计不准")
	}
	if in.HotspotUp && in.HsActive && in.SampleAge >= 0 && in.SampleAge > shSampleStale {
		add("warn", "stats_sample_stale", "设备流量采样已 "+strconv.FormatInt(in.SampleAge/60, 10)+" 分钟未更新(watchdog / stats_sample.sh 可能没在跑)")
	}
	if in.OffloadGap != nil && *in.OffloadGap >= calGapPct {
		switch in.OffloadKind {
		case "bpf":
			add("warn", "offload_undercount", "软件分流(BPF)绕过 iptables, 设备流量统计漏计 ≈ "+shFmt(*in.OffloadGap)+"%")
		case "hw":
			add("warn", "offload_undercount", "硬件分流导致漏计 ≈ "+shFmt(*in.OffloadGap)+"%")
		default:
			add("info", "offload_undercount", "转发计数与系统热点流量相差约 "+shFmt(*in.OffloadGap)+"%，原因未确认")
		}
		if (in.OffloadKind == "hw" || in.OffloadKind == "bpf") && in.GuardKnown && !in.GuardActive && in.GuardMode != "off" {
			add("info", "offload_guard_inactive", "分流兜底未生效: 可在设置里把「分流兜底」设为开启, 让热点流量走慢路径以便统计与限速")
		}
	}
	if in.NetstatsMode != "off" {
		switch {
		case in.CalStatus == "drift" && in.DriftPct != nil:
			add("warn", "netstats_drift", "本机蜂窝流量与系统统计相差 "+calFmtPct(*in.DriftPct)+", 需要与系统设置一致可把对账模式设为 prefer")
		case in.CalReason == "config_unavailable":
			add("warn", "config_unavailable", "套餐配置或计费日不可读，已暂停本机对账和套餐提醒")
		case !in.NetstatsOK && in.CalReason != "pending" && in.CalReason != "":
			add("info", "netstats_unavailable", "读不到系统流量统计(dumpsys netstats), 无法与系统设置对账")
		}
	}
	out := append(append(errs, warns...), infos...)
	if out == nil {
		out = []shIssue{}
	}
	return out
}

// ─── 采集 ─────────────────────────────────────────────────────────

type shSample struct {
	T       int64
	CtRecv  uint64
	CtLost  uint64
	Ipt     uint64
	IptOK   bool
	HsIface string
	HsBytes uint64
	HsOK    bool
}

type shState struct {
	mu         sync.Mutex
	at         time.Time
	body       map[string]interface{}
	samples    []shSample // 最近 15 分钟
	refreshing bool
	waitCh     chan struct{}
}

var shStates = struct {
	mu sync.Mutex
	m  map[string]*shState
}{m: map[string]*shState{}}

func shFor(hncDir string) *shState {
	shStates.mu.Lock()
	defer shStates.mu.Unlock()
	st := shStates.m[hncDir]
	if st == nil {
		st = &shState{}
		shStates.m[hncDir] = st
	}
	return st
}

func shReadInt(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return -1
	}
	return n
}

// shBase 在 samples 里找「至少 minAge 秒前」的最新一条(作为差分起点)
func shBase(samples []shSample, now int64, minAge int64) *shSample {
	var b *shSample
	for i := range samples {
		s := &samples[i]
		if now-s.T >= minAge && (b == nil || s.T > b.T) {
			b = s
		}
	}
	return b
}

// shEnv 外部依赖(测试注入)
type shEnv struct {
	hotspotIface func() string
	readNetDev   func() ([]byte, error)
	iptForward   func() (string, error)
	ip6tForward  func() (string, error)
	ctAcct       func() int
	ctSleeping   func() bool
}

func (s *server) shEnvDefault() shEnv {
	return shEnv{
		hotspotIface: s.currentHotspotIface,
		readNetDev:   func() ([]byte, error) { return os.ReadFile("/proc/net/dev") },
		iptForward: func() (string, error) {
			return calRunCmd(5*time.Second, "iptables", "-w", "2", "-t", "mangle", "-L", "FORWARD", "-nvx")
		},
		ip6tForward: func() (string, error) {
			return calRunCmd(5*time.Second, "ip6tables", "-w", "2", "-t", "mangle", "-L", "FORWARD", "-nvx")
		},
		ctAcct:     func() int { return shReadInt("/proc/sys/net/netfilter/nf_conntrack_acct") },
		ctSleeping: s.netlinkShouldSleep,
	}
}

// 归档会重写原始文件。同批设备的观测秒也可能不同，按尾段内最新有效 ts 计算年龄。
// 多读一个边界字节，防止把截断行里恰好形似 JSON 的后缀当成样本。
const shTailBytes = 64 << 10

func shSampleTail(b []byte, now int64) (int64, string, string) {
	var newest int64
	var bad, partial bool
	labels := make(statsLabels)
	cut := len(b) > shTailBytes
	if cut {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			return -1, "invalid", "invalid_rows"
		}
		b = b[i+1:]
	}
	for len(b) > 0 {
		i := bytes.LastIndexByte(b, '\n')
		line := bytes.TrimSpace(b[i+1:])
		b = b[:max(i, 0)]
		if len(line) == 0 {
			continue
		}
		var row legacyStatsRow
		if line[0] != '{' || !row.decodeUsing(line, labels) || row.TS == 0 {
			bad = true
			continue
		}
		if row.TS > now {
			return -1, "clock_untrusted", "future_ts"
		}
		// 倒序查找，保留最新观测及其后所有坏行。更早的损坏不影响新一批。
		bad = bad || row.Partial
		if row.TS > newest {
			newest, partial = row.TS, bad
		}
	}
	if newest != 0 {
		age := now - newest
		if partial {
			return age, "partial", "invalid_tail"
		}
		if age > shSampleStale {
			return age, "stale", "stale"
		}
		return age, "ok", "ok"
	}
	if bad || cut {
		return -1, "invalid", "invalid_rows"
	}
	return -1, "pending", "empty"
}

// 采样与归档使用目录锁，兼顾升级时只持有旧文件锁的写入者。
// 只探测已有锁，不创建文件或在解码期间阻塞写入。
func shSampleLock(dir string) error {
	p := filepath.Join(dir, "run", "stats_raw.lock")
	// 先避让已建目录的新版写入器，避免在其准备申请旧文件锁时与之竞争。
	if st, err := os.Lstat(p + ".d"); err == nil {
		if !st.IsDir() {
			return os.ErrInvalid
		}
		return syscall.EWOULDBLOCK
	} else if !os.IsNotExist(err) {
		return err
	}
	f, _, err := output.OpenHistorySnapshot(p)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func shSampleError(err error) (int64, string, string) {
	switch {
	case errors.Is(err, syscall.EWOULDBLOCK):
		return -1, "busy", "locked"
	case errors.Is(err, os.ErrInvalid), errors.Is(err, syscall.ELOOP):
		return -1, "unavailable", "unsafe_file"
	default:
		return -1, "unavailable", "read_error"
	}
}

func shLastSample(dir string, now int64, sane bool) (int64, string, string) {
	if !sane {
		return -1, "clock_untrusted", "clock_insane"
	}
	if err := shSampleLock(dir); err != nil {
		return shSampleError(err)
	}
	path := filepath.Join(dir, "data", "stats_raw.jsonl")
	f, size, err := output.OpenHistorySnapshot(path)
	if os.IsNotExist(err) {
		return -1, "pending", "missing"
	}
	if err != nil {
		return shSampleError(err)
	}
	defer f.Close()
	if size < 0 || size > maxRawStatsBytes {
		return -1, "invalid", "too_large"
	}
	before, err := f.Stat()
	if err != nil {
		return shSampleError(err)
	}
	n := min(size, shTailBytes+1)
	b := make([]byte, n)
	_, readErr := f.ReadAt(b, size-n)
	after, err := output.HistoryFileInfo(path)
	if err != nil && !os.IsNotExist(err) {
		return shSampleError(err)
	}
	if before.Size() != size || !sameStatusFile(before, after) {
		return -1, "busy", "changed"
	}
	if err := shSampleLock(dir); err != nil {
		return shSampleError(err)
	}
	if readErr != nil {
		return shSampleError(readErr)
	}
	return shSampleTail(b, now)
}

// statsHealth 组装一次(调用方负责缓存)
func statsHealth(hncDir string, env shEnv, st *shState, now time.Time) map[string]interface{} {
	// 先取样本，避免等待外部命令期间新增的记录晚于本次检查的参考时间。
	sane := clockSane(hncDir, now)
	age, sampleStatus, sampleReason := shLastSample(hncDir, now.Unix(), sane)
	cur := shSample{T: now.Unix()}
	ctEvents.mu.Lock()
	ctActive, ctErr := ctEvents.active, ctEvents.lastErr
	cur.CtRecv, cur.CtLost = ctEvents.received, ctEvents.lostN
	ctEvents.mu.Unlock()
	ctSleeping := false
	if env.ctSleeping != nil {
		ctSleeping = env.ctSleeping()
	}
	acct := -1
	if env.ctAcct != nil {
		acct = env.ctAcct()
	}

	hs := ""
	if env.hotspotIface != nil {
		hs = env.hotspotIface()
	}
	if hs != "" && env.readNetDev != nil {
		if raw, err := env.readNetDev(); err == nil {
			if v, ok := puParseNetDev(raw)[hs]; ok {
				cur.HsIface, cur.HsBytes, cur.HsOK = hs, v[0]+v[1], true
			}
		}
	}
	iptChecked, iptJump := false, false
	if env.iptForward != nil {
		if out, err := env.iptForward(); err == nil {
			iptChecked = true
			_, _, j, ok := calParseIptForward(out)
			iptJump = ok
			cur.Ipt, cur.IptOK = j, ok
		}
	}
	if env.ip6tForward != nil {
		if out6, err := env.ip6tForward(); err == nil {
			_, _, j6, ok6 := calParseIptForward(out6)
			if !iptChecked {
				iptChecked = true
				iptJump = ok6
				cur.Ipt, cur.IptOK = j6, ok6
			} else if ok6 && iptJump {
				cur.Ipt += j6
			}
		}
	}

	st.mu.Lock()
	var ctRate interface{}
	lostRecent := false
	if b := shBase(st.samples, cur.T, 60); b != nil {
		if ctActive && cur.CtRecv >= b.CtRecv {
			mins := float64(cur.T-b.T) / 60
			ctRate = float64(int64(float64(cur.CtRecv-b.CtRecv)/mins*10+0.5)) / 10
		}
		lostRecent = cur.CtLost > b.CtLost
	} else if len(st.samples) == 0 {
		lostRecent = cur.CtLost > 0
	}
	stalled, hsActive := false, false
	if b := shBase(st.samples, cur.T, shStallMinWindow); b != nil && b.HsOK && cur.HsOK && b.HsIface == cur.HsIface && cur.HsBytes >= b.HsBytes {
		d := cur.HsBytes - b.HsBytes
		hsActive = d > 0
		if d >= shStallMinBytes && b.IptOK && cur.IptOK && cur.Ipt == b.Ipt {
			stalled = true
		}
	}
	keep := make([]shSample, 0, len(st.samples)+1)
	hasNewer := false
	for _, x := range st.samples {
		if x.T > cur.T {
			if x.T-cur.T <= 15*60 {
				hasNewer = true
				keep = append(keep, x)
			}
			continue
		}
		if cur.T-x.T <= 15*60 && x.T < cur.T {
			keep = append(keep, x)
		}
	}
	if !hasNewer {
		keep = append(keep, cur)
	}
	st.samples = keep
	st.mu.Unlock()

	var sampleAge interface{}
	if age >= 0 {
		sampleAge = age
	}

	guard := currentOffloadGuard(hncDir, now)
	if guard["iface"] != hs {
		guard = nil
	}
	guardActive := offloadIntervening(guard)
	guardMode, _ := guard["mode"].(string)
	offloadState, _ := guard["offload_state"].(string)
	if guard == nil || (offloadState == "ACTIVE" && guard["sample_available"] != true) {
		offloadState = "UNKNOWN"
	}

	cfg := puLoadConfig(hncDir)
	mode := cfg.netstatsMode()
	var cal *calResult
	if c := calGet(hncDir); c != nil {
		cal = c.result()
	}
	in := shInput{CtActive: ctActive, CtSleeping: ctSleeping, CtAcct: acct, CtLostRecent: lostRecent,
		IptChecked: iptChecked, IptJump: iptJump, IptStalled: stalled,
		HotspotUp: hs != "", HsActive: hsActive, SampleAge: age,
		ClockSane: sane, GuardKnown: guard != nil, GuardActive: guardActive,
		GuardMode: guardMode, NetstatsMode: mode}
	var gap interface{}
	netstatsAvail := false
	calStatus := "unavailable"
	billingNow, zoneErr := puBillingAt(hncDir, activePhoneUsage(hncDir), now)
	var checkedAt interface{}
	if cfg.BillingDay == 0 {
		in.CalReason, mode = "config_unavailable", ""
	} else if mode == "off" {
		in.CalReason = "disabled"
	} else if zoneErr != nil || cal == nil || cal.Reason == "config_unavailable" ||
		cal.NetstatsOK && !calUsable(cal, puCycleStart(billingNow, cfg.BillingDay), billingNow) {
		// 账期或时钟已变化，等待新的校准，不沿用旧窗口的分流结论。
		in.CalReason = "pending"
	} else {
		netstatsAvail = cal.NetstatsOK
		in.NetstatsOK, in.CalStatus, in.CalReason = cal.NetstatsOK, cal.Status, cal.Reason
		in.DriftPct, in.OffloadGap, in.OffloadKind = cal.HNCvsNetstatsPct, cal.OffloadGapPct, cal.OffloadKind
		calStatus = cal.Status
		checkedAt = cal.CheckedAt
		if cal.OffloadGapPct != nil {
			gap = *cal.OffloadGapPct
		}
	}
	out := map[string]interface{}{
		"checked_at":                now.Unix(),
		"precise_mode":              ctActive && acct == 1,
		"ct_events_active":          ctActive,
		"ct_events_sleeping":        ctSleeping,
		"ct_acct":                   acct,
		"ct_destroy_events_per_min": ctRate,
		"ct_poll_fallback":          (!ctActive && !ctSleeping) || lostRecent,
		"iptables_stats_ok":         iptChecked && (iptJump || ctSleeping || hs == "") && !stalled,
		"iptables_checked":          iptChecked,
		"iptables_stalled":          stalled,
		"hotspot_iface":             hs,
		"last_stats_sample_age":     sampleAge,
		"stats_sample_status":       sampleStatus,
		"stats_sample_reason":       sampleReason,
		"clock_sane":                in.ClockSane,
		"offload_guard_active":      guardActive,
		"offload_guard_known":       guard != nil,
		"offload_guard_mode":        guardMode,
		"offload_state":             offloadState,
		"offload_gap_pct":           gap,
		"offload_kind":              in.OffloadKind,
		"netstats_available":        netstatsAvail,
		"netstats_mode":             mode,
		"calibration_status":        calStatus,
		"calibration_low_volume":    netstatsAvail && cal.LowVolume,
		"calibration_checked_at":    checkedAt,
		"hnc_vs_netstats_pct":       in.DriftPct,
		"issues":                    shIssues(in),
	}
	if ctErr != "" && !ctActive && !ctSleeping {
		out["ct_events_error"] = ctErr
	}
	return out
}

func (s *server) apiStatsHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	st := shFor(s.hncDir)
	for {
		now := time.Now()
		st.mu.Lock()
		if st.body != nil && now.Sub(st.at) < shCacheTTL && !now.Before(st.at) {
			body := st.body
			st.mu.Unlock()
			writeJSON(w, http.StatusOK, body)
			return
		}
		if st.refreshing {
			wait := st.waitCh
			st.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-r.Context().Done():
				return
			}
		}
		st.refreshing = true
		wait := make(chan struct{})
		st.waitCh = wait
		st.mu.Unlock()

		var body map[string]interface{}
		func() {
			defer func() {
				st.mu.Lock()
				if body != nil {
					st.body, st.at = body, now
				}
				st.refreshing = false
				close(wait)
				st.mu.Unlock()
			}()
			now = time.Now()
			body = statsHealth(s.hncDir, s.shEnvDefault(), st, now)
		}()
		writeJSON(w, http.StatusOK, body)
		return
	}
}

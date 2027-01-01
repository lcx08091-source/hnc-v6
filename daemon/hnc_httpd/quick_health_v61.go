// quick_health_v61.go — v6.1 按需零唤醒一句话省电与健康体检 (GET /api/health_check)
//
// 设计原则:
//  1. 零常驻开销: 0 后台 goroutine、0 Ticker、0 外部子进程 fork; 仅在前端显式请求时毫秒级只读聚合。
//  2. 四维大白话卡片:
//     - hotspot_forward    热点与转发设置 (网卡/网关 IPv4/ip_forward/看门狗被动保护态)
//     - zero_wakeup_power  守护进程后台负载 (活动档位/后台 CPU 秒数/看门狗动作频率)
//     - shaping_offload    限速与加速规则一致性 (受控策略数/HTB 能力/硬件加速旁路/修复失败计数)
//     - tmpfs_config       内存盘与配置文件健康度 (run/ 32M tmpfs syscall.Statfs + 核心 JSON 完整性)
//  3. 闭环自愈动作: 每张卡片均输出标准化 fix_kind ("none"|"action"|"nav") 及一键修复参数。
package main

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/dataplan"
)

const (
	qhStatusOK          = "ok"
	qhStatusWarn        = "warn"
	qhStatusFail        = "fail"
	qhStatusUnavailable = "unavailable"

	qhFixNone   = "none"
	qhFixAction = "action"
	qhFixNav    = "nav"

	qhTmpfsWarnPct  = 75.0
	qhTmpfsFailPct  = 92.0
	qhCPUFailSec1H  = 360.0 // 单核 10% 持续占用红线
	qhTCRepairLimit = 3
)

type quickStatfsInfo struct {
	Supported  bool
	FSType     uint64
	IsTmpfs    bool
	TotalBytes uint64
	FreeBytes  uint64
	UsedBytes  uint64
}

// QuickHealthCheckItem 单张大白话体检卡 JSON 契约。
type QuickHealthCheckItem struct {
	ID         string            `json:"id"`
	Title      string            `json:"title"`
	Status     string            `json:"status"` // "ok" | "warn" | "fail" | "unavailable"
	ReasonCode string            `json:"reason_code,omitempty"`
	Badge      string            `json:"badge"`
	Verdict    string            `json:"verdict"`
	Detail     string            `json:"detail"`
	FixKind    string            `json:"fix_kind"` // "none" | "action" | "nav"
	FixLabel   string            `json:"fix_label"`
	FixAction  string            `json:"fix_action"`
	FixParams  map[string]string `json:"fix_params"`
	NavTarget  string            `json:"nav_target"`
	Metrics    map[string]any    `json:"metrics"`
}

// QuickHealthCheckReport GET /api/health_check 顶层响应契约。
type QuickHealthCheckReport struct {
	OK              bool                   `json:"ok"`
	CheckedAt       int64                  `json:"checked_at"`
	DurationMs      int64                  `json:"duration_ms"`
	Version         string                 `json:"version,omitempty"`
	VersionCode     string                 `json:"version_code,omitempty"`
	DPIDVersion     string                 `json:"dpid_version,omitempty"`
	WatchdogVersion string                 `json:"watchdog_version,omitempty"`
	Overall         string                 `json:"overall"` // "ok" | "warn" | "fail" | "unavailable"
	Headline        string                 `json:"headline"`
	Subline         string                 `json:"subline"`
	Items           []QuickHealthCheckItem `json:"items"`
}

// quickHealthEnv 外部内核节点与系统调用可替换探针(供单测确定性覆盖全部分支)。
type quickHealthEnv struct {
	Now           func() time.Time
	IPForwardPath string
	Statfs        func(path string) (quickStatfsInfo, error)
	IfaceIPv4     func(iface string) string
	EnforceTmpfs  bool // 为 true 时非 /data/local/hnc 目录也校验 tmpfs 挂载态(供单测注入)
}

var defaultQuickHealthIPForwardPath = "/proc/sys/net/ipv4/ip_forward"

func defaultQuickHealthEnv() quickHealthEnv {
	return quickHealthEnv{
		Now:           time.Now,
		IPForwardPath: defaultQuickHealthIPForwardPath,
		Statfs:        queryDirStatfsPlatform,
		IfaceIPv4:     ifaceIPv4,
	}
}

// apiQuickHealthCheck 处理 GET /api/health_check。
func (s *server) apiQuickHealthCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"ok":    false,
			"error": "GET only",
		})
		return
	}
	rep := s.buildQuickHealthReport(defaultQuickHealthEnv())
	writeJSON(w, http.StatusOK, rep)
}

func (s *server) buildQuickHealthReport(env quickHealthEnv) QuickHealthCheckReport {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.IPForwardPath == "" {
		env.IPForwardPath = defaultQuickHealthIPForwardPath
	}
	if env.Statfs == nil {
		env.Statfs = queryDirStatfsPlatform
	}
	if env.IfaceIPv4 == nil {
		env.IfaceIPv4 = ifaceIPv4
	}

	start := time.Now()
	now := env.Now()

	var hncDir string
	if s != nil {
		hncDir = s.hncDir
	}

	itemHotspot, hotspotActive := s.evalHotspotForwardCard(hncDir, now, env)
	itemPower := s.evalZeroWakeupPowerCard(hncDir, hotspotActive, now)
	itemShaping := s.evalShapingOffloadCardAt(hncDir, hotspotActive, now)
	itemTmpfs := s.evalTmpfsConfigCard(hncDir, env)

	items := []QuickHealthCheckItem{
		itemHotspot,
		itemPower,
		itemShaping,
		itemTmpfs,
	}

	var okCnt, warnCnt, failCnt int
	var firstFail, firstWarn string
	for i := range items {
		if items[i].FixParams == nil {
			items[i].FixParams = map[string]string{}
		}
		if items[i].Metrics == nil {
			items[i].Metrics = map[string]any{}
		}
		if items[i].ReasonCode != "" {
			if _, exists := items[i].Metrics["reason_code"]; !exists {
				items[i].Metrics["reason_code"] = items[i].ReasonCode
			}
		}
		switch items[i].Status {
		case qhStatusFail:
			failCnt++
			if firstFail == "" {
				firstFail = items[i].Verdict
			}
		case qhStatusWarn, qhStatusUnavailable:
			warnCnt++
			if firstWarn == "" {
				firstWarn = items[i].Verdict
			}
		default:
			items[i].Status = qhStatusOK
			okCnt++
		}
	}

	overall := qhStatusOK
	var headline, subline string
	switch {
	case failCnt > 0:
		overall = qhStatusFail
		if failCnt == 1 && firstFail != "" {
			headline = firstFail
		} else {
			headline = fmt.Sprintf("发现 %d 项异常，请查看各项原因", failCnt)
		}
		subline = fmt.Sprintf("共体检 4 项核心指标：正常 %d · 留意 %d · 异常 %d", okCnt, warnCnt, failCnt)
	case warnCnt > 0:
		overall = qhStatusWarn
		if warnCnt == 1 && firstWarn != "" {
			headline = firstWarn
		} else {
			headline = fmt.Sprintf("有 %d 项需要核对", warnCnt)
		}
		subline = fmt.Sprintf("共体检 4 项核心指标 · 正常 %d · 留意 %d", okCnt, warnCnt)
	default:
		if hotspotActive {
			headline = "热点设置、后台负载和规则配置未见异常"
		} else {
			headline = "热点待机，当前未发现后台进程负载异常"
		}
		subline = "4 项检查通过 · 联网和限速效果需在客户端核对"
	}

	durMs := time.Since(start).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}

	return QuickHealthCheckReport{
		OK:              true,
		CheckedAt:       now.Unix(),
		DurationMs:      durMs,
		Version:         s.serverVersion(),
		VersionCode:     s.serverVersionCode(),
		DPIDVersion:     s.dpidVersion(),
		WatchdogVersion: s.watchdogVersion(),
		Overall:         overall,
		Headline:        headline,
		Subline:         subline,
		Items:           items,
	}
}

// ─── 卡片 1: 热点与转发设置 ─────────────────────────────────────────

func (s *server) evalHotspotForwardCard(hncDir string, now time.Time, env quickHealthEnv) (QuickHealthCheckItem, bool) {
	item := QuickHealthCheckItem{
		ID:        "hotspot_forward",
		Title:     "热点与转发设置",
		Status:    qhStatusOK,
		FixKind:   qhFixNone,
		FixParams: map[string]string{},
		Metrics:   map[string]any{},
	}

	// 体检只报告真实热点。模拟设备和上次保存的接口名均不能证明本次热点已开启。
	state := readLiveHotspotState(hncDir)
	iface := state.iface
	hotspotActive := iface != ""
	ip := env.IfaceIPv4(iface)
	onlineCount := 0
	devicesAvailable := false
	if s != nil && hncDir != "" {
		rows, available, _ := s.jsonCache.readDeviceListing(filepath.Join(hncDir, "data", "devices.json"), now.Unix())
		devicesAvailable = available
		if available && hotspotActive {
			scope := deviceListingScope{state: state, dir: hncDir}
			for mac, raw := range rows {
				d, _ := raw.(map[string]any)
				if !simulatedListingRow(mac, d) && scope.accepts(mac, d, now.Unix()) &&
					isDeviceEntryOnline(d, strings.TrimSpace(asString(d["ip"])), now.Unix(), false) {
					onlineCount++
				}
			}
		}
	}

	// 本机默认出口可能是 VPN，另一个共享口也可能有自己独立的上游。
	det := readLiveIfaceDetect(hncDir, iface, ip, now)
	localOnly := slices.Contains(det.LocalOnly, iface)
	upstream := ""
	if !localOnly && (det.Tethered == nil || slices.Contains(det.Tethered, iface)) {
		upstream = det.TetherUpstream
		if upstream == "" && det.UpstreamSource == "tethering" {
			upstream = det.Upstream
		}
		if upstream == iface || !scRouteIfaceOK(upstream) || isVPNIface(upstream) {
			upstream = ""
		}
	}

	ipForward := -1
	ipForwardKnown := false
	if b, err := os.ReadFile(env.IPForwardPath); err == nil {
		v := strings.TrimSpace(string(b))
		if v == "0" || v == "1" {
			ipForward, _ = strconv.Atoi(v)
			ipForwardKnown = true
		}
	}

	watchdogPassive := false
	if hncDir != "" {
		if _, err := os.Stat(filepath.Join(hncDir, "run", "watchdog_passive.marker")); err == nil {
			watchdogPassive = true
		}
	}

	item.Metrics = map[string]any{
		"hotspot_active":          hotspotActive,
		"hotspot_state_available": state.available(),
		"devices_available":       devicesAvailable,
		"iface":                   iface,
		"hotspot_ip":              ip,
		"online_devices":          nil,
		"upstream":                upstream,
		"ip_forward":              ipForward,
		"ip_forward_known":        ipForwardKnown,
		"watchdog_passive":        watchdogPassive,
	}
	if devicesAvailable && state.available() {
		item.Metrics["online_devices"] = onlineCount
	}

	switch {
	case hotspotActive && !localOnly && ipForwardKnown && ipForward == 0:
		item.Status = qhStatusFail
		item.ReasonCode = "ip_forward_disabled"
		item.Badge = "IPv4 转发关闭"
		item.Verdict = "热点已开启，系统 IPv4 转发开关已关闭，设备可能无法上网。"
		item.Detail = "请在系统设置中核对网络共享。重新扫描只更新设备列表，不会更改转发开关。"
		item.FixKind = qhFixAction
		item.FixLabel = "重新扫描设备"
		item.FixAction = "refresh"
	case watchdogPassive:
		item.Status = qhStatusWarn
		item.ReasonCode = "watchdog_passive"
		item.Badge = "守护暂停"
		item.Verdict = "后台守护因连续重试失败已进入保护暂停模式"
		item.Detail = "自动恢复巡检暂时挂起。可在本机重启服务，再检查守护状态。"
		item.FixKind = qhFixAction
		item.FixLabel = "重启后台服务"
		item.FixAction = "restart_service"
	case !state.available():
		item.Status = qhStatusUnavailable
		item.ReasonCode = "hotspot_state_unavailable"
		item.Badge = "热点待确认"
		item.Verdict = "暂时无法确认热点是否开启。"
		item.Detail = "请在系统设置中核对个人热点，等待看门狗更新后重新体检。"
	case localOnly:
		item.Status = qhStatusWarn
		item.ReasonCode = "hotspot_local_only"
		item.Badge = "仅本地热点"
		item.Verdict = "系统记录显示此热点仅用于本地连接。"
		item.Detail = "如需让设备上网，请在系统设置中开启网络共享。"
	case !ipForwardKnown:
		item.Status = qhStatusWarn
		item.ReasonCode = "ip_forward_unreadable"
		item.Badge = "转发状态未知"
		item.Verdict = "无法读取内核网络转发开关状态，暂不能确认转发通道是否正常"
		item.Detail = "读取 /proc/sys/net/ipv4/ip_forward 失败（可能受系统权限或内核节点限制），建议检查 Root 授权后重试"
		if hotspotActive {
			item.FixKind = qhFixAction
			item.FixLabel = "重新扫描设备"
			item.FixAction = "refresh"
		}
	case hotspotActive && ip == "":
		item.Status = qhStatusWarn
		item.ReasonCode = "hotspot_ip_missing"
		item.Badge = "地址待就绪"
		item.Verdict = "热点已开启，但尚未识别到网关内网地址"
		item.Detail = "刚开热点或切换接口后，稍等片刻再体检。"
		item.FixKind = qhFixAction
		item.FixLabel = "重新扫描设备"
		item.FixAction = "refresh"
	case !hotspotActive:
		item.Status = qhStatusOK
		item.Badge = "热点待机"
		item.Verdict = "看门狗当前未报告活动 Wi-Fi 热点。"
		item.Detail = "开启热点并连接设备后，可再检查转发开关和限速队列。"
	case !devicesAvailable:
		item.Status = qhStatusUnavailable
		item.ReasonCode = "hotspot_devices_unavailable"
		item.Badge = "设备数待确认"
		item.Verdict = "IPv4 转发开关已开启，暂时无法确认在线设备数。"
		item.Detail = "设备列表缺失、过期或不完整，请刷新后重新体检。"
		item.FixKind = qhFixAction
		item.FixLabel = "重新扫描设备"
		item.FixAction = "refresh"
	default:
		item.Badge = "转发已开启"
		item.Verdict = fmt.Sprintf("系统 IPv4 转发开关已开启，设备表显示 %d 台在线。", onlineCount)
		item.Detail = "热点口 " + iface + " · 网关 " + ip
		if upstream != "" {
			item.Detail += " · 共享上游 " + upstream
		} else {
			item.Detail += " · 共享上游待确认"
		}
		item.Detail += "。请在客户端核对实际联网情况。"
	}

	return item, hotspotActive
}

// ─── 卡片 2: 守护进程后台负载 ───────────────────────────────────────

func (s *server) evalZeroWakeupPowerCard(hncDir string, hotspotActive bool, now time.Time) QuickHealthCheckItem {
	item := QuickHealthCheckItem{
		ID:        "zero_wakeup_power",
		Title:     "守护进程后台负载",
		Status:    qhStatusOK,
		FixKind:   qhFixNone,
		FixParams: map[string]string{},
		Metrics:   map[string]any{},
	}

	act := activityNow()
	lvl := act.computeLevel()
	if !act.Known && hncDir != "" {
		if raw, err := s.readCachedJSON(filepath.Join(hncDir, "run", "activity.json")); err == nil {
			if m, ok := raw.(map[string]any); ok {
				if v := strings.TrimSpace(asString(m["level"])); v != "" {
					lvl = v
				}
				if b, ok2 := m["screen_on"].(bool); ok2 {
					act.ScreenOn = b
					act.ScreenKnown = true
				}
				if c, ok2 := toInt64(m["clients_online"]); ok2 {
					act.ClientsOnline = int(c)
				}
			}
		}
	}
	if lvl == lvlUnknown {
		if hotspotActive {
			lvl = lvlActive
		} else if hotspotExplicitlyInactive(hncDir) {
			lvl = lvlHotspotOff
		}
	}

	var snapshot map[string]any
	if hncDir != "" {
		if raw, err := s.readCachedJSON(filepath.Join(hncDir, "run", "power_stats.json")); err == nil {
			snapshot, _ = raw.(map[string]any)
		}
	}
	tot, issue := readPowerTotals(snapshot, now)
	powerSampled := issue == ""
	cpuSec1H := tot.CPUSecPerHour

	var wdCalls1H, wdFails1H int64
	var acts map[string]any
	if hncDir != "" {
		if raw, err := s.readCachedJSON(filepath.Join(hncDir, "run", "watchdog_actions.json")); err == nil {
			m, _ := raw.(map[string]any)
			acts = freshWatchdogActions(m, now)
		}
	}
	item.Metrics = map[string]any{
		"activity_level":     lvl,
		"screen_on":          act.ScreenOn,
		"clients_online":     act.ClientsOnline,
		"power_sampled":      powerSampled,
		"watchdog_available": acts != nil,
	}
	if acts != nil {
		for _, ar := range acts {
			am, _ := ar.(map[string]any)
			c, _ := toInt64(am["calls_1h"])
			f, _ := toInt64(am["fails_1h"])
			wdCalls1H += c
			wdFails1H += f
		}
		item.Metrics["watchdog_calls_1h"] = wdCalls1H
		item.Metrics["watchdog_fails_1h"] = wdFails1H
	}
	if powerSampled {
		item.Metrics["cpu_sec_per_hour"] = math.Round(cpuSec1H*10) / 10
		item.Metrics["schedule_available"] = tot.ScheduleAvailable
		if tot.ScheduleAvailable {
			item.Metrics["wakeups_per_min"] = math.Round(tot.WakeupsPerMin*10) / 10
		}
	}

	switch {
	case powerSampled && cpuSec1H >= qhCPUFailSec1H:
		item.Status = qhStatusFail
		item.ReasonCode = "cpu_usage_high"
		item.Badge = "CPU 负载偏高"
		item.Verdict = fmt.Sprintf("近期后台进程 CPU 用量折合约 %.0f 秒/小时，超过告警阈值", cpuSec1H)
		item.Detail = "可能存在频繁重试或持续高负载抓包，建议查看各进程 CPU 占比"
		item.FixKind = qhFixNav
		item.FixLabel = "查看功耗详情"
		item.NavTarget = "stats"
	case (powerSampled && cpuSec1H >= powerWarnSecPerHour) || wdCalls1H > scWatchdogActionsMaxCalls1H || wdFails1H > 0:
		item.Status = qhStatusWarn
		item.ReasonCode = "wakeups_elevated"
		item.Badge = "后台负载提醒"
		if wdFails1H > 0 {
			item.Verdict = fmt.Sprintf("近 1 小时有 %d 次后台巡检动作失败", wdFails1H)
		} else {
			item.Verdict = "后台 CPU 用量或巡检次数高于提示阈值"
		}
		if powerSampled {
			item.Detail = fmt.Sprintf("当前每小时约 %.1f 秒 CPU", cpuSec1H)
			if acts != nil {
				item.Detail += fmt.Sprintf(" · 看门狗外部调用 %d 次/小时", wdCalls1H)
			}
		} else {
			item.Detail = fmt.Sprintf("看门狗近 1 小时外部调用 %d 次（失败 %d 次），%s", wdCalls1H, wdFails1H, powerIssueText[issue])
		}
		item.FixKind = qhFixNav
		item.FixLabel = "打开功耗面板"
		item.NavTarget = "stats"
	case !powerSampled:
		item.Status = qhStatusUnavailable
		item.ReasonCode = issue
		item.Badge = "等待采样"
		item.Verdict = powerIssueText[issue]
		item.Detail = "每 5 分钟自动采样，可在守护进程功耗自测中手动刷新。至少需要两份间隔 60 秒的有效样本。"
		item.FixKind = qhFixNav
		item.FixLabel = "打开功耗面板"
		item.NavTarget = "stats"
	default:
		item.Status = qhStatusOK
		item.Badge = "CPU 负载正常"
		item.Verdict = fmt.Sprintf("采样进程的 CPU 用量折合约 %.1f 秒/小时", cpuSec1H)
		item.Detail = "此项只统计 HNC 守护进程，无法判断整机唤醒或电池消耗。"
		if tot.ScheduleAvailable {
			item.Detail += fmt.Sprintf("线程调度约 %.1f 次/分钟。", tot.WakeupsPerMin)
		} else {
			item.Detail += "线程调度数据不可用。"
		}
	}

	return item
}

// ─── 卡片 3: 限速与加速规则一致性 ─────────────────────────────────────

// tc_restore_partial 只记录一次重放中无法覆盖的能力，不是看门狗的工作队列。
// 只展示当前热点的标记，切换网卡后保留旧记录供其所属接口处理。
func shapingRestorePartial(dir string) (partial, capacity, readable bool) {
	if dir == "" {
		return false, false, true
	}
	b, err := readStatusFile(filepath.Join(dir, "run", "tc_restore_partial"), restorePartialLimit)
	if err != nil {
		return false, false, os.IsNotExist(err)
	}
	iface := readHotspotIfaceName(dir)
	seen := false
	for _, row := range strings.Split(string(b), "\n") {
		f := strings.Fields(row)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || !isValidHotspotIfaceName(f[0]) {
			return false, false, false
		}
		if _, err := strconv.ParseUint(f[1], 10, 16); err != nil || f[2] == "ipv6_capacity" && f[1] != "0" {
			return false, false, false
		}
		seen = true
		if f[0] == iface {
			partial = true
			capacity = capacity || f[2] == "ipv6_capacity"
		}
	}
	return partial, capacity, seen
}

func (s *server) evalShapingOffloadCard(hncDir string, hotspotActive bool) QuickHealthCheckItem {
	return s.evalShapingOffloadCardAt(hncDir, hotspotActive, time.Now())
}
func (s *server) evalShapingOffloadCardAt(hncDir string, hotspotActive bool, now time.Time) QuickHealthCheckItem {
	item := QuickHealthCheckItem{
		ID:        "shaping_offload",
		Title:     "限速与加速规则一致性",
		Status:    qhStatusOK,
		FixKind:   qhFixNone,
		FixParams: map[string]string{},
		Metrics:   map[string]any{},
	}

	controlledDevices := 0
	blacklistedCount := 0
	globalShaper := false
	clsactMode := "auto"
	appLimitsCount := 0
	rulesReady, appsReady, pending := false, true, false

	if hncDir != "" {
		if raw, err := s.readCachedJSON(filepath.Join(hncDir, "data", "rules.json")); err == nil {
			if m, ok := raw.(map[string]any); ok {
				rulesReady = ruleSnapshotAvailable(m)
				clsactMode = clsactModeFromRules(m)
				globalShaper = boolField(m, "global_shaper_enabled")
				if bl, ok2 := m["blacklist"].([]any); ok2 {
					blacklistedCount = len(bl)
				}
				if devs, ok2 := m["devices"].(map[string]any); ok2 {
					for _, dr := range devs {
						dm, ok3 := dr.(map[string]any)
						if !ok3 {
							continue
						}
						limOn := anyToRuleBool(dm["limit_enabled"]) && (numFieldGT0(dm["down_mbps"]) || numFieldGT0(dm["up_mbps"]))
						delay, e := savedDelayTarget(dm)
						if e != nil {
							rulesReady = false
						}
						unsynced := anyToRuleBool(dm["delay_pending_sync"]) || anyToRuleBool(dm["limit_pending_sync"]) || limOn && numFieldGT0(dm["limit_target_up_mbps"])
						pending = pending || unsynced
						if limOn || delay.active() || anyToRuleBool(dm["sqm_enabled"]) || anyToRuleBool(dm["app_qos"]) || unsynced {
							controlledDevices++
						}
					}
				}
			}
		}
		// 和应用设置页共用同一份兼容清单，避免仅存 flat 时漏报。
		apps, err := readAppLimits(hncDir)
		appsReady = err == nil
		if appsReady {
			appLimitsCount = apps.activeCount()
			appsReady = appLimitsCount <= v6AppLimitMaxSlots
		}
	}

	totalPolicies := controlledDevices + blacklistedCount + appLimitsCount
	if globalShaper {
		totalPolicies++
	}

	var htbSupported, htbKnown bool
	if hncDir != "" {
		htbSupported, htbKnown = tcHTBSupported(hncDir)
	}

	var tcRepairFails int64
	qosFallback := false
	restorePending, appPending := false, false
	if hncDir != "" {
		// Go 看门狗和兼容脚本分别用 .applying 和 .processing 认领。
		for _, name := range []string{"app_limit.dirty", "app_limit.dirty.applying", "app_limit.dirty.processing"} {
			info, err := os.Lstat(filepath.Join(hncDir, "run", name))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil || !info.Mode().IsRegular() {
				appsReady = false
			}
			appPending = true
		}
		if b, err := os.ReadFile(filepath.Join(hncDir, "run", "tc_repair_fail_count")); err == nil {
			if n, nerr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); nerr == nil && n > 0 {
				tcRepairFails = n
			}
		}
		if _, err := os.Stat(filepath.Join(hncDir, "run", "tc_qos_fallback")); err == nil {
			qosFallback = true
		}
		run := filepath.Join(hncDir, "run")
		if pending, err := dataplan.RestorePending(run); err != nil {
			rulesReady = false
		} else if pending {
			restorePending = true
		} else if waiting, err := dataplan.LimitRepairPending(run); err == nil {
			restorePending = waiting
		} else if !os.IsNotExist(err) {
			rulesReady = false
		}
	}

	offloadState := "UNKNOWN"
	offloadBypass := false
	offloadGuardPresent, guardFresh, available := false, false, false
	if og := readOffloadGuard(hncDir); len(og) > 0 {
		offloadGuardPresent = true
		iface, down := offloadBinding(hncDir)
		guardFresh = offloadFreshAt(og, iface, down, offloadSampleTTL, now)
		if guardFresh {
			sample := offloadFromGuard(og)
			offloadState = sample.Detail
			available = sample.SampleAvailable
			offloadBypass = sample.Active && clsactMode == "off" && (controlledDevices > 0 || appLimitsCount > 0 || globalShaper)
		}
	}
	restorePending = restorePending || pending
	restorePartial, v6Capacity, partialReady := shapingRestorePartial(hncDir)
	rulesReady = rulesReady && partialReady
	item.Metrics = map[string]any{
		"controlled_devices":    controlledDevices,
		"blacklisted_count":     blacklistedCount,
		"app_limits_count":      appLimitsCount,
		"app_limits_pending":    appPending,
		"global_shaper":         globalShaper,
		"total_policies":        totalPolicies,
		"clsact_mode":           clsactMode,
		"offload_state":         offloadState,
		"offload_guard_present": offloadGuardPresent, "offload_guard_fresh": guardFresh, "sample_available": available, "rules_available": rulesReady && appsReady,
		"tc_htb_supported": nil,
		"tc_htb_known":     htbKnown,
		"tc_repair_fails":  tcRepairFails,
		"qos_fallback":     qosFallback,
		"restore_pending":  restorePending,
		"restore_partial":  restorePartial,
		"ipv6_capacity":    v6Capacity,
	}
	if htbKnown {
		item.Metrics["tc_htb_supported"] = htbSupported
	}

	switch {
	case !rulesReady || !appsReady:
		item.Status = qhStatusWarn
		item.ReasonCode = "rules_unavailable"
		item.Badge = "配置不可读"
		item.Verdict = "设备或应用配置未能完整读取，无法核对规则。"
		item.Detail = "请查看配置体检结果。"
	case !hotspotActive && totalPolicies > 0:
		item.Status = qhStatusWarn
		item.ReasonCode = "hotspot_inactive"
		item.Badge = "等待热点"
		item.Verdict = fmt.Sprintf("已保存 %d 项策略，尚未确认热点已开启，无法核验队列。", totalPolicies)
		item.Detail = "开启热点后再检查方向、速率和流量计数。"
	case (controlledDevices > 0 || appLimitsCount > 0 || globalShaper) && htbKnown && !htbSupported:
		item.Status = qhStatusFail
		item.ReasonCode = "tc_htb_unsupported"
		item.Badge = "内核受限"
		item.Verdict = "本次探测未能使用 HTB，限速队列可能无法建立。"
		item.Detail = "可前往设置页查看兼容性自检。防火墙和流量统计需要分别核验。"
		item.FixKind = qhFixNav
		item.FixLabel = "查看兼容自检"
		item.NavTarget = "settings"
	case hotspotActive && tcRepairFails >= qhTCRepairLimit:
		item.Status = qhStatusFail
		item.ReasonCode = "tc_repair_failed"
		item.Badge = "规则失步"
		item.Verdict = fmt.Sprintf("限速规则同步连续失败 %d 次，部分限速可能未生效", tcRepairFails)
		item.Detail = "可尝试重新同步规则。完成后，请在数据面自检中核对队列和流量计数。"
		item.FixKind = qhFixAction
		item.FixLabel = "一键重同步规则"
		item.FixAction = "dataplane_verify_run"
		item.FixParams = map[string]string{"resync": "1"}
	case hotspotActive && offloadBypass:
		item.Status = qhStatusWarn
		item.ReasonCode = "offload_bypass_risk"
		item.Badge = "硬件加速活跃"
		item.Verdict = "系统硬件加速处于活跃态且防旁路兜底已关闭，测速可能绕过限速"
		item.Detail = "可将防旁路模式切回自动，再核对设备实际速率和队列计数。"
		item.FixKind = qhFixAction
		item.FixLabel = "开启自动防旁路"
		item.FixAction = "clsact_mode_set"
		item.FixParams = map[string]string{"mode": "auto"}
	case hotspotActive && (tcRepairFails > 0 || restorePending):
		item.Status = qhStatusWarn
		item.ReasonCode = "tc_restore_pending"
		item.Badge = "待重校准"
		item.Verdict = "检测到限速队列有待恢复标记，建议执行一次规则校准"
		item.Detail = "可尝试重新同步规则，再查看受影响设备的限速状态。"
		item.FixKind = qhFixAction
		item.FixLabel = "一键校准规则"
		item.FixAction = "dataplane_verify_run"
		item.FixParams = map[string]string{"resync": "1"}
	case hotspotActive && v6Capacity:
		item.Status = qhStatusWarn
		item.ReasonCode = "tc_ipv6_capacity"
		item.Badge = "部分覆盖"
		item.Verdict = "有设备的活跃 IPv6 地址数超过上限，部分流量可能未受规则控制。"
		item.Detail = "地址数回落后，下次完整同步会重新核对。请同时检查是否有其他方向受限。"
	case hotspotActive && restorePartial:
		item.Status = qhStatusWarn
		item.ReasonCode = "tc_restore_partial"
		item.Badge = "部分恢复"
		item.Verdict = "部分设备规则或传输方向尚未恢复。"
		item.Detail = "请检查设备在线状态和内核支持，并分别核对上行和下行的实际流量。"
	case hotspotActive && appPending:
		item.Status = qhStatusWarn
		item.ReasonCode = "app_limits_pending"
		item.Badge = "应用队列待同步"
		item.Verdict = "应用限速或应用优先级正在等待同步。"
		item.Detail = "设备限速与应用子队列分别核验，稍后刷新查看结果。"
	case hotspotActive && !offloadGuardPresent:
		item.Status = qhStatusWarn
		item.ReasonCode = "offload_guard_missing"
		item.Badge = "加速状态未知"
		item.Verdict = "热点已开启，但缺少硬件卸载守卫状态快照，暂无法确认是否防旁路"
		item.Detail = "未读取到 run/offload_guard.json。可尝试重新同步规则，等待新采样后再检查。"
		item.FixKind = qhFixAction
		item.FixLabel = "一键校准规则"
		item.FixAction = "dataplane_verify_run"
		item.FixParams = map[string]string{"resync": "1"}
	case hotspotActive && !guardFresh:
		item.Status = qhStatusWarn
		item.ReasonCode = "offload_guard_stale"
		item.Badge = "状态已过期"
		item.Verdict = "守卫状态过期或属于其他热点，暂时无法判定。"
		item.Detail = "等待当前接口的新采样后再检查。"
	case totalPolicies == 0:
		item.Status = qhStatusOK
		item.Badge = "暂无策略"
		item.Verdict = "当前未配置设备限速、弱网、应用队列、全局整形或黑名单。"
		item.Detail = "实际速率受无线信号和上游链路影响。"
	case !available:
		item.Status = qhStatusWarn
		item.ReasonCode = "offload_unavailable"
		item.Badge = "采样不可用"
		item.Verdict = "没有可用的硬件卸载流量样本，无法判断是否绕过队列。"
		item.Detail = "请在设备持续传输时查看数据面自检。"
	case qosFallback:
		item.Status = qhStatusWarn
		item.ReasonCode = "tc_qos_fallback"
		item.Badge = "兼容模式"
		item.Verdict = "系统记录了队列降级，暂不能确认双向限速效果。"
		item.Detail = "请检查实际分类器、速率和计数。"
	case !htbKnown && (controlledDevices > 0 || appLimitsCount > 0 || globalShaper):
		item.Status = qhStatusUnavailable
		item.ReasonCode = "tc_htb_unknown"
		item.Badge = "限速能力待确认"
		item.Verdict = "已保存队列配置，当前热点的 HTB 探测结果暂不可用。"
		item.Detail = "请在设置中重新检测设备能力，再查看限速队列和收发计数。"
	default:
		item.Status = qhStatusOK
		item.Badge = "配置可读"
		item.Verdict = fmt.Sprintf("已读取 %d 项配置，未发现待恢复标记。", totalPolicies)
		item.Detail = fmt.Sprintf("防旁路模式 %s。当前仅检查配置和守卫快照，队列命中请查看数据面自检。", clsactMode)
	}

	return item
}

// ─── 卡片 4: 32M 内存盘 syscall.Statfs 与核心 JSON 健康度 ──────────────

// repair 对应 ./bin/json_doctor.sh 的 RESTORE_FILES。只读体检不能把
// 看门狗维护的设备快照或需要同步其他状态的限速策略交给通用脚本覆盖。
var quickManagedJSONFiles = []struct {
	name             string
	required, repair bool
}{
	{"rules.json", true, true},
	{"device_names.json", false, true},
	{"templates.json", false, true},
	{"remote_tokens.json", false, true},
	{"devices.json", false, false},
	{"limit_policies.json", false, false},
	{"app_limits.json", false, false},
}

type quickJSONHealth struct {
	checked, backupCount int
	backupUnavailable    bool
	bad, repairable      []string
	selected             map[string]quickJSONBackup
}

type quickJSONBackup struct {
	file, currentDigest, sourceDigest string
}

// 仅凭扩展名或语法不能确认配置可读。优先选取最新且能按目标类型读取的备份，
// 让脚本按确定的源件恢复，避免它另选一份更新但不可用的快照。
func quickJSONReadable(name string, raw []byte) bool {
	switch name {
	case "rules.json":
		_, err := decodeControlRules(raw)
		return err == nil
	case "devices.json":
		var rows map[string]any
		return jsonv2.Unmarshal(raw, &rows) == nil && deviceSnapshotAvailable(rows)
	case "limit_policies.json":
		_, err := decodePolicyFile(raw)
		return err == nil
	case "app_limits.json":
		_, err := decodeAppLimits(raw)
		return err == nil
	case "device_names.json":
		_, err := decodeDeviceNames(raw)
		return err == nil
	case "templates.json":
		var templates map[string]json.RawMessage
		if !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &templates) != nil || templates == nil {
			return false
		}
		for _, value := range templates {
			if len(value) == 0 || value[0] != '{' {
				return false
			}
		}
		return true
	case "remote_tokens.json":
		var doc tokensFile
		return jsontext.Value(raw).IsValid() && json.Unmarshal(raw, &doc) == nil && doc.Tokens != nil
	}
	return false
}

func quickBackupEntries(backupDir string) ([]os.DirEntry, error) {
	if err := backupDirCheck(filepath.Dir(backupDir), false); err != nil {
		return nil, err
	}
	if err := backupDirCheck(backupDir, false); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(entries, func(e os.DirEntry) bool {
		return !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".bak") || strings.HasSuffix(e.Name(), ".bad.bak")
	}), nil
}

func inspectQuickJSON(hncDir string) quickJSONHealth {
	h := quickJSONHealth{bad: []string{}, repairable: []string{}, selected: make(map[string]quickJSONBackup)}
	if hncDir == "" {
		return h
	}
	data := filepath.Join(hncDir, "data")
	backupDir := filepath.Join(data, ".json_backups")
	backups, backupErr := quickBackupEntries(backupDir)
	h.backupUnavailable = backupErr != nil && !os.IsNotExist(backupErr)
	h.backupCount = len(backups)
	for _, mf := range quickManagedJSONFiles {
		path := filepath.Join(data, mf.name)
		limit := statusJSONLimit(path)
		if mf.name == "app_limits.json" {
			limit = appLimitConfigMaxBytes
		}
		b, err := readStatusFile(path, limit)
		if os.IsNotExist(err) && !mf.required {
			continue
		}
		h.checked++
		if err == nil && quickJSONReadable(mf.name, b) {
			continue
		}
		h.bad = append(h.bad, mf.name)
		if !mf.repair || err != nil && !os.IsNotExist(err) {
			continue
		}
		current := "missing"
		if err == nil {
			current = backupDigest(b)
		}
		var candidates []os.FileInfo
		for _, entry := range backups {
			suffix, ok := strings.CutPrefix(entry.Name(), mf.name+".")
			if !ok || !strings.HasSuffix(suffix, ".bak") {
				continue
			}
			if info, err := entry.Info(); err == nil && info.Mode().IsRegular() && info.Size() <= limit {
				candidates = append(candidates, info)
			}
		}
		slices.SortStableFunc(candidates, func(a, b os.FileInfo) int {
			return b.ModTime().Compare(a.ModTime())
		})
		for _, candidate := range candidates {
			raw, err := readStatusFile(filepath.Join(backupDir, candidate.Name()), limit)
			if err == nil && quickJSONReadable(mf.name, raw) {
				h.repairable = append(h.repairable, mf.name)
				h.selected[mf.name] = quickJSONBackup{candidate.Name(), current, backupDigest(raw)}
				break
			}
		}
	}
	return h
}

func (s *server) evalTmpfsConfigCard(hncDir string, env quickHealthEnv) QuickHealthCheckItem {
	item := QuickHealthCheckItem{
		ID:        "tmpfs_config",
		Title:     "内存盘与配置文件健康度",
		Status:    qhStatusOK,
		FixKind:   qhFixNone,
		FixParams: map[string]string{},
		Metrics:   map[string]any{},
	}

	var st quickStatfsInfo
	var statfsErr string
	if hncDir != "" {
		runDir := filepath.Join(hncDir, "run")
		info, err := env.Statfs(runDir)
		if err != nil {
			statfsErr = err.Error()
		} else {
			st = info
		}
	}

	statfsValid := st.Supported && st.TotalBytes > 0 && statfsErr == ""
	var totalMB, usedMB, freeMB, usedPct, freePct float64
	if statfsValid {
		totalMB = float64(st.TotalBytes) / (1024.0 * 1024.0)
		usedMB = float64(st.UsedBytes) / (1024.0 * 1024.0)
		freeMB = float64(st.FreeBytes) / (1024.0 * 1024.0)
		usedPct = float64(st.UsedBytes) * 100.0 / float64(st.TotalBytes)
		freePct = float64(st.FreeBytes) * 100.0 / float64(st.TotalBytes)
	}

	health := inspectQuickJSON(hncDir)
	checkedFiles, badFiles := health.checked, health.bad

	tmpfsUnavailable := false
	if hncDir != "" {
		if _, err := os.Stat(filepath.Join(hncDir, "run", "tmpfs_unavailable")); err == nil {
			tmpfsUnavailable = true
		}
	}

	misblockedDNS, misblockedItems := scanMisblockedPublicDNS(hncDir)

	expectTmpfs := env.EnforceTmpfs || (hncDir != "" && filepath.Clean(hncDir) == "/data/local/hnc")

	item.Metrics = map[string]any{
		"statfs_supported":            st.Supported,
		"statfs_available":            statfsValid,
		"run_is_tmpfs":                st.IsTmpfs,
		"tmpfs_unavailable":           tmpfsUnavailable,
		"run_fs_magic":                fmt.Sprintf("0x%x", st.FSType),
		"json_checked":                checkedFiles,
		"json_bad_count":              len(badFiles),
		"json_bad_files":              badFiles,
		"backup_count":                health.backupCount,
		"json_repairable_files":       health.repairable,
		"misblocked_public_dns":       misblockedDNS,
		"misblocked_public_dns_count": len(misblockedDNS),
	}
	if health.backupUnavailable {
		item.Metrics["backup_count"] = nil
	}
	if statfsValid {
		item.Metrics["run_total_bytes"] = st.TotalBytes
		item.Metrics["run_used_bytes"] = st.UsedBytes
		item.Metrics["run_free_bytes"] = st.FreeBytes
		item.Metrics["run_used_pct"] = math.Round(usedPct*10) / 10
		item.Metrics["run_free_pct"] = math.Round(freePct*10) / 10
	}
	if statfsErr != "" {
		item.Metrics["statfs_error"] = statfsErr
	}

	spaceFail := statfsValid &&
		((st.IsTmpfs && usedPct >= qhTmpfsFailPct && st.FreeBytes < 4<<20) || st.FreeBytes < 2<<20)
	spaceWarn := !spaceFail && statfsValid &&
		((st.IsTmpfs && (st.FreeBytes < 4<<20 || freePct < 15.0)) || (!st.IsTmpfs && st.FreeBytes < 4<<20))

	switch {
	case len(badFiles) > 0:
		item.Status = qhStatusFail
		item.ReasonCode = "json_config_corrupt"
		item.Badge = "配置损坏"
		item.Verdict = fmt.Sprintf("检测到 %d 个核心配置文件异常（%s），可能导致规则丢失", len(badFiles), strings.Join(badFiles, "、"))
		if len(health.repairable) > 0 {
			item.Detail = "可从同名备份恢复：" + strings.Join(health.repairable, "、") + "。"
			if len(health.repairable) < len(badFiles) {
				item.Detail += "其余异常需单独处理。"
			}
			item.FixKind = qhFixAction
			item.FixLabel = fmt.Sprintf("从备份修复 %d 项", len(health.repairable))
			item.FixAction = "json_doctor_repair"
		} else if health.backupUnavailable {
			item.Detail = "无法读取滚动备份目录，暂时无法确认哪些配置可以恢复。"
		} else {
			item.Detail = "这些文件不支持自动修复或缺少有效的同名备份，请核对配置及文件来源。"
		}
	case spaceFail:
		item.Status = qhStatusFail
		item.ReasonCode = "run_space_critical"
		item.Badge = "空间告急"
		if st.IsTmpfs {
			item.Verdict = fmt.Sprintf("运行态内存盘已占用 %.0f%%（仅剩 %.1f MB），随时可能写满", usedPct, freeMB)
		} else {
			item.Verdict = fmt.Sprintf("运行目录可用空间仅剩 %.1f MB，随时可能写满报错", freeMB)
		}
		item.Detail = "空间不足会导致实时速率与状态快照无法更新，建议立即清理运行缓存"
		item.FixKind = qhFixAction
		item.FixLabel = "一键释放空间"
		item.FixAction = "cache_clear"
	case len(misblockedDNS) > 0:
		item.Status = qhStatusWarn
		item.ReasonCode = "misblocked_public_dns"
		item.Badge = "误封公共DNS"
		item.Verdict = fmt.Sprintf("检测到连接封锁配置中历史误封了公共基础 DNS（%s），会导致设备解析断网", strings.Join(misblockedDNS, "、"))
		item.Detail = "建议立即移除对应公共基础 DNS 封禁条目（如 223.5.5.5、119.29.29.29 等），恢复设备正常联网解析"
		if len(misblockedItems) == 1 {
			it := misblockedItems[0]
			item.FixKind = qhFixAction
			item.FixLabel = "一键清理误封"
			item.FixAction = "conn_block_del"
			item.FixParams = map[string]string{"mac": it.MAC, "kind": it.Kind, "value": it.Value}
		} else {
			item.FixKind = qhFixNav
			item.FixLabel = "前往清理封禁"
			item.NavTarget = "devices"
		}
	case !statfsValid:
		item.Status = qhStatusWarn
		item.ReasonCode = "statfs_unavailable"
		item.Badge = "空间未知"
		item.Verdict = "无法读取运行目录（run/）真实空间容量，暂无法核验内存盘余量"
		item.Detail = fmt.Sprintf("底层 Statfs 系统调用未返回有效空间数据（已校验 %d 个核心配置文件无损坏），严禁伪造空间占用绿灯", checkedFiles)
	case spaceWarn:
		item.Status = qhStatusWarn
		item.ReasonCode = "run_space_low"
		item.Badge = "空间偏紧"
		if st.IsTmpfs {
			item.Verdict = fmt.Sprintf("运行态内存盘已用 %.1f / %.0f MB（剩余 %.1f MB，%.0f%%），剩余空间偏少", usedMB, totalMB, freeMB, freePct)
		} else {
			item.Verdict = fmt.Sprintf("运行目录可用空间仅剩 %.1f MB，剩余余量偏少", freeMB)
		}
		item.Detail = "可一键清理临时缓存与探测残留，保障长时间稳定挂机"
		item.FixKind = qhFixAction
		item.FixLabel = "清理运行缓存"
		item.FixAction = "cache_clear"
	case st.Supported && expectTmpfs && !st.IsTmpfs && !tmpfsUnavailable:
		item.Status = qhStatusWarn
		item.ReasonCode = "tmpfs_not_mounted"
		item.Badge = "未挂内存盘"
		item.Verdict = "运行态目录未挂载到 32M 内存盘，高频状态正直接读写手机闪存"
		item.Detail = "重启后台服务可重新挂载 32M 内存盘，让实时状态读写零闪存损耗"
		item.FixKind = qhFixAction
		item.FixLabel = "重启服务挂载"
		item.FixAction = "restart_service"
	case health.backupUnavailable:
		item.Status = qhStatusWarn
		item.ReasonCode = "json_backup_unavailable"
		item.Badge = "备份不可用"
		item.Verdict = "无法读取滚动备份目录，暂时无法确认备份数量"
		item.Detail = "请检查 data/.json_backups 是否为可读目录。"
	default:
		item.Status = qhStatusOK
		if tmpfsUnavailable && !st.IsTmpfs {
			item.Badge = "兼容落盘健康"
			item.Verdict = "当前内核不支持 tmpfs 内存盘，已自动启用低频闪存保护模式，核心配置全部完好"
			item.Detail = fmt.Sprintf("已校验 %d 个核心配置文件无损坏；无需重复重启服务，长稳写节流已生效", checkedFiles)
		} else {
			item.Badge = "零擦写健康"
			if st.IsTmpfs && totalMB > 0 {
				item.Verdict = fmt.Sprintf("32M 内存盘余量充足（已用 %.1f / %.0f MB），核心配置文件全部完好", usedMB, totalMB)
			} else {
				item.Verdict = fmt.Sprintf("运行目录余量充足（剩余 %.1f MB），核心 JSON 配置文件全部完好", freeMB)
			}
			item.Detail = fmt.Sprintf("已校验 %d 个核心配置文件无损坏，高频运行态驻留内存保护手机闪存", checkedFiles)
		}
	}

	return item
}

// scanMisblockedPublicDNS 扫描 data/conn_blocks.json 中历史误封的公共基础 DNS IP 或域名(如 223.5.5.5 / 119.29.29.29)。
func scanMisblockedPublicDNS(hncDir string) ([]string, []connBlock) {
	if hncDir == "" {
		return []string{}, nil
	}
	cbf := readConnBlocks(hncDir)
	if len(cbf.Items) == 0 {
		return []string{}, nil
	}
	seenVal := map[string]bool{}
	var vals []string
	var matched []connBlock
	for _, it := range cbf.Items {
		v := strings.ToLower(strings.TrimSpace(it.Value))
		if v == "" {
			continue
		}
		isPublicDNS := false
		if _, ok := hardBlockPublicDNSIPs[v]; ok {
			isPublicDNS = true
		} else if it.Kind == "domain" {
			d := strings.TrimSuffix(strings.TrimPrefix(v, "*."), ".")
			for sfx, meta := range hardBlockSystemSuffixes {
				if meta.Category == "public_dns" && (d == sfx || strings.HasSuffix(d, "."+sfx)) {
					isPublicDNS = true
					break
				}
			}
		}
		if !isPublicDNS {
			continue
		}
		matched = append(matched, it)
		if !seenVal[v] {
			seenVal[v] = true
			vals = append(vals, v)
		}
	}
	if vals == nil {
		vals = []string{}
	}
	return vals, matched
}

func (s *server) readCachedJSON(path string) (any, error) {
	if s != nil && s.jsonCache != nil {
		return s.jsonCache.read(path)
	}
	return (*jsonFileCache)(nil).read(path)
}

// invalidateServerJSONCaches 清空 httpd 进程内 JSON 文件缓存、rulesStore 快照缓存及配套配置缓存。
func (s *server) invalidateServerJSONCaches() {
	if s != nil && s.jsonCache != nil {
		s.jsonCache.mu.Lock()
		clear(s.jsonCache.entries)
		s.jsonCache.mu.Unlock()
	}
	rulesStore.mu.Lock()
	rulesStore.cachedSnapshot = nil
	rulesStore.cachedPath = ""
	rulesStore.cachedModNano = 0
	rulesStore.cachedSize = 0
	rulesStore.mu.Unlock()

	webuiCfgMu.Lock()
	clear(webuiCfgCache)
	webuiCfgMu.Unlock()

	appCatalogCache.mu.Lock()
	appCatalogCache.key = ""
	appCatalogCache.cat = nil
	appCatalogCache.mu.Unlock()

	fgEngineCache.mu.Lock()
	fgEngineCache.path = ""
	fgEngineCache.info = nil
	fgEngineCache.mu.Unlock()

	// 本机采集策略同时管理运行标志和到期定时器，不能只清空内存。
	// 恢复备份或修复 JSON 后立即应用对应目录的新策略，旧回调不再控制采集。
	studioMu.Lock()
	if s != nil && s.hncDir != "" && studioLoadedDir == s.hncDir {
		studioLoadedDir = ""
		reconcileStudioFlagsLocked(s, time.Now())
		armStudioLeaseLocked(s)
	} else if s == nil && studioStopTimer == nil && studioQuietTimer == nil {
		studioLoadedDir = ""
		studioPolicy = selfStudioPolicy{}
	}
	studioMu.Unlock()

	fpStores.mu.Lock()
	if s != nil && s.hncDir != "" {
		delete(fpStores.m, s.hncDir)
	} else {
		clear(fpStores.m)
	}
	fpStores.mu.Unlock()

	startupStores.mu.Lock()
	if s != nil && s.hncDir != "" {
		delete(startupStores.m, s.hncDir)
	} else {
		clear(startupStores.m)
	}
	startupStores.mu.Unlock()

	if s != nil && s.tokens != nil {
		_ = s.tokens.SyncIfChanged()
	}
}

type jsonRepairReport struct {
	RepairedCount  int      `json:"repaired_count"`
	RemainingFiles []string `json:"remaining_files"`
}

// 脚本退出码只表示执行结果。按同一份体检清单重新读盘，避免把零修复
// 或部分恢复报告为全部成功。过期的按钮也必须重新核对可修复目标。
func actionJSONDoctorRepair(s *server) actionResp {
	if s == nil || s.hncDir == "" {
		return actionResp{Error: "server unavailable"}
	}
	before := inspectQuickJSON(s.hncDir)
	after := before
	var rc int
	var output string
	if len(before.repairable) > 0 {
		args := []string{"repair", "--checked"}
		for _, name := range before.repairable {
			b := before.selected[name]
			args = append(args, name+"="+b.file, b.currentDigest, b.sourceDigest)
		}
		rc, output = runBin(s.hncDir, "json_doctor.sh", args...)
		s.invalidateServerJSONCaches()
		after = inspectQuickJSON(s.hncDir)
	}
	report := &jsonRepairReport{}
	for _, name := range before.repairable {
		if slices.Contains(after.bad, name) {
			continue
		}
		// 可选配置在常规体检时允许缺失，修复后则必须确实存在且读得回来。
		path := filepath.Join(s.hncDir, "data", name)
		raw, err := readStatusFile(path, statusJSONLimit(path))
		if err != nil || !quickJSONReadable(name, raw) || backupDigest(raw) != before.selected[name].sourceDigest {
			after.bad = append(after.bad, name)
			continue
		}
		report.RepairedCount++
	}
	report.RemainingFiles = after.bad
	resp := actionResp{JSONRepair: report, Detail: fmt.Sprintf("已修复 %d 项，剩余异常 %d 项", report.RepairedCount, len(after.bad))}
	if len(after.bad) > 0 {
		resp.Detail += "（" + strings.Join(after.bad, "、") + "）"
	}
	switch {
	case rc == 0 && len(after.bad) == 0:
		resp.OK, resp.Status = true, actionStatusVerified
	case len(before.repairable) == 0:
		resp.Error, resp.Status = "unsupported", actionStatusUnsupported
		resp.Detail += "。无可自动恢复的同名备份"
	case report.RepairedCount > 0:
		resp.Error, resp.Status = "配置修复未全部完成", actionStatusPartial
	default:
		resp.Error, resp.Status = "配置修复失败", actionStatusFailed
	}
	if rc != 0 {
		resp.Detail += fmt.Sprintf("。修复脚本退出码 %d", rc)
		if msg := strings.TrimSpace(output); msg != "" {
			resp.Detail += " · " + msg
		}
	}
	return resp
}

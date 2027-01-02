// root_shaper_arbiter.go — HNC v6.1.0-rc.4:
// 统一根带宽仲裁器 RootShaperArbiter（消除 static_shaper、5G Autorate、ThermoCruise Stage 2 覆写 1:1 与 rules.json 互搏）。
//
// 核心铁律:
//  1. 单一静态基准写盘权: data/rules.json 的 global_shaper_* 仅允许由用户手动静态总限速写入,
//     5G Autorate 与 ThermoCruise 严禁覆写 rules.json 静态基准。
//  2. 全局最低可用带宽地板 (Floor): 自动战术模块 (autorate / thermo_stage2) 触发的压速保底不低于
//     下行 5.0 Mbps / 上行 2.0 Mbps; 仅当用户手动将静态总限速设得低于 5/2 Mbps 时才尊重用户手动值。
//  3. 温控平滑退坡: Stage 2 激活时若静态未开按 40/15 Mbps 软顶压速, 静态已开按静态基准 60% 压速;
//     降温退出 Stage 2 时按每轮 +20% 平滑回升直至完全解除, 坏传感器熔断或热点关闭时立即解除。
//  4. 32 位 ARM 对齐: 所有 64 位原子字段严格排在结构体起始 offset 0; 持锁期间零子进程调用。

package main

import (
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hnc_httpd/internal/tcstats"
)

const (
	ArbiterAutoFloorDownMbps = 5.0
	ArbiterAutoFloorUpMbps   = 2.0

	ThermoStage2SoftCapDownMbps = 40.0
	ThermoStage2SoftCapUpMbps   = 15.0
	ThermoStage2StaticRatio     = 0.60
	ThermoRecoveryStepFactor    = 1.20

	// 静态总限速未开启时, 温控平滑恢复完全解除的目标阈值 (40 -> 48 -> 57.6 -> 69.12 -> 82.94 -> 99.53 -> 解除)
	thermoUnboundReleaseDownMbps = 100.0
	thermoUnboundReleaseUpMbps   = 37.5
	thermoMaxRecoverySteps       = 6

	arbiterTuneDeadbandRatio = 0.02
)

// 只在提交与读回之间传递，不写入静态配置。idx 为 0 表示本次未参与，
// -1 是发给兼容脚本、等待建树的正目标。复位与未参与即使都是 0 kbps 也不能混淆。
type rootShaperSide struct {
	idx   int
	owned bool // 提交时已核对内核根，后验不能仅凭残留标记认领
}
type rootShaperScope struct {
	ports          []shaperPort
	recorded       bool
	scriptVerified bool
	withdrawn      bool
	rollbackFailed bool
	portUnverified bool           // 接口换代或读回不符
	confirmed      map[string]int // 记录核验时的 ifindex。只有正值有效，nil 表示仅收到下发回执。
	down, up       rootShaperSide
}

// 只作为需要核验复位的证据。标记本身不能授予写权限。
func shaperResetMarker(dir, dev string, idx int) bool {
	return matchesHTBMarker(dir, dev, idx, 0xffffffff) || dev != "ifb0" && matchesHTBMarker(dir, dev, idx, 1)
}

func captureShaperScope(dir, iface string, downIdx, down, up int) rootShaperScope {
	h := getDPTierHooks()
	side := func(dev string, idx, kbps int) rootShaperSide {
		if idx <= 0 {
			idx, _ = h.ifaceIndex(dev)
		}
		owned := idx > 0 && h.ownedRoot(dir, dev, idx)
		if !owned && kbps <= 0 && !shaperResetMarker(dir, dev, idx) && !shaperParticipated(dir, dev, idx) {
			return rootShaperSide{}
		}
		if idx <= 0 {
			idx = -1
		}
		return rootShaperSide{idx: idx, owned: owned}
	}
	return rootShaperScope{recorded: true, down: side(iface, downIdx, down), up: side("ifb0", 0, up)}
}

// ArbiterSnapshot 暴露给 /api/live 与 /api/vector_sync extensions.arbiter 的实时仲裁快照。
type ArbiterSnapshot struct {
	rootScope           rootShaperScope
	upDeferred          bool     // 未下发的上行保留原目标，等待 IFB 恢复。
	rootPrecise         bool     // 仅供此次下发后的根类核验，避免换档时拿新设置核对旧命令。
	HotspotActive       bool     `json:"hotspot_active"`
	HotspotIface        string   `json:"hotspot_iface,omitempty"`
	ShaperStatus        string   `json:"shaper_status,omitempty"`
	StaticEnabled       bool     `json:"static_enabled"`
	StaticDownMbps      float64  `json:"static_down_mbps"`
	StaticUpMbps        float64  `json:"static_up_mbps"`
	AutorateActive      bool     `json:"autorate_active"`
	AutorateRawDownMbps float64  `json:"autorate_raw_down_mbps"`
	AutorateRawUpMbps   float64  `json:"autorate_raw_up_mbps"`
	ThermoStage2Active  bool     `json:"thermo_stage2_active"`
	ThermoRecovering    bool     `json:"thermo_recovering"`
	ThermoTempC         float64  `json:"thermo_temp_c"`
	ThermoCapDownMbps   float64  `json:"thermo_cap_down_mbps"`
	ThermoCapUpMbps     float64  `json:"thermo_cap_up_mbps"`
	FloorClamped        bool     `json:"floor_clamped"`
	FloorDownMbps       float64  `json:"floor_down_mbps"`
	FloorUpMbps         float64  `json:"floor_up_mbps"`
	EffectiveDownMbps   float64  `json:"effective_down_mbps"`
	EffectiveUpMbps     float64  `json:"effective_up_mbps"`
	EffectiveDownKbps   int      `json:"effective_down_kbps"`
	EffectiveUpKbps     int      `json:"effective_up_kbps"`
	WinningSource       string   `json:"winning_source,omitempty"`
	ThrottleSources     []string `json:"throttle_sources"`
	ActiveLimiterReason string   `json:"active_limiter_reason"`
	EvalTotal           uint64   `json:"eval_total"`
	ApplyTotal          uint64   `json:"apply_total"`
	FloorClamps         uint64   `json:"floor_clamps"`
	RecoverySteps       uint64   `json:"recovery_steps"`
	UpdatedAt           int64    `json:"updated_at"`

	// 目标速率与执行回执分开，禁止由目标为零推断队列已经解限。
	ThermoApplyPending   bool   `json:"thermo_apply_pending"`
	ThermoReleasePending bool   `json:"thermo_release_pending"`
	ThermoSuppressed     bool   `json:"thermo_suppressed"`
	ThermoApplyError     string `json:"thermo_apply_error,omitempty"`
}

// RootShaperArbiter 统一根类 1:1 速率仲裁器。
// 严格遵守 32 位 ARM 对齐铁律: 所有 64 位原子字段位于 offset 0..47。
type RootShaperArbiter struct {
	evalTotal        atomic.Uint64
	applyTotal       atomic.Uint64
	floorClamps      atomic.Uint64
	recoverySteps    atomic.Uint64
	lastApplyUnix    atomic.Int64
	lastRecoveryUnix atomic.Int64

	srv       *server
	mu        sync.Mutex
	applySlot chan struct{}

	// 输入 1: 用户静态基准 (唯一允许落盘 rules.json 的值)
	staticLoaded  bool
	staticEnabled bool
	staticDown    float64
	staticUp      float64

	// 输入 2: 5G Autorate 动态上限
	autorateExplicit bool
	autorateActive   bool
	autorateDown     float64
	autorateUp       float64

	// 输入 3: ThermoCruise Stage 2 温控软顶与平滑回升状态
	thermoStage2Active  bool
	thermoRecovering    bool
	thermoRecoveryRound int
	thermoRecoveryAt    time.Time
	thermoPending       *thermoRetry
	thermoSuppressed    bool
	thermoNeedRefresh   bool
	thermoTempC         float64
	thermoCurDown       float64
	thermoCurUp         float64

	// 最近一次计算与实际下发缓存
	lastSnap        ArbiterSnapshot
	appliedActive   bool
	appliedPrecise  bool
	appliedScope    rootShaperScope
	upDeferred      bool
	appliedIface    string
	appliedDownKbps int
	appliedUpKbps   int
	applyHook       func(iface string, active bool, downKbps, upKbps int, prevActive bool) error
	expressNotifyFn func(downKbps, upKbps int)
}

var rootShaperArbiterRegistry sync.Map // map[*server]*RootShaperArbiter

func init() {
	RegisterServerVectorSyncProvider("arbiter", func(s *server) any {
		if s == nil {
			return ArbiterSnapshot{
				FloorDownMbps:   ArbiterAutoFloorDownMbps,
				FloorUpMbps:     ArbiterAutoFloorUpMbps,
				ThrottleSources: []string{},
			}
		}
		return s.shaperArbiter().liveSnapshot()
	})
}

func newRootShaperArbiter(s *server) *RootShaperArbiter {
	arb := &RootShaperArbiter{
		srv:       s,
		applySlot: make(chan struct{}, 1),
		lastSnap: ArbiterSnapshot{
			FloorDownMbps:   ArbiterAutoFloorDownMbps,
			FloorUpMbps:     ArbiterAutoFloorUpMbps,
			ThrottleSources: []string{},
		},
	}
	arb.mu.Lock()
	if s != nil && cleanupRulesSuppressed(s.hncDir) {
		arb.appliedScope = rootShaperScope{recorded: true, withdrawn: true}
	}
	arb.reloadStaticFromDiskLocked()
	arb.recomputeLocked(time.Now(), "")
	arb.mu.Unlock()
	return arb
}

func (s *server) shaperArbiter() *RootShaperArbiter {
	if s == nil {
		return nil
	}
	if v, ok := rootShaperArbiterRegistry.Load(s); ok {
		return v.(*RootShaperArbiter)
	}
	created := newRootShaperArbiter(s)
	actual, _ := rootShaperArbiterRegistry.LoadOrStore(s, created)
	return actual.(*RootShaperArbiter)
}

func bpsToMbpsFloat(bps int64) float64 {
	if bps <= 0 {
		return 0
	}
	return float64(bps) / 125_000
}

func tcRateStrToMbps(rate string) float64 {
	bps := tcstats.ParseRateBytesPerSecond(strings.TrimSpace(rate))
	return bpsToMbpsFloat(bps)
}

func fmtArbiterMbps(v float64) string {
	if v <= 0 {
		return "0"
	}
	return strconv.FormatFloat(round3(v), 'f', -1, 64)
}

func (a *RootShaperArbiter) reloadStaticFromDiskLocked() {
	if a == nil || a.srv == nil || a.srv.hncDir == "" {
		return
	}
	var downBps, upBps int64
	if a.srv.jsonCache != nil {
		downBps, upBps = a.srv.readStaticGlobalShaperBps()
	} else {
		downBps, upBps = readStaticShaperDiskBps(a.srv.hncDir)
	}
	if downBps > 0 || upBps > 0 {
		a.staticEnabled = true
		a.staticDown = bpsToMbpsFloat(downBps)
		a.staticUp = bpsToMbpsFloat(upBps)
	} else {
		a.staticEnabled = false
		a.staticDown = 0
		a.staticUp = 0
	}
	a.staticLoaded = true
}

func (a *RootShaperArbiter) syncPassiveInputsLocked() {
	if a == nil || a.srv == nil {
		return
	}
	// 同步 rules.json 最新静态基准 (支持测试直接写 rules.json 文件的场景)
	a.reloadStaticFromDiskLocked()

	if a.autorateExplicit {
		// 显式更新比上次状态采样新，读请求不得将其改回旧速率。
		return
	}

	// 未显式推送时每次重新获取当前输入。控制器停用、热点关闭或旧文件
	// 消失都意味着撤销动态上限，不能沿用上一轮已撤销的带宽。
	a.autorateActive = false
	a.autorateDown, a.autorateUp = 0, 0
	if c := a.srv.autorate; c != nil {
		ar := c.Snapshot()
		if !ar.Enabled || ar.State == "disabled" || ar.SleepReason == "hotspot_off" {
			return
		}
		a.autorateDown, a.autorateUp = ar.CurDownMbps, ar.CurUpMbps
	} else {
		a.autorateDown, a.autorateUp = readAutorateDiskCurMbps(a.srv.hncDir)
	}
	a.autorateActive = a.autorateDown > 0 || a.autorateUp > 0
}

func (a *RootShaperArbiter) computeThermoStage2TargetLocked() (downMbps, upMbps float64) {
	if a.staticEnabled && a.staticDown > 0 {
		downMbps = round2(a.staticDown * ThermoStage2StaticRatio)
	} else {
		downMbps = ThermoStage2SoftCapDownMbps
	}
	if a.staticEnabled && a.staticUp > 0 {
		upMbps = round2(a.staticUp * ThermoStage2StaticRatio)
	} else {
		upMbps = ThermoStage2SoftCapUpMbps
	}
	if downMbps < ArbiterAutoFloorDownMbps {
		downMbps = ArbiterAutoFloorDownMbps
	}
	if upMbps < ArbiterAutoFloorUpMbps {
		upMbps = ArbiterAutoFloorUpMbps
	}
	return downMbps, upMbps
}

func (a *RootShaperArbiter) thermoReleaseTargetsLocked() (relDown, relUp float64) {
	relDown = thermoUnboundReleaseDownMbps
	if a.staticEnabled && a.staticDown > 0 {
		relDown = a.staticDown
	} else if a.autorateActive && a.autorateDown > ThermoStage2SoftCapDownMbps {
		relDown = a.autorateDown
	}
	relUp = thermoUnboundReleaseUpMbps
	if a.staticEnabled && a.staticUp > 0 {
		relUp = a.staticUp
	} else if a.autorateActive && a.autorateUp > ThermoStage2SoftCapUpMbps {
		relUp = a.autorateUp
	}
	return relDown, relUp
}

// recomputeLocked 纯内存仲裁计算 (绝不执行外部命令)。
func (a *RootShaperArbiter) recomputeLocked(now time.Time, ifaceHint string) ArbiterSnapshot {
	if now.IsZero() {
		now = time.Now()
	}
	a.evalTotal.Add(1)

	iface := strings.TrimSpace(ifaceHint)
	if iface == "" && a.srv != nil && a.srv.hncDir != "" {
		iface = a.srv.currentHotspotIface()
	}
	hotspotActive := iface != ""
	if a.srv != nil && a.srv.simActive() {
		hotspotActive = true
	}

	var (
		candDown      float64
		candUp        float64
		winningSource string
		floorClamped  bool
	)

	mergeDown := func(val float64, src string) {
		if val <= 0 {
			return
		}
		if candDown <= 0 || val < candDown {
			candDown = val
			winningSource = src
		}
	}
	mergeUp := func(val float64, src string) {
		if val <= 0 {
			return
		}
		if candUp <= 0 || val < candUp {
			candUp = val
			if winningSource == "" {
				winningSource = src
			}
		}
	}

	hasThermo := a.thermoStage2Active || a.thermoRecovering
	hasAutorate := a.autorateActive && (a.autorateDown > 0 || a.autorateUp > 0)
	hasStatic := a.staticEnabled && (a.staticDown > 0 || a.staticUp > 0)

	var arEffDown, arEffUp float64
	if hasAutorate {
		if a.autorateDown > 0 {
			arEffDown = a.autorateDown
			if arEffDown < ArbiterAutoFloorDownMbps {
				arEffDown = ArbiterAutoFloorDownMbps
				floorClamped = true
			}
		}
		if a.autorateUp > 0 {
			arEffUp = a.autorateUp
			if arEffUp < ArbiterAutoFloorUpMbps {
				arEffUp = ArbiterAutoFloorUpMbps
				floorClamped = true
			}
		}
	}

	var thEffDown, thEffUp float64
	if hasThermo {
		thEffDown = a.thermoCurDown
		thEffUp = a.thermoCurUp
		if thEffDown > 0 && thEffDown < ArbiterAutoFloorDownMbps {
			thEffDown = ArbiterAutoFloorDownMbps
			floorClamped = true
		}
		if thEffUp > 0 && thEffUp < ArbiterAutoFloorUpMbps {
			thEffUp = ArbiterAutoFloorUpMbps
			floorClamped = true
		}
	}

	// 若静态基准开启且用户手动设在 5/2 Mbps 以上, 但 60% 温控折算触发了 5/2 地板, 同样标记 floorClamped
	if a.thermoStage2Active {
		if a.staticEnabled && a.staticDown >= ArbiterAutoFloorDownMbps && a.staticDown*ThermoStage2StaticRatio < ArbiterAutoFloorDownMbps {
			floorClamped = true
		}
		if a.staticEnabled && a.staticUp >= ArbiterAutoFloorUpMbps && a.staticUp*ThermoStage2StaticRatio < ArbiterAutoFloorUpMbps {
			floorClamped = true
		}
	}
	if floorClamped {
		a.floorClamps.Add(1)
	}

	// 按优先级合并上限: 相等时优先归因自动控速源 (thermo_stage2 -> autorate -> static_shaper)
	if hasThermo {
		mergeDown(thEffDown, "thermo_stage2")
		mergeUp(thEffUp, "thermo_stage2")
	}
	if hasAutorate {
		mergeDown(arEffDown, "autorate")
		mergeUp(arEffUp, "autorate")
	}
	if hasStatic {
		// 仅当用户手动设得更低 (含低于 5/2 Mbps 地板的用户显式意图) 时由静态基准胜出
		mergeDown(a.staticDown, "static_shaper")
		mergeUp(a.staticUp, "static_shaper")
	}

	sources := make([]string, 0, 3)
	addSource := func(s string) {
		if s == "" {
			return
		}
		for _, ex := range sources {
			if ex == s {
				return
			}
		}
		sources = append(sources, s)
	}
	if winningSource != "" {
		addSource(winningSource)
	}
	if hasThermo {
		addSource("thermo_stage2")
	}
	if hasAutorate {
		addSource("autorate")
	}
	if hasStatic {
		addSource("static_shaper")
	}

	var effDownKbps, effUpKbps int
	if candDown > 0 {
		effDownKbps = int(math.Round(candDown * 1000.0))
		if effDownKbps < minRateKbit {
			effDownKbps = minRateKbit
		}
	}
	if candUp > 0 {
		effUpKbps = int(math.Round(candUp * 1000.0))
		if effUpKbps < minRateKbit {
			effUpKbps = minRateKbit
		}
	}

	reason := buildArbiterLimiterReason(
		winningSource,
		hasThermo, a.thermoStage2Active, a.thermoRecovering, a.thermoTempC,
		hasAutorate, hasStatic,
		candDown, candUp,
	)

	snap := ArbiterSnapshot{
		HotspotActive:       hotspotActive,
		HotspotIface:        iface,
		StaticEnabled:       a.staticEnabled,
		StaticDownMbps:      a.staticDown,
		StaticUpMbps:        a.staticUp,
		AutorateActive:      hasAutorate,
		AutorateRawDownMbps: round3(a.autorateDown),
		AutorateRawUpMbps:   round3(a.autorateUp),
		ThermoStage2Active:  a.thermoStage2Active,
		ThermoRecovering:    a.thermoRecovering,
		ThermoTempC:         math.Round(a.thermoTempC*10) / 10,
		ThermoCapDownMbps:   round2(thEffDown),
		ThermoCapUpMbps:     round2(thEffUp),
		FloorClamped:        floorClamped,
		FloorDownMbps:       ArbiterAutoFloorDownMbps,
		FloorUpMbps:         ArbiterAutoFloorUpMbps,
		EffectiveDownMbps:   candDown,
		EffectiveUpMbps:     candUp,
		EffectiveDownKbps:   effDownKbps,
		EffectiveUpKbps:     effUpKbps,
		WinningSource:       winningSource,
		ThrottleSources:     sources,
		ActiveLimiterReason: reason,
		EvalTotal:           a.evalTotal.Load(),
		ApplyTotal:          a.applyTotal.Load(),
		FloorClamps:         a.floorClamps.Load(),
		RecoverySteps:       a.recoverySteps.Load(),
		UpdatedAt:           now.Unix(),
	}
	a.thermoReceiptLocked(&snap)
	a.lastSnap = snap
	return snap
}

func buildArbiterLimiterReason(
	winner string,
	hasThermo, thermoStage2, thermoRecovering bool, tempC float64,
	hasAutorate, hasStatic bool,
	effDown, effUp float64,
) string {
	if winner == "" || (effDown <= 0 && effUp <= 0) {
		return ""
	}
	var capText string
	switch {
	case effDown <= 0:
		capText = fmt.Sprintf("当前上行上限 %s Mbps", fmtArbiterMbps(effUp))
	case effUp <= 0:
		capText = fmt.Sprintf("当前下行上限 %s Mbps", fmtArbiterMbps(effDown))
	default:
		capText = fmt.Sprintf("下行上限 %s Mbps，上行上限 %s Mbps", fmtArbiterMbps(effDown), fmtArbiterMbps(effUp))
	}

	switch winner {
	case "thermo_stage2":
		if thermoRecovering && !thermoStage2 {
			return fmt.Sprintf("电芯 %.1f°C 降温平滑恢复中（%s）", tempC, capText)
		}
		if hasAutorate {
			return fmt.Sprintf("电芯 %.1f°C 温控巡航保护中（叠加 5G 自适应，%s）", tempC, capText)
		}
		return fmt.Sprintf("电芯 %.1f°C 温控巡航保护中（%s）", tempC, capText)
	case "autorate":
		if hasThermo {
			return fmt.Sprintf("5G 信号抖动自适应控速中（叠加温控保护，%s）", capText)
		}
		return fmt.Sprintf("5G 信号抖动自适应控速中（%s）", capText)
	case "static_shaper":
		_ = hasStatic
		return fmt.Sprintf("手动全局总限速生效中（%s）", capText)
	default:
		return ""
	}
}

// beginUpdate 只在写者之间串行，计算结果和下发属于同一次操作。
// 读侧 Snapshot 可以刷新观测值，但不能替换已排队的命令。外部调用期间不持 a.mu。
func (a *RootShaperArbiter) beginUpdate() func() {
	if a.applySlot == nil {
		return func() {}
	}
	a.applySlot <- struct{}{}
	return func() { <-a.applySlot }
}

// SetStaticBaseline 更新用户手动静态总限速基准并立即仲裁下发 (不修改 autorate/thermo 状态)。
func (a *RootShaperArbiter) SetStaticBaseline(now time.Time, iface string, enabled bool, downMbps, upMbps float64, strictApply bool) error {
	if a == nil {
		return nil
	}
	release := a.beginUpdate()
	defer release()
	a.mu.Lock()
	a.staticLoaded = true
	a.staticEnabled = enabled && (downMbps > 0 || upMbps > 0)
	if a.staticEnabled {
		a.staticDown = downMbps
		a.staticUp = upMbps
	} else {
		a.staticDown = 0
		a.staticUp = 0
	}
	// 若当前处于温控二阶激活态, 立即按新静态基准重算 60% 温控目标
	if a.thermoStage2Active {
		a.thermoCurDown, a.thermoCurUp = a.computeThermoStage2TargetLocked()
	}
	snap := a.recomputeLocked(now, iface)
	a.mu.Unlock()

	return a.applyArbitratedState(snap, false, strictApply)
}

// 更新仲裁输入和展示值，本身不写内核。补偿无法核实时仅恢复原意图。
func (a *RootShaperArbiter) setAutorateInputLocked(now time.Time, iface string, active bool, downMbps, upMbps float64) ArbiterSnapshot {
	a.reloadStaticFromDiskLocked()
	a.autorateExplicit = active && (downMbps > 0 || upMbps > 0)
	a.autorateActive = a.autorateExplicit
	if a.autorateActive {
		a.autorateDown, a.autorateUp = downMbps, upMbps
	} else {
		a.autorateDown, a.autorateUp = 0, 0
	}
	return a.recomputeLocked(now, iface)
}

// UpdateAutorate 更新 5G Autorate 动态速率输入并仲裁下发。
func (a *RootShaperArbiter) UpdateAutorate(now time.Time, iface string, active bool, downMbps, upMbps float64, strictApply bool) (ArbiterSnapshot, error) {
	if a == nil {
		return ArbiterSnapshot{ThrottleSources: []string{}}, nil
	}
	release := a.beginUpdate()
	defer release()
	a.mu.Lock()
	snap := a.setAutorateInputLocked(now, iface, active, downMbps, upMbps)
	a.mu.Unlock()

	err := a.applyArbitratedState(snap, false, strictApply)
	return snap, err
}

// 失败时只记下失效范围，不缓存待回放的旧命令。后续巡检按当前配置、静态基准和
// 自适应上限重新仲裁。同名接口重建或 IFB 换代后也不得重放旧解除。
type thermoRetry struct {
	iface string
	scope rootShaperScope
	cause string
}

// 区分真正换代与暂时读不到索引。前者要作废旧重试，后者应等确认后再发。
func (p *thermoRetry) current(dir string) (same, known bool) {
	cur := globalShaperIface(dir)
	if cur == "" {
		return false, hotspotExplicitlyInactive(dir)
	}
	if cur != p.iface {
		return false, true
	}
	check := func(dev string, want int) (bool, bool) {
		if want <= 0 {
			return true, true
		}
		idx, err := resolveIfaceIndexForRestore(dev)
		if err != nil || idx <= 0 {
			return false, false
		}
		return idx == want, true
	}
	if same, known := check(p.iface, p.scope.down.idx); !same {
		return false, known
	}
	return check("ifb0", p.scope.up.idx)
}

func (a *RootShaperArbiter) thermoReceiptLocked(snap *ArbiterSnapshot) {
	snap.ThermoSuppressed = a.thermoSuppressed
	snap.ThermoApplyPending = a.thermoPending != nil
	snap.ThermoReleasePending = snap.ThermoApplyPending && !snap.ThermoStage2Active && !snap.ThermoRecovering
	snap.ThermoApplyError = ""
	if a.thermoPending != nil {
		snap.ThermoApplyError = a.thermoPending.cause
	}
}

func (a *RootShaperArbiter) clearThermoLocked() {
	a.thermoStage2Active = false
	a.thermoRecovering = false
	a.thermoRecoveryRound = 0
	a.thermoRecoveryAt = time.Time{}
	a.thermoCurDown, a.thermoCurUp = 0, 0
	a.thermoPending = nil
}

// UpdateThermoStage2 返回仲裁目标与执行结果。温控引擎持有同一写入序列，
// 让配置代次校验、下发与运行态发布始终有序。
func (a *RootShaperArbiter) UpdateThermoStage2(now time.Time, stage2Active bool, tempC float64, immediateRelease bool) ArbiterSnapshot {
	if a == nil {
		return ArbiterSnapshot{ThrottleSources: []string{}}
	}
	release := a.beginUpdate()
	defer release()
	return a.updateThermoStage2(now, stage2Active, tempC, immediateRelease, thermoDefaultPollInterval)
}

// 调用方持有 beginUpdate 的写入槽，执行命令时不持有状态锁。
func (a *RootShaperArbiter) updateThermoStage2(now time.Time, stage2Active bool, tempC float64, immediateRelease bool, interval time.Duration) ArbiterSnapshot {
	if now.IsZero() {
		now = time.Now()
	}
	dir := ""
	if a.srv != nil {
		dir = a.srv.hncDir
	}
	suppressed := cleanupRulesSuppressedAt(dir, now)
	a.mu.Lock()
	a.syncPassiveInputsLocked()
	prevHadThermo := a.thermoStage2Active || a.thermoRecovering
	pending := a.thermoPending
	a.thermoTempC = tempC
	a.thermoSuppressed = suppressed
	if suppressed {
		// 撤销已拆除旧树。到期后即使同一温度和速率也要重新下发。
		a.thermoNeedRefresh = true
		a.clearThermoLocked()
		snap := a.recomputeLocked(now, "")
		a.mu.Unlock()
		return snap
	}
	scopeKnown := true
	if pending != nil {
		same, known := pending.current(dir)
		scopeKnown = known
		if known && !same {
			a.clearThermoLocked()
			a.thermoNeedRefresh = true
			pending = nil
			prevHadThermo = false
		}
	}
	switch {
	case immediateRelease:
		a.clearThermoLocked()
	case stage2Active:
		targetDown, targetUp := a.computeThermoStage2TargetLocked()
		a.thermoStage2Active = true
		a.thermoRecovering = false
		a.thermoRecoveryRound = 0
		a.thermoRecoveryAt = time.Time{}
		a.thermoCurDown = targetDown
		a.thermoCurUp = targetUp

	case a.thermoStage2Active || a.thermoRecovering:
		// 首步在退档时立即执行。短时间唤醒、倒退的时钟和未完成的步进都不能加速恢复。
		if a.thermoRecovering && (pending != nil || now.Sub(a.thermoRecoveryAt) < interval) {
			break
		}
		a.thermoRecoveryAt = now
		a.thermoStage2Active = false
		a.thermoRecoveryRound++
		a.recoverySteps.Add(1)
		nextDown := round2(a.thermoCurDown * ThermoRecoveryStepFactor)
		nextUp := round2(a.thermoCurUp * ThermoRecoveryStepFactor)
		relDown, relUp := a.thermoReleaseTargetsLocked()

		if a.thermoRecoveryRound >= thermoMaxRecoverySteps || (nextDown >= relDown && nextUp >= relUp) {
			a.thermoRecovering = false
			a.thermoRecoveryRound = 0
			a.thermoCurDown = 0
			a.thermoCurUp = 0
		} else {
			a.thermoRecovering = true
			if nextDown > relDown {
				nextDown = relDown
			}
			if nextUp > relUp {
				nextUp = relUp
			}
			a.thermoCurDown = nextDown
			a.thermoCurUp = nextUp
		}
	}

	if !scopeKnown {
		// 保留重试范围，待同步的方向和目标则以本轮评估为准。
		a.thermoPending = pending
	}
	nowHasThermo := a.thermoStage2Active || a.thermoRecovering
	snap := a.recomputeLocked(now, "")
	shouldApply := prevHadThermo || nowHasThermo || pending != nil
	// 解除时即使差值低于普通调速的防抖阈值，也应恢复原目标。
	force := a.thermoNeedRefresh || pending != nil || (prevHadThermo && !nowHasThermo &&
		(snap.EffectiveDownKbps != a.appliedDownKbps || snap.EffectiveUpKbps != a.appliedUpKbps))
	scope, prevIface := a.appliedScope, a.appliedIface
	a.mu.Unlock()

	if !scopeKnown || !shouldApply {
		return snap
	}
	var err error
	iface := snap.HotspotIface
	if iface == "" {
		if prevIface == "" || hotspotExplicitlyInactive(dir) {
			return snap
		}
		// 检测文件暂时缺失不能证明原队列已解除。等同一接口恢复后才重试。
		iface = prevIface
		err = errors.New("热点接口暂时不可用")
	} else {
		err = a.applyArbitratedState(snap, force, false)
		if err == nil && dir != "" && snap.ApplyTotal != a.applyTotal.Load() {
			_, err = a.inspectApplied(iface)
		}
	}
	a.mu.Lock()
	a.thermoPending = nil
	if err != nil {
		a.thermoPending = &thermoRetry{iface: iface, scope: scope, cause: err.Error()}
	} else {
		a.thermoNeedRefresh = false
		if pending != nil && a.thermoRecovering {
			// 重试成功后，从本步实际生效的时刻起等待下一轮。
			a.thermoRecoveryAt = now
		}
	}
	a.thermoReceiptLocked(&snap)
	a.thermoReceiptLocked(&a.lastSnap)
	a.mu.Unlock()
	return snap
}

// ResetForHotspotOff 在热点关闭时复位动态控速状态并保留 rules.json 静态基准。
func (a *RootShaperArbiter) ResetForHotspotOff(now time.Time) {
	if a == nil {
		return
	}
	release := a.beginUpdate()
	defer release()
	a.mu.Lock()
	a.clearThermoLocked()
	a.thermoSuppressed = false
	a.thermoNeedRefresh = false
	a.autorateExplicit = false
	a.autorateActive = false
	a.autorateDown = 0
	a.autorateUp = 0
	a.clearAppliedLocked()
	a.reloadStaticFromDiskLocked()
	a.recomputeLocked(now, "")
	a.mu.Unlock()
}

func (a *RootShaperArbiter) clearAppliedLocked() {
	a.appliedActive = false
	a.appliedPrecise = false
	a.appliedScope = rootShaperScope{}
	a.upDeferred = false
	a.appliedIface = ""
	a.appliedDownKbps = 0
	a.appliedUpKbps = 0
}

// 清理后的空回执保留到下一次下发。抑制期内用户仍可手动重配。
func invalidateShaperAfterCleanup(dir string, verified bool) {
	rootShaperArbiterRegistry.Range(func(key, value any) bool {
		if key.(*server).hncDir == dir {
			a := value.(*RootShaperArbiter)
			release := a.beginUpdate()
			a.mu.Lock()
			a.clearAppliedLocked()
			a.appliedScope = rootShaperScope{recorded: true, withdrawn: verified}
			a.mu.Unlock()
			release()
		}
		return true
	})
}

// Snapshot 返回最新仲裁状态快照 (同步被动配置变更, 零子进程阻塞)。
func (a *RootShaperArbiter) Snapshot() ArbiterSnapshot {
	if a == nil {
		return ArbiterSnapshot{
			FloorDownMbps:   ArbiterAutoFloorDownMbps,
			FloorUpMbps:     ArbiterAutoFloorUpMbps,
			ThrottleSources: []string{},
		}
	}
	a.mu.Lock()
	a.syncPassiveInputsLocked()
	snap := a.recomputeLocked(time.Now(), "")
	snap.rootScope, snap.upDeferred = a.appliedScope, a.upDeferred
	down, up, iface := a.appliedDownKbps, a.appliedUpKbps, a.appliedIface
	a.mu.Unlock()
	snap.ThrottleSources = append([]string{}, snap.ThrottleSources...)
	if snap.rootScope.recorded {
		if iface != snap.HotspotIface {
			down, up = 0, 0
		}
		snap.rootScope.checkPortIdentity(iface, down, up)
		snap.setRootRates(down, up)
	}
	return snap
}

func (s *ArbiterSnapshot) setRootRates(down, up int) {
	s.EffectiveDownKbps, s.EffectiveUpKbps = down, up
	s.EffectiveDownMbps, s.EffectiveUpMbps = float64(down)/1000, float64(up)/1000
	if s.ShaperStatus == actionStatusApplied {
		s.ActiveLimiterReason = "全局限速已下发"
		if s.ThermoStage2Active || s.ThermoRecovering {
			s.ActiveLimiterReason = "温控限速已下发"
		}
	} else if down == 0 && up == 0 {
		s.WinningSource, s.ThrottleSources, s.ActiveLimiterReason = "", []string{}, ""
		return
	} else if s.rootScope.incomplete() {
		s.ActiveLimiterReason = s.rootScope.detail()
	} else {
		s.ActiveLimiterReason = buildArbiterLimiterReason(s.WinningSource, s.ThermoStage2Active || s.ThermoRecovering,
			s.ThermoStage2Active, s.ThermoRecovering, s.ThermoTempC, s.AutorateActive, s.StaticEnabled, s.EffectiveDownMbps, s.EffectiveUpMbps)
	}
	if s.upDeferred {
		s.ActiveLimiterReason += "。上行目标已保留，等待恢复"
	}
}

// 旧版护航启动时可用配置估算。实时页仅展示已核实的方向，缺口保留在说明中。
func (a *RootShaperArbiter) liveSnapshot() ArbiterSnapshot {
	s := a.Snapshot()
	scope := s.rootScope
	if !scope.recorded || !s.HotspotActive {
		s.setRootRates(0, 0)
		return s
	}
	if scope.withdrawn {
		s.ShaperStatus = "withdrawn"
		return s
	}
	if scope.rollbackFailed {
		s.ShaperStatus = actionStatusPartial
		s.ActiveLimiterReason = "全局限速回滚未完成，实际速率待核验"
		return s
	}
	down, up := s.EffectiveDownKbps, s.EffectiveUpKbps
	if down == 0 && up == 0 {
		return s
	}
	var pending []string
	if up > 0 && scope.confirmed["ifb0"] <= 0 {
		up = 0
		pending = append(pending, "上行")
	}
	if len(scope.ports) == 0 {
		if down > 0 && scope.confirmed[s.HotspotIface] <= 0 {
			down = 0
			pending = append(pending, "下行")
		}
	} else {
		down = 0
		for _, p := range scope.ports {
			if p.down.idx > 0 && p.kbps > 0 {
				if scope.confirmed[p.name] > 0 {
					down += p.kbps
				} else {
					pending = append(pending, p.name+" 下行")
				}
			}
		}
	}
	switch {
	case scope.portUnverified:
		s.ShaperStatus = actionStatusPartial
	case down == 0 && up == 0:
		s.ShaperStatus = actionStatusApplied
	case len(pending) > 0 || scope.incomplete() || s.upDeferred:
		s.ShaperStatus = actionStatusPartial
	default:
		s.ShaperStatus = actionStatusVerified
	}
	s.setRootRates(down, up)
	if len(pending) > 0 {
		if s.ActiveLimiterReason != "" {
			s.ActiveLimiterReason += "。"
		}
		s.ActiveLimiterReason += strings.Join(pending, "、") + "待核验"
	}
	return s
}

// EffectiveRateKbps 返回主口和 IFB 实际分得的根类 1:1 上限 (kbps, 0 表示该方向未限速)。
func (a *RootShaperArbiter) EffectiveRateKbps() (downKbps, upKbps int) {
	if a == nil {
		return 0, 0
	}
	snap := a.Snapshot()
	downKbps = snap.rootScope.primaryRate(snap.EffectiveDownKbps)
	upKbps = snap.EffectiveUpKbps
	if checked := snap.rootScope.confirmed; checked != nil {
		if checked[snap.HotspotIface] <= 0 {
			downKbps = 0
		}
		if checked["ifb0"] <= 0 {
			upKbps = 0
		}
	}
	return downKbps, upKbps
}

// IsThermoRecovering 纯内存零 IO 查询当前仲裁器是否处于温控降温爬坡恢复期。
func (a *RootShaperArbiter) IsThermoRecovering() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	recovering := a.thermoRecovering
	a.mu.Unlock()
	return recovering
}

// ReplayAfterRestore 在 NativeFullRestoreV6 重建 tc 树后强制重放当前仲裁器生效上限(含 0 总带宽复位旧 1:1)。
func (a *RootShaperArbiter) ReplayAfterRestore(now time.Time, iface string) ArbiterSnapshot {
	snap, _ := a.ReplayAfterRestoreErr(now, iface)
	return snap
}

// ReplayAfterRestoreErr 与 ReplayAfterRestore 相同, 但传播底层下发错误(HNC-07):
// 恢复收尾必须能区分「已下发」与「已核验」, 不能把重放失败吞掉后报完整成功。
func (a *RootShaperArbiter) ReplayAfterRestoreErr(now time.Time, iface string) (ArbiterSnapshot, error) {
	if a == nil {
		return ArbiterSnapshot{ThrottleSources: []string{}}, nil
	}
	release := a.beginUpdate()
	defer release()
	a.mu.Lock()
	a.syncPassiveInputsLocked()
	if a.thermoStage2Active {
		a.thermoCurDown, a.thermoCurUp = a.computeThermoStage2TargetLocked()
	}
	prevActive := a.appliedActive || a.appliedScope.rollbackFailed
	snap := a.recomputeLocked(now, iface)
	a.mu.Unlock()

	if snap.EffectiveDownKbps > 0 || snap.EffectiveUpKbps > 0 || prevActive ||
		a.srv != nil && shaperNeedsReset(a.srv.hncDir, iface) {
		if err := a.applyArbitratedState(snap, true, false); err != nil {
			return snap, err
		}
		a.mu.Lock()
		snap.ApplyTotal = a.applyTotal.Load()
		snap.rootPrecise = a.appliedPrecise
		snap.rootScope = a.appliedScope
		snap.upDeferred = a.upDeferred
		a.mu.Unlock()
	}
	return snap, nil
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (a *RootShaperArbiter) applyArbitratedState(snap ArbiterSnapshot, force bool, strictInitial bool) error {
	if a == nil {
		return nil
	}
	iface := strings.TrimSpace(snap.HotspotIface)
	// police 只能限单设备，不能替代全局上传整形。保留静态和动态原始目标。
	deferred := snap.EffectiveUpKbps > 0 && a.srv != nil && !systemSupportsIFB(a.srv.hncDir)
	if deferred {
		if snap.EffectiveDownKbps == 0 {
			return errors.New("当前不支持全局上传整形")
		}
		snap.EffectiveUpKbps = 0
	}
	wantActive := snap.EffectiveDownKbps > 0 || snap.EffectiveUpKbps > 0

	a.mu.Lock()
	prevActive := a.appliedActive
	prevIface := a.appliedIface
	prevDown := a.appliedDownKbps
	prevUp := a.appliedUpKbps
	prevDeferred := a.upDeferred
	prevPrecise := a.appliedPrecise
	hook := a.applyHook
	notifyFn := a.expressNotifyFn
	a.mu.Unlock()

	if iface == "" && prevIface != "" && !wantActive {
		iface = prevIface
	}
	if iface == "" {
		return nil
	}

	hncDir := ""
	if a.srv != nil {
		hncDir = a.srv.hncDir
	}
	// 速率未越过防抖阈值时，档位变化也必须能到达实际的整形执行器。
	if wantActive {
		profile, err := readGlobalShaperProfile(hncDir)
		if err != nil {
			return fmt.Errorf("读取全局整形档位失败: %w", err)
		}
		snap.rootPrecise = profile.precise
	}
	deadbandDown := int(math.Max(200, float64(prevDown)*arbiterTuneDeadbandRatio))
	deadbandUp := int(math.Max(150, float64(prevUp)*arbiterTuneDeadbandRatio))
	rateChanged := force ||
		strictInitial ||
		wantActive != prevActive || prevDeferred != deferred || (prevUp > 0) != (snap.EffectiveUpKbps > 0) || (prevDown > 0) != (snap.EffectiveDownKbps > 0) ||
		(wantActive && prevIface != iface) ||
		absInt(snap.EffectiveDownKbps-prevDown) >= deadbandDown ||
		absInt(snap.EffectiveUpKbps-prevUp) >= deadbandUp

	if !rateChanged {
		if !wantActive || prevPrecise == snap.rootPrecise {
			return nil
		}
		// 只改档位。保持阈值内的旧速率，不让细小波动顺带触发设备和特快队列重算。
		snap.EffectiveDownKbps, snap.EffectiveUpKbps = prevDown, prevUp
	}

	var applyErr error
	var scope rootShaperScope
	if hook != nil {
		if hncDir != "" {
			scope = captureShaperScope(hncDir, iface, 0, snap.EffectiveDownKbps, snap.EffectiveUpKbps)
		}
		applyErr = hook(iface, wantActive, snap.EffectiveDownKbps, snap.EffectiveUpKbps, prevActive)
	} else if hncDir != "" {
		applyErr = executeRootShaperDataplane(hncDir, iface, wantActive, snap.EffectiveDownKbps, snap.EffectiveUpKbps, prevActive, strictInitial || force, &scope)
		if errors.Is(applyErr, errRootUploadDeferred) {
			deferred = true
			snap.EffectiveUpKbps = 0
			applyErr = nil
		}
		if applyErr != nil || deferred || prevDeferred || scope.incomplete() {
			state := actionStatusApplied
			if deferred || scope.incomplete() {
				state = actionStatusPartial
			}
			if applyErr != nil {
				state = actionStatusFailed
			}
			noteShaperState(hncDir, iface, "", state, snap.EffectiveDownKbps, snap.EffectiveUpKbps)
		}
	}

	if applyErr != nil {
		if errors.Is(applyErr, errHTBIncompleteRollback) {
			// 整组补偿失败后，旧回执不能证明任何方向仍按原速率执行。
			a.mu.Lock()
			a.clearAppliedLocked()
			a.appliedScope = rootShaperScope{recorded: true, rollbackFailed: true}
			a.mu.Unlock()
		}
		return applyErr
	}

	a.mu.Lock()
	a.applyTotal.Add(1)
	a.lastApplyUnix.Store(time.Now().Unix())
	a.appliedActive = wantActive
	a.appliedPrecise = snap.rootPrecise
	a.appliedScope = scope
	a.upDeferred = deferred
	if wantActive {
		a.appliedIface = iface
		a.appliedDownKbps = snap.EffectiveDownKbps
		a.appliedUpKbps = snap.EffectiveUpKbps
	} else {
		a.appliedIface = ""
		a.appliedDownKbps = 0
		a.appliedUpKbps = 0
	}
	a.lastSnap.ApplyTotal = a.applyTotal.Load()
	a.mu.Unlock()

	if !rateChanged {
		return nil
	}
	// 根速率发生变更时通知 VectorExpress 动态重算同步 1:8010 与默认类 1:9999 保障带宽
	primaryRate := scope.primaryRate(snap.EffectiveDownKbps)
	if notifyFn != nil {
		notifyFn(primaryRate, snap.EffectiveUpKbps)
	} else if a.srv != nil {
		a.srv.notifyVectorExpressRootRateChanged(primaryRate, snap.EffectiveUpKbps)
	}
	return nil
}

var errRootUploadDeferred = errors.New("全局整形仅完成下行")

// 兼容脚本与原生写入共享最后一次执行记录。不能将探测到的能力当作执行方式。
func noteShaperState(hncDir, iface, backend, status string, downKbps, upKbps int) {
	_ = DefaultDataplaneActor().Do("record_root_result", func(a *DataplaneActor) error {
		if backend != "" || status == actionStatusFailed {
			delete(a.reconcileMap, "shaper:"+hncDir+":"+iface)
			delete(a.reconcileMap, "express:"+hncDir+":"+iface)
			a.shaperSpec = v6ShaperDesiredState{backend: backend, iface: iface, downKbps: downKbps, upKbps: upKbps}
			if status == actionStatusFailed {
				a.shaperSpec = v6ShaperDesiredState{}
			}
		}
		a.shaperSpec.status = status
		a.publishSnapshotLocked()
		return nil
	})
}

func executeRootShaperDataplane(hncDir, iface string, active bool, downKbps, upKbps int, prevActive, preferFullSetup bool, receipt ...*rootShaperScope) error {
	if !isValidHotspotIfaceName(iface) || globalShaperIface(hncDir) != iface {
		return errors.New("热点已关闭或网卡已变化，跳过旧接口")
	}
	if active && downKbps <= 0 && upKbps <= 0 {
		return errors.New("整形目标为空")
	}
	needSetup := !prevActive || preferFullSetup || !active
	if preferFullSetup || !active {
		// 用户显式重新应用与恢复操作必须修复外部漂移，不能只按静态摘要跳过。
		InvalidateDataplaneReconcileNative(hncDir, iface)
	}
	if useNativeDataplane(hncDir) {
		var err error
		if !active {
			err = resetGlobalShaperOnActor(DefaultDataplaneActor(), hncDir, receipt...)
		} else {
			err = tuneGlobalShaperOnActor(DefaultDataplaneActor(), hncDir, downKbps, upKbps, receipt...)
		}
		if err == nil {
			if len(receipt) > 0 && receipt[0] != nil {
				receipt[0].confirmCoveredRoots(iface)
			}
			return nil
		}
		if errors.Is(err, errHTBIncompleteRollback) {
			// 不确定是否已恢复，不能让兼容脚本覆盖其他写者。由请求方报告补偿失败。
			return err
		}
		if errors.Is(err, errGlobalShaperNeedIFBInit) {
			needSetup = true
		}
	}
	if _, err := os.Stat(filepath.Join(hncDir, "bin", "tc_manager.sh")); err != nil {
		return fmt.Errorf("原生整形未执行且缺少兼容脚本: %w", err)
	}
	if globalShaperIface(hncDir) != iface {
		return errors.New("热点网卡已变化")
	}
	down, up := mbpsToTcRate(float64(downKbps)/1000), mbpsToTcRate(float64(upKbps)/1000)
	args := []string{"global_shaper_tune", iface, down, up}
	if !active {
		args = []string{"global_shaper", iface, "off", "0", "0"}
	} else if needSetup {
		args = []string{"global_shaper", iface, "on", down, up}
	}
	var scope rootShaperScope
	if len(receipt) > 0 && receipt[0] != nil {
		scope = captureShaperScope(hncDir, iface, 0, downKbps, upKbps)
		h := getDPTierHooks()
		idx, _ := h.ifaceIndex(iface)
		if idx > 0 {
			ports, e := shaperPorts(h, hncDir, iface, idx, downKbps)
			if e != nil {
				return e
			}
			scope.ports = ports
			scope.ports[0].down = scope.down
			for i := 1; i < len(ports); i++ {
				p := &ports[i]
				if owned := h.ownedRoot(hncDir, p.name, p.idx); owned || p.kbps > 0 || shaperResetMarker(hncDir, p.name, p.idx) || shaperParticipated(hncDir, p.name, p.idx) {
					p.down = rootShaperSide{p.idx, owned}
				}
			}
		}
		*receipt[0] = scope
	}
	rc, out := runBin(hncDir, "tc_manager.sh", args...)
	hasReceipt := func(want string) bool {
		for line := range strings.SplitSeq(out, "\n") {
			if strings.TrimSuffix(line, "\r") == want {
				return true
			}
		}
		return false
	}
	if rc != 0 && hasReceipt("GLOBAL_SHAPER=rollback_failed") {
		return errors.Join(errHTBIncompleteRollback, fmt.Errorf("%s rc=%d: %s", args[0], rc, strings.TrimSpace(out)))
	}
	// 首次建树即使只覆盖部分热点，也要绑定新建的 IFB。已有代次保留给读回比对。
	if (rc == 0 || rc == 8) && len(receipt) > 0 && receipt[0] != nil && upKbps > 0 && receipt[0].up.idx < 0 {
		h := getDPTierHooks()
		if idx, err := h.ifaceIndex("ifb0"); err == nil && idx > 0 {
			receipt[0].up = rootShaperSide{idx: idx, owned: h.ownedRoot(hncDir, "ifb0", idx)}
		}
	}
	if rc == 8 && hasReceipt("GLOBAL_SHAPER=partial") && len(scope.ports) > 1 {
		for i := 0; i < len(scope.ports); i++ {
			p := &scope.ports[i]
			suffix := fmt.Sprintf(" %s %d", p.name, p.idx)
			if p.kbps > 0 && hasReceipt("GLOBAL_SHAPER_MISSING=down"+suffix) {
				p.down = rootShaperSide{}
			}
			if upKbps > 0 && hasReceipt("GLOBAL_SHAPER_MISSING=up"+suffix) {
				p.missingUp = true
			}
		}
		if scope.incomplete() {
			receipt[0].confirmCoveredRoots(iface)
			noteShaperState(hncDir, iface, "tc_shell", actionStatusPartial, downKbps, upKbps)
			if hasReceipt("GLOBAL_SHAPER=down_only") {
				return errRootUploadDeferred
			}
			return nil
		}
	}
	if rc == 8 && downKbps > 0 && upKbps > 0 && hasReceipt("GLOBAL_SHAPER=down_only") {
		if len(receipt) > 0 && receipt[0] != nil {
			receipt[0].confirmCoveredRoots(iface)
		}
		noteShaperState(hncDir, iface, "tc_shell", actionStatusPartial, downKbps, 0)
		return errRootUploadDeferred
	}
	if rc != 0 {
		return fmt.Errorf("%s rc=%d: %s", args[0], rc, strings.TrimSpace(out))
	}
	if len(receipt) > 0 && receipt[0] != nil {
		want := "GLOBAL_SHAPER=off"
		if active {
			want = "GLOBAL_SHAPER=on down=" + down + " up=" + up
		}
		receipt[0].scriptVerified = hasReceipt(want)
		if receipt[0].scriptVerified {
			receipt[0].confirmCoveredRoots(iface)
		}
	}
	noteShaperState(hncDir, iface, "tc_shell", actionStatusApplied, downKbps, upKbps)
	return nil
}

// 复用恢复轮询。温控失败重新采样评估，活动整形只在拓扑或可用方向变化后重放。
func (s *server) retryDeferredRoot(now time.Time) {
	v, ok := rootShaperArbiterRegistry.Load(s)
	if !ok {
		return
	}
	a := v.(*RootShaperArbiter)
	a.mu.Lock()
	pending, active, scope, prior := a.upDeferred, a.appliedActive, a.appliedScope, a.appliedIface
	upload := a.appliedUpKbps > 0
	retry := a.thermoPending
	a.mu.Unlock()
	if (retry == nil && !pending && (!active || len(scope.ports) == 0)) || cleanupRulesSuppressedAt(s.hncDir, now) {
		return
	}
	last := a.lastRecoveryUnix.Load()
	if (last > 0 && now.Unix() >= last && now.Unix()-last < 60) || !a.lastRecoveryUnix.CompareAndSwap(last, now.Unix()) {
		return
	}
	if !s.actionMu.TryLock() {
		return
	}
	defer s.actionMu.Unlock()
	if retry != nil {
		same, _ := retry.current(s.hncDir)
		if v, ok := v6Registry.Load(s); ok && same {
			v.(*v6ServerState).thermo.patrol(now, retry)
		}
		return
	}
	if iface := globalShaperIface(s.hncDir); iface != "" {
		h := getDPTierHooks()
		if iface == prior && !scope.incomplete() && (!pending || !systemSupportsIFB(s.hncDir)) && scope.matchesTopology(h, s.hncDir, iface) {
			// 热点口不变时，IFB 换代或任一上行入口丢失也需要重放。
			ifbIdx := scope.up.idx
			if ifbIdx < 0 {
				ifbIdx = scope.confirmed["ifb0"]
			}
			if !upload || checkShaperIngress(h, scope.ports, ifbIdx) == nil {
				return
			}
		}
		if _, err := a.ReplayAfterRestoreErr(now, iface); err != nil {
			log.Printf("全局整形重放未完成: %v", err)
		}
	}
}

func (s *server) replayRootShaperArbiterAfterRestore(iface string) error {
	if s == nil {
		return nil
	}
	InvalidateDataplaneReconcileNative(s.hncDir, "")
	_, err := s.shaperArbiter().ReplayAfterRestoreErr(time.Now(), iface)
	return err
}

func (s *server) notifyVectorExpressRootRateChanged(downKbps, upKbps int) {
	if s == nil {
		return
	}
	if v, ok := v6Registry.Load(s); ok {
		if vs, ok := v.(*v6ServerState); ok && vs != nil && vs.express != nil {
			vs.express.OnRootRateChanged(downKbps, upKbps)
		}
	}
}

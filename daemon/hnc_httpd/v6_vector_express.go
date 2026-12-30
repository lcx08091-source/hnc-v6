// v6_vector_express.go — HNC v6.0.0 · Vector (T4 模块 2):
// Vector Express 跨设备微秒级零排队护航状态机。
//
// 核心机制:
//   1. 常态零干预: 所有设备（含未知设备与随机 MAC 设备）100% 满速无干预, 保持硬件加速/快路径。
//   2. 自动识别 + 防 P2P 误判: 复用 flow_shape.go / fg_model.go / 通话观测 识别游戏或实时音视频会议,
//      同时校验该设备当前外网并发目的 IP 数 <= max_concurrent_dst_ips (默认 48), 精准排除 BT/P2P 种子下载!
//   3. 救护车通道: 激活跨设备 prio 0 浅驻留 fq_codel (target 2ms / interval 40ms), 背景总池上限温和收至 85%;
//      对局或会议结束后保持 60s 防重开抖动, 随后自动恢复 100% 常规满速与硬件加速。

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type v6EngineLoopMode int32

const (
	v6EngineModeSleeping     v6EngineLoopMode = 0 // HotspotOff 或 NoClients 无待释放限速: 0 唤醒停表
	v6EngineModeReleaseTimer v6EngineLoopMode = 1 // NoClients 挂一次性到期 Timer 等待解限后转休眠
	v6EngineModeActive       v6EngineLoopMode = 2 // 活跃周期巡检 (含手机熄屏有客户端 lvlBackground)
)

// isV6EngineActive 判定三大 v6 引擎是否应保持原周期巡检（手机熄屏揣兜开热点有客户端 lvlBackground 严禁停表）。
func isV6EngineActive(act Activity, simOn bool) bool {
	return !act.Known || simOn || (act.HotspotActive && (act.ClientsOnline > 0 || act.WebUIActive))
}

const (
	expressStateIdle     = "idle_fullspeed"
	expressStateActive   = "active_escort"
	expressStateCooldown = "cooldown_hold"

	expressDefaultBgCeilPct       = 85
	expressDefaultHoldAfterEndSec = 60
	expressDefaultMaxDstIPs       = 48
	expressTargetLatencyUs        = 2000     // 2ms 浅驻留 fq_codel target
	expressIntervalLatencyUs      = 40000    // 40ms fq_codel interval
	expressPrioBand               = 0        // 跨设备最高优先 prio 0
	expressClassID                = "1:8010" // 独立高优特快类 (避开 mid=16 的 1:10)
	expressFilterPrioV4           = 4
	expressFilterPrioV6           = 5
	expressMangleChainName        = "HNC_V6_EXPRESS"
)

// VectorExpressConfig 护航配置。
type VectorExpressConfig struct {
	Enabled             bool     `json:"enabled"`
	AutoDetect          bool     `json:"auto_detect"`
	ForcedMACs          []string `json:"forced_macs"`
	BgCeilPct           int      `json:"bg_ceil_pct"`
	HoldAfterEndSec     int      `json:"hold_after_end_sec"`
	MaxConcurrentDstIPs int      `json:"max_concurrent_dst_ips"`
}

func defaultVectorExpressConfig() VectorExpressConfig {
	return VectorExpressConfig{
		Enabled:             true,
		AutoDetect:          true,
		ForcedMACs:          []string{},
		BgCeilPct:           expressDefaultBgCeilPct,
		HoldAfterEndSec:     expressDefaultHoldAfterEndSec,
		MaxConcurrentDstIPs: expressDefaultMaxDstIPs,
	}
}

// VectorExpressDeviceSignal 单设备实时信号（支持线上自动采集与单测注入）。
type VectorExpressDeviceSignal struct {
	MAC          string
	TrafficType  string  // gaming | video_call | voice_call | ...
	Confidence   float64 // 0..1
	FgCategory   string  // game | voip | office | ...
	FgAppName    string
	HasLiveCall  bool
	ActiveDstIPs int
}

// VectorExpressDataplaneSpec 下发给底层 tc / offload 的目标姿态。
type VectorExpressDataplaneSpec struct {
	Active          bool     `json:"active"`
	ClassID         string   `json:"class_id"`
	Prio            int      `json:"prio"`
	FilterPrioV4    int      `json:"filter_prio_v4"`
	FilterPrioV6    int      `json:"filter_prio_v6"`
	Qdisc           string   `json:"qdisc"`
	TargetUs        int      `json:"target_us"`
	IntervalUs      int      `json:"interval_us"`
	BgPoolCeilPct   int      `json:"bg_pool_ceil_pct"`
	HwOffloadBypass bool     `json:"hw_offload_bypass"` // true=暂停硬件快路径让 prio 0 接管; false=恢复满速硬件加速
	EscortedMACs    []string `json:"escorted_macs"`
	UpdatedAt       int64    `json:"updated_at"`
}

type expressDataplaneJob struct {
	seq             uint64
	spec            VectorExpressDataplaneSpec
	hook            func(spec VectorExpressDataplaneSpec) error
	active          bool
	bgCeilPct       int
	bgCeilKbps      int
	upBgCeilKbps    int
	escortedMACs    []string
	iface           string
	lastActiveIface string
	hotspotOff      bool
}

type vectorExpressEngine struct {
	// 64 位原子字段严格置于 offset 0 (兼容 32-bit ARM)
	transitions atomic.Uint64
	activeFlag  atomic.Int64 // 1 = active_escort 或 cooldown_hold, 0 = idle_fullspeed

	// 非 64 位原子字段、通道、锁与钩子严格放在全部 64 位原子字段之后
	loopMode atomic.Int32
	wakeOnce sync.Once
	wakeCh   chan struct{}

	srv            *server
	mu             sync.Mutex
	cfg            VectorExpressConfig
	state          string
	escortedMACs   []string
	escortReasons  map[string]string
	p2pExcluded    []string
	sinceAt        time.Time
	lastRealtimeAt time.Time
	// lastApplied 是最近交给调度器的目标，执行结果由同一代次的 dpStatus 表示。
	lastApplied                VectorExpressDataplaneSpec
	dpStatus, dpMode, dpDetail string
	dpCheckAfter               time.Time
	dpFailures                 int
	configError                string
	lastActiveIface            string
	applyHook                  func(spec VectorExpressDataplaneSpec) error

	// 单槽串行数据面下发协调器(杜绝并发 go runBin 乱序竞态)
	dpMu               sync.Mutex
	pendingDPJob       *expressDataplaneJob
	dpRunning          bool
	dpIdleCh           chan struct{}
	lastMangleDigestV4 string
	lastMangleDigestV6 string
	dpApplySeq         uint64
	appliedDPSeq       uint64
	cfgSaveMu          sync.Mutex
	dpEnabledFn        func(hncDir string) bool
	nativeApplyFn      func(hncDir string, enable bool, gameMark uint32, bgCeilKbps int) error
	mangleApplyFn      func(isIPv6 bool, payload string) error
	invalidateFn       func(hncDir, iface string)
	fallbackCmdFn      func(hncDir, script string, args ...string) (int, string)
	pollInterval       time.Duration
	holdDurOverride    time.Duration
	activityHook       func() (<-chan struct{}, Activity)
	simActiveHook      func() bool
	signalHook         func(now time.Time) []VectorExpressDeviceSignal
}

func newVectorExpressEngine(s *server) *vectorExpressEngine {
	eng := &vectorExpressEngine{
		wakeCh:   make(chan struct{}, 1),
		dpStatus: "idle", dpMode: "off",
		srv:           s,
		cfg:           defaultVectorExpressConfig(),
		state:         expressStateIdle,
		escortedMACs:  []string{},
		escortReasons: make(map[string]string),
		p2pExcluded:   []string{},
		lastApplied: VectorExpressDataplaneSpec{
			Active:          false,
			ClassID:         expressClassID,
			Prio:            expressPrioBand,
			FilterPrioV4:    expressFilterPrioV4,
			FilterPrioV6:    expressFilterPrioV6,
			Qdisc:           "fq_codel",
			TargetUs:        expressTargetLatencyUs,
			IntervalUs:      expressIntervalLatencyUs,
			BgPoolCeilPct:   100,
			HwOffloadBypass: false,
			EscortedMACs:    []string{},
		},
	}
	eng.loadConfigLocked()
	if s != nil && s.hncDir != "" {
		review, _ := savedExpressState(s.hncDir)
		if review || defaultDPActorReady.Load() && CurrentDataplaneTierStatus().ExpressActive && useNativeDataplane(s.hncDir) {
			// 构造和只读 API 不写规则，首轮决策再确认或归还。
			eng.dpCheckAfter = time.Now()
		}
	}
	return eng
}

func (e *vectorExpressEngine) configPath() string {
	return filepath.Join(e.srv.hncDir, "data", "vector_express.json")
}

func (e *vectorExpressEngine) stateRunPath() string {
	return filepath.Join(e.srv.hncDir, "run", "vector_express_state.json")
}

func (e *vectorExpressEngine) loadConfigLocked() {
	if e.srv == nil || e.srv.hncDir == "" {
		return
	}
	cfg, err := e.readExpressConfig()
	if err != nil {
		e.configError = err.Error()
		e.cfg.Enabled = false
		return
	}
	e.configError = ""
	e.cfg = cfg
}

// ReloadFromDisk 在整机配置恢复后从磁盘重新加载 Vector Express 配置。
func (e *vectorExpressEngine) ReloadFromDisk() {
	if e == nil {
		return
	}
	e.cfgSaveMu.Lock()
	e.mu.Lock()
	e.cfg = defaultVectorExpressConfig()
	e.loadConfigLocked()
	e.dpCheckAfter = time.Now()
	e.mu.Unlock()
	e.cfgSaveMu.Unlock()
	e.dpMu.Lock()
	e.lastMangleDigestV4 = ""
	e.lastMangleDigestV6 = ""
	e.dpMu.Unlock()
	if !e.isHotspotOffReadOnly() {
		e.Wake()
	}
}

// collectLiveSignals 从现有 flow_shape / fg_model / liveCalls / conntrack 零侵入聚合各设备信号。
func (e *vectorExpressEngine) collectLiveSignals(now time.Time) []VectorExpressDeviceSignal {
	if e.srv == nil {
		return nil
	}
	session := dpiSession(e.srv.hncDir)
	ipsBy := e.srv.deviceIPsByMAC()
	owner := liveAddressOwners(ipsBy)
	var callNow map[string]liveCall
	// 统计每台设备当前外网并发目的 IP 数（排除局域网通讯, 精准识别 P2P/BT 洪流）
	dstSets := make(map[string]map[string]bool)
	sn := conntrackSnapshot()
	if needLiveCallScan(e.srv.hncDir, session, sn) {
		callNow = make(map[string]liveCall)
	}
	if sn != nil && sn.readable {
		for _, ent := range sn.entries {
			mac := owner[ent.Src]
			if mac == "" || isPrivateIP(ent.Dst) {
				continue
			}
			if ent.Dport == 53 || ent.Dport == 123 {
				continue
			}
			s := dstSets[mac]
			if s == nil {
				s = make(map[string]bool)
				dstSets[mac] = s
			}
			s[ent.Dst] = true
			// 不依赖设备页轮询。复用本轮已读取的连接表，不为护航加载应用和指纹文件。
			if callNow != nil && ent.Acct && ent.Proto == "udp" && !callExcludedPorts[ent.Dport] {
				k := ent.key()
				addLiveCall(callNow, mac, ent, sn.upBps[k], sn.dnBps[k], nil, nil)
			}
		}
	}

	tts, fgs, _ := e.srv.currentUsageViews(now)
	liveAppState.mu.Lock()
	if session != dpiSession(e.srv.hncDir) {
		session = ""
		tts, fgs = nil, nil
	}
	var calls map[string]map[string]interface{}
	if bindLiveSnapshotLocked(e.srv.hncDir, session, sn) {
		// 定时器提供的是开始时间，新读出的快照可以比该时间晚。
		if readAt := time.Now(); readAt.After(now) {
			now = readAt
		}
		calls = observeLiveCallsLocked(sn, now, owner, callNow, false)
	}
	liveAppState.mu.Unlock()

	// 已离线或丢失地址归属的旧观测不构成新的在线证据。
	out := make([]VectorExpressDeviceSignal, 0, len(ipsBy))
	for mac := range ipsBy {
		sig := VectorExpressDeviceSignal{
			MAC:          mac,
			ActiveDstIPs: len(dstSets[mac]),
		}
		if tt, ok := tts[mac]; ok {
			sig.TrafficType = tt.Type
			sig.Confidence = tt.Confidence
		}
		if fv, ok := fgs[mac]; ok && (fv.State == "active" || fv.State == "paused") && !fv.Stale {
			sig.FgCategory = fv.Category
			sig.FgAppName = fv.Name
		}
		if lc := calls[mac]; lc != nil {
			sig.HasLiveCall = true
		}
		out = append(out, sig)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

func isRealtimeAppCategory(cat string) bool {
	c := strings.ToLower(strings.TrimSpace(cat))
	return c == "game" || strings.HasPrefix(c, "game-") || strings.HasPrefix(c, "game_") ||
		c == "voip" || c == "meeting" || c == "rtc"
}

// 自动巡检的信号来自已去重的实时地址表。未采样的静态同步也从同一来源
// 确认手动名单，避免由原始 online 字段重新启用过期或归属不明确的设备。
func (e *vectorExpressEngine) collectOnlineMACSet(now time.Time, signals []VectorExpressDeviceSignal) map[string]bool {
	online := make(map[string]bool, len(signals))
	for _, sig := range signals {
		if cm := canonMAC(sig.MAC); cm != "" {
			online[cm] = true
		}
	}
	if signals == nil && e.srv != nil && e.srv.hncDir != "" {
		e.mu.Lock()
		needRoster := e.cfg.Enabled && len(e.cfg.ForcedMACs) > 0
		e.mu.Unlock()
		if needRoster {
			for mac := range e.srv.currentDeviceIPs(now) {
				online[mac] = true
			}
		}
	}
	return online
}

// Step 状态机单步推演（纯确定性输入 now + signals, 便于单元测试覆盖护航触发、P2P 排除与 60s 恢复）。
func (e *vectorExpressEngine) Step(now time.Time, signals []VectorExpressDeviceSignal) map[string]any {
	onlineSet := e.collectOnlineMACSet(now, signals)

	e.mu.Lock()
	cfg := e.cfg
	prevState := e.state

	var (
		needApplyDP bool
		dpSeq       uint64
		dpSpec      VectorExpressDataplaneSpec
		dpHook      func(spec VectorExpressDataplaneSpec) error
	)

	if !cfg.Enabled {
		e.state = expressStateIdle
		e.escortedMACs = []string{}
		e.escortReasons = make(map[string]string)
		e.p2pExcluded = []string{}
		e.sinceAt = time.Time{}
		e.lastRealtimeAt = time.Time{}
		e.activeFlag.Store(0)
		changed := prevState != expressStateIdle || e.lastApplied.Active || e.lastApplied.BgPoolCeilPct != 100
		if changed || e.recheckDueLocked(now) {
			if changed {
				e.transitions.Add(1)
			}
			needApplyDP = true
			dpSeq, dpSpec, dpHook = e.prepareDataplaneLocked(now, false, nil)
		}
		snap := e.buildSnapshotLocked(now)
		e.mu.Unlock()
		if needApplyDP {
			e.commitDataplaneUnlocked(dpSeq, dpSpec, dpHook)
		}
		return snap
	}

	forcedSet := make(map[string]bool, len(cfg.ForcedMACs))
	escortMap := make(map[string]string)
	for _, m := range cfg.ForcedMACs {
		forcedSet[m] = true
		// 仅当前真实在线的 ForcedMACs 才激活护航抢占，杜绝离线残留 MAC 长期压制全局后台池上限
		if onlineSet[m] {
			escortMap[m] = "manual_forced"
		}
	}

	var p2pExcl []string
	if cfg.AutoDetect {
		for _, sig := range signals {
			mac := canonMAC(sig.MAC)
			if mac == "" {
				continue
			}
			if forcedSet[mac] {
				continue
			}
			isRT := (isRealtimeType(sig.TrafficType) && sig.Confidence >= 0.5) ||
				isRealtimeAppCategory(sig.FgCategory) ||
				sig.HasLiveCall
			if !isRT {
				continue
			}
			// P2P / BT 种子洪流排除门禁: 并发外网目的 IP 过载绝不触发救护车抢占
			if sig.ActiveDstIPs > cfg.MaxConcurrentDstIPs {
				p2pExcl = append(p2pExcl, mac)
				continue
			}
			reason := sig.TrafficType
			if reason == "" {
				if sig.HasLiveCall {
					reason = "live_call"
				} else {
					reason = "fg:" + sig.FgCategory
				}
			}
			if sig.FgAppName != "" {
				reason += "(" + sig.FgAppName + ")"
			}
			escortMap[mac] = reason
		}
	}
	sort.Strings(p2pExcl)
	e.p2pExcluded = p2pExcl

	escorted := make([]string, 0, len(escortMap))
	for m := range escortMap {
		escorted = append(escorted, m)
	}
	sort.Strings(escorted)

	holdDur := e.effectiveHoldDuration(cfg)
	if len(escorted) > 0 {
		if e.state == expressStateIdle {
			e.sinceAt = now
		}
		e.state = expressStateActive
		e.lastRealtimeAt = now
		e.escortedMACs = escorted
		e.escortReasons = escortMap
		e.activeFlag.Store(1)
	} else if (e.state == expressStateActive || e.state == expressStateCooldown) &&
		!e.lastRealtimeAt.IsZero() && now.Sub(e.lastRealtimeAt) < holdDur {
		// 对局/会议刚结束: 保持 60s 缓冲期防止选英雄/换局间隙频繁切队列
		e.state = expressStateCooldown
		e.activeFlag.Store(1)
	} else {
		// 常态满速: 所有设备（含未知与随机 MAC 设备）100% 满速无干预 + 恢复硬件加速
		e.state = expressStateIdle
		e.escortedMACs = []string{}
		e.escortReasons = make(map[string]string)
		e.sinceAt = time.Time{}
		e.lastRealtimeAt = time.Time{}
		e.activeFlag.Store(0)
	}

	needActiveDP := e.state == expressStateActive || e.state == expressStateCooldown
	macsChanged := !expressStringSliceEqual(e.escortedMACs, e.lastApplied.EscortedMACs)
	pctChanged := needActiveDP && e.cfg.BgCeilPct != e.lastApplied.BgPoolCeilPct
	if prevState != e.state || needActiveDP != e.lastApplied.Active || (needActiveDP && macsChanged) || pctChanged || e.recheckDueLocked(now) {
		if prevState != e.state || needActiveDP != e.lastApplied.Active {
			e.transitions.Add(1)
		}
		needApplyDP = true
		dpSeq, dpSpec, dpHook = e.prepareDataplaneLocked(now, needActiveDP, e.escortedMACs)
	}

	snap := e.buildSnapshotLocked(now)
	e.mu.Unlock()
	if needApplyDP {
		e.commitDataplaneUnlocked(dpSeq, dpSpec, dpHook)
	}
	return snap
}

func expressStringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (e *vectorExpressEngine) effectivePollInterval() time.Duration {
	if e != nil && e.pollInterval > 0 {
		return e.pollInterval
	}
	return 2 * time.Second
}

func (e *vectorExpressEngine) effectiveHoldDuration(cfg VectorExpressConfig) time.Duration {
	if e != nil && e.holdDurOverride > 0 {
		return e.holdDurOverride
	}
	return time.Duration(cfg.HoldAfterEndSec) * time.Second
}

func (e *vectorExpressEngine) ensureWakeCh() chan struct{} {
	if e == nil {
		return nil
	}
	e.wakeOnce.Do(func() {
		if e.wakeCh == nil {
			e.wakeCh = make(chan struct{}, 1)
		}
	})
	return e.wakeCh
}

// Wake 非阻塞唤醒护航协程（配置修改或外部事件触发时即时重算）。
func (e *vectorExpressEngine) Wake() {
	ch := e.ensureWakeCh()
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// LoopMode 返回当前护航协程的休眠/一次性释放定时器/活跃周期档位。
func (e *vectorExpressEngine) LoopMode() v6EngineLoopMode {
	if e == nil {
		return v6EngineModeSleeping
	}
	return v6EngineLoopMode(e.loopMode.Load())
}

func (e *vectorExpressEngine) sampleSignals(now time.Time) []VectorExpressDeviceSignal {
	if e != nil && e.signalHook != nil {
		return e.signalHook(now)
	}
	return e.collectLiveSignals(now)
}

func (e *vectorExpressEngine) isDataplaneEnabled(hncDir string) bool {
	if e.dpEnabledFn != nil {
		return e.dpEnabledFn(hncDir)
	}
	if e.nativeApplyFn != nil || e.fallbackCmdFn != nil || e.mangleApplyFn != nil {
		return true
	}
	return useNativeDataplane(hncDir)
}

func readAutorateDiskCurMbps(hncDir string) (downMbps, upMbps float64) {
	hncDir = strings.TrimSpace(hncDir)
	if hncDir == "" {
		return 0, 0
	}
	for _, rel := range []string{filepath.Join("run", "autorate.json"), filepath.Join("data", "autorate.json")} {
		b, err := readStatusFile(filepath.Join(hncDir, rel), 1<<20)
		if err != nil || len(b) == 0 {
			continue
		}
		var raw struct {
			Enabled     *bool   `json:"enabled"`
			CurDownMbps float64 `json:"cur_down_mbps"`
			CurUpMbps   float64 `json:"cur_up_mbps"`
		}
		if json.Unmarshal(b, &raw) != nil {
			continue
		}
		if raw.Enabled != nil && !*raw.Enabled {
			return 0, 0
		}
		var d, u float64
		if !invalidFiniteFloat(raw.CurDownMbps) && raw.CurDownMbps > 0 {
			d = raw.CurDownMbps
		}
		if !invalidFiniteFloat(raw.CurUpMbps) && raw.CurUpMbps > 0 {
			u = raw.CurUpMbps
		}
		if d > 0 || u > 0 {
			return d, u
		}
	}
	return 0, 0
}

func readStaticShaperDiskBps(hncDir string) (downBps, upBps int64) {
	hncDir = strings.TrimSpace(hncDir)
	if hncDir == "" {
		return 0, 0
	}
	b, err := readStatusFile(filepath.Join(hncDir, "data", "rules.json"), controlRulesMaxBytes)
	if err != nil || len(b) == 0 {
		return 0, 0
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return 0, 0
	}
	return extractStaticShaperFromRulesMap(m)
}

func resolveConfiguredUpShaperKbpsWithServer(srv *server, hncDir string, actorUpKbps int) int {
	if srv != nil {
		if _, arbUp := srv.shaperArbiter().EffectiveRateKbps(); arbUp > 0 {
			return arbUp
		}
	}
	if actorUpKbps > 0 {
		return actorUpKbps
	}
	if hncDir == "" && srv != nil {
		hncDir = srv.hncDir
	}
	_, diskUpMbps := readAutorateDiskCurMbps(hncDir)
	if srv != nil && srv.autorate != nil {
		ar := srv.autorate.Snapshot()
		if ar.Enabled && ar.CurUpMbps > 0 && (diskUpMbps <= 0 || (ar.State != "sleeping" && ar.State != "disabled")) {
			return int(math.Round(ar.CurUpMbps * 1000.0))
		}
	}
	if diskUpMbps > 0 {
		return int(math.Round(diskUpMbps * 1000.0))
	}
	var upBps int64
	if srv != nil && srv.jsonCache != nil {
		_, upBps = srv.readStaticGlobalShaperBps()
	}
	if upBps <= 0 && hncDir != "" {
		_, upBps = readStaticShaperDiskBps(hncDir)
	}
	if upBps > 0 {
		return int((upBps * 8) / 1000)
	}
	return 0
}

func expressBackgroundKbps(rootKbps, pct int) int {
	if rootKbps <= 0 || pct <= 0 || pct >= 100 {
		return 0
	}
	return max(1, rootKbps*pct/100)
}

func computeUpBgCeilKbpsForServer(srv *server, hncDir string, pct int) int {
	if pct <= 0 || pct >= 100 {
		return 0
	}
	return expressBackgroundKbps(resolveConfiguredUpShaperKbpsWithServer(srv, hncDir, 0), pct)
}

func (e *vectorExpressEngine) computeBgCeilKbps(ceilPct int) int {
	if ceilPct <= 0 || ceilPct >= 100 {
		return 0
	}
	hncDir := ""
	if e.srv != nil {
		hncDir = e.srv.hncDir
	}
	rootKbps := 0
	if e.srv != nil {
		if arbDown, _ := e.srv.shaperArbiter().EffectiveRateKbps(); arbDown > 0 {
			rootKbps = arbDown
		}
	}
	if rootKbps <= 0 {
		diskDownMbps, _ := readAutorateDiskCurMbps(hncDir)
		if e.srv != nil && e.srv.autorate != nil {
			if ar := e.srv.autorate.Snapshot(); ar.Enabled && ar.CurDownMbps > 0 && (diskDownMbps <= 0 || (ar.State != "sleeping" && ar.State != "disabled")) {
				rootKbps = int(math.Round(ar.CurDownMbps * 1000.0))
			}
		}
		if rootKbps <= 0 && diskDownMbps > 0 {
			rootKbps = int(math.Round(diskDownMbps * 1000.0))
		}
	}
	if rootKbps <= 0 {
		var downBps int64
		if e.srv != nil && e.srv.jsonCache != nil {
			downBps, _ = e.srv.readStaticGlobalShaperBps()
		}
		if downBps <= 0 && hncDir != "" {
			downBps, _ = readStaticShaperDiskBps(hncDir)
		}
		if downBps > 0 {
			rootKbps = int((downBps * 8) / 1000)
		}
	}
	if rootKbps <= 0 {
		rootKbps = dpDefaultRootRateKbp
	}
	return expressBackgroundKbps(rootKbps, ceilPct)
}

// computeUpBgCeilKbps 独立折算 5G 非对称上行背景上限:
// 优先采用 RootShaperArbiter 仲裁上行上限, 次选 autorate.json / rules.json;
// 若均未开启或为 0 则严格返回 0, 绝不误拿 1000mbit 默认根速率乱锁上行。
func (e *vectorExpressEngine) computeUpBgCeilKbps(pct int) int {
	if e == nil {
		return 0
	}
	hncDir := ""
	if e.srv != nil {
		hncDir = e.srv.hncDir
	}
	return computeUpBgCeilKbpsForServer(e.srv, hncDir, pct)
}

// OnRootRateChanged 当根类 1:1 速率因温控/5G 自适应/静态总限速变更时, 动态重算同步 1:8010 与默认类 1:9999 保障带宽。
func (e *vectorExpressEngine) OnRootRateChanged(downKbps, upKbps int) {
	if e == nil || !e.isActive() {
		return
	}
	e.mu.Lock()
	active := e.state == expressStateActive || e.state == expressStateCooldown
	if !active {
		e.mu.Unlock()
		return
	}
	seq, spec, hook := e.prepareDataplaneLocked(time.Now(), true, e.escortedMACs)
	e.mu.Unlock()
	// 回调携带刚提交的根速率。关闭自适应时控制器和配置文件仍是旧值，
	// 不能像周期巡检一样重新推算。下行撤限恢复默认根，未整形的上行不设背景上限。
	if downKbps <= 0 {
		downKbps = dpDefaultRootRateKbp
	}
	bgKbps := expressBackgroundKbps(downKbps, spec.BgPoolCeilPct)
	upBgKbps := expressBackgroundKbps(upKbps, spec.BgPoolCeilPct)
	e.enqueueExpressRatesUnlocked(seq, spec, hook, bgKbps, upBgKbps)
}

// BuildVectorExpressManglePayloads 构造双栈 *mangle 表 HNC_V6_EXPRESS 护航打标链载荷:
// 严格限定在 [25:24] 高位掩码 0x03000000 (值 0x01000000), 严守低 16 位 0x0000ffff 零触碰,
// 且不对已被 UpdateLeash 标记为 0x03000000/0x03000000 的大包更新流提权。
func BuildVectorExpressManglePayloads(active bool, escortedMACs []string, devIPsByMAC map[string][]string) (v4Payload, v6Payload string) {
	const low16 = uint32(0x0000ffff)
	markMask := DefaultAppQoSMarkMask &^ low16
	if markMask == 0 {
		markMask = 0x03000000
	}
	markVal := (v6ExpressDefaultMark & markMask) &^ low16
	leashVal := (v6LeashDefaultMark & markMask) &^ low16

	var b4, b6 strings.Builder
	b4.WriteString("*mangle\n:" + expressMangleChainName + " - [0:0]\n")
	b6.WriteString("*mangle\n:" + expressMangleChainName + " - [0:0]\n")

	if active && len(escortedMACs) > 0 && markVal != 0 {
		xmark := fmt.Sprintf("0x%08x/0x%08x", markVal, markMask)
		notLeash := fmt.Sprintf("! --mark 0x%08x/0x%08x", leashVal, markMask)

		// 防止既有 conntrack 记录把已移除的目标带回护航。每包重新核对当前名单。
		for _, b := range []*strings.Builder{&b4, &b6} {
			fmt.Fprintf(b, "-A %s -m mark --mark 0x%08x/0x%08x -j MARK --set-xmark 0x0/0x%08x\n", expressMangleChainName, markVal, v6SpecialFilterMask, markMask)
		}
		sortedMACs := make([]string, 0, len(escortedMACs))
		seenMAC := make(map[string]bool, len(escortedMACs))
		for _, rawMAC := range escortedMACs {
			cm := canonMAC(rawMAC)
			if cm != "" && !seenMAC[cm] {
				seenMAC[cm] = true
				sortedMACs = append(sortedMACs, cm)
			}
		}
		sort.Strings(sortedMACs)

		for _, mac := range sortedMACs {
			fmt.Fprintf(&b4, "-A %s -m mac --mac-source %s -m mark %s -j MARK --set-xmark %s\n",
				expressMangleChainName, mac, notLeash, xmark)
			fmt.Fprintf(&b6, "-A %s -m mac --mac-source %s -m mark %s -j MARK --set-xmark %s\n",
				expressMangleChainName, mac, notLeash, xmark)

			var v4IPs, v6IPs []string
			seenIP := make(map[string]bool)
			for _, rawIP := range devIPsByMAC[mac] {
				ip := net.ParseIP(strings.TrimSpace(rawIP))
				if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
					continue
				}
				canon := ip.String()
				if seenIP[canon] {
					continue
				}
				seenIP[canon] = true
				if ip4 := ip.To4(); ip4 != nil {
					v4IPs = append(v4IPs, ip4.String())
				} else {
					v6IPs = append(v6IPs, canon)
				}
			}
			sort.Strings(v4IPs)
			sort.Strings(v6IPs)
			for _, ip4 := range v4IPs {
				fmt.Fprintf(&b4, "-A %s -d %s/32 -m mark %s -j MARK --set-xmark %s\n",
					expressMangleChainName, ip4, notLeash, xmark)
			}
			for _, ip6 := range v6IPs {
				fmt.Fprintf(&b6, "-A %s -d %s/128 -m mark %s -j MARK --set-xmark %s\n",
					expressMangleChainName, ip6, notLeash, xmark)
			}
		}

		fmt.Fprintf(&b4, "-A %s -m mark --mark %s -j CONNMARK --save-mark --nfmask 0x%08x --ctmask 0x%08x\n",
			expressMangleChainName, xmark, markMask, markMask)
		fmt.Fprintf(&b6, "-A %s -m mark --mark %s -j CONNMARK --save-mark --nfmask 0x%08x --ctmask 0x%08x\n",
			expressMangleChainName, xmark, markMask, markMask)
	}

	b4.WriteString("COMMIT\n")
	b6.WriteString("COMMIT\n")
	return b4.String(), b6.String()
}

func (e *vectorExpressEngine) syncExpressMangleDataplane(hncDir string, active bool, escortedMACs []string) error {
	if e.mangleApplyFn == nil && !useNativeDataplane(hncDir) {
		return nil
	}
	var devIPs map[string][]string
	if active && len(escortedMACs) > 0 && e.srv != nil {
		devIPs = e.srv.deviceIPsByMAC()
	}
	v4Payload, v6Payload := BuildVectorExpressManglePayloads(active, escortedMACs, devIPs)

	if e.mangleApplyFn == nil {
		return syncTacticalMangle(hncDir, expressMangleChainName, v4Payload, v6Payload, active && len(escortedMACs) > 0, false)
	}
	// 外部注入的独立执行器各自负责验证一族，只有成功的结果可缓存。
	apply := func(six bool, p string, digest *string) error {
		e.dpMu.Lock()
		same := *digest == p
		e.dpMu.Unlock()
		if same {
			return nil
		}
		if err := e.mangleApplyFn(six, p); err != nil {
			return err
		}
		e.dpMu.Lock()
		*digest = p
		e.dpMu.Unlock()
		return nil
	}
	return errors.Join(apply(false, v4Payload, &e.lastMangleDigestV4), apply(true, v6Payload, &e.lastMangleDigestV6))
}

func (e *vectorExpressEngine) resolveCurrentIfaceAndLast() (iface, lastIface string) {
	if e.srv != nil && e.srv.hncDir != "" {
		iface = readHotspotIfaceName(e.srv.hncDir)
	}
	if iface == "" {
		if act := activityNow(); act.HotspotActive && isValidHotspotIfaceName(act.HotspotIface) {
			iface = act.HotspotIface
		}
	}
	e.mu.Lock()
	if iface != "" {
		e.lastActiveIface = iface
	}
	lastIface = e.lastActiveIface
	e.mu.Unlock()
	return iface, lastIface
}

// WaitDataplaneIdle 等待单槽串行数据面消费协程处理完当前队列中的任务。
func (e *vectorExpressEngine) WaitDataplaneIdle() {
	if e == nil {
		return
	}
	e.dpMu.Lock()
	idleCh := e.dpIdleCh
	e.dpMu.Unlock()
	if idleCh != nil {
		<-idleCh
	}
}

func (e *vectorExpressEngine) enqueueDataplaneJobWithSeq(seq uint64, job expressDataplaneJob, syncWait bool) bool {
	cp := job
	cp.seq = seq
	cp.escortedMACs = append([]string(nil), job.escortedMACs...)
	e.dpMu.Lock()
	if seq > 0 {
		if seq < e.appliedDPSeq {
			e.dpMu.Unlock()
			return false
		}
		e.appliedDPSeq = seq
	}
	e.pendingDPJob = &cp
	if !e.dpRunning {
		e.dpRunning = true
		e.dpIdleCh = make(chan struct{})
		go e.drainDataplaneJobs()
	}
	idleCh := e.dpIdleCh
	e.dpMu.Unlock()
	if syncWait && idleCh != nil {
		<-idleCh
	}
	return true
}

func (e *vectorExpressEngine) drainDataplaneJobs() {
	for {
		e.dpMu.Lock()
		job := e.pendingDPJob
		if job == nil {
			e.dpRunning = false
			if e.dpIdleCh != nil {
				close(e.dpIdleCh)
				e.dpIdleCh = nil
			}
			e.dpMu.Unlock()
			return
		}
		e.pendingDPJob = nil
		e.dpMu.Unlock()

		e.executeDataplaneJob(*job)
	}
}

func (e *vectorExpressEngine) prepareDataplaneLocked(now time.Time, active bool, macs []string) (uint64, VectorExpressDataplaneSpec, func(spec VectorExpressDataplaneSpec) error) {
	ceilPct := 100
	if active {
		ceilPct = e.cfg.BgCeilPct
	}
	cpMACs := append([]string(nil), macs...)
	if cpMACs == nil {
		cpMACs = []string{}
	}
	spec := VectorExpressDataplaneSpec{
		Active:          active,
		ClassID:         expressClassID,
		Prio:            expressPrioBand,
		FilterPrioV4:    expressFilterPrioV4,
		FilterPrioV6:    expressFilterPrioV6,
		Qdisc:           "fq_codel",
		TargetUs:        expressTargetLatencyUs,
		IntervalUs:      expressIntervalLatencyUs,
		BgPoolCeilPct:   ceilPct,
		HwOffloadBypass: active,
		EscortedMACs:    cpMACs,
		UpdatedAt:       now.Unix(),
	}
	e.beginExpressIntentLocked(spec)
	return e.dpApplySeq, spec, e.applyHook
}

func (e *vectorExpressEngine) commitDataplaneUnlocked(seq uint64, spec VectorExpressDataplaneSpec, hook func(spec VectorExpressDataplaneSpec) error) {
	bgKbps := 0
	upBgKbps := 0
	if spec.Active {
		bgKbps = e.computeBgCeilKbps(spec.BgPoolCeilPct)
		upBgKbps = e.computeUpBgCeilKbps(spec.BgPoolCeilPct)
	}
	e.enqueueExpressRatesUnlocked(seq, spec, hook, bgKbps, upBgKbps)
}

func (e *vectorExpressEngine) enqueueExpressRatesUnlocked(seq uint64, spec VectorExpressDataplaneSpec, hook func(spec VectorExpressDataplaneSpec) error, bgKbps, upBgKbps int) {
	iface, lastIface := e.resolveCurrentIfaceAndLast()
	e.enqueueDataplaneJobWithSeq(seq, expressDataplaneJob{
		spec: spec, hook: hook,
		active:          spec.Active,
		bgCeilPct:       spec.BgPoolCeilPct,
		bgCeilKbps:      bgKbps,
		upBgCeilKbps:    upBgKbps,
		escortedMACs:    spec.EscortedMACs,
		iface:           iface,
		lastActiveIface: lastIface,
		hotspotOff:      false,
	}, false)
}

// resetForHotspotOff 在热点关闭时即刻清空动态护航态、复位满速并通过单槽串行通道解限清缓存。
func (e *vectorExpressEngine) resetForHotspotOff(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	var iface string
	if e.srv != nil && e.srv.hncDir != "" {
		iface = readHotspotIfaceName(e.srv.hncDir)
	}

	e.mu.Lock()
	prevState := e.state
	prevActive := e.lastApplied.Active || e.activeFlag.Load() != 0 || e.lastApplied.BgPoolCeilPct != 100

	e.state = expressStateIdle
	e.escortedMACs = []string{}
	e.escortReasons = make(map[string]string)
	e.p2pExcluded = []string{}
	e.sinceAt = time.Time{}
	e.lastRealtimeAt = time.Time{}
	e.activeFlag.Store(0)

	spec := VectorExpressDataplaneSpec{
		Active:          false,
		ClassID:         expressClassID,
		Prio:            expressPrioBand,
		FilterPrioV4:    expressFilterPrioV4,
		FilterPrioV6:    expressFilterPrioV6,
		Qdisc:           "fq_codel",
		TargetUs:        expressTargetLatencyUs,
		IntervalUs:      expressIntervalLatencyUs,
		BgPoolCeilPct:   100,
		HwOffloadBypass: false,
		EscortedMACs:    []string{},
		UpdatedAt:       now.Unix(),
	}
	e.beginExpressIntentLocked(spec)
	seq := e.dpApplySeq
	if prevState != expressStateIdle || prevActive {
		e.transitions.Add(1)
	}
	lastIface := e.lastActiveIface
	hook := e.applyHook
	e.mu.Unlock()

	if prevState == expressStateIdle && !prevActive {
		hook = nil
	}
	e.enqueueDataplaneJobWithSeq(seq, expressDataplaneJob{
		spec: spec, hook: hook,
		active:          false,
		bgCeilPct:       100,
		bgCeilKbps:      0,
		upBgCeilKbps:    0,
		escortedMACs:    nil,
		iface:           iface,
		lastActiveIface: lastIface,
		hotspotOff:      true,
	}, true)
}

func (e *vectorExpressEngine) needsHotspotOffCleanup() bool {
	if e.activeFlag.Load() != 0 {
		return true
	}
	e.mu.Lock()
	dirty := e.state != expressStateIdle || e.lastApplied.Active || e.lastApplied.BgPoolCeilPct != 100 || len(e.escortedMACs) > 0 ||
		(e.dpStatus == "failed" || e.dpStatus == "partial") && e.recheckDueLocked(time.Now())
	e.mu.Unlock()
	return dirty
}

func (e *vectorExpressEngine) isHotspotOffReadOnly() bool {
	if e == nil {
		return false
	}
	_, act, sim := e.readActivity()
	return act.Known && !act.HotspotActive && !sim
}

// 未匹配设备进入默认类 1:9999，在护航和冷却期同样受背景池上限约束。
// 此字段只描述护航策略。旧规则待核实或归还失败时，不能承诺已恢复满速。
func (e *vectorExpressEngine) unknownDevicesFullspeedLocked(status, mode string) bool {
	return e.state == expressStateIdle && !e.lastApplied.Active && e.lastApplied.BgPoolCeilPct == 100 &&
		e.dpCheckAfter.IsZero() && mode == "off" && (status == "idle" || status == "verified")
}

// ReadOnlySnapshot 在 HotspotOff 期间返回零副作用的纯配置只读视图,
// 严禁推进 activeFlag / state, 严禁覆写 run/vector_express_state.json 或投递数据面启用任务。
func (e *vectorExpressEngine) ReadOnlySnapshot(now time.Time) map[string]any {
	if now.IsZero() {
		now = time.Now()
	}
	e.mu.Lock()
	cfg := e.cfg
	status, mode, detail := e.resultLocked()
	if status == "verified" && mode != "off" {
		status, mode, detail = "pending_sync", "", "热点已关闭，待核实原有规则清理"
	}
	fullspeed := e.unknownDevicesFullspeedLocked(status, mode)
	e.mu.Unlock()

	spec := VectorExpressDataplaneSpec{
		Active:          false,
		ClassID:         expressClassID,
		Prio:            expressPrioBand,
		FilterPrioV4:    expressFilterPrioV4,
		FilterPrioV6:    expressFilterPrioV6,
		Qdisc:           "fq_codel",
		TargetUs:        expressTargetLatencyUs,
		IntervalUs:      expressIntervalLatencyUs,
		BgPoolCeilPct:   100,
		HwOffloadBypass: false,
		EscortedMACs:    []string{},
		UpdatedAt:       now.Unix(),
	}
	return map[string]any{
		"ok":               true,
		"state":            expressStateIdle,
		"dataplane_status": status, "dataplane_mode": mode, "dataplane_detail": detail,
		"active":                    false,
		"enabled":                   cfg.Enabled,
		"auto_detect":               cfg.AutoDetect,
		"forced_macs":               append([]string{}, cfg.ForcedMACs...),
		"escorted_macs":             []string{},
		"escort_reasons":            map[string]string{},
		"p2p_excluded_macs":         []string{},
		"bg_ceil_pct":               100,
		"configured_bg_ceil_pct":    cfg.BgCeilPct,
		"hold_after_end_sec":        cfg.HoldAfterEndSec,
		"cooldown_remaining_sec":    0,
		"since":                     int64(0),
		"unknown_devices_fullspeed": fullspeed,
		"dataplane":                 spec,
		"transitions":               e.transitions.Load(),
		"config":                    cfg,
	}
}

func (e *vectorExpressEngine) buildSnapshotLocked(now time.Time) map[string]any {
	cooldownRem := 0
	if e.state == expressStateCooldown && !e.lastRealtimeAt.IsZero() {
		rem := e.effectiveHoldDuration(e.cfg) - now.Sub(e.lastRealtimeAt)
		if rem > 0 {
			cooldownRem = int((rem + time.Second - 1) / time.Second)
		}
	}
	sinceUnix := int64(0)
	if !e.sinceAt.IsZero() {
		sinceUnix = e.sinceAt.Unix()
	}
	reasons := make(map[string]string, len(e.escortReasons))
	for k, v := range e.escortReasons {
		reasons[k] = v
	}
	status, mode, detail := e.resultLocked()
	return map[string]any{
		"dataplane_status": status, "dataplane_mode": mode, "dataplane_detail": detail,
		"ok":                        true,
		"state":                     e.state,
		"active":                    e.state == expressStateActive || e.state == expressStateCooldown,
		"enabled":                   e.cfg.Enabled,
		"auto_detect":               e.cfg.AutoDetect,
		"forced_macs":               append([]string{}, e.cfg.ForcedMACs...),
		"escorted_macs":             append([]string{}, e.escortedMACs...),
		"escort_reasons":            reasons,
		"p2p_excluded_macs":         append([]string{}, e.p2pExcluded...),
		"bg_ceil_pct":               e.lastApplied.BgPoolCeilPct,
		"configured_bg_ceil_pct":    e.cfg.BgCeilPct,
		"hold_after_end_sec":        e.cfg.HoldAfterEndSec,
		"cooldown_remaining_sec":    cooldownRem,
		"since":                     sinceUnix,
		"unknown_devices_fullspeed": e.unknownDevicesFullspeedLocked(status, mode),
		"dataplane":                 e.lastApplied,
		"transitions":               e.transitions.Load(),
		"config":                    e.cfg,
	}
}

func (e *vectorExpressEngine) isActive() bool {
	return e.activeFlag.Load() == 1
}

func (e *vectorExpressEngine) summary() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	status, mode, detail := e.resultLocked()
	return map[string]any{
		"dataplane_status": status, "dataplane_mode": mode, "dataplane_detail": detail,
		"enabled":       e.cfg.Enabled,
		"auto_detect":   e.cfg.AutoDetect,
		"state":         e.state,
		"active":        e.state == expressStateActive || e.state == expressStateCooldown,
		"escorted_macs": append([]string{}, e.escortedMACs...),
		"bg_ceil_pct":   e.lastApplied.BgPoolCeilPct,
	}
}

func (e *vectorExpressEngine) readActivity() (<-chan struct{}, Activity, bool) {
	if e.activityHook != nil {
		ch, act := e.activityHook()
		sim := false
		if e.simActiveHook != nil {
			sim = e.simActiveHook()
		} else if e.srv != nil && e.srv.hncDir != "" {
			sim = e.srv.simActive()
		}
		return ch, act, sim
	}
	ch := activityChanged()
	act := activityNow()
	sim := false
	if e.simActiveHook != nil {
		sim = e.simActiveHook()
	} else if e.srv != nil && e.srv.hncDir != "" {
		sim = e.srv.simActive()
	}
	return ch, act, sim
}

func (e *vectorExpressEngine) evalNoClientsRelease(now time.Time, syncedOnce *bool) (time.Duration, bool) {
	if syncedOnce != nil && *syncedOnce {
		// 自动重试耗尽后，下一次真实活动变化仍允许到期的归还继续。
		e.mu.Lock()
		if !e.lastApplied.Active && e.dpFailures > 0 && e.recheckDueLocked(now) {
			*syncedOnce = false
		}
		e.mu.Unlock()
	}
	if syncedOnce != nil && !*syncedOnce {
		*syncedOnce = true
		// 静态同步一次(处理 ForcedMACs 或将先前活跃态推进为 cooldown_hold / idle_fullspeed), 随后若无冷却直接停表不死循环!
		e.Step(now, nil)
	}
	e.mu.Lock()
	st := e.state
	lastRT := e.lastRealtimeAt
	holdDur := e.effectiveHoldDuration(e.cfg)
	e.mu.Unlock()

	if st != expressStateCooldown || lastRT.IsZero() {
		if at, ok := e.releaseRetry(); ok {
			return at.Sub(now), true
		}
		return 0, false
	}
	rem := holdDur - now.Sub(lastRT)
	if rem <= 0 {
		e.Step(now.Add(time.Millisecond), nil)
		return 0, false
	}
	return rem + 15*time.Millisecond, true
}

func (e *vectorExpressEngine) runLoop(stop <-chan struct{}) {
	if e == nil {
		<-stop
		return
	}
	wakeCh := e.ensureWakeCh()

	var (
		tk              *time.Ticker
		tkCh            <-chan time.Time
		relTimer        *time.Timer
		relTimerCh      <-chan time.Time
		wasActive       bool
		resetDone       bool
		noClientsSynced bool
	)
	stopTicker := func() {
		if tk != nil {
			tk.Stop()
			tk = nil
			tkCh = nil
		}
	}
	ensureTicker := func(d time.Duration) {
		if tk == nil {
			tk = time.NewTicker(d)
			tkCh = tk.C
		}
	}
	stopRelTimer := func() {
		if relTimer != nil {
			if !relTimer.Stop() {
				select {
				case <-relTimer.C:
				default:
				}
			}
			relTimer = nil
			relTimerCh = nil
		}
	}
	armRelTimer := func(d time.Duration) {
		stopRelTimer()
		if d <= 0 {
			d = time.Millisecond
		}
		relTimer = time.NewTimer(d)
		relTimerCh = relTimer.C
	}
	defer func() {
		stopTicker()
		stopRelTimer()
		e.loopMode.Store(int32(v6EngineModeSleeping))
	}()

	patrolOnce := func(now time.Time) {
		e.Step(now, e.sampleSignals(now))
	}

	for {
		select {
		case <-stop:
			return
		default:
		}
		actCh, act, simOn := e.readActivity()
		now := time.Now()

		if isV6EngineActive(act, simOn) {
			resetDone = false
			noClientsSynced = false
			stopRelTimer()
			if !wasActive {
				patrolOnce(now)
				wasActive = true
			}
			ensureTicker(e.effectivePollInterval())
			e.loopMode.Store(int32(v6EngineModeActive))
		} else if !act.HotspotActive {
			wasActive = false
			noClientsSynced = false
			stopTicker()
			stopRelTimer()
			if !resetDone || e.activeFlag.Load() != 0 || e.needsHotspotOffCleanup() {
				e.resetForHotspotOff(now)
				resetDone = true
			}
			if at, ok := e.releaseRetry(); ok {
				armRelTimer(time.Until(at))
				e.loopMode.Store(int32(v6EngineModeReleaseTimer))
			} else {
				e.loopMode.Store(int32(v6EngineModeSleeping))
			}
		} else {
			wasActive = false
			resetDone = false
			stopTicker()
			if rem, pending := e.evalNoClientsRelease(now, &noClientsSynced); pending {
				armRelTimer(rem)
				e.loopMode.Store(int32(v6EngineModeReleaseTimer))
			} else {
				stopRelTimer()
				e.loopMode.Store(int32(v6EngineModeSleeping))
			}
		}

		select {
		case <-stop:
			return
		case <-actCh:
		case <-wakeCh:
			noClientsSynced = false
			if wasActive {
				patrolOnce(time.Now())
			}
		case tickNow := <-tkCh:
			patrolOnce(tickNow)
		case <-relTimerCh:
			relTimer = nil
			relTimerCh = nil
			// 先重读活动状态，避免关热点后的重试按旧信号激活。
			noClientsSynced = false
		}
	}
}

// isVectorExpressActive 供 ThermoCruise O(1) 查询当前是否处于游戏/实时护航期。
func (s *server) isVectorExpressActive() bool {
	if s == nil {
		return false
	}
	return s.v6State().express.isActive()
}

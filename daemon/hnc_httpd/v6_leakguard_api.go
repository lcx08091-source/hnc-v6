// v6_leakguard_api.go — HNC v6.0.0 · Vector (T4 模块 1):
// LeakGuard 实时明文隐私泄露预警、SSE 推送、防注入状态栏通知与双栈一键反制 + v6 统一路由总入口。
//
// 核心工程保证:
//   - 零外部第三方库, 纯字节编解码, 64 位 atomic 字段严格置于结构体 offset 0 (兼容 GOARCH=arm)。
//   - Android 通知只发送 security 类别信号。lockscreen_mask 仅保留配置兼容，
//     无论旧值如何都不向系统提交设备或事件内容。WebUI API 与 SSE 保持原有详情。
//   - 系统告警统一经由 hnc.io/dpid/alert.Append 原子落盘。
//   - RC1 加固: 持久化忽略白名单、三级共享 CDN 防误杀守卫、10 条封禁一键撤销栈、0o600 最小权限与后台零唤醒停表。

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hnc.io/dpid/alert"
	dpidlg "hnc.io/dpid/leakguard"
	"hnc.io/dpid/notify"
)

// ── v6.0.0 统一挂载入口与按 server 隔离的运行时状态池（零侵入 server.go） ───────

type v6ServerState struct {
	// 64 位原子计数严格置于 offset 0, 保证 32 位 ARM (armeabi-v7a) 8 字节对齐
	summaryCalls atomic.Uint64
	// WaitGroup 内含 64 位原子计数，紧跟在 Uint64 后，避免依赖编译器填充。
	featureLoopsWG   sync.WaitGroup
	featureLoopsOnce sync.Once

	leakGuard    *leakGuardEngine
	express      *vectorExpressEngine
	leash        *updateLeashEngine
	scalpel      *flowScalpelEngine
	thermo       *thermoCruiseEngine
	selfFirewall *selfFirewallEngine
}

var v6Registry sync.Map // map[*server]*v6ServerState

func (s *server) v6State() *v6ServerState {
	if v, ok := v6Registry.Load(s); ok {
		return v.(*v6ServerState)
	}
	st := &v6ServerState{
		leakGuard:    newLeakGuardEngine(s),
		express:      newVectorExpressEngine(s),
		leash:        newUpdateLeashEngine(s),
		scalpel:      newFlowScalpelEngine(s),
		thermo:       newThermoCruiseEngine(s),
		selfFirewall: newSelfFirewallEngine(s),
	}
	actual, _ := v6Registry.LoadOrStore(s, st)
	return actual.(*v6ServerState)
}

// registerV6FeatureRoutes 供总装阶段在 server.handler() 内一键挂载 v6 核心路由。
func (s *server) registerV6FeatureRoutes(mux *http.ServeMux) {
	if s == nil || mux == nil {
		return
	}
	_ = s.v6State()

	// 模块 1: LeakGuard 隐私防泄露哨兵 (本机 + 热点双域)
	mux.HandleFunc("/api/leakguard/events", s.apiLeakGuardEvents)
	mux.HandleFunc("/api/leakguard/stream", s.apiLeakGuardStream)
	mux.HandleFunc("/api/leakguard/clear", s.requireMutation(s.apiLeakGuardClear))
	mux.HandleFunc("/api/leakguard/config", s.requireMutation(s.apiLeakGuardConfig))
	mux.HandleFunc("/api/leakguard/block-domain", s.requireMutation(s.apiLeakGuardBlockDomain))
	mux.HandleFunc("/api/leakguard/whitelist", s.requireMutation(s.apiLeakGuardWhitelist))
	mux.HandleFunc("/api/leakguard/undo-block", s.requireMutation(s.apiLeakGuardUndoBlock))

	// 模块 2: Vector Express 跨设备微秒级零排队护航
	mux.HandleFunc("/api/v6/express", s.apiVectorExpress)

	// 模块 3: UpdateLeash 200MB 免死缓冲 + 后台巨兽温柔拴绳
	mux.HandleFunc("/api/v6/update_leash", s.apiUpdateLeash)

	// 模块 4: FlowScalpel 五元组实时透视 + 免断网单流秒斩手术刀
	mux.HandleFunc("/api/v6/scalpel/flows", s.apiScalpelFlows)
	mux.HandleFunc("/api/v6/scalpel/cut", s.requireMutation(s.apiScalpelCut))

	// 模块 5: ThermoCruise sysfs 零开销温控与电量自适应巡航
	mux.HandleFunc("/api/v6/thermo", s.apiThermoCruise)

	// 模块 6: 本机应用防火墙 (HNC_SELF_UID) 与本机 DNS 拦截 (HNC_SELF_DNS)
	mux.HandleFunc("/api/local_apps/firewall", s.apiSelfFirewall)
	mux.HandleFunc("/api/v6/local_apps/firewall", s.apiSelfFirewall)
}

// registerV6FeatureRoutes 包级同名包装, 兼容 registerV6FeatureRoutes(mux, s) 与 s.registerV6FeatureRoutes(mux) 两种总装调用签名。
func registerV6FeatureRoutes(mux *http.ServeMux, s *server) {
	if s != nil && mux != nil {
		s.registerV6FeatureRoutes(mux)
	}
}

// v6FeaturesSummary 供 /api/vector_sync 或全局驾驶舱一键拉取全部 v6 模块轻量实时摘要。
func (s *server) v6FeaturesSummary() map[string]any {
	if s == nil {
		return map[string]any{}
	}
	st := s.v6State()
	st.summaryCalls.Add(1)
	return map[string]any{
		"leakguard":     st.leakGuard.summary(),
		"express":       st.express.summary(),
		"update_leash":  st.leash.summary(),
		"scalpel":       st.scalpel.summary(),
		"thermo":        st.thermo.summary(),
		"self_firewall": st.selfFirewall.summary(),
	}
}

// StartV6FeatureLoops 启动五大模块后台自适应巡检协程（幂等安全, stop 关闭时全部干净退出）。
func (s *server) StartV6FeatureLoops(stop <-chan struct{}) {
	if s == nil {
		return
	}
	st := s.v6State()
	st.featureLoopsOnce.Do(func() {
		for _, worker := range []struct {
			name string
			run  func(<-chan struct{})
		}{
			{"leakguard", st.leakGuard.runLoop},
			{"vector_express", st.express.runLoop},
			{"update_leash", st.leash.runLoop},
			{"flow_scalpel", st.scalpel.runLoop},
			{"thermo_cruise", st.thermo.runLoop},
		} {
			st.featureLoopsWG.Go(func() {
				s.backgroundLoops.Run(worker.name, stop, func() { worker.run(stop) })
			})
		}
	})
}

// 仅在启动完成、停止信号已发出后调用。先收回生产者，再等最后一次
// 已投递的护航写操作退出。单纯退出 HTTP 服务不会撤销仍在使用的策略。
func (s *server) waitV6FeatureLoops() {
	if raw, ok := v6Registry.Load(s); ok {
		st := raw.(*v6ServerState)
		st.featureLoopsWG.Wait()
		st.express.WaitDataplaneIdle()
	}
}

// ── 模块 1: LeakGuard 核心结构与常量 ─────────────────────────────────────────

const (
	leakDefaultCapacity     = 300
	leakMinCapacity         = 10
	leakMaxCapacity         = 2000
	leakDefaultCooldownSec  = 300
	leakMinCooldownSec      = 0
	leakMaxCooldownSec      = 86400
	leakMaxSSEClients       = 32
	leakSSEHeartbeatDefault = 15 * time.Second
	leakDefaultPollInterval = 3 * time.Second
	leakMaxUndoStack        = 10
	leakMaxCooldownEntries  = 4096
	leakMaxTombstones       = 1024
	leakTombstoneTTLSec     = 7 * 86400
	leakSSEWriteTimeout     = 10 * time.Second

	leakOriginHotspot = "hotspot"
	leakOriginHost    = "host"

	leakScopeAll     = "all"
	leakScopeHotspot = "hotspot"
	leakScopeHost    = "host"

	leakTargetScopeHotspot = "hotspot"
	leakTargetScopeHost    = "host"
	leakTargetScopeBoth    = "both"
)

var leakSSEActiveConns atomic.Int64

// LeakGuardConfig 用户持久化与运行时控制配置。
type LeakGuardConfig struct {
	Capacity       int  `json:"capacity"`
	CooldownSec    int  `json:"cooldown_sec"`
	NotifyEnabled  bool `json:"notify_enabled"`
	LockscreenMask bool `json:"lockscreen_mask"`
}

func defaultLeakGuardConfig() LeakGuardConfig {
	return LeakGuardConfig{
		Capacity:       leakDefaultCapacity,
		CooldownSec:    leakDefaultCooldownSec,
		NotifyEnabled:  true,
		LockscreenMask: true,
	}
}

// LeakEvent 明文隐私泄露事件（WebUI 与 SSE 始终返回 100% 未打码的 RawValue 与 RawSnippet）。
type LeakEvent struct {
	ID         string `json:"id"`
	Ts         int64  `json:"ts"`
	Origin     string `json:"origin"`
	UID        int    `json:"uid,omitempty"`
	Pkg        string `json:"pkg,omitempty"`
	AppName    string `json:"app_name,omitempty"`
	MAC        string `json:"mac"`
	SrcIP      string `json:"src_ip"`
	DeviceName string `json:"device_name"`
	DstHost    string `json:"dst_host"`
	DstIP      string `json:"dst_ip,omitempty"`
	SrcPort    uint16 `json:"src_port,omitempty"`
	DstPort    int    `json:"dst_port,omitempty"`
	Proto      string `json:"proto,omitempty"`
	Method     string `json:"method,omitempty"`
	Path       string `json:"path,omitempty"`
	LeakType   string `json:"leak_type"`
	LeakLabel  string `json:"leak_label,omitempty"`
	RawValue   string `json:"raw_value"`
	RawSnippet string `json:"raw_snippet"`
	HitCount   int64  `json:"hit_count,omitempty"`
	IsBlocked  bool   `json:"is_blocked"`
	fieldKey   string `json:"-"`
	changedAt  uint64 // 在该版本最后一次写入。只用于流订阅追赶，不落盘。
}

// LeakBlockUndoEntry 最近 10 条封禁一键撤销栈记录（支持热点/本机/双域回滚）。
type LeakBlockUndoEntry struct {
	ID          string   `json:"id"`
	DstHost     string   `json:"dst_host"`
	Kind        string   `json:"kind"`                   // "domain" | "ip"
	TargetScope string   `json:"target_scope,omitempty"` // "hotspot" | "host" | "both" (空默认 "hotspot")
	UID         int      `json:"uid,omitempty"`          // 本机按应用 UID 封禁公网 IP 时的目标 UID
	AlsoIP      string   `json:"also_ip,omitempty"`      // 同次连带封锁的独立 IP（若命中共享 CDN IP 自动跳过则为空）
	MACs        []string `json:"macs,omitempty"`         // 本次封禁实际作用的设备 MAC 列表
	CreatedAt   int64    `json:"created_at"`
}

type leakGuardCtrlFile struct {
	Capacity       int                 `json:"capacity"`
	CooldownSec    int                 `json:"cooldown_sec"`
	NotifyEnabled  bool                `json:"notify_enabled"`
	LockscreenMask bool                `json:"lockscreen_mask"`
	ClearSeq       int64               `json:"clear_seq"`
	ClearedAt      int64               `json:"cleared_at"`
	BlockedTargets map[string]bool     `json:"blocked_targets,omitempty"`
	IgnoreRules    []dpidlg.IgnoreRule `json:"ignore_rules"`
	UpdatedAt      int64               `json:"updated_at"`
}

type leakGuardPersistFile struct {
	Config         LeakGuardConfig      `json:"config"`
	BlockedTargets map[string]bool      `json:"blocked_targets,omitempty"`
	IgnoreRules    []dpidlg.IgnoreRule  `json:"ignore_rules,omitempty"`
	UndoStack      []LeakBlockUndoEntry `json:"undo_stack,omitempty"`
	ClearSeq       int64                `json:"clear_seq,omitempty"`
	ClearedAt      int64                `json:"cleared_at,omitempty"`
}

type leakGuardEngine struct {
	// 64 位原子字段严格连续置于结构体最顶部 offset 0, 8, 16, 24, 32, 40, 48 (兼容 32 位 GOARCH=arm)
	totalHits     atomic.Int64
	clearSeq      atomic.Int64
	ignoredHits   atomic.Int64
	guardBlocks   atomic.Int64
	diskReadCount atomic.Int64
	hostHits      atomic.Int64
	hotspotHits   atomic.Int64

	tickerActive atomic.Bool

	srv               *server
	mu                sync.Mutex
	cfg               LeakGuardConfig
	diskDigest        string // 最近一次载入或已提交的持久版本，受 mu 保护
	reloadErr         error
	clearedAt         int64
	maxSeenTs         int64
	eventsStat        os.FileInfo
	events            []LeakEvent // 按时间升序存储, 容量受 cfg.Capacity 约束
	seenIDs           map[string]int64
	mergedAliasIDs    map[string]string
	ignoredSeenIDs    map[string]int64
	cooldownLedger    map[string]int64
	blockedTargets    map[string]bool
	tombstones        map[string]bool
	tombstoneAt       map[string]int64
	ignoreRules       []dpidlg.IgnoreRule
	undoStack         []LeakBlockUndoEntry
	eventsEpoch       string
	eventsRevision    uint64
	lastResetRevision uint64 // 最近一次发生窗口中间删行、改 ID 等无法只靠新增行追赶的版本
	subs              map[chan struct{}]struct{}
	emitNotify        func(hncDir, category string)
	sseHeartbeat      time.Duration
	pollInterval      time.Duration
	wakeOnce          sync.Once
	wakeCh            chan struct{}
	activityHook      func() (<-chan struct{}, Activity, bool)
}

var leakGuardWriteSeq atomic.Uint64

// writeLeakGuardAtomic0600 原子落盘并强制收紧权限为 0o600, 防止明文隐私配置/事件被同机非特权进程读取。
func writeLeakGuardAtomic0600(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	seq := leakGuardWriteSeq.Add(1)
	tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), seq)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func newLeakGuardEngine(s *server) *leakGuardEngine {
	eng := &leakGuardEngine{
		srv:            s,
		cfg:            defaultLeakGuardConfig(),
		seenIDs:        make(map[string]int64),
		mergedAliasIDs: make(map[string]string),
		ignoredSeenIDs: make(map[string]int64),
		cooldownLedger: make(map[string]int64),
		blockedTargets: make(map[string]bool),
		tombstones:     make(map[string]bool),
		tombstoneAt:    make(map[string]int64),
		eventsEpoch:    strconv.FormatInt(time.Now().UnixNano(), 10),
		subs:           make(map[chan struct{}]struct{}),
		emitNotify:     notify.Emit,
		sseHeartbeat:   leakSSEHeartbeatDefault,
		pollInterval:   leakDefaultPollInterval,
	}
	eng.loadPersistedLocked()
	eng.purgeAlertsMatching(nil, eng.ignoreRules, true)
	return eng
}

func (e *leakGuardEngine) setTombstoneLocked(key string, nowTs int64) {
	if key == "" {
		return
	}
	if e.tombstones == nil {
		e.tombstones = make(map[string]bool)
	}
	if e.tombstoneAt == nil {
		e.tombstoneAt = make(map[string]int64)
	}
	if nowTs <= 0 {
		nowTs = time.Now().Unix()
	}
	e.tombstones[key] = true
	e.tombstoneAt[key] = nowTs
}

func (e *leakGuardEngine) deleteTombstoneLocked(key string) {
	delete(e.tombstones, key)
	delete(e.tombstoneAt, key)
}

func (e *leakGuardEngine) pruneTombstonesLocked(nowTs int64) {
	if len(e.tombstones) == 0 {
		if len(e.tombstoneAt) > 0 {
			e.tombstoneAt = make(map[string]int64)
		}
		return
	}
	if e.tombstoneAt == nil {
		e.tombstoneAt = make(map[string]int64, len(e.tombstones))
	}
	if nowTs <= 0 {
		nowTs = time.Now().Unix()
	}
	for k, active := range e.tombstones {
		if !active || k == "" {
			delete(e.tombstones, k)
			delete(e.tombstoneAt, k)
			continue
		}
		ts, ok := e.tombstoneAt[k]
		if !ok || ts <= 0 {
			e.tombstoneAt[k] = nowTs
			continue
		}
		if nowTs-ts > leakTombstoneTTLSec {
			delete(e.tombstones, k)
			delete(e.tombstoneAt, k)
		}
	}
	for k := range e.tombstoneAt {
		if !e.tombstones[k] {
			delete(e.tombstoneAt, k)
		}
	}
	if len(e.tombstones) <= leakMaxTombstones {
		return
	}
	type kv struct {
		k  string
		ts int64
	}
	arr := make([]kv, 0, len(e.tombstones))
	for k := range e.tombstones {
		arr = append(arr, kv{k: k, ts: e.tombstoneAt[k]})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].ts != arr[j].ts {
			return arr[i].ts < arr[j].ts
		}
		return arr[i].k < arr[j].k
	})
	drop := len(arr) - leakMaxTombstones
	for i := 0; i < drop; i++ {
		delete(e.tombstones, arr[i].k)
		delete(e.tombstoneAt, arr[i].k)
	}
}

func (e *leakGuardEngine) pruneCooldownLedgerLocked(nowTs int64) {
	if len(e.cooldownLedger) == 0 {
		return
	}
	ttl := int64(e.cfg.CooldownSec)
	if ttl > 0 && nowTs > 0 {
		for k, ts := range e.cooldownLedger {
			if nowTs-ts >= ttl {
				delete(e.cooldownLedger, k)
			}
		}
	}
	if len(e.cooldownLedger) <= leakMaxCooldownEntries {
		return
	}
	type kv struct {
		k  string
		ts int64
	}
	arr := make([]kv, 0, len(e.cooldownLedger))
	for k, ts := range e.cooldownLedger {
		arr = append(arr, kv{k: k, ts: ts})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].ts != arr[j].ts {
			return arr[i].ts < arr[j].ts
		}
		return arr[i].k < arr[j].k
	})
	drop := len(arr) - leakMaxCooldownEntries
	for i := 0; i < drop; i++ {
		delete(e.cooldownLedger, arr[i].k)
	}
}

func (e *leakGuardEngine) persistPath() string {
	return filepath.Join(e.srv.hncDir, "data", "leakguard_config.json")
}

func (e *leakGuardEngine) ctrlPath() string {
	return filepath.Join(e.srv.hncDir, "run", "leakguard_ctrl.json")
}

func (e *leakGuardEngine) dpidEventsPath() string {
	return filepath.Join(e.srv.hncDir, "run", "leakguard_events.json")
}

func decodeLeakGuardState(b []byte) (leakGuardPersistFile, error) {
	var pf leakGuardPersistFile
	wire := struct {
		*leakGuardPersistFile
		Rules []json.RawMessage `json:"ignore_rules"`
	}{leakGuardPersistFile: &pf}
	if err := json.Unmarshal(b, &wire); err != nil {
		return pf, err
	}
	for _, raw := range wire.Rules {
		var rule dpidlg.IgnoreRule
		if err := json.Unmarshal(raw, &rule); err != nil {
			// 旧版在 ignore_rules 中直接保存域名。
			if json.Unmarshal(raw, &rule.DstHost) != nil {
				return pf, err
			}
		}
		pf.IgnoreRules = append(pf.IgnoreRules, rule)
	}
	return pf, nil
}

func validateLeakGuardState(b []byte, root map[string]any) error {
	pf, err := decodeLeakGuardState(b)
	if err != nil {
		return err
	}
	if _, configured := root["config"]; configured {
		if pf.Config.Capacity < leakMinCapacity || pf.Config.Capacity > leakMaxCapacity ||
			pf.Config.CooldownSec < leakMinCooldownSec || pf.Config.CooldownSec > leakMaxCooldownSec {
			return errors.New("记录容量或冷却时间超出范围")
		}
	}
	if len(pf.IgnoreRules) > dpidlg.MaxIgnoreRules {
		return errors.New("忽略规则超出容量")
	}
	for _, rule := range pf.IgnoreRules {
		if _, err := dpidlg.NormalizeIgnoreRule(rule); err != nil {
			return err
		}
	}
	return nil
}

func (e *leakGuardEngine) loadPersistedLocked() {
	if e.srv == nil || e.srv.hncDir == "" {
		return
	}
	e.diskDigest = ""
	b, _, err := readBackupRegular(e.persistPath(), v6BackupMaxBodyBytes)
	if err != nil {
		return
	}
	pf, err := decodeLeakGuardState(b)
	if err != nil {
		return
	}
	e.diskDigest = backupDigest(b)
	if pf.Config.Capacity >= leakMinCapacity && pf.Config.Capacity <= leakMaxCapacity {
		e.cfg = pf.Config
	}
	nowTs := time.Now().Unix()
	if pf.BlockedTargets != nil {
		for k, v := range pf.BlockedTargets {
			nk := strings.ToLower(strings.TrimSpace(k))
			if nk == "" {
				continue
			}
			if v {
				e.blockedTargets[nk] = true
			} else {
				e.setTombstoneLocked(nk, nowTs)
			}
		}
	}
	e.pruneTombstonesLocked(nowTs)
	if len(pf.IgnoreRules) > 0 {
		seen := make(map[string]bool, len(pf.IgnoreRules))
		for _, raw := range pf.IgnoreRules {
			nr, rerr := dpidlg.NormalizeIgnoreRule(raw)
			if rerr != nil {
				continue
			}
			uk := nr.UniqueKey()
			if seen[uk] {
				continue
			}
			seen[uk] = true
			e.ignoreRules = append(e.ignoreRules, nr)
			if len(e.ignoreRules) >= dpidlg.MaxIgnoreRules {
				break
			}
		}
	}
	if len(pf.UndoStack) > 0 {
		start := 0
		if len(pf.UndoStack) > leakMaxUndoStack {
			start = len(pf.UndoStack) - leakMaxUndoStack
		}
		e.undoStack = append([]LeakBlockUndoEntry(nil), pf.UndoStack[start:]...)
	}
	if pf.ClearSeq > 0 {
		e.clearSeq.Store(pf.ClearSeq)
	}
	if pf.ClearedAt > 0 {
		e.clearedAt = pf.ClearedAt
	}
}

func (e *leakGuardEngine) writeCtrlFileLocked(now int64) error {
	if e.srv == nil || e.srv.hncDir == "" {
		return nil
	}
	e.pruneTombstonesLocked(now)
	ctrlBlocked := make(map[string]bool, len(e.blockedTargets)+len(e.tombstones))
	for k := range e.tombstones {
		if k != "" {
			ctrlBlocked[k] = false
		}
	}
	for k, v := range e.blockedTargets {
		if v && k != "" {
			ctrlBlocked[k] = true
		}
	}
	ctrlRules := e.ignoreRules
	if ctrlRules == nil {
		ctrlRules = []dpidlg.IgnoreRule{}
	}
	ctrl := leakGuardCtrlFile{
		Capacity:       e.cfg.Capacity,
		CooldownSec:    e.cfg.CooldownSec,
		NotifyEnabled:  e.cfg.NotifyEnabled,
		LockscreenMask: e.cfg.LockscreenMask,
		ClearSeq:       e.clearSeq.Load(),
		ClearedAt:      e.clearedAt,
		BlockedTargets: ctrlBlocked,
		IgnoreRules:    ctrlRules,
		UpdatedAt:      now,
	}
	cb, err := json.MarshalIndent(ctrl, "", "  ")
	if err != nil {
		return err
	}
	return writeLeakGuardAtomic0600(e.ctrlPath(), cb)
}

func (e *leakGuardEngine) persistedStateLocked() leakGuardPersistFile {
	activeBlocked := make(map[string]bool, len(e.blockedTargets))
	for k, v := range e.blockedTargets {
		if v && k != "" {
			activeBlocked[k] = true
		}
	}

	return leakGuardPersistFile{
		Config:         e.cfg,
		BlockedTargets: activeBlocked,
		IgnoreRules:    e.ignoreRules,
		UndoStack:      e.undoStack,
		ClearSeq:       e.clearSeq.Load(),
		ClearedAt:      e.clearedAt,
	}
}

// 配置、忽略规则和清空请求先保存候选值。待回滚或写入失败时，
// 不应提前裁剪事件、通知订阅者，或让下一次保存带上失败的修改。
func (e *leakGuardEngine) persistStateLocked(pf leakGuardPersistFile) error {
	if e.srv == nil || e.srv.hncDir == "" {
		return nil
	}
	pb, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return err
	}
	return e.commitLeakGuardConfigLocked(pb)
}

func (e *leakGuardEngine) saveStateLocked() error {
	if err := e.persistStateLocked(e.persistedStateLocked()); err != nil {
		return err
	}
	return e.writeCtrlFileLocked(time.Now().Unix())
}

// 后台事件也可能保存状态。在文件已替换、引擎尚未热重载的间隙，
// 不能用旧内存重新覆盖刚恢复的配置。运行控制文件在释放配置锁后单独同步。
func (e *leakGuardEngine) commitLeakGuardConfigLocked(raw []byte) error {
	release, err := acquireConfigWriteLock(e.srv.hncDir)
	if err != nil {
		return err
	}
	defer release()
	path := e.persistPath()
	current, err := backupCurrent(path)
	if err != nil || current != e.diskDigest {
		return fmt.Errorf("防泄露配置已变更或不可读，请重新载入后再保存")
	}
	if err := writeLeakGuardAtomic0600(path, raw); err != nil {
		return err
	}
	current, err = backupCurrent(path)
	if err != nil || current != backupDigest(raw) {
		return fmt.Errorf("防泄露配置读回不一致，请重新读取核对")
	}
	e.diskDigest = current
	return nil
}

// ReloadFromDisk 在整机备份恢复后从磁盘重新加载 LeakGuard 配置并同步 run/leakguard_ctrl.json。
func (e *leakGuardEngine) ReloadFromDisk() {
	if e == nil || e.srv == nil || e.srv.hncDir == "" {
		return
	}
	cbNow := readConnBlocks(e.srv.hncDir)
	e.mu.Lock()
	e.cfg = defaultLeakGuardConfig()
	e.blockedTargets = make(map[string]bool)
	e.tombstones = make(map[string]bool)
	e.tombstoneAt = make(map[string]int64)
	e.ignoreRules = nil
	e.undoStack = nil
	e.mergedAliasIDs = make(map[string]string)
	e.ignoredSeenIDs = make(map[string]int64)
	e.eventsStat = nil
	oldClear := e.clearSeq.Load()
	e.loadPersistedLocked()
	trimmed := len(e.events) > e.cfg.Capacity
	if trimmed {
		e.events = append([]LeakEvent(nil), e.events[len(e.events)-e.cfg.Capacity:]...)
	}
	if trimmed || oldClear != e.clearSeq.Load() {
		e.eventsChangedLocked(true)
	}
	_, purgedIDs := e.purgeIgnoredEventsWithIDsLocked()
	rulesSnap := make([]dpidlg.IgnoreRule, len(e.ignoreRules))
	copy(rulesSnap, e.ignoreRules)
	e.recomputeEventsBlockedLocked(cbNow)
	digest := e.diskDigest
	ctrlErr := e.writeCtrlFileLocked(time.Now().Unix())
	e.mu.Unlock()
	purgeErr := e.purgeAlertsMatching(purgedIDs, rulesSnap, true)
	e.mu.Lock()
	if digest == e.diskDigest {
		e.reloadErr = errors.Join(ctrlErr, purgeErr)
	}
	e.mu.Unlock()
	e.notifySSEChanged()
}

func (st *v6ServerState) reloadAllFromDisk() {
	if st == nil {
		return
	}
	if st.leakGuard != nil {
		st.leakGuard.ReloadFromDisk()
	}
	if st.express != nil {
		st.express.ReloadFromDisk()
	}
	if st.leash != nil {
		st.leash.ReloadFromDisk()
	}
	if st.thermo != nil {
		st.thermo.ReloadFromDisk()
	}
	if st.selfFirewall != nil {
		st.selfFirewall.ReloadFromDisk()
	}
}

func (e *leakGuardEngine) peerSelfFirewall() *selfFirewallEngine {
	if e == nil || e.srv == nil {
		return nil
	}
	if v, ok := v6Registry.Load(e.srv); ok {
		if st, ok2 := v.(*v6ServerState); ok2 && st != nil {
			return st.selfFirewall
		}
	}
	return nil
}

func normalizeLeakOrigin(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case leakOriginHost, "local", "self":
		return leakOriginHost
	default:
		return leakOriginHotspot
	}
}

func leakTypeDisplayName(leakType string) string {
	switch strings.ToLower(strings.TrimSpace(leakType)) {
	case "phone", "mobile":
		return "手机号"
	case "id_card", "idcard", "cn_id":
		return "身份证号"
	case "credential", "credentials":
		return "账号凭据/Token"
	case "password", "passwd", "pwd":
		return "明文密码"
	case "token", "bearer", "api_key", "apikey", "jwt":
		return "认证凭据/Token"
	case "bank_card", "card":
		return "银行卡号"
	case "email":
		return "邮箱地址"
	case "device_id", "deviceid", "imei", "imsi", "oaid", "android_id":
		return "设备唯一标识"
	case "gps", "location":
		return "精准定位坐标"
	case "mac_addr", "macaddr", "mac":
		return "硬件 MAC 地址"
	case "cookie", "session":
		return "会话 Cookie"
	default:
		if leakType == "" {
			return "敏感字段"
		}
		return leakType
	}
}

// ── 事件解析、设备名实时补齐与封锁状态联动 ──────────────────────────────────

func computeLeakEventID(ev LeakEvent) string {
	if id := strings.TrimSpace(ev.ID); id != "" {
		return id
	}
	if normalizeLeakOrigin(ev.Origin) == leakOriginHost {
		sum := sha1.Sum([]byte(fmt.Sprintf("host|%d|%d|%s|%s|%s|%s|%s",
			ev.Ts, ev.UID, strings.ToLower(ev.Pkg), ev.SrcIP, strings.ToLower(ev.DstHost), ev.LeakType, ev.RawValue)))
		return "lg_" + hex.EncodeToString(sum[:8])
	}
	sum := sha1.Sum([]byte(fmt.Sprintf("%d|%s|%s|%s|%s|%s",
		ev.Ts, strings.ToLower(ev.MAC), ev.SrcIP, strings.ToLower(ev.DstHost), ev.LeakType, ev.RawValue)))
	return "lg_" + hex.EncodeToString(sum[:8])
}

func parseFlexibleLeakEvent(m map[string]any) (LeakEvent, bool) {
	if len(m) == 0 {
		return LeakEvent{}, false
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k]; ok && v != nil {
				if s, ok2 := v.(string); ok2 && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	i64 := func(keys ...string) int64 {
		for _, k := range keys {
			if v, ok := m[k]; ok {
				if n, ok2 := toInt64(v); ok2 && n > 0 {
					return n
				}
			}
		}
		return 0
	}
	var srcPort uint16
	if sp := i64("src_port", "sport", "local_port"); sp > 0 && sp <= 65535 {
		srcPort = uint16(sp)
	}
	ev := LeakEvent{
		ID:         str("id", "event_id"),
		Ts:         i64("ts", "timestamp", "time"),
		Origin:     normalizeLeakOrigin(str("origin", "source_domain")),
		UID:        int(i64("uid", "app_uid")),
		Pkg:        str("pkg", "package", "package_name"),
		AppName:    str("app_name", "app_label"),
		MAC:        strings.ToLower(str("mac", "client_mac")),
		SrcIP:      str("src_ip", "client_ip", "ip", "src"),
		DeviceName: str("device_name", "hostname", "device"),
		DstHost:    strings.ToLower(str("dst_host", "host", "domain", "dst")),
		DstIP:      str("dst_ip", "dst"),
		SrcPort:    srcPort,
		DstPort:    int(i64("dst_port", "dport", "port")),
		Proto:      strings.ToLower(str("proto", "protocol")),
		Method:     strings.ToUpper(str("method", "http_method")),
		Path:       str("path", "url", "uri"),
		LeakType:   str("leak_type", "type", "kind"),
		LeakLabel:  str("leak_label", "label"),
		RawValue:   str("raw_value", "value", "secret"),
		RawSnippet: str("raw_snippet", "snippet", "payload"),
		HitCount:   i64("hit_count", "hits"),
		fieldKey:   str("field_key"),
	}
	if b, ok := m["is_blocked"].(bool); ok {
		ev.IsBlocked = b
	}
	if ev.DstHost == "" && ev.DstIP != "" {
		ev.DstHost = ev.DstIP
	}
	if ev.DstHost == "" && ev.RawValue == "" && ev.RawSnippet == "" {
		return LeakEvent{}, false
	}
	if ev.Ts <= 0 {
		ev.Ts = time.Now().Unix()
	}
	if ev.LeakType == "" {
		ev.LeakType = "plaintext"
	}
	if ev.LeakLabel == "" {
		ev.LeakLabel = leakTypeDisplayName(ev.LeakType)
	}
	ev.ID = computeLeakEventID(ev)
	return ev, true
}

func decodeLeakEventsPayload(raw []byte) []LeakEvent {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var out []LeakEvent
	if trimmed[0] == '{' {
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil {
			for _, key := range []string{"events", "items", "records"} {
				if arr, ok := obj[key].([]any); ok {
					for _, item := range arr {
						if m, ok2 := item.(map[string]any); ok2 {
							if ev, ok3 := parseFlexibleLeakEvent(m); ok3 {
								out = append(out, ev)
							}
						}
					}
					return out
				}
			}
		}
	}
	if trimmed[0] == '[' {
		var arr []map[string]any
		if json.Unmarshal(trimmed, &arr) == nil {
			for _, m := range arr {
				if ev, ok := parseFlexibleLeakEvent(m); ok {
					out = append(out, ev)
				}
			}
			return out
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(trimmed))
	sc.Buffer(make([]byte, 4096), 512*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var m map[string]any
		if json.Unmarshal(line, &m) == nil {
			if ev, ok := parseFlexibleLeakEvent(m); ok {
				out = append(out, ev)
			}
		}
	}
	return out
}

func hexNibbleByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func percentDecodeLeakValue(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexNibbleByte(s[i+1])
			lo, ok2 := hexNibbleByte(s[i+2])
			if ok1 && ok2 {
				b.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func normalizeValidLeakMAC(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if len(s) != 17 {
		return ""
	}
	sep := s[2]
	if sep != ':' && sep != '-' {
		return ""
	}
	var b [6]byte
	for idx := 0; idx < 6; idx++ {
		pos := idx * 3
		if idx > 0 && s[pos-1] != sep {
			return ""
		}
		hi, ok1 := hexNibbleByte(s[pos])
		lo, ok2 := hexNibbleByte(s[pos+1])
		if !ok1 || !ok2 {
			return ""
		}
		b[idx] = (hi << 4) | lo
	}
	if b[0] == b[1] && b[1] == b[2] && b[2] == b[3] && b[3] == b[4] && b[4] == b[5] {
		return ""
	}
	if b[0]&0x01 != 0 {
		return ""
	}
	if b == [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x00} {
		return ""
	}
	return strings.ReplaceAll(s, "-", ":")
}

func isAllSameASCII(s string) bool {
	if len(s) == 0 {
		return true
	}
	c0 := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] != c0 {
			return false
		}
	}
	return true
}

func isAllDigitsStr(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validLeakLuhnDigits(digits string) bool {
	if !isAllDigitsStr(digits) || isAllSameASCII(digits) {
		return false
	}
	sum := 0
	parity := len(digits) % 2
	for i := 0; i < len(digits); i++ {
		d := int(digits[i] - '0')
		if i%2 == parity {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

func isLeakSnakeVersionTag(s string) bool {
	hasDigit, hasLower, hasUpper, hasOther := false, false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c == '_' || c == '-':
		default:
			hasOther = true
		}
	}
	if !hasDigit && !hasOther && !(hasLower && hasUpper) {
		return true
	}
	if strings.ContainsRune(s, '_') {
		parts := strings.Split(s, "_")
		if len(parts) >= 3 {
			maxSeg := 0
			for _, p := range parts {
				if len(p) > maxSeg {
					maxSeg = len(p)
				}
			}
			if maxSeg < 8 {
				return true
			}
		}
	}
	return false
}

func leakValueDiversityEntropy(s string) (int, float64) {
	n := len(s)
	if n == 0 {
		return 0, 0
	}
	var counts [256]int
	distinct := 0
	for i := 0; i < n; i++ {
		b := s[i]
		if counts[b] == 0 {
			distinct++
		}
		counts[b]++
	}
	invN := 1.0 / float64(n)
	entropy := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) * invN
			entropy -= p * math.Log2(p)
		}
	}
	return distinct, entropy
}

// isStaleDirtyLeakEvent 过滤磁盘历史遗留的假阳性脏事件（如 02:00:00:00:00:00 占位 MAC、
// 组播/全同字节 MAC、9774d56d682e549c / permission_denied 占位设备号、非 Cookie/低熵 sid）。
func isStaleDirtyLeakEvent(ev LeakEvent) bool {
	lt := strings.ToLower(strings.TrimSpace(ev.LeakType))
	rawVal := strings.TrimSpace(percentDecodeLeakValue(ev.RawValue))
	fk := strings.ToLower(strings.TrimSpace(ev.fieldKey))

	switch lt {
	case "mac_addr", "macaddr", "mac", "bssid", "wifi_mac":
		return normalizeValidLeakMAC(rawVal) == ""

	case "device_id", "deviceid", "imei", "imeisv", "imsi", "meid", "oaid", "android_id", "androidid", "idfa", "idfv":
		if len(rawVal) < 14 || len(rawVal) > 64 {
			return true
		}
		var comp strings.Builder
		comp.Grow(len(rawVal))
		for i := 0; i < len(rawVal); i++ {
			c := rawVal[i]
			switch {
			case c == '-':
			case c >= '0' && c <= '9':
				comp.WriteByte(c)
			case c >= 'a' && c <= 'f':
				comp.WriteByte(c)
			case c >= 'A' && c <= 'F':
				comp.WriteByte(c + ('a' - 'A'))
			default:
				return true
			}
		}
		cs := comp.String()
		if len(cs) == 0 || isAllSameASCII(cs) || cs == "9774d56d682e549c" {
			return true
		}
		if lt == "imei" || fk == "imei" {
			return len(rawVal) != 15 || !validLeakLuhnDigits(rawVal)
		}
		return false

	case "credential", "credentials":
		if rawVal == "" {
			return true
		}
		switch strings.ToLower(rawVal) {
		case "true", "false", "null", "undefined", "nil", "none", "unknown", "permission_denied":
			return true
		}
		if sp := strings.IndexAny(rawVal, " \t"); sp > 0 {
			scheme := rawVal[:sp]
			cred := strings.TrimSpace(rawVal[sp+1:])
			if (strings.EqualFold(scheme, "bearer") || strings.EqualFold(scheme, "basic")) && len(cred) >= 8 && !isAllSameASCII(cred) {
				return false
			}
		}
		if strings.HasPrefix(rawVal, "eyJ") && strings.Count(rawVal, ".") == 2 && len(rawVal) >= 16 {
			return false
		}
		if fk == "password" || fk == "passwd" || fk == "pwd" {
			return len(rawVal) < 6 || len(rawVal) > 128 || isAllSameASCII(rawVal)
		}
		lowSnip := strings.ToLower(ev.RawSnippet)
		lowPath := strings.ToLower(ev.Path)
		inCookie := strings.Contains(lowSnip, "cookie:")
		if fk == "sid" && !inCookie {
			return true
		}
		if fk == "" && !inCookie &&
			(strings.Contains(lowSnip, "sid=") || strings.Contains(lowSnip, `"sid"`) || strings.Contains(lowPath, "sid=")) {
			return true
		}
		if len(rawVal) < 16 || len(rawVal) > 2048 || isAllDigitsStr(rawVal) || isAllSameASCII(rawVal) || isLeakSnakeVersionTag(rawVal) {
			return true
		}
		distinct, entropy := leakValueDiversityEntropy(rawVal)
		return distinct < 8 || entropy < 3.3
	}
	return false
}

func alertToDPIDLeakEvent(a alert.Alert) dpidlg.LeakEvent {
	var origin, dstHost, leakType, pkg, srcIP string
	var uid int
	if a.Extra != nil {
		origin = strings.TrimSpace(asString(a.Extra["origin"]))
		dstHost = strings.TrimSpace(asString(a.Extra["dst_host"]))
		leakType = strings.TrimSpace(asString(a.Extra["leak_type"]))
		pkg = strings.TrimSpace(asString(a.Extra["pkg"]))
		srcIP = strings.TrimSpace(asString(a.Extra["src_ip"]))
		if u64, ok := toInt64(a.Extra["uid"]); ok && u64 > 0 {
			uid = int(u64)
		}
	}
	if srcIP == "" {
		srcIP = strings.TrimSpace(a.IP)
	}
	return dpidlg.LeakEvent{
		Origin:   origin,
		UID:      uid,
		Pkg:      pkg,
		MAC:      strings.ToLower(strings.TrimSpace(a.MAC)),
		SrcIP:    srcIP,
		ClientIP: srcIP,
		DstHost:  dstHost,
		LeakType: leakType,
	}
}

func isDirtyLeakGuardAlert(a alert.Alert) bool {
	if a.Kind != "leakguard" {
		return false
	}
	lowDetail := strings.ToLower(percentDecodeLeakValue(a.Detail))
	for _, marker := range []string{
		"02:00:00:00:00:00",
		"00:00:00:00:00:00",
		"ff:ff:ff:ff:ff:ff",
		"9774d56d682e549c",
		"permission_denied",
		"00000000-0000-0000-0000-000000000000",
	} {
		if strings.Contains(lowDetail, marker) {
			return true
		}
	}
	if a.Extra != nil {
		if rv := strings.TrimSpace(asString(a.Extra["raw_value"])); rv != "" {
			lt := strings.TrimSpace(asString(a.Extra["leak_type"]))
			if isStaleDirtyLeakEvent(LeakEvent{LeakType: lt, RawValue: rv}) {
				return true
			}
		}
	}
	return false
}

func (e *leakGuardEngine) purgeAlertsMatching(dropIDs map[string]bool, rules []dpidlg.IgnoreRule, dropDirty bool) error {
	if e == nil || e.srv == nil || e.srv.hncDir == "" {
		return nil
	}
	if len(dropIDs) == 0 && len(rules) == 0 && !dropDirty {
		return nil
	}
	acfg := alert.NewConfig(e.srv.hncDir)
	if _, err := os.Stat(acfg.AlertsJSONLPath); os.IsNotExist(err) {
		return nil
	}
	return alert.PurgeLeakGuard(acfg, func(a alert.Alert) bool {
		if len(dropIDs) > 0 && dropIDs[a.ID] {
			return false
		}
		if dropDirty && isDirtyLeakGuardAlert(a) {
			return false
		}
		if len(rules) > 0 {
			dev := alertToDPIDLeakEvent(a)
			for i := range rules {
				if rules[i].MatchesEvent(dev) {
					return false
				}
			}
		}
		return true
	})
}

// buildDeviceDirectory 实时关联 s.hncDir 下的 device_names.json / devices.json / dpi_devid.json。
func (s *server) buildDeviceDirectory() (nameByMAC map[string]string, macByIP map[string]string) {
	nameByMAC = make(map[string]string)
	macByIP = make(map[string]string)
	if s == nil || s.hncDir == "" {
		return nameByMAC, macByIP
	}

	for mac, ips := range s.deviceIPsByMAC() {
		m := strings.ToLower(strings.TrimSpace(mac))
		for _, ip := range ips {
			macByIP[ip] = m
		}
	}

	for mac, id := range s.dpiIdentByMAC() {
		if hn := strings.TrimSpace(asString(id["hostname"])); hn != "" {
			nameByMAC[strings.ToLower(mac)] = hn
		}
	}

	names, _ := s.jsonCache.read(filepath.Join(s.hncDir, deviceNamesRelPath))
	manual, _ := names.(map[string]any)
	// 名称可来自历史快照，地址仅来自上面的当前归属判定。缓存对象只读。
	if raw, err := s.jsonCache.read(filepath.Join(s.hncDir, "data", "devices.json")); err == nil {
		dm, _ := raw.(map[string]any)
		for mac, entry := range dm {
			d, _ := entry.(map[string]any)
			m := canonMAC(mac)
			if m == "" || d == nil {
				continue
			}
			if d["hostname_src"] == "manual" && manual != nil {
				continue // 当前备注由下方名称表统一覆盖。
			}
			if hn := strings.TrimSpace(asString(d["hostname"])); hn != "" && (d["hostname_src"] == "manual" || !isJunkHostname(hn)) {
				nameByMAC[m] = hn
			}
		}
	}
	for mac, label := range manual {
		if text := strings.TrimSpace(asString(label)); text != "" {
			nameByMAC[mac] = text
		}
	}
	return nameByMAC, macByIP
}

func normalizeBlockTarget(raw string) (kind, val string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", false
	}
	if strings.HasPrefix(s, "[") {
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		} else {
			s = strings.Trim(s, "[]")
		}
	} else if strings.Count(s, ":") == 1 {
		if host, port, err := net.SplitHostPort(s); err == nil && port != "" {
			if _, perr := strconv.Atoi(port); perr == nil {
				s = host
			}
		}
	}
	if ip := net.ParseIP(s); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || isPrivateIP(ip.String()) || isNonExpandableBlockIP(ip.String()) {
			return "", "", false
		}
		return "ip", ip.String(), true
	}
	d := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(s), "*."), ".")
	if domainRe.MatchString(d) && len(d) <= 253 {
		return "domain", d, true
	}
	return "", "", false
}

func matchConnBlockTarget(it connBlock, normVal string) bool {
	v := strings.ToLower(strings.TrimSpace(it.Value))
	if v == "" {
		return false
	}
	if it.Kind == "ip" {
		return normVal == v
	}
	if it.Kind == "domain" {
		return normVal == v || strings.HasSuffix(normVal, "."+v)
	}
	return false
}

func hasAnyDeviceConnBlock(cb connBlockFile, normVal string) bool {
	normVal = strings.ToLower(strings.TrimSpace(normVal))
	if normVal == "" {
		return false
	}
	for _, it := range cb.Items {
		if strings.EqualFold(strings.TrimSpace(it.Value), normVal) {
			return true
		}
	}
	return false
}

func matchBlockedHost(hostOrIP string, mac string, cb connBlockFile, lgBlocked map[string]bool) bool {
	_, normVal, ok := normalizeBlockTarget(hostOrIP)
	if !ok {
		normVal = strings.ToLower(strings.TrimSpace(hostOrIP))
	}
	if normVal == "" {
		return false
	}
	mac = strings.ToLower(strings.TrimSpace(mac))
	anyDeviceRuleForTarget := false
	for _, it := range cb.Items {
		if !matchConnBlockTarget(it, normVal) {
			continue
		}
		anyDeviceRuleForTarget = true
		itMAC := strings.ToLower(strings.TrimSpace(it.MAC))
		if itMAC == "" || itMAC == "*" || itMAC == "all" || itMAC == "00:00:00:00:00:00" || (mac != "" && itMAC == mac) {
			return true
		}
	}
	if anyDeviceRuleForTarget {
		return false
	}
	for tgt, active := range lgBlocked {
		if !active {
			continue
		}
		if normVal == tgt || strings.HasSuffix(normVal, "."+tgt) {
			return true
		}
	}
	return false
}

func toDPIDLeakEventForMatch(ev LeakEvent) dpidlg.LeakEvent {
	return dpidlg.LeakEvent{
		Origin:   ev.Origin,
		UID:      ev.UID,
		Pkg:      ev.Pkg,
		MAC:      ev.MAC,
		SrcIP:    ev.SrcIP,
		ClientIP: ev.SrcIP,
		DstHost:  ev.DstHost,
		DstIP:    ev.DstIP,
		LeakType: ev.LeakType,
	}
}

func (e *leakGuardEngine) matchesIgnoreRuleLocked(ev LeakEvent) bool {
	if len(e.ignoreRules) == 0 {
		return false
	}
	dev := toDPIDLeakEventForMatch(ev)
	for i := range e.ignoreRules {
		if e.ignoreRules[i].MatchesEvent(dev) {
			return true
		}
	}
	return false
}

func effectiveUndoTargetScope(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case leakTargetScopeHost:
		return leakTargetScopeHost
	case leakTargetScopeBoth:
		return leakTargetScopeBoth
	default:
		return leakTargetScopeHotspot
	}
}

func parseLeakEventsScopeQuery(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", leakScopeAll:
		return leakScopeAll, true
	case leakScopeHotspot:
		return leakScopeHotspot, true
	case leakScopeHost:
		return leakScopeHost, true
	default:
		return "", false
	}
}

func parseLeakTargetScope(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", leakTargetScopeHotspot:
		return leakTargetScopeHotspot, true
	case leakTargetScopeHost:
		return leakTargetScopeHost, true
	case leakTargetScopeBoth:
		return leakTargetScopeBoth, true
	default:
		return "", false
	}
}

func (e *leakGuardEngine) purgeIgnoredEventsLocked() int {
	n, _ := e.purgeIgnoredEventsWithIDsLocked()
	return n
}

func (e *leakGuardEngine) purgeIgnoredEventsWithIDsLocked() (int, map[string]bool) {
	if len(e.events) == 0 || len(e.ignoreRules) == 0 {
		return 0, nil
	}
	if e.ignoredSeenIDs == nil {
		e.ignoredSeenIDs = make(map[string]int64)
	}
	kept := make([]LeakEvent, 0, len(e.events))
	var purgedIDs map[string]bool
	purged := 0
	var removedHits, removedHostHits, removedHotspotHits int64
	var keptHostCnt, keptHotspotCnt int64
	for _, ev := range e.events {
		isHost := normalizeLeakOrigin(ev.Origin) == leakOriginHost
		if e.matchesIgnoreRuleLocked(ev) {
			purged++
			if purgedIDs == nil {
				purgedIDs = make(map[string]bool)
			}
			purgedIDs[ev.ID] = true
			hc := ev.HitCount
			if hc <= 0 {
				hc = 1
			}
			removedHits += hc
			if isHost {
				removedHostHits += hc
			} else {
				removedHotspotHits += hc
			}
			delete(e.seenIDs, ev.ID)
			for aliasID, canonID := range e.mergedAliasIDs {
				if canonID == ev.ID {
					purgedIDs[aliasID] = true
					delete(e.seenIDs, aliasID)
					delete(e.mergedAliasIDs, aliasID)
				}
			}
			e.ignoredSeenIDs[ev.ID] = hc
			e.ignoredHits.Add(hc)
			continue
		}
		if isHost {
			keptHostCnt++
		} else {
			keptHotspotCnt++
		}
		kept = append(kept, ev)
	}
	if purged > 0 {
		e.events = kept
		e.eventsChangedLocked(true)
		cur := e.totalHits.Load()
		next := cur - removedHits
		if next < int64(len(kept)) {
			next = int64(len(kept))
		}
		e.totalHits.Store(next)

		if removedHostHits > 0 {
			nh := e.hostHits.Load() - removedHostHits
			if nh < keptHostCnt {
				nh = keptHostCnt
			}
			e.hostHits.Store(nh)
		}
		if removedHotspotHits > 0 {
			np := e.hotspotHits.Load() - removedHotspotHits
			if np < keptHotspotCnt {
				np = keptHotspotCnt
			}
			e.hotspotHits.Store(np)
		}
	}
	return purged, purgedIDs
}

// 调用方先规范化来源。摄入、重算和快照各自使用本次读取的规则。
func (ev *LeakEvent) blockedBy(sf *selfFirewallEngine, cb connBlockFile, targets map[string]bool) bool {
	if ev.Origin == leakOriginHost {
		return sf != nil && sf.IsHostEventBlocked(ev.UID, ev.DstHost, ev.DstIP, ev.DstPort, ev.Proto)
	}
	return matchBlockedHost(ev.DstHost, ev.MAC, cb, targets) ||
		(ev.DstIP != "" && matchBlockedHost(ev.DstIP, ev.MAC, cb, targets))
}

func (e *leakGuardEngine) recomputeEventsBlockedLocked(cb connBlockFile) {
	sf := e.peerSelfFirewall()
	changed := false
	for i := range e.events {
		ev := &e.events[i]
		previous := ev.Origin
		ev.Origin = normalizeLeakOrigin(ev.Origin)
		blocked := ev.blockedBy(sf, cb, e.blockedTargets)
		if ev.IsBlocked != blocked || previous != ev.Origin {
			ev.IsBlocked = blocked
			ev.changedAt = e.eventsRevision + 1
			changed = true
		}
	}
	if changed {
		e.eventsChangedLocked(false)
	}
}

func sameSortedMACs(a, b []string) bool {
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

func (e *leakGuardEngine) pushUndoLocked(entry LeakBlockUndoEntry) {
	entryScope := effectiveUndoTargetScope(entry.TargetScope)
	entry.TargetScope = entryScope
	filtered := make([]LeakBlockUndoEntry, 0, len(e.undoStack)+1)
	for _, cur := range e.undoStack {
		if cur.Kind == entry.Kind &&
			cur.DstHost == entry.DstHost &&
			cur.UID == entry.UID &&
			cur.AlsoIP == entry.AlsoIP &&
			effectiveUndoTargetScope(cur.TargetScope) == entryScope &&
			sameSortedMACs(cur.MACs, entry.MACs) {
			continue
		}
		filtered = append(filtered, cur)
	}
	filtered = append(filtered, entry)
	if len(filtered) > leakMaxUndoStack {
		filtered = append([]LeakBlockUndoEntry(nil), filtered[len(filtered)-leakMaxUndoStack:]...)
	}
	e.undoStack = filtered
}

func (e *leakGuardEngine) pruneUndoOnUnblockLocked(kind, normVal string, unblockedMACs []string, unblockedScope string, unblockedUID int) {
	if len(e.undoStack) == 0 {
		return
	}
	uScope := effectiveUndoTargetScope(unblockedScope)
	unblockHotspot := uScope == leakTargetScopeHotspot || uScope == leakTargetScopeBoth
	unblockHost := uScope == leakTargetScopeHost || uScope == leakTargetScopeBoth

	unblkSet := make(map[string]bool, len(unblockedMACs))
	for _, m := range unblockedMACs {
		unblkSet[strings.ToLower(strings.TrimSpace(m))] = true
	}
	kept := make([]LeakBlockUndoEntry, 0, len(e.undoStack))
	for _, cur := range e.undoStack {
		if cur.Kind != kind || cur.DstHost != normVal {
			kept = append(kept, cur)
			continue
		}
		curScope := effectiveUndoTargetScope(cur.TargetScope)
		hasHotspot := curScope == leakTargetScopeHotspot || curScope == leakTargetScopeBoth
		hasHost := curScope == leakTargetScopeHost || curScope == leakTargetScopeBoth

		if unblockHost && hasHost {
			if cur.Kind != "ip" || unblockedUID <= 0 || cur.UID == 0 || cur.UID == unblockedUID {
				hasHost = false
				cur.UID = 0
			}
		}
		if unblockHotspot && hasHotspot {
			if len(cur.MACs) == 0 || len(unblkSet) == 0 {
				hasHotspot = false
				cur.MACs = nil
			} else {
				var rem []string
				for _, m := range cur.MACs {
					if !unblkSet[strings.ToLower(strings.TrimSpace(m))] {
						rem = append(rem, m)
					}
				}
				cur.MACs = rem
				if len(rem) == 0 {
					hasHotspot = false
				}
			}
		}

		switch {
		case hasHotspot && hasHost:
			cur.TargetScope = leakTargetScopeBoth
			kept = append(kept, cur)
		case hasHotspot:
			cur.TargetScope = leakTargetScopeHotspot
			cur.UID = 0
			kept = append(kept, cur)
		case hasHost:
			cur.TargetScope = leakTargetScopeHost
			cur.MACs = nil
			cur.AlsoIP = ""
			kept = append(kept, cur)
		}
	}
	e.undoStack = kept
}

func (e *leakGuardEngine) hasHostDomainInUndoLocked(normDomain string) bool {
	normDomain = strings.ToLower(strings.TrimSpace(normDomain))
	if normDomain == "" {
		return false
	}
	for _, cur := range e.undoStack {
		sc := effectiveUndoTargetScope(cur.TargetScope)
		if cur.Kind == "domain" && (sc == leakTargetScopeHost || sc == leakTargetScopeBoth) && strings.EqualFold(cur.DstHost, normDomain) {
			return true
		}
	}
	return false
}

func (e *leakGuardEngine) hasHostIPInUndoLocked(uid int, normIP string) bool {
	normIP = strings.ToLower(strings.TrimSpace(normIP))
	if uid <= 0 || normIP == "" {
		return false
	}
	for _, cur := range e.undoStack {
		sc := effectiveUndoTargetScope(cur.TargetScope)
		if cur.Kind == "ip" && cur.UID == uid && (sc == leakTargetScopeHost || sc == leakTargetScopeBoth) && strings.EqualFold(cur.DstHost, normIP) {
			return true
		}
	}
	return false
}

// DiskReadCount 返回 syncFromDisk 实际触发 os.ReadFile 的累计次数（单测核验 stat 免读短路）。
func (e *leakGuardEngine) DiskReadCount() int64 {
	if e == nil {
		return 0
	}
	return e.diskReadCount.Load()
}

func (e *leakGuardEngine) syncFromDisk() []LeakEvent {
	if e == nil || e.srv == nil || e.srv.hncDir == "" {
		return nil
	}
	epath := e.dpidEventsPath()
	st, err := os.Stat(epath)
	if err != nil || st.IsDir() || st.Size() <= 0 {
		return nil
	}
	e.mu.Lock()
	// dpid 以新文件替换原文件。相同长度且修改时间精度不足时，仍要识别同一 ID 的增次。
	prev := e.eventsStat
	unchanged := prev != nil && prev.Size() == st.Size() && prev.ModTime().Equal(st.ModTime()) && os.SameFile(prev, st)
	e.mu.Unlock()
	if unchanged {
		return nil
	}

	raw, err := os.ReadFile(epath)
	if err != nil || len(raw) == 0 {
		return nil
	}
	e.diskReadCount.Add(1)

	e.mu.Lock()
	e.eventsStat = st
	rulesSnap := make([]dpidlg.IgnoreRule, len(e.ignoreRules))
	copy(rulesSnap, e.ignoreRules)
	e.mu.Unlock()

	parsedAll := decodeLeakEventsPayload(raw)
	if len(parsedAll) == 0 {
		return nil
	}
	var parsed []LeakEvent
	var dirtyIDs map[string]bool
	for _, ev := range parsedAll {
		if isStaleDirtyLeakEvent(ev) {
			if dirtyIDs == nil {
				dirtyIDs = make(map[string]bool)
			}
			dirtyIDs[ev.ID] = true
			continue
		}
		parsed = append(parsed, ev)
	}
	if len(dirtyIDs) > 0 {
		if cleanDoc, merr := json.Marshal(map[string]any{"events": parsed}); merr == nil {
			cleanDoc = append(cleanDoc, '\n')
			if writeLeakGuardAtomic0600(epath, cleanDoc) == nil {
				if stAfter, serr := os.Stat(epath); serr == nil {
					e.mu.Lock()
					e.eventsStat = stAfter
					e.mu.Unlock()
				}
			}
		}
		e.purgeAlertsMatching(dirtyIDs, rulesSnap, true)
	}
	if len(parsed) == 0 {
		return nil
	}
	return e.IngestEvents(parsed)
}

func isLeakFakeIPStr(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func canonLeakTypeForDedup(raw string) string {
	if c, ok := dpidlg.CanonicalIgnoreLeakType(raw); ok {
		return c
	}
	return strings.ToUpper(strings.TrimSpace(raw))
}

func sameLeakRawValForDedup(leakType, a, b string) bool {
	if a == b {
		return true
	}
	switch canonLeakTypeForDedup(leakType) {
	case "MAC_ADDR":
		ma := normalizeValidLeakMAC(percentDecodeLeakValue(a))
		mb := normalizeValidLeakMAC(percentDecodeLeakValue(b))
		if ma != "" && ma == mb {
			return true
		}
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	case "DEVICE_ID", "ID_CARD":
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	default:
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
}

func sameLeakTargetAndSecret(a, b LeakEvent) bool {
	if !strings.EqualFold(strings.TrimSpace(a.DstHost), strings.TrimSpace(b.DstHost)) {
		return false
	}
	if canonLeakTypeForDedup(a.LeakType) != canonLeakTypeForDedup(b.LeakType) {
		return false
	}
	return sameLeakRawValForDedup(a.LeakType, a.RawValue, b.RawValue)
}

// hostEventAttributionRank 评估本机事件归属质量:
//
//	2 = 真实业务 App (UID > 0 且非 VPN/代理导管)
//	1 = VPN/代理导管 App (UID > 0 且命中导管包名/UID 集合, 如 FlClash)
//	0 = 未归属/内核转发态 (UID <= 0)
func hostEventAttributionRank(ev LeakEvent, conduitPkgs map[string]bool, conduitUIDs map[int]bool) int {
	if ev.UID <= 0 {
		return 0
	}
	if conduitUIDs[ev.UID] {
		return 1
	}
	if p := strings.ToLower(strings.TrimSpace(ev.Pkg)); p != "" && conduitPkgs[p] {
		return 1
	}
	return 2
}

func loadFastVPNConduitSets(hncDir string) (map[string]bool, map[int]bool) {
	pkgs := buildConduitPkgSet(hncDir)
	uids := make(map[int]bool)
	if hncDir == "" {
		return pkgs, uids
	}
	if b, err := os.ReadFile(filepath.Join(hncDir, "run", "vpn_conduit_uids.json")); err == nil && len(b) > 0 && len(b) < 64<<10 {
		var extra struct {
			UIDs []int    `json:"uids"`
			Pkgs []string `json:"pkgs"`
		}
		if json.Unmarshal(b, &extra) == nil {
			for _, u := range extra.UIDs {
				if u >= 10000 {
					uids[u] = true
				}
			}
			for _, p := range extra.Pkgs {
				if np := strings.ToLower(strings.TrimSpace(p)); np != "" {
					pkgs[np] = true
				}
			}
		}
	}
	return pkgs, uids
}

// 新增列表与待告警列表持有各自的事件快照。跨网卡合并时两处必须指向同一归属。
type leakIngestBatch struct {
	added, toNotify []LeakEvent
	staleAlertIDs   map[string]bool
	changed, reset  bool
}

func (b *leakIngestBatch) replaceHost(previousID string, current *LeakEvent, promoted bool) {
	replaced := false
	for _, list := range [][]LeakEvent{b.added, b.toNotify} {
		for i := range list {
			if list[i].ID == previousID {
				list[i] = *current
				replaced = true
			}
		}
	}
	if !promoted {
		return
	}
	b.reset = true
	if !replaced {
		// 旧归属已在上批发出，需要撤下历史告警并补发新归属。
		if b.staleAlertIDs == nil {
			b.staleAlertIDs = make(map[string]bool)
		}
		b.staleAlertIDs[previousID] = true
		b.toNotify = append(b.toNotify, *current)
	}
}

func (ev *LeakEvent) fillSource(nameByMAC, macByIP map[string]string) {
	if ev.Origin == leakOriginHost {
		ev.Pkg = strings.ToLower(strings.TrimSpace(ev.Pkg))
		ev.AppName = strings.TrimSpace(ev.AppName)
		ev.DeviceName = cmp.Or(ev.DeviceName, ev.AppName, ev.Pkg)
		if ev.DeviceName == "" {
			ev.DeviceName = "本机应用"
			if ev.UID > 0 {
				ev.DeviceName = fmt.Sprintf("UID:%d", ev.UID)
			}
		}
		return
	}
	if ev.MAC == "" && ev.SrcIP != "" {
		ev.MAC = macByIP[ev.SrcIP]
	}
	ev.MAC = strings.ToLower(strings.TrimSpace(ev.MAC))
	if ev.MAC != "" {
		ev.DeviceName = cmp.Or(nameByMAC[ev.MAC], ev.DeviceName, ev.MAC)
	}
	ev.DeviceName = cmp.Or(ev.DeviceName, ev.SrcIP)
}

func (ev *LeakEvent) cooldownKey() string {
	host, kind := strings.ToLower(ev.DstHost), strings.ToLower(ev.LeakType)
	if normalizeLeakOrigin(ev.Origin) == leakOriginHost {
		return fmt.Sprintf("host:%d:%s|%s|%s", ev.UID, ev.Pkg, host, kind)
	}
	return cmp.Or(ev.MAC, ev.SrcIP) + "|" + host + "|" + kind
}

func (e *leakGuardEngine) addHitsLocked(origin string, delta int64) {
	e.totalHits.Add(delta)
	if origin == leakOriginHost {
		e.hostHits.Add(delta)
	} else {
		e.hotspotHits.Add(delta)
	}
}

// 同 ID 的命中数是累积值。窗口外仍在去重表内的 ID 不会重新入窗。
func (e *leakGuardEngine) updateSeenLocked(ev *LeakEvent) bool {
	for i := len(e.events) - 1; i >= 0; i-- {
		cur := &e.events[i]
		if cur.ID != ev.ID {
			continue
		}
		fillPort := cur.SrcPort == 0 && ev.SrcPort != 0
		if !fillPort && ev.HitCount <= cur.HitCount {
			return false
		}
		cur.SrcPort = cmp.Or(cur.SrcPort, ev.SrcPort)
		if ev.HitCount > cur.HitCount {
			delta := ev.HitCount - cur.HitCount
			cur.HitCount, cur.Ts, cur.IsBlocked = ev.HitCount, ev.Ts, ev.IsBlocked
			e.addHitsLocked(ev.Origin, delta)
		}
		cur.changedAt = e.eventsRevision + 1
		return true
	}
	return false
}

// 只有更高质量的归属才能替换主 ID、增加命中数并接管既有别名。
func (e *leakGuardEngine) promoteHostLocked(cur, ev *LeakEvent) {
	oldID := cur.ID
	cur.ID, cur.UID, cur.Pkg = ev.ID, ev.UID, ev.Pkg
	cur.AppName, cur.DeviceName, cur.IsBlocked = ev.AppName, ev.DeviceName, ev.IsBlocked
	cur.SrcIP = cmp.Or(ev.SrcIP, cur.SrcIP)
	cur.SrcPort = cmp.Or(ev.SrcPort, cur.SrcPort)
	if ev.HitCount > cur.HitCount {
		delta := ev.HitCount - cur.HitCount
		cur.HitCount = ev.HitCount
		e.addHitsLocked(leakOriginHost, delta)
	}
	e.seenIDs[ev.ID] = cur.Ts
	e.mergedAliasIDs[oldID] = cur.ID
	for id, canonical := range e.mergedAliasIDs {
		if canonical == oldID {
			e.mergedAliasIDs[id] = cur.ID
		}
	}
	e.cooldownLedger[cur.cooldownKey()] = cur.Ts
}

// B005: 本机物理口与导管口在 5 秒内捕获同一请求时，保留一份事件。
func (e *leakGuardEngine) mergeHostLocked(ev *LeakEvent, batch *leakIngestBatch, conduitPkgs map[string]bool, conduitUIDs map[int]bool) bool {
	evRank := hostEventAttributionRank(*ev, conduitPkgs, conduitUIDs)
	for idx := len(e.events) - 1; idx >= 0; idx-- {
		cur := &e.events[idx]
		if normalizeLeakOrigin(cur.Origin) != leakOriginHost || cur.MAC != "" {
			continue
		}
		dt := ev.Ts - cur.Ts
		if dt <= -5 || dt >= 5 || !sameLeakTargetAndSecret(*cur, *ev) {
			continue
		}
		curRank := hostEventAttributionRank(*cur, conduitPkgs, conduitUIDs)
		sameSubj := cur.UID == ev.UID && cur.Pkg == ev.Pkg
		shouldMerge := (!sameSubj && (curRank < 2 || evRank < 2)) ||
			(sameSubj && curRank < 2 && cur.SrcIP != "" && ev.SrcIP != "" && cur.SrcIP != ev.SrcIP)
		if !shouldMerge {
			continue
		}

		before := *cur
		cur.Ts = max(cur.Ts, ev.Ts)
		promoted := evRank > curRank
		if promoted {
			if ev.DstIP != "" && (cur.DstIP == "" || !isLeakFakeIPStr(ev.DstIP)) {
				cur.DstIP = ev.DstIP
			}
			e.promoteHostLocked(cur, ev)
		} else {
			if evRank == curRank {
				if cur.UID <= 0 && ev.UID > 0 {
					cur.UID = ev.UID
				}
				cur.Pkg = cmp.Or(cur.Pkg, ev.Pkg)
				if cur.AppName == "" && ev.AppName != "" {
					cur.AppName, cur.DeviceName = ev.AppName, ev.DeviceName
				}
			}
			cur.SrcPort = cmp.Or(cur.SrcPort, ev.SrcPort)
			if ev.DstIP != "" && (cur.DstIP == "" || (isLeakFakeIPStr(cur.DstIP) && !isLeakFakeIPStr(ev.DstIP))) {
				cur.DstIP = ev.DstIP
			}
			cur.IsBlocked = cur.IsBlocked || ev.IsBlocked
			e.seenIDs[ev.ID] = ev.Ts
			e.mergedAliasIDs[ev.ID] = cur.ID
		}
		batch.replaceHost(before.ID, cur, promoted)
		if *cur != before {
			cur.changedAt = e.eventsRevision + 1
			batch.changed = true
		}
		return true
	}
	return false
}

func (e *leakGuardEngine) trimEventsLocked() {
	capacity := e.cfg.Capacity
	if drop := len(e.events) - capacity; drop > 0 {
		e.events = append([]LeakEvent(nil), e.events[drop:]...)
	}
	seenLimit := max(capacity*4, 2048)
	if len(e.seenIDs) > seenLimit || len(e.mergedAliasIDs) > seenLimit {
		live := make(map[string]int64, len(e.events))
		for _, it := range e.events {
			live[it.ID] = it.Ts
		}
		if len(e.seenIDs) > seenLimit {
			e.seenIDs = live
		}
		if len(e.mergedAliasIDs) > seenLimit {
			next := make(map[string]string)
			for alias, id := range e.mergedAliasIDs {
				if _, ok := live[id]; ok {
					next[alias] = id
				}
			}
			e.mergedAliasIDs = next
		}
	}
	if len(e.ignoredSeenIDs) > seenLimit {
		e.ignoredSeenIDs = make(map[string]int64)
	}
	now := e.maxSeenTs
	if now <= 0 {
		now = time.Now().Unix()
	}
	e.pruneCooldownLedgerLocked(now)
	e.pruneTombstonesLocked(now)
}

func (ev *LeakEvent) asAlert() alert.Alert {
	a := alert.Alert{
		ID:     ev.ID,
		Ts:     ev.Ts,
		Kind:   "leakguard",
		MAC:    ev.MAC,
		IP:     ev.SrcIP,
		Detail: fmt.Sprintf("%s 向 %s 明文传输 %s", ev.DeviceName, ev.DstHost, ev.LeakLabel),
		Extra:  map[string]any{"origin": ev.Origin, "dst_host": ev.DstHost, "leak_type": ev.LeakType},
	}
	if ev.Origin == leakOriginHost {
		a.MAC, a.IP = "", ""
		a.Extra["uid"] = ev.UID
		if ev.Pkg != "" {
			a.Extra["pkg"] = ev.Pkg
		}
		if ev.AppName != "" {
			a.Extra["app_name"] = ev.AppName
		}
		if ev.SrcIP != "" {
			a.Extra["src_ip"] = ev.SrcIP
		}
	}
	return a
}

// IngestEvents 线程安全地摄入一批 LeakEvent。设备和本机应用元数据在锁外读取。
func (e *leakGuardEngine) IngestEvents(incoming []LeakEvent) []LeakEvent {
	if len(incoming) == 0 {
		return nil
	}
	nameByMAC, macByIP := e.srv.buildDeviceDirectory()
	cb := readConnBlocks(e.srvHncDirSafe())
	sf := e.peerSelfFirewall()
	prepared := slices.Clone(incoming)
	hasHost := false
	for i := range prepared {
		ev := &prepared[i]
		ev.Origin = normalizeLeakOrigin(ev.Origin)
		if ev.Origin != leakOriginHost {
			continue
		}
		hasHost = true
		if sf != nil && ev.UID >= selfFirewallMinAppUID && (ev.Pkg == "" || ev.AppName == "") {
			pkg, appName, _ := sf.resolveLocalAppMetadata(ev.UID, ev.Pkg, ev.AppName)
			ev.Pkg, ev.AppName = cmp.Or(ev.Pkg, pkg), cmp.Or(ev.AppName, appName)
		}
	}
	var conduitPkgs map[string]bool
	var conduitUIDs map[int]bool
	if hasHost {
		conduitPkgs, conduitUIDs = loadFastVPNConduitSets(e.srvHncDirSafe())
	}

	var batch leakIngestBatch
	e.mu.Lock()
	cfg := e.cfg
	if e.ignoredSeenIDs == nil {
		e.ignoredSeenIDs = make(map[string]int64)
	}
	if e.mergedAliasIDs == nil {
		e.mergedAliasIDs = make(map[string]string)
	}
	for i := range prepared {
		ev := &prepared[i]
		if ev.Ts <= 0 {
			ev.Ts = time.Now().Unix()
		}
		if e.clearedAt > 0 && ev.Ts < e.clearedAt {
			continue
		}
		e.maxSeenTs = max(ev.Ts, e.maxSeenTs)
		ev.fillSource(nameByMAC, macByIP)
		if ev.LeakLabel == "" {
			ev.LeakLabel = leakTypeDisplayName(ev.LeakType)
		}
		ev.HitCount = max(ev.HitCount, 1)
		ev.ID = computeLeakEventID(*ev)
		if e.matchesIgnoreRuleLocked(*ev) {
			if prev := e.ignoredSeenIDs[ev.ID]; ev.HitCount > prev {
				e.ignoredHits.Add(ev.HitCount - prev)
				e.ignoredSeenIDs[ev.ID] = ev.HitCount
			}
			continue
		}

		ev.IsBlocked = ev.blockedBy(sf, cb, e.blockedTargets)
		if e.mergedAliasIDs[ev.ID] != "" {
			continue
		}
		if _, dup := e.seenIDs[ev.ID]; dup {
			if e.updateSeenLocked(ev) {
				batch.changed = true
			}
			continue
		}
		if ev.Origin == leakOriginHost && ev.MAC == "" && e.mergeHostLocked(ev, &batch, conduitPkgs, conduitUIDs) {
			continue
		}

		e.seenIDs[ev.ID] = ev.Ts
		ev.changedAt = e.eventsRevision + 1
		e.events = append(e.events, *ev)
		e.addHitsLocked(ev.Origin, ev.HitCount)
		batch.added = append(batch.added, *ev)

		key := ev.cooldownKey()
		if last, had := e.cooldownLedger[key]; had && cfg.CooldownSec > 0 && ev.Ts-last < int64(cfg.CooldownSec) {
			continue
		}
		e.cooldownLedger[key] = ev.Ts
		batch.toNotify = append(batch.toNotify, *ev)
	}
	e.trimEventsLocked()
	if batch.changed || len(batch.added) != 0 {
		e.eventsChangedLocked(batch.reset)
	}
	e.mu.Unlock()

	if len(batch.staleAlertIDs) > 0 {
		e.purgeAlertsMatching(batch.staleAlertIDs, nil, false)
	}
	if dir := e.srvHncDirSafe(); dir != "" && len(batch.toNotify) > 0 {
		path := alert.NewConfig(dir).AlertsJSONLPath
		for i := range batch.toNotify {
			_ = alert.Append(path, batch.toNotify[i].asAlert())
		}
		// 状态栏只收批次信号，不接收任何事件字段。
		if cfg.NotifyEnabled && e.emitNotify != nil {
			e.emitNotify(dir, "security")
		}
	}
	return batch.added
}

func (e *leakGuardEngine) srvHncDirSafe() string {
	if e != nil && e.srv != nil {
		return e.srv.hncDir
	}
	return ""
}

func hostAppIdentityKey(ev LeakEvent) string {
	if p := strings.ToLower(strings.TrimSpace(ev.Pkg)); p != "" {
		return "pkg:" + p
	}
	if ev.UID > 0 {
		return fmt.Sprintf("uid:%d", ev.UID)
	}
	if an := strings.ToLower(strings.TrimSpace(ev.AppName)); an != "" {
		return "app:" + an
	}
	return ""
}

// 版本仅在同一引擎内比较。清空代次另行持久化，重启不影响前端按事件 ID 保存的已读进度。
type leakEventsVersion struct {
	Epoch    string `json:"events_epoch"`
	Revision uint64 `json:"events_revision"`
	ClearSeq int64  `json:"clear_seq"`
}

func (e *leakGuardEngine) eventsVersionLocked() leakEventsVersion {
	return leakEventsVersion{e.eventsEpoch, e.eventsRevision, e.clearSeq.Load()}
}

// 只合并唤醒信号。事件仍由有界窗口持有，订阅者从上次已交付的版本追赶，锁内不等慢读者。
func (e *leakGuardEngine) eventsChangedLocked(reset bool) {
	e.eventsRevision++
	if reset {
		e.lastResetRevision = e.eventsRevision
	}
	for ch := range e.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (e *leakGuardEngine) snapshotPayload() map[string]any {
	return e.snapshotPayloadFiltered(leakScopeAll)
}

func (e *leakGuardEngine) snapshotPayloadFiltered(scopeFilter string) map[string]any {
	if norm, ok := parseLeakEventsScopeQuery(scopeFilter); ok {
		scopeFilter = norm
	} else {
		scopeFilter = leakScopeAll
	}
	e.syncFromDisk()

	nameByMAC, macByIP := e.srv.buildDeviceDirectory()
	cb := readConnBlocks(e.srvHncDirSafe())
	sf := e.peerSelfFirewall()

	e.mu.Lock()
	cfg := e.cfg
	lgBlocked := make(map[string]bool, len(e.blockedTargets))
	for k, v := range e.blockedTargets {
		if v {
			lgBlocked[k] = true
		}
	}
	ignoreRules := make([]dpidlg.IgnoreRule, len(e.ignoreRules))
	copy(ignoreRules, e.ignoreRules)
	undoStack := make([]LeakBlockUndoEntry, len(e.undoStack))
	copy(undoStack, e.undoStack)
	list := make([]LeakEvent, len(e.events))
	copy(list, e.events)
	version := e.eventsVersionLocked()
	totalHits := max(e.totalHits.Load(), int64(len(list)))
	hostHits, hotspotHits := e.hostHits.Load(), e.hotspotHits.Load()
	ignoredHits, guardBlocks := e.ignoredHits.Load(), e.guardBlocks.Load()
	e.mu.Unlock()

	devSet := make(map[string]bool)
	appSet := make(map[string]bool)
	blockedHostSet := make(map[string]bool)
	for k := range lgBlocked {
		blockedHostSet[k] = true
	}
	for _, it := range cb.Items {
		if strings.HasPrefix(it.Label, "LeakGuard") {
			blockedHostSet[strings.ToLower(it.Value)] = true
		}
	}

	var windowHits int64
	out := make([]LeakEvent, 0, len(list))
	for i := len(list) - 1; i >= 0; i-- {
		ev := list[i]
		ev.Origin = normalizeLeakOrigin(ev.Origin)
		if ev.LeakLabel == "" {
			ev.LeakLabel = leakTypeDisplayName(ev.LeakType)
		}
		if ev.Origin == leakOriginHost {
			if ak := hostAppIdentityKey(ev); ak != "" {
				appSet[ak] = true
			}
		} else {
			if ev.MAC == "" && ev.SrcIP != "" {
				if m := macByIP[ev.SrcIP]; m != "" {
					ev.MAC = m
				}
			}
			if ev.MAC != "" {
				if nm := nameByMAC[ev.MAC]; nm != "" {
					ev.DeviceName = nm
				}
				devSet[ev.MAC] = true
			} else if ev.SrcIP != "" {
				devSet[ev.SrcIP] = true
			}
		}
		ev.IsBlocked = ev.blockedBy(sf, cb, lgBlocked)
		if ev.Origin != leakOriginHost && ev.IsBlocked && ev.DstHost != "" {
			blockedHostSet[strings.ToLower(ev.DstHost)] = true
		}

		hc := ev.HitCount
		if hc <= 0 {
			hc = 1
		}
		if scopeFilter == leakScopeHotspot && ev.Origin != leakOriginHotspot {
			continue
		}
		if scopeFilter == leakScopeHost && ev.Origin != leakOriginHost {
			continue
		}
		windowHits += hc
		out = append(out, ev)
	}

	affectedDevs := len(devSet)
	affectedApps := len(appSet)
	blockedDomains := len(blockedHostSet)
	selfBlockedDomains := 0
	if sf != nil {
		selfBlockedDomains = sf.BlockedDomainCount()
	}

	return map[string]any{
		"ok":                   true,
		"scope":                scopeFilter,
		"events":               out,
		"events_epoch":         version.Epoch,
		"events_revision":      version.Revision,
		"clear_seq":            version.ClearSeq,
		"window_hits":          windowHits,
		"total_hits":           totalHits,
		"host_hits":            hostHits,
		"hotspot_hits":         hotspotHits,
		"ignored_hits":         ignoredHits,
		"guard_blocks":         guardBlocks,
		"affected_devices":     affectedDevs,
		"affected_apps":        affectedApps,
		"blocked_domains":      blockedDomains,
		"self_blocked_domains": selfBlockedDomains,
		"ignore_rules":         ignoreRules,
		"undo_stack":           undoStack,
		"undo_count":           len(undoStack),
		"stats": map[string]any{
			"window_hits":          windowHits,
			"total_hits":           totalHits,
			"host_hits":            hostHits,
			"hotspot_hits":         hotspotHits,
			"ignored_hits":         ignoredHits,
			"guard_blocks":         guardBlocks,
			"affected_devices":     affectedDevs,
			"affected_apps":        affectedApps,
			"blocked_domains":      blockedDomains,
			"self_blocked_domains": selfBlockedDomains,
		},
		"config": cfg,
	}
}

func (e *leakGuardEngine) windowHitsLocked() int64 {
	var sum int64
	for i := range e.events {
		hc := e.events[i].HitCount
		if hc <= 0 {
			hc = 1
		}
		sum += hc
	}
	return sum
}

func (e *leakGuardEngine) summary() map[string]any {
	_, macByIP := e.srv.buildDeviceDirectory()
	cb := readConnBlocks(e.srvHncDirSafe())

	e.mu.Lock()
	cfg := e.cfg
	cnt := len(e.events)
	lgBlocked := make(map[string]bool, len(e.blockedTargets))
	for k, v := range e.blockedTargets {
		if v {
			lgBlocked[k] = true
		}
	}
	ignoreCnt := len(e.ignoreRules)
	undoCnt := len(e.undoStack)
	list := make([]LeakEvent, len(e.events))
	copy(list, e.events)
	version := e.eventsVersionLocked()
	totalHits := max(e.totalHits.Load(), int64(len(list)))
	hostHits, hotspotHits := e.hostHits.Load(), e.hotspotHits.Load()
	ignoredHits, guardBlocks := e.ignoredHits.Load(), e.guardBlocks.Load()
	e.mu.Unlock()

	var windowHits int64
	devSet := make(map[string]bool)
	appSet := make(map[string]bool)
	blockedHostSet := make(map[string]bool)
	for k := range lgBlocked {
		blockedHostSet[k] = true
	}
	for _, it := range cb.Items {
		if strings.HasPrefix(it.Label, "LeakGuard") {
			blockedHostSet[strings.ToLower(it.Value)] = true
		}
	}
	for _, ev := range list {
		hc := ev.HitCount
		if hc <= 0 {
			hc = 1
		}
		windowHits += hc
		if normalizeLeakOrigin(ev.Origin) == leakOriginHost {
			if ak := hostAppIdentityKey(ev); ak != "" {
				appSet[ak] = true
			}
			continue
		}
		mac := ev.MAC
		if mac == "" && ev.SrcIP != "" {
			mac = macByIP[ev.SrcIP]
		}
		if mac != "" {
			devSet[mac] = true
		} else if ev.SrcIP != "" {
			devSet[ev.SrcIP] = true
		}
		blocked := matchBlockedHost(ev.DstHost, mac, cb, lgBlocked)
		if !blocked && ev.DstIP != "" {
			blocked = matchBlockedHost(ev.DstIP, mac, cb, lgBlocked)
		}
		if blocked && ev.DstHost != "" {
			blockedHostSet[strings.ToLower(ev.DstHost)] = true
		}
	}

	selfBlockedCnt := 0
	if sf := e.peerSelfFirewall(); sf != nil {
		selfBlockedCnt = sf.BlockedDomainCount()
	}

	return map[string]any{
		"events_epoch":         version.Epoch,
		"events_revision":      version.Revision,
		"clear_seq":            version.ClearSeq,
		"window_hits":          windowHits,
		"total_hits":           totalHits,
		"host_hits":            hostHits,
		"hotspot_hits":         hotspotHits,
		"ignored_hits":         ignoredHits,
		"guard_blocks":         guardBlocks,
		"buffered_events":      cnt,
		"affected_devices":     len(devSet),
		"affected_apps":        len(appSet),
		"blocked_domains":      len(blockedHostSet),
		"self_blocked_domains": selfBlockedCnt,
		"ignore_rules_cnt":     ignoreCnt,
		"undo_count":           undoCnt,
		"capacity":             cfg.Capacity,
		"cooldown_sec":         cfg.CooldownSec,
		"notify_enabled":       cfg.NotifyEnabled,
		"lockscreen_mask":      cfg.LockscreenMask,
	}
}

func (e *leakGuardEngine) ensureWakeCh() chan struct{} {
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

func (e *leakGuardEngine) notifySSEChanged() {
	ch := e.ensureWakeCh()
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// IsTickerActive 返回后台轮询定时器是否处于激活态（待机停表时为 false）。
func (e *leakGuardEngine) IsTickerActive() bool {
	if e == nil {
		return false
	}
	return e.tickerActive.Load()
}

func (e *leakGuardEngine) effectivePollInterval() time.Duration {
	if e != nil && e.pollInterval > 0 {
		return e.pollInterval
	}
	return leakDefaultPollInterval
}

func (e *leakGuardEngine) currentActivity() (<-chan struct{}, Activity, bool) {
	if e != nil && e.activityHook != nil {
		return e.activityHook()
	}
	ch := activityChanged()
	act := activityNow()
	simOn := e != nil && e.srv != nil && e.srv.simActive()
	return ch, act, simOn
}

func (e *leakGuardEngine) hostCaptureAwake(act Activity) bool {
	if e == nil || e.srv == nil || e.srv.hncDir == "" || act.screenOff() {
		return false
	}
	_, err := os.Stat(e.srv.selfFlagPath())
	return err == nil
}

func (e *leakGuardEngine) runLoop(stop <-chan struct{}) {
	if e == nil {
		<-stop
		return
	}
	wakeCh := e.ensureWakeCh()
	var (
		tk       *time.Ticker
		tkCh     <-chan time.Time
		sleeping bool
	)
	stopTicker := func() {
		if tk != nil {
			tk.Stop()
			tk = nil
			tkCh = nil
		}
		e.tickerActive.Store(false)
	}
	ensureTicker := func() {
		if tk == nil {
			tk = time.NewTicker(e.effectivePollInterval())
			tkCh = tk.C
		}
		e.tickerActive.Store(true)
	}
	defer stopTicker()

	for {
		actCh, act, simOn := e.currentActivity()
		hotspotAwake := act.HotspotActive && (act.ClientsOnline > 0 || act.WebUIActive || leakSSEActiveConns.Load() > 0)
		shouldSleep := act.Known && !simOn && !hotspotAwake && !e.hostCaptureAwake(act)
		if shouldSleep {
			if !sleeping {
				// 进入休眠停表前先执行一次收尾同步, 随后彻底停表 0 唤醒
				e.syncFromDisk()
				stopTicker()
				sleeping = true
			}
			select {
			case <-stop:
				return
			case <-actCh:
			case <-wakeCh:
			}
			continue
		}

		if sleeping {
			sleeping = false
			e.syncFromDisk()
		}
		ensureTicker()
		select {
		case <-stop:
			return
		case <-actCh:
		case <-wakeCh:
		case <-tkCh:
			e.syncFromDisk()
		}
	}
}

// ── LeakGuard HTTP 路由处理器 ────────────────────────────────────────────────

// apiLeakGuardEvents GET /api/leakguard/events (?scope=all|hotspot|host)
func (s *server) apiLeakGuardEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET only"})
		return
	}
	scope, ok := parseLeakEventsScopeQuery(r.URL.Query().Get("scope"))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":     false,
			"error":  "bad params",
			"detail": "scope must be all|hotspot|host",
		})
		return
	}
	writeJSON(w, http.StatusOK, s.v6State().leakGuard.snapshotPayloadFiltered(scope))
}

// apiLeakGuardStream GET /api/leakguard/stream — SSE 实时流推送新捕获的 LeakEvent + 保活心跳帧
func (s *server) apiLeakGuardStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET only"})
		return
	}
	streamScope, ok := parseLeakEventsScopeQuery(r.URL.Query().Get("scope"))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":     false,
			"error":  "bad params",
			"detail": "scope must be all|hotspot|host",
		})
		return
	}
	eng := s.v6State().leakGuard
	if n := leakSSEActiveConns.Add(1); n > leakMaxSSEClients {
		leakSSEActiveConns.Add(-1)
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "too many leakguard SSE streams"})
		return
	}
	eng.notifySSEChanged()
	defer func() {
		leakSSEActiveConns.Add(-1)
		eng.notifySSEChanged()
	}()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	flusher, canFlush := w.(http.Flusher)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flushOut := func() error {
		err := rc.Flush()
		if err == nil {
			return nil
		}
		if errors.Is(err, http.ErrNotSupported) {
			if canFlush {
				flusher.Flush()
			}
			return nil
		}
		return err
	}

	writeFrame := func(frame string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(leakSSEWriteTimeout))
		if _, err := io.WriteString(w, frame); err != nil {
			return false
		}
		if flushOut() != nil {
			return false
		}
		_ = rc.SetWriteDeadline(time.Time{})
		return true
	}

	writeData := func(kind string, data any) bool {
		b, err := json.Marshal(data)
		prefix := ""
		if kind == "ready" {
			prefix = ": leakguard-stream-ready\n"
		}
		return err == nil && writeFrame(prefix+"event: "+kind+"\ndata: "+string(b)+"\n\n")
	}

	subCh := make(chan struct{}, 1)
	eng.mu.Lock()
	eng.subs[subCh] = struct{}{}
	delivered := eng.eventsVersionLocked()
	hbDur := eng.sseHeartbeat
	eng.mu.Unlock()
	defer func() {
		eng.mu.Lock()
		delete(eng.subs, subCh)
		eng.mu.Unlock()
	}()

	if !writeData("ready", struct {
		leakEventsVersion
		OK bool `json:"ok"`
	}{delivered, true}) {
		return
	}

	if hbDur <= 0 {
		hbDur = leakSSEHeartbeatDefault
	}
	hbTicker := time.NewTicker(hbDur)
	defer hbTicker.Stop()
	pollTicker := time.NewTicker(1500 * time.Millisecond)
	defer pollTicker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-subCh:
			eng.mu.Lock()
			version := eng.eventsVersionLocked()
			if version == delivered {
				eng.mu.Unlock()
				continue
			}
			var batch []LeakEvent
			for _, ev := range eng.events {
				if ev.changedAt <= delivered.Revision {
					continue
				}
				ev.Origin = normalizeLeakOrigin(ev.Origin)
				if streamScope == leakScopeAll || ev.Origin == streamScope {
					batch = append(batch, ev)
				}
			}
			count, hits := len(eng.events), eng.windowHitsLocked()
			total := eng.totalHits.Load()
			reset := eng.lastResetRevision > delivered.Revision
			eng.mu.Unlock()

			for _, ev := range batch {
				if ctx.Err() != nil || !writeData("leak", struct {
					LeakEvent
					leakEventsVersion
				}{ev, version}) {
					return
				}
			}
			// 不在按来源订阅的流里附带其他来源的计数。
			if streamScope == leakScopeAll && !writeData("revision", struct {
				leakEventsVersion
				Previous   uint64 `json:"previous_revision"`
				Updates    int    `json:"updates"`
				Count      int    `json:"buffered_events"`
				WindowHits int64  `json:"window_hits"`
				TotalHits  int64  `json:"total_hits"`
				Reset      bool   `json:"reset,omitempty"`
			}{version, delivered.Revision, len(batch), count, hits, total, reset}) {
				return
			}
			delivered = version
		case <-pollTicker.C:
			eng.syncFromDisk()
		case <-hbTicker.C:
			if !writeFrame(": heartbeat\n\n") {
				return
			}
		}
	}
}

func writeLeakGuardPartial(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusInternalServerError, map[string]any{
		"ok": false, "status": actionStatusPartial, "error": "sync failed",
		"detail": "设置已保存，运行状态或告警记录同步失败，请重试。" + err.Error(),
	})
}

// apiLeakGuardClear POST /api/leakguard/clear
func (s *server) apiLeakGuardClear(w http.ResponseWriter, r *http.Request) {
	eng := s.v6State().leakGuard
	now := time.Now().Unix()

	eng.mu.Lock()
	clrTs := now
	if eng.maxSeenTs >= clrTs {
		clrTs = eng.maxSeenTs + 1
	}
	next := eng.persistedStateLocked()
	next.ClearedAt = clrTs
	next.ClearSeq++
	if err := eng.persistStateLocked(next); err != nil {
		eng.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "write state failed", "detail": err.Error()})
		return
	}
	eng.events = nil
	eng.seenIDs = make(map[string]int64)
	eng.mergedAliasIDs = make(map[string]string)
	eng.ignoredSeenIDs = make(map[string]int64)
	eng.cooldownLedger = make(map[string]int64)
	eng.eventsStat = nil
	eng.clearedAt = clrTs
	eng.maxSeenTs = clrTs
	eng.clearSeq.Store(next.ClearSeq)
	eng.eventsChangedLocked(true)
	version := eng.eventsVersionLocked()
	eng.totalHits.Store(0)
	eng.hostHits.Store(0)
	eng.hotspotHits.Store(0)
	var err error
	if s.hncDir != "" {
		err = writeLeakGuardAtomic0600(eng.dpidEventsPath(), []byte("{\"events\":[]}\n"))
	}
	err = errors.Join(err, eng.writeCtrlFileLocked(now))
	eng.mu.Unlock()
	eng.notifySSEChanged()
	if err == nil && s.hncDir != "" {
		err = alert.PurgeLeakGuard(alert.NewConfig(s.hncDir), nil)
	}
	if err != nil {
		writeLeakGuardPartial(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"clear_seq":       version.ClearSeq,
		"events_epoch":    version.Epoch,
		"events_revision": version.Revision,
		"cleared_at":      now,
	})
}

// apiLeakGuardConfig POST /api/leakguard/config
// 仅更新基础 4 字段配置, 完整保留内存与持久化层已存的 ignore_rules 与 undo_stack。
func (s *server) apiLeakGuardConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Capacity       *int  `json:"capacity"`
		CooldownSec    *int  `json:"cooldown_sec"`
		NotifyEnabled  *bool `json:"notify_enabled"`
		LockscreenMask *bool `json:"lockscreen_mask"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad json", "detail": err.Error()})
		return
	}

	eng := s.v6State().leakGuard
	eng.mu.Lock()
	next := eng.cfg
	if req.Capacity != nil {
		if *req.Capacity < leakMinCapacity || *req.Capacity > leakMaxCapacity {
			eng.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": "capacity must be 10..2000"})
			return
		}
		next.Capacity = *req.Capacity
	}
	if req.CooldownSec != nil {
		if *req.CooldownSec < leakMinCooldownSec || *req.CooldownSec > leakMaxCooldownSec {
			eng.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": "cooldown_sec must be 0..86400"})
			return
		}
		next.CooldownSec = *req.CooldownSec
	}
	if req.NotifyEnabled != nil {
		next.NotifyEnabled = *req.NotifyEnabled
	}
	if req.LockscreenMask != nil {
		next.LockscreenMask = *req.LockscreenMask
	}

	state := eng.persistedStateLocked()
	state.Config = next
	if err := eng.persistStateLocked(state); err != nil {
		eng.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "write state failed", "detail": err.Error()})
		return
	}
	eng.cfg = next
	if len(eng.events) > next.Capacity {
		eng.events = append([]LeakEvent(nil), eng.events[len(eng.events)-next.Capacity:]...)
		eng.eventsChangedLocked(true)
	}
	err := eng.writeCtrlFileLocked(time.Now().Unix())
	eng.mu.Unlock()
	eng.notifySSEChanged()
	if err != nil {
		writeLeakGuardPartial(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"config": next,
	})
}

func sanitizeLeakAppIdentityParams(uid int, pkg string) (int, string) {
	p := strings.TrimSpace(pkg)
	low := strings.ToLower(p)
	if strings.HasPrefix(low, "uid:") {
		if uid == 0 {
			if n, err := strconv.Atoi(strings.TrimSpace(low[4:])); err == nil && n > 0 {
				uid = n
			}
		}
		return uid, ""
	}
	if strings.HasPrefix(low, "isolated:") {
		return uid, ""
	}
	return uid, p
}

func (e *leakGuardEngine) persistIgnoreRulesLocked(rules []dpidlg.IgnoreRule) error {
	next := e.persistedStateLocked()
	next.IgnoreRules = rules
	if err := e.persistStateLocked(next); err != nil {
		return err
	}
	e.ignoreRules = rules
	return nil
}

// apiLeakGuardWhitelist POST /api/leakguard/whitelist
// 支持 action: "add" | "remove" | "clear", 四级作用域 "host_type" | "host" | "device_host_type" | "app_host_type", 硬上限 200 条。
func (s *server) apiLeakGuardWhitelist(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action   string `json:"action"`
		ID       string `json:"id"`
		Scope    string `json:"scope"`
		DstHost  string `json:"dst_host"`
		LeakType string `json:"leak_type"`
		MAC      string `json:"mac"`
		UID      int    `json:"uid"`
		Pkg      string `json:"pkg"`
		Note     string `json:"note"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad json", "detail": err.Error()})
		return
	}

	act := strings.ToLower(strings.TrimSpace(req.Action))
	if act == "" {
		act = "add"
	}
	normUID, normPkg := sanitizeLeakAppIdentityParams(req.UID, req.Pkg)
	eng := s.v6State().leakGuard
	eng.syncFromDisk()

	switch act {
	case "add":
		rule, err := dpidlg.NormalizeIgnoreRule(dpidlg.IgnoreRule{
			Scope:    req.Scope,
			DstHost:  req.DstHost,
			LeakType: req.LeakType,
			MAC:      req.MAC,
			UID:      normUID,
			Pkg:      normPkg,
			Note:     req.Note,
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad whitelist rule", "detail": err.Error()})
			return
		}

		eng.mu.Lock()
		rulesOut := slices.Clone(eng.ignoreRules)
		uk := rule.UniqueKey()
		existsIdx := -1
		for i := range rulesOut {
			if rulesOut[i].UniqueKey() == uk {
				existsIdx = i
				break
			}
		}
		if existsIdx < 0 {
			if len(eng.ignoreRules) >= dpidlg.MaxIgnoreRules {
				eng.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"ok":     false,
					"error":  "too_many_rules",
					"detail": fmt.Sprintf("ignore whitelist reached max capacity (%d)", dpidlg.MaxIgnoreRules),
				})
				return
			}
			rulesOut = append(rulesOut, rule)
		} else {
			if rule.Note != "" {
				rulesOut[existsIdx].Note = rule.Note
			}
			rule = rulesOut[existsIdx]
		}
		if err := eng.persistIgnoreRulesLocked(rulesOut); err != nil {
			eng.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "write whitelist failed", "detail": err.Error()})
			return
		}
		purged, purgedIDs := eng.purgeIgnoredEventsWithIDsLocked()
		winHits := eng.windowHitsLocked()
		saveErr := eng.writeCtrlFileLocked(time.Now().Unix())
		eng.mu.Unlock()
		eng.notifySSEChanged()
		if saveErr == nil {
			saveErr = eng.purgeAlertsMatching(purgedIDs, rulesOut, false)
		}
		if saveErr != nil {
			writeLeakGuardPartial(w, saveErr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"action":        "add",
			"rule":          rule,
			"purged_events": purged,
			"window_hits":   winHits,
			"ignore_rules":  rulesOut,
		})

	case "remove", "clear":
		targetID := strings.TrimSpace(req.ID)
		var targetKey string
		if act == "remove" && targetID == "" {
			if strings.TrimSpace(req.DstHost) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": "id or dst_host is required for remove"})
				return
			}
			if nr, err := dpidlg.NormalizeIgnoreRule(dpidlg.IgnoreRule{
				Scope:    req.Scope,
				DstHost:  req.DstHost,
				LeakType: req.LeakType,
				MAC:      req.MAC,
				UID:      normUID,
				Pkg:      normPkg,
			}); err == nil {
				targetKey = nr.UniqueKey()
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": err.Error()})
				return
			}
		}

		eng.mu.Lock()
		kept := make([]dpidlg.IgnoreRule, 0, len(eng.ignoreRules))
		removed := 0
		for _, cur := range eng.ignoreRules {
			if act == "clear" || (targetID != "" && cur.ID == targetID) || (targetKey != "" && cur.UniqueKey() == targetKey) {
				removed++
				continue
			}
			kept = append(kept, cur)
		}
		if err := eng.persistIgnoreRulesLocked(kept); err != nil {
			eng.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "write whitelist failed", "detail": err.Error()})
			return
		}
		if removed > 0 || act == "clear" {
			eng.ignoredSeenIDs = make(map[string]int64)
			eng.eventsStat = nil
		}
		winHits := eng.windowHitsLocked()
		saveErr := eng.writeCtrlFileLocked(time.Now().Unix())
		eng.mu.Unlock()
		if saveErr != nil {
			eng.notifySSEChanged()
			writeLeakGuardPartial(w, saveErr)
			return
		}
		if removed > 0 {
			eng.syncFromDisk()
			eng.mu.Lock()
			winHits = eng.windowHitsLocked()
			eng.mu.Unlock()
		}
		eng.notifySSEChanged()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"action":       act,
			"removed":      removed,
			"window_hits":  winHits,
			"ignore_rules": kept,
		})

	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": "action must be add|remove|clear"})
	}
}

// 同一份目标用于执行、撤销与回读。用户选择的应用信息只参与本次操作。
type leakBlockApp struct {
	pkg, name string
	packages  []string
}

type leakBlockRequest struct {
	action, mac, alsoIP string
	force, allDevices   bool
	target              LeakBlockUndoEntry
	app                 leakBlockApp
}

func (entry LeakBlockUndoEntry) includesHotspot() bool {
	return entry.TargetScope == leakTargetScopeHotspot || entry.TargetScope == leakTargetScopeBoth
}

func (entry LeakBlockUndoEntry) includesHost() bool {
	return entry.TargetScope == leakTargetScopeHost || entry.TargetScope == leakTargetScopeBoth
}

func rejectLeakRequest(w http.ResponseWriter, code, detail string) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": code, "detail": detail})
}

func readLeakBlockRequest(w http.ResponseWriter, r *http.Request) *leakBlockRequest {
	var req struct {
		Action      string   `json:"action"`
		Scope       string   `json:"scope"`
		TargetScope string   `json:"target_scope"`
		DstHost     string   `json:"dst_host"`
		MAC         string   `json:"mac"`
		UID         int      `json:"uid"`
		Pkg         string   `json:"pkg"`
		Packages    []string `json:"packages"`
		AppName     string   `json:"app_name"`
		Force       bool     `json:"force"`
		AlsoIP      string   `json:"also_ip"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		rejectLeakRequest(w, "bad json", err.Error())
		return nil
	}
	act := cmp.Or(strings.ToLower(strings.TrimSpace(req.Action)), "block")
	if act != "block" && act != "unblock" {
		rejectLeakRequest(w, "bad params", "action must be block|unblock")
		return nil
	}
	targetScope, ok := parseLeakTargetScope(req.TargetScope)
	if !ok {
		rejectLeakRequest(w, "bad params", "target_scope must be hotspot|host|both")
		return nil
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope != "" && scope != "device" && scope != "global" {
		rejectLeakRequest(w, "bad params", "scope must be device|global")
		return nil
	}
	mac := strings.ToLower(strings.TrimSpace(req.MAC))
	uid, pkg := sanitizeLeakAppIdentityParams(req.UID, req.Pkg)
	// 仅热点且未显式指定全局时，不能把缺失设备当作全热点。
	requireDevice := targetScope == leakTargetScopeHotspot && scope != "global"
	if requireDevice && mac == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":          false,
			"error":       "bad params",
			"reason_code": "missing_mac",
			"detail":      "非全局封禁必须指定有效的目标设备 mac（如需全热点封禁请显式传 scope:\"global\"，或仅封本机传 target_scope:\"host\"）",
		})
		return nil
	}
	wildcard := mac == "" || mac == "all" || mac == "*"
	if (requireDevice || !wildcard) && !validMAC(mac) {
		rejectLeakRequest(w, "bad params", "invalid mac")
		return nil
	}
	if targetScope == leakTargetScopeBoth && mac == "" && scope == "" {
		scope = "global"
	}
	kind, value, ok := normalizeBlockTarget(req.DstHost)
	if !ok {
		rejectLeakRequest(w, "bad params", "invalid dst_host (domain or public IP required)")
		return nil
	}
	target := LeakBlockUndoEntry{Kind: kind, DstHost: value, TargetScope: targetScope, UID: uid}
	if target.includesHost() && kind == "domain" {
		domain, err := normalizeSelfDNSBlockDomain(value)
		if err != nil {
			rejectLeakRequest(w, "bad params", err.Error())
			return nil
		}
		target.DstHost = domain
	}
	if target.includesHost() && kind == "ip" {
		if targetScope == leakTargetScopeHost && uid <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":          false,
				"error":       "bad params",
				"reason_code": "missing_uid",
				"detail":      "本机公网 IP 封禁必须指定有效的目标应用 uid",
			})
			return nil
		}
		if uid > 0 && (isProtectedSelfFirewallSystemUID(uid) || uid > selfFirewallMaxAppUID) {
			rejectLeakRequest(w, "protected_uid", fmt.Sprintf("禁止对系统/隔离进程 UID=%d 执行本机公网 IP 封禁", uid))
			return nil
		}
	}
	return &leakBlockRequest{
		action: act, mac: mac, alsoIP: req.AlsoIP, force: req.Force,
		allDevices: scope == "global" && wildcard,
		target:     target, app: leakBlockApp{pkg: pkg, name: req.AppName, packages: req.Packages},
	}
}

func (s *server) checkLeakBlock(w http.ResponseWriter, eng *leakGuardEngine, req *leakBlockRequest) (leakBlockGuardDecision, bool) {
	var guard leakBlockGuardDecision
	target := req.target
	if req.action == "block" {
		guard = evaluateScopedLeakBlockGuard(s, target.Kind, target.DstHost, target.TargetScope)
		if target.TargetScope == leakTargetScopeBoth && target.Kind == "ip" && target.UID > 0 && guard.Level != leakGuardLevelHardBlock {
			if host := evaluateScopedLeakBlockGuard(s, "ip", target.DstHost, leakTargetScopeHost); host.Level == leakGuardLevelHardBlock {
				guard = host
			}
		}
		if guard.Level == leakGuardLevelHardBlock || (guard.Level == leakGuardLevelWarnConfirm && !req.force) {
			eng.guardBlocks.Add(1)
			resp := map[string]any{
				"ok":           false,
				"error":        "guard_hard_block",
				"guard_level":  guard.Level,
				"target_scope": target.TargetScope,
				"vendor":       guard.Vendor,
				"category":     guard.Category,
				"dst_host":     target.DstHost,
				"detail":       guard.Detail,
			}
			if guard.Level == leakGuardLevelWarnConfirm {
				resp["error"], resp["requires_confirm"] = "guard_warn_confirm", true
			}
			writeJSON(w, http.StatusConflict, resp)
			return guard, false
		}
	}
	if target.includesHost() && target.Kind == "ip" && target.UID > 0 {
		if _, err := parseAndValidateSelfBlockTarget(target.DstHost); err != nil {
			rejectLeakRequest(w, "bad params", err.Error())
			return guard, false
		}
	}
	return guard, true
}

// 全局操作只在引擎锁内收集事件中的候选设备。检查保护名单和读取其他文件时已解锁。
func (s *server) leakBlockMACs(eng *leakGuardEngine, req *leakBlockRequest) []string {
	if !req.allDevices {
		return []string{req.mac}
	}
	value := req.target.DstHost
	var candidates []string
	eng.mu.Lock()
	for _, ev := range eng.events {
		if !validMAC(ev.MAC) {
			continue
		}
		_, host, ok := normalizeBlockTarget(ev.DstHost)
		if !ok {
			host = strings.ToLower(ev.DstHost)
		}
		if host == value || strings.HasSuffix(host, "."+value) || ev.DstIP == value {
			candidates = append(candidates, ev.MAC)
		}
	}
	eng.mu.Unlock()
	macs := make(map[string]bool)
	for _, mac := range candidates {
		if !isProtectedMAC(s.hncDir, mac) {
			macs[mac] = true
		}
	}
	for mac := range s.deviceIPsByMAC() {
		if validMAC(mac) && !isProtectedMAC(s.hncDir, mac) {
			macs[mac] = true
		}
	}
	if req.action == "block" {
		macs["00:00:00:00:00:00"] = true
	} else {
		for _, item := range readConnBlocks(s.hncDir).Items {
			if item.Kind == req.target.Kind && strings.EqualFold(item.Value, value) && validMAC(item.MAC) {
				macs[item.MAC] = true
			}
		}
	}
	var targets []string
	for mac := range macs {
		targets = append(targets, mac)
	}
	sort.Strings(targets)
	return targets
}

func (s *server) leakAdditionalIP(req *leakBlockRequest) (add, skipped, vendor string) {
	if req.action != "block" || req.target.Kind != "domain" || strings.TrimSpace(req.alsoIP) == "" {
		return "", "", ""
	}
	kind, ip, ok := normalizeBlockTarget(req.alsoIP)
	if !ok || kind != "ip" {
		return "", "", ""
	}
	if shared, vendor := detectSharedInfraTarget(s, req.target.DstHost, ip); shared {
		return "", ip, vendor
	}
	return ip, "", ""
}

// 热点按实际变更条数计数，本机成功执行一次加一。只有新增的本机 IP 操作需要保存 UID。
type leakBlockResult struct {
	applied int
	detail  string
	hostUID int
}

func (r *leakBlockResult) applyHost(sf *selfFirewallEngine, target LeakBlockUndoEntry, action string, app leakBlockApp) (string, error) {
	if !target.includesHost() || sf == nil {
		return "", nil
	}
	var detail string
	switch {
	case target.Kind == "domain" && action == "block":
		// 上游已完成共享基础设施确认。
		if _, _, _, err := sf.BlockDomain(target.DstHost, true); err != nil {
			return "self_dns_block_failed", err
		}
		detail = "self dns blocked: " + target.DstHost
	case target.Kind == "domain":
		if _, _, err := sf.UnblockDomain(target.DstHost); err != nil {
			return "self_dns_unblock_failed", err
		}
		detail = "self dns unblocked: " + target.DstHost
	case target.Kind == "ip" && target.UID > 0 && action == "block":
		if _, _, err := sf.AddUIDBlockTarget(target.UID, target.DstHost, app.pkg, app.name, app.packages...); err != nil {
			return "self_uid_block_failed", err
		}
		r.hostUID = target.UID
		detail = fmt.Sprintf("self uid(%d) ip blocked: %s", target.UID, target.DstHost)
	case target.Kind == "ip" && target.UID > 0:
		// 普通解封可以携带本次选择的应用包，撤销只使用已保存的 UID。
		if app.pkg != "" || app.packages != nil {
			if _, _, err := sf.confirmUIDSelection(target.UID, app.pkg, app.packages, true); err != nil {
				return "self_uid_unblock_failed", err
			}
		}
		if _, err := sf.RemoveUIDBlockTarget(target.UID, target.DstHost); err != nil {
			return "self_uid_unblock_failed", err
		}
		detail = fmt.Sprintf("self uid(%d) ip unblocked: %s", target.UID, target.DstHost)
	default:
		return "", nil
	}
	r.applied++
	if r.detail != "" {
		detail = r.detail + "; " + detail
	}
	r.detail = detail
	return "", nil
}

func (entry LeakBlockUndoEntry) selfBlocked(sf *selfFirewallEngine) bool {
	if sf == nil {
		return false
	}
	if entry.Kind == "domain" {
		return sf.IsDomainBlocked(entry.DstHost)
	}
	return entry.Kind == "ip" && entry.UID > 0 && sf.IsHostEventBlocked(entry.UID, "", entry.DstHost, 80, "tcp")
}

func writeLeakHostFailure(w http.ResponseWriter, err error, code string) {
	if errors.Is(err, errSelfFirewallCommitted) {
		writeActionResp(w, http.StatusInternalServerError, selfFirewallWriteFailure(err))
		return
	}
	var validation *selfFirewallValidationError
	if errors.As(err, &validation) {
		code = validation.Code
	}
	status := http.StatusBadRequest
	if code == "conflict" {
		status = http.StatusConflict
	}
	writeJSON(w, status, map[string]any{"ok": false, "error": code, "detail": err.Error()})
}

// 调用方持有 actionMu。规则读取与 DNS、SSE 刷新在引擎锁外进行。
// 撤销在执行前已取走记录，保存失败要恢复原栈。普通操作保留已生效的状态并报告部分失败。
func (s *server) finishLeakBlock(eng *leakGuardEngine, action string, entry LeakBlockUndoEntry, previous []LeakBlockUndoEntry) (int, error) {
	cb := readConnBlocks(s.hncDir)
	now := time.Now().Unix()
	eng.mu.Lock()
	if entry.includesHotspot() {
		for _, value := range []string{entry.DstHost, entry.AlsoIP} {
			if value == "" {
				continue
			}
			if action == "block" {
				eng.blockedTargets[value] = true
				eng.deleteTombstoneLocked(value)
			} else if !hasAnyDeviceConnBlock(cb, value) {
				delete(eng.blockedTargets, value)
				eng.setTombstoneLocked(value, now)
			}
		}
	}
	switch action {
	case "block":
		if entry.ID != "" {
			entry.CreatedAt = now
			entry.MACs = slices.Clone(entry.MACs)
			eng.pushUndoLocked(entry)
		}
	case "unblock":
		eng.pruneUndoOnUnblockLocked(entry.Kind, entry.DstHost, entry.MACs, entry.TargetScope, entry.UID)
	}
	eng.recomputeEventsBlockedLocked(cb)
	err := eng.saveStateLocked()
	if err != nil && previous != nil {
		eng.undoStack = previous
	}
	count := len(eng.undoStack)
	eng.mu.Unlock()
	if entry.includesHotspot() {
		s.refreshDNSTKBlocklist(time.Now())
	}
	eng.notifySSEChanged()
	return count, err
}

// apiLeakGuardBlockDomain POST /api/leakguard/block-domain
func (s *server) apiLeakGuardBlockDomain(w http.ResponseWriter, r *http.Request) {
	req := readLeakBlockRequest(w, r)
	if req == nil {
		return
	}
	st := s.v6State()
	eng, sf := st.leakGuard, st.selfFirewall
	guard, ok := s.checkLeakBlock(w, eng, req)
	if !ok {
		return
	}
	target := req.target
	if !s.lockFilterWrite(w, r, target.TargetScope == leakTargetScopeBoth) {
		return
	}
	defer s.actionMu.Unlock()
	if req.action == "block" {
		sum := sha1.Sum([]byte(fmt.Sprintf("%d|%s|%s|%s|%d|%s", time.Now().UnixNano(), target.TargetScope, target.Kind, target.DstHost, target.UID, req.mac)))
		target.ID = "ub_" + hex.EncodeToString(sum[:6])
	}
	var batch leakFilterBatch
	var skippedIP, skippedVendor string
	if target.includesHotspot() {
		target.MACs = s.leakBlockMACs(eng, req)
		var addIP string
		addIP, skippedIP, skippedVendor = s.leakAdditionalIP(req)
		result := batch.apply(s, req.action, target.Kind, target.DstHost, addIP, target.ID, target.MACs)
		if !result.OK && result.stepState("config") != actionStepVerified {
			writeActionResp(w, actionHTTPStatus(result), result)
			return
		}
		// 落盘后即使同步未完成，也保留本次实际新增规则的撤销凭据。
		target.AlsoIP = batch.also
		if !target.includesHost() && batch.count == 0 && batch.also == "" {
			target.ID = ""
		}
	}
	changes := leakBlockResult{applied: batch.count, detail: batch.result.Detail}
	if code, err := changes.applyHost(sf, target, req.action, req.app); err != nil {
		if !target.includesHotspot() || batch.rollback(s, w) {
			writeLeakHostFailure(w, err, code)
		}
		return
	}

	// UI 回显请求目标，撤销栈只记录本次实际操作的范围和 UID。
	receipt := target
	if req.action == "block" {
		receipt.UID = changes.hostUID
		if target.TargetScope == leakTargetScopeBoth && target.Kind != "domain" && receipt.UID == 0 {
			receipt.TargetScope = leakTargetScopeHotspot
		}
	}
	undoCount, saveErr := s.finishLeakBlock(eng, req.action, receipt, nil)
	resp := map[string]any{
		"ok":                true,
		"action":            req.action,
		"target_scope":      target.TargetScope,
		"kind":              target.Kind,
		"dst_host":          target.DstHost,
		"is_blocked":        req.action == "block",
		"self_blocked":      target.selfBlocked(sf),
		"macs":              target.MACs,
		"applied_cnt":       changes.applied,
		"skipped_shared_ip": skippedIP != "",
		"undo_count":        undoCount,
		"detail":            changes.detail,
	}
	if target.UID > 0 {
		resp["uid"] = target.UID
	}
	if target.ID != "" {
		resp["undo_id"] = target.ID
	}
	if skippedIP != "" {
		resp["skipped_ip"], resp["skipped_ip_vendor"] = skippedIP, skippedVendor
	}
	if req.action == "block" && target.AlsoIP != "" {
		resp["blocked_also_ip"] = target.AlsoIP
	}
	if guard.Level == leakGuardLevelWarnConfirm && req.force {
		resp["guard_forced"], resp["vendor"] = true, guard.Vendor
	}
	if target.includesHotspot() {
		resp["status"], resp["steps"] = batch.result.Status, batch.result.Steps
		if !batch.result.OK {
			resp["ok"], resp["error"] = false, batch.result.Error
			writeJSON(w, actionHTTPStatus(batch.result), resp)
			return
		}
	}
	if saveErr != nil {
		resp["ok"], resp["error"], resp["status"] = false, "write state failed", actionStatusPartial
		resp["detail"] = "策略已修改，撤销记录保存失败"
		writeJSON(w, http.StatusInternalServerError, resp)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// 一次撤销记录实际执行的范围，同时保留失败时可原样恢复的栈。
type leakBlockUndo struct {
	entry    LeakBlockUndoEntry
	previous []LeakBlockUndoEntry
	keepHost bool
}

func (eng *leakGuardEngine) takeUndo(id, scope string) (leakBlockUndo, *actionResp) {
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.undoStack) == 0 {
		return leakBlockUndo{}, &actionResp{Error: "empty_undo_stack", Detail: "当前没有可撤销的封禁记录"}
	}
	singleScope := scope == leakTargetScopeHost || scope == leakTargetScopeHotspot
	for i := len(eng.undoStack) - 1; i >= 0; i-- {
		entry := eng.undoStack[i]
		if id != "" && id != entry.ID {
			continue
		}
		entry.TargetScope = effectiveUndoTargetScope(entry.TargetScope)
		if singleScope && entry.TargetScope != leakTargetScopeBoth && entry.TargetScope != scope {
			continue
		}
		prev := slices.Clone(eng.undoStack)
		if singleScope && entry.TargetScope == leakTargetScopeBoth {
			entry.TargetScope = scope
			rest := &eng.undoStack[i]
			if scope == leakTargetScopeHost {
				rest.TargetScope, rest.UID = leakTargetScopeHotspot, 0
			} else {
				rest.TargetScope, rest.MACs, rest.AlsoIP = leakTargetScopeHost, nil, ""
			}
		} else {
			eng.undoStack = slices.Delete(eng.undoStack, i, i+1)
		}
		keepHost := (entry.Kind == "domain" && eng.hasHostDomainInUndoLocked(entry.DstHost)) ||
			(entry.Kind == "ip" && eng.hasHostIPInUndoLocked(entry.UID, entry.DstHost))
		return leakBlockUndo{entry: entry, previous: prev, keepHost: keepHost}, nil
	}
	return leakBlockUndo{}, &actionResp{Error: "undo_not_found", Detail: "指定的封禁撤销记录不存在"}
}

func (u *leakBlockUndo) apply(s *server, sf *selfFirewallEngine) (leakBlockResult, *actionResp) {
	entry := u.entry
	var batch leakFilterBatch
	if entry.includesHotspot() {
		if len(entry.MACs) == 0 || entry.ID == "" {
			result := filterRejected("conflict", "旧撤销记录缺少明确的设备或来源，保留原规则")
			return leakBlockResult{}, &result
		}
		result := batch.apply(s, "undo", entry.Kind, entry.DstHost, entry.AlsoIP, entry.ID, entry.MACs)
		if !result.OK || result.Status == actionStatusPendingSync {
			result.OK = false
			result.Error = cmp.Or(result.Error, "sync pending")
			return leakBlockResult{}, &result
		}
	}
	changes := leakBlockResult{applied: batch.count, detail: batch.result.Detail}
	if !u.keepHost {
		if code, err := changes.applyHost(sf, entry, "unblock", leakBlockApp{}); err != nil {
			return leakBlockResult{}, &actionResp{Error: code, Detail: err.Error()}
		}
	}
	return changes, nil
}

func (u *leakBlockUndo) restore(s *server, eng *leakGuardEngine, w http.ResponseWriter, failure *actionResp) {
	eng.mu.Lock()
	eng.undoStack = u.previous
	remaining := len(eng.undoStack)
	stateErr := eng.saveStateLocked()
	eng.mu.Unlock()
	if u.entry.includesHotspot() {
		s.refreshDNSTKBlocklist(time.Now())
	}
	if stateErr != nil {
		failure.Detail += "；撤销栈重存失败"
	}
	writeJSON(w, actionHTTPStatus(*failure), map[string]any{
		"ok":             false,
		"error":          failure.Error,
		"steps":          failure.Steps,
		"status":         failure.Status,
		"detail":         failure.Detail,
		"undo_id":        u.entry.ID,
		"remaining_undo": remaining,
	})
}

// apiLeakGuardUndoBlock POST /api/leakguard/undo-block
// 省略范围或传 both 时撤销最近匹配的完整记录。单一范围只撤销该部分。
func (s *server) apiLeakGuardUndoBlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID          string `json:"id"`
		TargetScope string `json:"target_scope"`
	}
	if r.Body != nil {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			rejectLeakRequest(w, "bad body", err.Error())
			return
		}
		if raw := bytes.TrimSpace(raw); len(raw) > 0 {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				rejectLeakRequest(w, "bad json", err.Error())
				return
			}
		}
	}
	scope := strings.ToLower(strings.TrimSpace(req.TargetScope))
	if _, ok := parseLeakTargetScope(scope); !ok {
		rejectLeakRequest(w, "bad params", "target_scope must be hotspot|host|both")
		return
	}
	if !s.lockFilterWrite(w, r, scope == "" || scope == leakTargetScopeBoth) {
		return
	}
	defer s.actionMu.Unlock()
	st := s.v6State()
	eng, sf := st.leakGuard, st.selfFirewall
	undo, rejected := eng.takeUndo(strings.TrimSpace(req.ID), scope)
	if rejected != nil {
		rejectLeakRequest(w, rejected.Error, rejected.Detail)
		return
	}
	changes, failure := undo.apply(s, sf)
	if failure != nil {
		undo.restore(s, eng, w, failure)
		return
	}
	entry := undo.entry
	remaining, err := s.finishLeakBlock(eng, "undo", entry, undo.previous)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":             false,
			"error":          "write state failed",
			"detail":         err.Error(),
			"undo_id":        entry.ID,
			"remaining_undo": remaining,
		})
		return
	}
	// 部分撤销时 undone 保留原记录内容，外层 macs 只列本次实际操作的设备。
	var macs []string
	if entry.includesHotspot() {
		macs = entry.MACs
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"undo_id":        entry.ID,
		"target_scope":   entry.TargetScope,
		"self_blocked":   entry.selfBlocked(sf),
		"undone":         entry,
		"dst_host":       entry.DstHost,
		"kind":           entry.Kind,
		"uid":            entry.UID,
		"also_ip":        entry.AlsoIP,
		"macs":           macs,
		"applied_cnt":    changes.applied,
		"remaining_undo": remaining,
		"detail":         changes.detail,
	})
}

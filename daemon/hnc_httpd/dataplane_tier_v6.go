// dataplane_tier_v6.go — HNC v6.0.0 · Vector (T2 原生数据面与有界只读能力探测):
//
// 核心架构与硬门禁保证:
//  1. 单写者串行执行器 DataplaneActor:
//     - 所有内核 RTNetlink 写操作收敛至唯一常驻写协程复用长连接 AF_NETLINK, 彻底消除跨协程写竞争;
//     - CurrentDataplaneTierStatus() 纯走 atomic.Value + 64 位原子计数器, 读快照时不访问文件或执行外部命令;
//     - 内置按 (操作域, hncDir, iface, ifindex) 索引的 O(1) 增量摘要对账表, 自动去重无变化的重复下发。
//  2. 三级自适应限速层级与运行期探针 ProbeDataplaneTier(hncDir, iface):
//     - tier1_ebpf_edt: 预留层级，除卸载、clsact 与 fq 外还要求 EDT 时间戳调度器已绑定且有读回证据。
//     - tier2_native_netlink: 长连接 AF_NETLINK 原生维护 HTB 根/设备类/1:8010 Vector Express/1:9990 UpdateLeash + fq_codel 叶子;
//     - tier3_atomic_batch: 内存拼装 `tc -force -batch -` + `iptables-restore -w 2 --noflush` 管道兜底 (单次事务严格 <= 3 次子进程)。
//  3. 32 位 ARM 对齐铁律: 所有包含 atomic.Uint64 / atomic.Int64 的结构体一律将 64 位原子字段置于 offset 0;
//     100% 标准库 encoding/binary.LittleEndian, 零 unsafe。

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DataplaneTierEDT           = "tier1_ebpf_edt"
	DataplaneTierNativeNetlink = "tier2_native_netlink"
	DataplaneTierAtomicBatch   = "tier3_atomic_batch"

	dpActorQueueSize     = 128
	dpTier3MaxSubprocs   = 3
	dpTier3BatchTimeout  = 3 * time.Second
	dpDefaultRootRateKbp = 1_000_000 // 1000 Mbit/s = 1,000,000 kbit/s
)

// DataplaneTierStatus 暴露给 /api/vector_sync 与 /api/dataplane_verify 的零阻塞实时层级快照。
// 铁律锁序: arb.mu(先释放) -> DefaultDataplaneActor().Do -> nativeDPLockMu, 严禁持 nativeDPLockMu 调用 Actor.Do!
type DataplaneTierStatus struct {
	EDTReady            bool  `json:"edt_ready"`
	ProbeStale          bool  `json:"probe_stale"`
	ProbedAt            int64 `json:"probed_at,omitempty"`
	ProbedIfindex       int   `json:"probed_ifindex,omitempty"`
	ValidUntil          int64 `json:"valid_until,omitempty"`
	probeSerial         uint64
	probeExpiry         time.Time
	ActiveTier          string `json:"active_tier"` // 探测能力，不能用作最近一次实际执行结果。
	ShaperBackend       string `json:"shaper_backend,omitempty"`
	ShaperStatus        string `json:"shaper_status,omitempty"`
	SavedForks          uint64 `json:"saved_forks"`
	LastNetlinkUsec     int64  `json:"last_netlink_usec"`
	NetlinkOpsTotal     uint64 `json:"netlink_ops_total"`
	DedupHits           uint64 `json:"dedup_hits"`
	Tier3BatchCommits   uint64 `json:"tier3_batch_commits"`
	Fallbacks           uint64 `json:"fallbacks"`
	OffloadControlled   bool   `json:"offload_controlled"`
	ClsactBPFReady      bool   `json:"clsact_bpf_ready"`
	SchFQAvailable      bool   `json:"sch_fq_available"`
	RTNetlinkReady      bool   `json:"rtnetlink_ready"`
	ExpressActive       bool   `json:"express_active"`
	ExpressGameMark     uint32 `json:"express_game_mark,omitempty"`
	ExpressBgCeilKbps   int    `json:"express_bg_ceil_kbps"`
	ExpressUpBgCeilKbps int    `json:"express_up_bg_ceil_kbps,omitempty"`
	UpdateLeashKbps     int    `json:"update_leash_kbps"`
	GlobalDownKbps      int    `json:"global_down_kbps"`
	GlobalUpKbps        int    `json:"global_up_kbps"`
	ProbedIface         string `json:"probed_iface,omitempty"`
	UpdatedAt           int64  `json:"updated_at"`
}

type dataplaneProbeSnapshot struct {
	index                int
	probedAt, validUntil time.Time
	serial               uint64
	edtReady             bool
	tier                 string
	iface                string
	offloadControlled    bool
	clsactBPFReady       bool
	schFQAvailable       bool
	rtnetlinkReady       bool
}

type v6ShaperDesiredState struct {
	backend, status string
	iface           string
	ifidx           int
	ifbIdx          int
	downKbps        int
	upKbps          int
}

type v6ExpressDesiredState struct {
	active       bool
	gameMark     uint32
	bgCeilKbps   int
	upBgCeilKbps int
}

type v6LeashDesiredState struct {
	active    bool
	leashMark uint32
	rateKbps  int
}

type dataplaneActorJob struct {
	op     string
	fn     func(a *DataplaneActor) error
	respCh chan error
}

// DataplaneActor 单写者串行数据面执行器。
// 严格遵守 32 位 ARM 对齐铁律: 所有 64 位原子字段严格排在结构体最起始位置 (从 offset 0 开始连续排列)。
type DataplaneActor struct {
	savedForks             atomic.Uint64
	nlOpsTotal             atomic.Uint64
	nlFallbacks            atomic.Uint64
	tier3Batches           atomic.Uint64
	dedupHits              atomic.Uint64
	reconcileInvalidations atomic.Uint64
	lastApplyUsec          atomic.Int64
	lastUpdatedUnix        atomic.Int64
	closedFlag             atomic.Int64
	probeSerial            atomic.Uint64

	statusSnap atomic.Value // 存放不可变 DataplaneTierStatus 值副本
	reqCh      chan dataplaneActorJob
	stopCh     chan struct{}
	doneCh     chan struct{}
	startOnce  sync.Once
	stopOnce   sync.Once

	// 以下字段仅由唯一常驻 writer 协程读写, 零并发竞争、零读侧锁等待:
	nlFD                 int
	probeState           dataplaneProbeSnapshot
	reconcileMap         map[string]string
	ifindexMap           map[string]int
	expressLegacyCleaned map[string]bool
	shaperSpec           v6ShaperDesiredState
	expressSpec          v6ExpressDesiredState
	leashSpec            v6LeashDesiredState
}

// dpTierHooks 汇总底层探测与执行钩子, 生产环境直连原生 AF_NETLINK / 批处理管道, 单测可局部替换确定性桩。
type dpTierHooks struct {
	ownedRoot         func(hncDir, iface string, index int) bool
	ifbPathReady      func(downIdx, ifbIdx int) bool
	openSocket        func() (int, error)
	closeSocket       func(fd int)
	ifaceIndex        func(iface string) (int, error)
	probeKernel       func(ifindex int) (hasRTNetlink bool, hasClsact bool, hasSchFQ bool)
	tuneShaperOnSock  func(fd int, downIdx int, downBps uint64, ifbIdx int, upBps uint64) (int, error)
	applyBatchOnSock  func(fd int, msgs [][]byte) (int, error)
	runTier3Cmd       func(bin string, args []string, stdin []byte) error
	resolveBin        func(name string) string
	acquireLock       func(hncDir, op string) (func(), error)
	offloadValidUntil func(hncDir, iface string) time.Time
	edtReady          func(hncDir, iface string) bool
	clsactPinnedReady func(hncDir, iface string) bool
	schFQSysReady     func(hncDir string) bool
}

var (
	dpTierHooksMu sync.Mutex
	activeDPHooks = defaultDPTierHooks()

	defaultDPActorOnce  sync.Once
	defaultDPActor      *DataplaneActor
	defaultDPActorReady atomic.Bool
)

func defaultDPTierHooks() dpTierHooks {
	return dpTierHooks{
		ownedRoot:         ownedHTBRoot,
		ifbPathReady:      nativeIFBPathReady,
		openSocket:        openRTNetlinkSocket,
		closeSocket:       nlCloseSocket,
		ifaceIndex:        nlIfaceIndexByName,
		probeKernel:       nlProbeKernelCapabilities,
		tuneShaperOnSock:  nlTuneGlobalShaperOnSocket,
		applyBatchOnSock:  nlApplyBatchWithFWFallbackOnSocket,
		runTier3Cmd:       defaultRunTier3PipeCmd,
		resolveBin:        resolveDataplaneSystemBin,
		acquireLock:       acquireNativeDataplaneLock,
		offloadValidUntil: verifiedOffloadUntil,
		clsactPinnedReady: defaultCheckClsactPinnedReady,
		schFQSysReady:     defaultCheckSchFQSysReady,
	}
}

func getDPTierHooks() dpTierHooks {
	dpTierHooksMu.Lock()
	h := activeDPHooks
	dpTierHooksMu.Unlock()
	return h
}

func init() {
	runtime.KeepAlive(&dataplaneRequiredAPIMarkers)
	RegisterServerVectorSyncProvider("dataplane_tier", func(s *server) any {
		if s != nil && s.hncDir != "" {
			RefreshDataplaneTierIfNeeded(s.hncDir, "")
		}
		return CurrentDataplaneTierStatus()
	})
}

// NewDataplaneActor 创建并启动独立的单写者 DataplaneActor 实例。
func NewDataplaneActor() *DataplaneActor {
	a := &DataplaneActor{
		reqCh:                make(chan dataplaneActorJob, dpActorQueueSize),
		stopCh:               make(chan struct{}),
		doneCh:               make(chan struct{}),
		nlFD:                 -1,
		reconcileMap:         make(map[string]string, 16),
		ifindexMap:           make(map[string]int, 4),
		expressLegacyCleaned: make(map[string]bool, 4),
		probeState: dataplaneProbeSnapshot{
			tier: DataplaneTierNativeNetlink,
		},
	}
	now := time.Now().Unix()
	a.lastUpdatedUnix.Store(now)
	a.statusSnap.Store(DataplaneTierStatus{
		ActiveTier: DataplaneTierNativeNetlink,
		UpdatedAt:  now,
	})
	a.start()
	return a
}

// DefaultDataplaneActor 返回全局单例单写者数据面执行器。
func DefaultDataplaneActor() *DataplaneActor {
	defaultDPActorOnce.Do(func() {
		defaultDPActor = NewDataplaneActor()
		defaultDPActorReady.Store(true)
	})
	return defaultDPActor
}

func (a *DataplaneActor) start() {
	a.startOnce.Do(func() {
		go a.writerLoop()
	})
}

// Close 优雅停止 DataplaneActor 并回收常驻 AF_NETLINK 描述符。
func (a *DataplaneActor) Close() {
	if a == nil {
		return
	}
	a.stopOnce.Do(func() {
		a.closedFlag.Store(1)
		close(a.stopCh)
		<-a.doneCh
	})
}

func (a *DataplaneActor) writerLoop() {
	defer func() {
		if a.nlFD >= 0 {
			h := getDPTierHooks()
			h.closeSocket(a.nlFD)
			a.nlFD = -1
		}
		close(a.doneCh)
	}()

	for {
		select {
		case <-a.stopCh:
			return
		case job := <-a.reqCh:
			err := a.runGuardedJob(job)
			if job.respCh != nil {
				job.respCh <- err
			}
		}
	}
}

func (a *DataplaneActor) runGuardedJob(job dataplaneActorJob) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("dataplane actor panic in %s: %v", job.op, r)
		}
	}()
	if job.fn == nil {
		return nil
	}
	return job.fn(a)
}

// Do 向单写者协程提交串行任务并等待结果, 保证所有 Netlink 套接字写与增量缓存更新严格单线程顺序执行。
func (a *DataplaneActor) Do(op string, fn func(a *DataplaneActor) error) error {
	// HNC-06: 真实执行路径观测(不改变单写者语义, 也不引入任何等待)。
	finish := laneDataplaneActor.begin()
	err := a.doInner(op, fn)
	finish(err)
	return err
}

func (a *DataplaneActor) doInner(op string, fn func(a *DataplaneActor) error) error {
	if a == nil {
		return errors.New("nil DataplaneActor")
	}
	if a.closedFlag.Load() != 0 {
		return errors.New("dataplane actor closed")
	}
	a.start()
	respCh := make(chan error, 1)
	laneDataplaneActor.setQueueDepth(len(a.reqCh) + 1)
	job := dataplaneActorJob{
		op:     op,
		fn:     fn,
		respCh: respCh,
	}
	select {
	case <-a.stopCh:
		return errors.New("dataplane actor stopped")
	case a.reqCh <- job:
	}
	select {
	case <-a.stopCh:
		return errors.New("dataplane actor stopped while waiting")
	case err := <-respCh:
		return err
	}
}

func (a *DataplaneActor) ensureSocket(h dpTierHooks) (int, error) {
	if a.nlFD >= 0 {
		return a.nlFD, nil
	}
	fd, err := h.openSocket()
	if err != nil {
		return -1, err
	}
	a.nlFD = fd
	return fd, nil
}

func (a *DataplaneActor) resetSocket(h dpTierHooks) {
	if a.nlFD >= 0 {
		h.closeSocket(a.nlFD)
		a.nlFD = -1
	}
	a.invalidateAllReconcileLocked()
}

func (a *DataplaneActor) invalidateAllReconcileLocked() int {
	if a == nil {
		return 0
	}
	a.shaperSpec = v6ShaperDesiredState{}
	if len(a.expressLegacyCleaned) > 0 {
		clear(a.expressLegacyCleaned)
	}
	if len(a.reconcileMap) == 0 {
		return 0
	}
	n := len(a.reconcileMap)
	clear(a.reconcileMap)
	a.reconcileInvalidations.Add(uint64(n))
	return n
}

func reconcileKeyMatches(key, hncDir, iface string) bool {
	hncDir = strings.TrimSpace(hncDir)
	iface = strings.TrimSpace(iface)
	if iface == "*" {
		iface = ""
	}
	if hncDir == "" && iface == "" {
		return true
	}
	domain, rest, ok := strings.Cut(key, ":")
	if !ok || domain == "" {
		return false
	}
	keyDir := rest
	keyIface := ""
	if d, tail, hasSep := strings.Cut(rest, ":"); hasSep {
		for {
			nextD, nextTail, more := strings.Cut(tail, ":")
			if !more {
				break
			}
			d += ":" + nextD
			tail = nextTail
		}
		if !strings.ContainsAny(tail, `/\`) {
			keyDir = d
			keyIface = tail
		}
	}
	if hncDir != "" && keyDir != hncDir {
		return false
	}
	if iface == "" {
		return true
	}
	if keyIface == "" || keyIface == iface {
		return true
	}
	if strings.HasPrefix(iface, "ifb") && (domain == "shaper" || domain == "express" || domain == "leash") {
		return true
	}
	return false
}

func (a *DataplaneActor) invalidateReconcileLocked(hncDir, iface string) int {
	if a == nil {
		return 0
	}
	iface = strings.TrimSpace(iface)
	if hncDir == "" && (iface == "" || iface == "*") {
		if a.ifindexMap != nil {
			clear(a.ifindexMap)
		}
		return a.invalidateAllReconcileLocked()
	}
	if a.ifindexMap != nil {
		if iface == "" || iface == "*" {
			clear(a.ifindexMap)
		} else {
			delete(a.ifindexMap, iface)
		}
	}
	if len(a.expressLegacyCleaned) > 0 {
		clear(a.expressLegacyCleaned)
	}
	if iface == "" || iface == "*" || a.shaperSpec.iface == iface || strings.HasPrefix(iface, "ifb") {
		a.shaperSpec = v6ShaperDesiredState{}
	}
	removed := 0
	for k := range a.reconcileMap {
		if reconcileKeyMatches(k, hncDir, iface) {
			delete(a.reconcileMap, k)
			removed++
		}
	}
	if removed > 0 {
		a.reconcileInvalidations.Add(uint64(removed))
	}
	return removed
}

func (a *DataplaneActor) trackIfindexLocked(hncDir, iface string, ifindex int) bool {
	if a == nil {
		return false
	}
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return false
	}
	if a.ifindexMap == nil {
		a.ifindexMap = make(map[string]int, 4)
	}
	prev, existed := a.ifindexMap[iface]
	if ifindex <= 0 {
		if existed {
			delete(a.ifindexMap, iface)
			a.invalidateReconcileLocked(hncDir, iface)
			return true
		}
		return false
	}
	a.ifindexMap[iface] = ifindex
	if existed && prev != ifindex {
		a.invalidateReconcileLocked(hncDir, iface)
		a.ifindexMap[iface] = ifindex
		return true
	}
	return false
}

// InvalidateReconcile 清空指定接口(传 "" 或 "*" 清空全部)的内存期望摘要缓存。
func (a *DataplaneActor) InvalidateReconcile(iface string) {
	if a == nil {
		return
	}
	_ = a.Do("invalidate_reconcile", func(act *DataplaneActor) error {
		act.invalidateReconcileLocked("", iface)
		act.publishSnapshotLocked()
		return nil
	})
}

// InvalidateDataplaneReconcileNative 供规则核对或热点重初始化时清空全局 DataplaneActor 去重缓存与 Tier 签名缓存。
func InvalidateDataplaneReconcileNative(hncDir, iface string) {
	clearDataplaneTierCache(hncDir)
	if !defaultDPActorReady.Load() && !useNativeDataplane(hncDir) {
		return
	}
	actor := DefaultDataplaneActor()
	if actor == nil {
		return
	}
	_ = actor.Do("invalidate_reconcile", func(a *DataplaneActor) error {
		a.invalidateReconcileLocked(hncDir, iface)
		a.publishSnapshotLocked()
		return nil
	})
}

// runWithPersistentSocket 在常驻 AF_NETLINK 长连接上执行 fn, 遇底层连接陈旧错误时自动重连重试一次。
func (a *DataplaneActor) runWithPersistentSocket(h dpTierHooks, fn func(fd int) error) error {
	fd, err := a.ensureSocket(h)
	if err != nil {
		return err
	}
	t0 := time.Now()
	err = fn(fd)
	if err != nil {
		a.resetSocket(h)
		fd2, err2 := a.ensureSocket(h)
		if err2 != nil {
			return err
		}
		t0 = time.Now()
		if retryErr := fn(fd2); retryErr != nil {
			a.resetSocket(h)
			return retryErr
		}
	}
	usec := time.Since(t0).Microseconds()
	if usec <= 0 {
		usec = 1
	}
	a.lastApplyUsec.Store(usec)
	a.nlOpsTotal.Add(1)
	return nil
}

// publishSnapshotLocked 由 writer 协程内部刷新不可变状态快照 (读侧完全无锁)。
func (a *DataplaneActor) publishSnapshotLocked() {
	now := time.Now().Unix()
	a.lastUpdatedUnix.Store(now)
	tier := a.probeState.tier
	if tier == "" {
		tier = DataplaneTierNativeNetlink
	}
	leashKbps := 0
	if a.leashSpec.active {
		leashKbps = a.leashSpec.rateKbps
	}
	bgCeil := 0
	upBgCeil := 0
	if a.expressSpec.active {
		bgCeil = a.expressSpec.bgCeilKbps
		upBgCeil = a.expressSpec.upBgCeilKbps
	}
	snap := DataplaneTierStatus{
		EDTReady:            a.probeState.edtReady,
		ProbedIfindex:       a.probeState.index,
		probeSerial:         a.probeState.serial,
		probeExpiry:         a.probeState.validUntil,
		ActiveTier:          tier,
		SavedForks:          a.savedForks.Load(),
		LastNetlinkUsec:     a.lastApplyUsec.Load(),
		NetlinkOpsTotal:     a.nlOpsTotal.Load(),
		DedupHits:           a.dedupHits.Load(),
		Tier3BatchCommits:   a.tier3Batches.Load(),
		Fallbacks:           a.nlFallbacks.Load(),
		OffloadControlled:   a.probeState.offloadControlled,
		ClsactBPFReady:      a.probeState.clsactBPFReady,
		SchFQAvailable:      a.probeState.schFQAvailable,
		RTNetlinkReady:      a.probeState.rtnetlinkReady,
		ExpressActive:       a.expressSpec.active,
		ExpressGameMark:     a.expressSpec.gameMark,
		ExpressBgCeilKbps:   bgCeil,
		ExpressUpBgCeilKbps: upBgCeil,
		UpdateLeashKbps:     leashKbps,
		ShaperBackend:       a.shaperSpec.backend,
		ShaperStatus:        a.shaperSpec.status,
		GlobalDownKbps:      a.shaperSpec.downKbps,
		GlobalUpKbps:        a.shaperSpec.upKbps,
		ProbedIface:         a.probeState.iface,
		UpdatedAt:           now,
	}
	if !a.probeState.probedAt.IsZero() {
		snap.ProbedAt = a.probeState.probedAt.Unix()
		snap.ValidUntil = a.probeState.validUntil.Unix()
	}
	a.statusSnap.Store(snap)
}

// CurrentDataplaneTierStatus 无锁读取当前生效 Tier 名称、累计省去的 fork 计数及最近一次 Netlink 下发微秒耗时。
func CurrentDataplaneTierStatus() DataplaneTierStatus {
	return DefaultDataplaneActor().Status()
}

// Status 无锁读取指定 DataplaneActor 的最新层级与性能指标。
func (a *DataplaneActor) Status() DataplaneTierStatus {
	if a == nil {
		return DataplaneTierStatus{ActiveTier: DataplaneTierNativeNetlink, ProbeStale: true}
	}
	var st DataplaneTierStatus
	if raw := a.statusSnap.Load(); raw != nil {
		if cur, ok := raw.(DataplaneTierStatus); ok {
			st = cur
		}
	}
	if st.ActiveTier == "" {
		st.ActiveTier = DataplaneTierNativeNetlink
	}
	st.SavedForks = a.savedForks.Load()
	st.LastNetlinkUsec = a.lastApplyUsec.Load()
	st.NetlinkOpsTotal = a.nlOpsTotal.Load()
	st.DedupHits = a.dedupHits.Load()
	st.Tier3BatchCommits = a.tier3Batches.Load()
	st.Fallbacks = a.nlFallbacks.Load()
	if u := a.lastUpdatedUnix.Load(); u > 0 {
		st.UpdatedAt = u
	}
	st.expireProbe(a.probeSerial.Load(), time.Now())
	return st
}

// A write to an unrelated counter or shaper must never renew probe evidence.
// Read-side expiry performs no I/O, even when the hotspot has gone idle.
func (s *DataplaneTierStatus) expireProbe(serial uint64, now time.Time) {
	s.ProbeStale = s.ProbedAt == 0 || serial != s.probeSerial || !now.Before(s.probeExpiry) ||
		now.Unix() < s.ProbedAt || now.Unix() >= s.ValidUntil
	if !s.ProbeStale {
		return
	}
	s.OffloadControlled = false
	s.ClsactBPFReady = false
	s.EDTReady = false
	s.SchFQAvailable = false
	s.RTNetlinkReady = false
	// Match an unprobed actor. This is the first path to try, not evidence
	// that a native shaper has succeeded (see ShaperBackend).
	s.ActiveTier = DataplaneTierNativeNetlink
}

// Called inside the actor. Suppress a native attempt only when the latest
// failure still refers to this hotspot generation and has not expired.
func (a *DataplaneActor) nativeProbeAllowsRTNL(iface string, idx int) bool {
	p := a.probeState
	if p.tier != DataplaneTierAtomicBatch || p.iface != iface || p.index != idx || p.serial != a.probeSerial.Load() {
		return true
	}
	now := time.Now()
	return now.Before(p.probedAt) || !now.Before(p.validUntil) || now.Unix() < p.probedAt.Unix() || now.Unix() >= p.validUntil.Unix()
}

// ── 启动期与运行期自适应实证探针 ProbeDataplaneTier ────────────────────────────

// No scheduler of its own. Existing UI and topology requests may trigger a
// probe. A healthy result expires at the earlier of the guard and this TTL.
const dpTierActiveRecheckInterval = 15 * time.Second

type dpTierSignature struct {
	iface string
	index int
	files [4]os.FileInfo
}

func (s dpTierSignature) same(other dpTierSignature) bool {
	if s.iface != other.iface || s.index != other.index {
		return false
	}
	for i, before := range s.files {
		after := other.files[i]
		if before == nil || after == nil {
			if before != nil || after != nil {
				return false
			}
			continue
		}
		if !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
			return false
		}
	}
	return true
}

func tierSignature(h dpTierHooks, dir, requested string) (dpTierSignature, bool) {
	raw, st := readOffloadSnapshot(filepath.Join(dir, "run", "hnc_state"), 128)
	iface, active := strings.CutPrefix(strings.TrimSpace(string(raw)), "ACTIVE:")
	if !active || !isValidHotspotIfaceName(iface) || (requested != "" && requested != iface) {
		return dpTierSignature{}, false
	}
	if _, err := os.Lstat(filepath.Join(dir, "data", "hnc.paused")); !os.IsNotExist(err) {
		return dpTierSignature{}, false
	}
	idx, err := h.ifaceIndex(iface)
	if err != nil || idx <= 0 {
		return dpTierSignature{}, false
	}
	s := dpTierSignature{iface: iface, index: idx}
	s.files[0] = st
	for i, file := range []string{"qdisc_caps.json", "offload_guard.json", "offload_guard.clsact"} {
		s.files[i+1], _ = os.Lstat(filepath.Join(dir, "run", file))
	}
	return s, true
}

type dpTierProbe struct {
	automatic bool
	actor     *DataplaneActor
	hooks     dpTierHooks
	dir       string
	sig       dpTierSignature
	serial    uint64
}

// The default actor represents one active hotspot. Cache only its latest
// generation, even when a module tree has been replaced.
type dpTierCacheEntry struct {
	dir    string
	sig    dpTierSignature
	serial uint64
	next   time.Time
}

var (
	dpTierRefreshMu      sync.Mutex
	dpTierCache          dpTierCacheEntry
	dpTierRefreshDone    chan struct{}
	dpTierRefreshPending *dpTierProbe
)

func clearDataplaneTierCache(hncDir string) {
	dir := strings.TrimSpace(hncDir)
	dpTierRefreshMu.Lock()
	if dpTierCache.dir != "" && (dir == "" || dir == dpTierCache.dir) {
		if defaultDPActorReady.Load() {
			defaultDPActor.probeSerial.Add(1)
		}
		dpTierCache = dpTierCacheEntry{}
		dpTierRefreshPending = nil
	}
	dpTierRefreshMu.Unlock()
}

func tierIdle() bool {
	act := activityNow()
	return act.Known && !act.WebUIActive && (!act.HotspotActive || act.ClientsOnline <= 0)
}

func newTierProbe(actor *DataplaneActor, dir, iface string, automatic bool) *dpTierProbe {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	if automatic && (tierIdle() || !useNativeDataplane(dir)) {
		clearDataplaneTierCache(dir)
		return nil
	}
	h := getDPTierHooks()
	sig, ok := tierSignature(h, dir, strings.TrimSpace(iface))
	if !ok {
		if actor == nil || (defaultDPActorReady.Load() && actor == defaultDPActor) {
			clearDataplaneTierCache(dir)
		} else {
			actor.probeSerial.Add(1)
		}
		return nil
	}
	if actor == nil {
		actor = DefaultDataplaneActor()
	}
	if !defaultDPActorReady.Load() || actor != defaultDPActor {
		return &dpTierProbe{actor: actor, hooks: h, dir: dir, sig: sig, serial: actor.probeSerial.Add(1), automatic: automatic}
	}
	now := time.Now()
	dpTierRefreshMu.Lock()
	defer dpTierRefreshMu.Unlock()
	if automatic && dpTierCache.dir == dir && dpTierCache.serial == actor.probeSerial.Load() &&
		dpTierCache.sig.same(sig) && now.Before(dpTierCache.next) {
		return nil
	}
	serial := actor.probeSerial.Add(1)
	dpTierCache = dpTierCacheEntry{dir: dir, sig: sig, serial: serial, next: now.Add(offloadSampleTTL)}
	return &dpTierProbe{actor: actor, hooks: h, dir: dir, sig: sig, serial: serial, automatic: automatic}
}

// RefreshDataplaneTierSync must not be called under nativeDPLockMu.
func RefreshDataplaneTierSync(hncDir, iface string) string {
	if req := newTierProbe(nil, hncDir, iface, true); req != nil {
		return req.run()
	}
	return CurrentDataplaneTierStatus().ActiveTier
}

// Keep one worker and only the latest pending generation. A stale result
// cannot publish after a pause, restart or same-name interface replacement.
func RefreshDataplaneTierIfNeeded(hncDir, iface string) {
	req := newTierProbe(nil, hncDir, iface, true)
	if req == nil {
		return
	}
	dpTierRefreshMu.Lock()
	if req.serial != req.actor.probeSerial.Load() {
		dpTierRefreshMu.Unlock()
		return
	}
	if dpTierRefreshDone != nil {
		dpTierRefreshPending = req
	} else {
		dpTierRefreshDone = make(chan struct{})
		go runPendingTierProbes(req)
	}
	dpTierRefreshMu.Unlock()
}

func runPendingTierProbes(req *dpTierProbe) {
	for req != nil {
		req.run()
		dpTierRefreshMu.Lock()
		req = dpTierRefreshPending
		dpTierRefreshPending = nil
		if req == nil {
			close(dpTierRefreshDone)
			dpTierRefreshDone = nil
		}
		dpTierRefreshMu.Unlock()
	}
}

func WaitDataplaneTierRefreshIdle() {
	dpTierRefreshMu.Lock()
	done := dpTierRefreshDone
	dpTierRefreshMu.Unlock()
	if done != nil {
		<-done
	}
}

// ProbeDataplaneTier probes capabilities. It does not certify that a shaper
// has processed traffic or select a backend on behalf of a writer.
func ProbeDataplaneTier(hncDir, iface string) string {
	return probeDataplaneTierOnActor(DefaultDataplaneActor(), hncDir, iface)
}

func probeDataplaneTierOnActor(actor *DataplaneActor, hncDir, iface string) string {
	if req := newTierProbe(actor, hncDir, iface, false); req != nil {
		return req.run()
	}
	return actor.Status().ActiveTier
}

func (p *dpTierProbe) cancelled() bool {
	return p.actor.probeSerial.Load() != p.serial || (p.automatic && tierIdle())
}

func (p *dpTierProbe) current() bool {
	if p.cancelled() {
		return false
	}
	if _, err := os.Lstat(filepath.Join(p.dir, "run", "native_dp.disabled")); p.automatic && !os.IsNotExist(err) {
		return false
	}
	sig, ok := tierSignature(p.hooks, p.dir, p.sig.iface)
	return ok && sig.same(p.sig)
}

func (p *dpTierProbe) run() string {
	a, h, dir, iface := p.actor, p.hooks, p.dir, p.sig.iface
	if p.cancelled() {
		a.probeSerial.CompareAndSwap(p.serial, p.serial+1)
		return a.Status().ActiveTier
	}
	now := time.Now()
	// Report validity in whole Unix seconds. Keep a monotonic deadline as
	// well so changing the wall clock cannot prolong a stale success.
	expiry := now.Add(offloadSampleTTL - time.Duration(now.Nanosecond()))
	rtnl, clsact, fq := h.probeKernel(p.sig.index)
	offloadOK, clsactOK, edtOK := false, false, false
	if rtnl && !p.cancelled() {
		until := h.offloadValidUntil(dir, iface)
		offloadOK = until.After(now)
		if offloadOK && until.Before(expiry) {
			expiry = now.Add(until.Sub(now))
		}
		clsactOK = clsact && !p.cancelled() && h.clsactPinnedReady(dir, iface)
		fq = fq || h.schFQSysReady(dir)
		// The bundled HNC classifier marks traffic and counts bytes. Only
		// positive readback of an actual timestamp scheduler can enable EDT.
		edtOK = offloadOK && clsactOK && fq && h.edtReady != nil && h.edtReady(dir, iface)
	}
	selected := DataplaneTierAtomicBatch
	if !rtnl {
		fq = false
		if !activityNow().screenOff() {
			expiry = now.Add(dpTierActiveRecheckInterval - time.Duration(now.Nanosecond()))
		}
	}
	if edtOK {
		selected = DataplaneTierEDT
	} else if rtnl {
		selected = DataplaneTierNativeNetlink
	}
	published := false
	err := a.Do("probe_tier", func(actor *DataplaneActor) error {
		if !p.current() || !time.Now().Before(expiry) {
			return nil
		}
		if actor.probeState.tier != selected || actor.probeState.iface != iface || actor.probeState.index != p.sig.index {
			delete(actor.reconcileMap, "shaper:"+dir+":"+iface)
		}
		actor.probeState = dataplaneProbeSnapshot{
			tier: selected, iface: iface, index: p.sig.index, serial: p.serial, probedAt: now, validUntil: expiry,
			offloadControlled: offloadOK, clsactBPFReady: clsactOK, schFQAvailable: fq,
			rtnetlinkReady: rtnl, edtReady: edtOK,
		}
		actor.publishSnapshotLocked()
		published = true
		return nil
	})
	if err != nil || !published {
		a.probeSerial.CompareAndSwap(p.serial, p.serial+1)
		return a.Status().ActiveTier
	}
	if defaultDPActorReady.Load() && a == defaultDPActor {
		dpTierRefreshMu.Lock()
		if dpTierCache.serial == p.serial {
			dpTierCache.next = expiry
		}
		dpTierRefreshMu.Unlock()
	}
	if useNativeDataplane(dir) && a.probeSerial.Load() == p.serial {
		if b, err := json.Marshal(a.Status()); err == nil {
			runDir := filepath.Join(dir, "run")
			_ = discoverWriteAtomic(filepath.Join(runDir, "dataplane_tier.json"), append(b, '\n'))
		}
	}
	return a.Status().ActiveTier
}

func defaultCheckOffloadControlled(hncDir, iface string) bool {
	return verifiedOffloadUntil(hncDir, iface).After(time.Now())
}

// A pin or marker may outlive either hook. Confirm that the two live programs
// still reference these maps on the requested hotspot generation.
func defaultCheckClsactPinnedReady(hncDir, iface string) bool {
	result, err := clsactReadback(hncDir, iface)
	return err == nil && result.OK
}

func nativeIFBPathReady(downIdx, ifbIdx int) bool {
	if downIdx <= 0 || ifbIdx <= 0 {
		return false
	}
	dev, err := net.InterfaceByIndex(ifbIdx)
	if err != nil || dev.Name != "ifb0" || dev.Flags&net.FlagUp == 0 {
		return false
	}
	_, redirect := parseIngressPrioLayout(nlDumpIngressFilterSummary(downIdx))
	return redirect
}

func defaultCheckSchFQSysReady(hncDir string) bool {
	if _, err := os.Stat("/sys/module/sch_fq"); err == nil {
		return true
	}
	if hncDir == "" {
		return false
	}
	// bin/qdisc_caps.sh records successful probes in available[] and the
	// producer's boot ID. A chosen preference or a previous kernel is not
	// evidence that the running kernel can create fq.
	b, _ := readOffloadSnapshot(filepath.Join(hncDir, "run", "qdisc_caps.json"), 64<<10)
	return qdiscProbeSupportsFQ(b)
}

func qdiscProbeSupportsFQ(b []byte) bool {
	var qc struct {
		Schema    int      `json:"schema"`
		BootID    string   `json:"boot_id"`
		Available []string `json:"available"`
	}
	if json.Unmarshal(b, &qc) != nil || qc.Schema != 1 || !guardBootMatches(qc.BootID) {
		return false
	}
	for _, item := range qc.Available {
		if item == "fq" {
			return true
		}
	}
	return false
}

// ── 导出接口 1: TuneGlobalShaperNative (零子进程 Autorate 热调速) ─────────────

var errGlobalShaperNeedIFBInit = errors.New("TuneGlobalShaperNative: ifb0 not initialized while uplink shaping requested")

func systemSupportsIFB(hncDir string) bool {
	b, err := os.ReadFile(filepath.Join(hncDir, "run", "capabilities.json"))
	if err != nil {
		return true
	}
	var caps struct {
		IFB    *bool  `json:"ifb_supported"`
		Uplink *bool  `json:"uplink_supported"`
		Mode   string `json:"uplink_mode"`
	}
	if json.Unmarshal(b, &caps) != nil {
		return true
	}
	return (caps.IFB == nil || *caps.IFB) && (caps.Uplink == nil || *caps.Uplink) && caps.Mode != "police"
}

// TuneGlobalShaperNative 通过长连接 AF_NETLINK RTM_NEWTCLASS 原地更新下行热点口与 ifb0 的根类 1:1 带宽 (< 0.2ms, 0 子进程)。
// 当处于单测假脚本环境 (!useNativeDataplane) 时立即返回错误, 由调用方无缝回退 runBin("tc_manager.sh", ...)。
func TuneGlobalShaperNative(hncDir string, downKbps, upKbps int) error {
	return tuneGlobalShaperOnActor(DefaultDataplaneActor(), hncDir, downKbps, upKbps)
}

// ResetGlobalShaperNative 将已建树的热点下行口与 ifb0 根类 1:1 复位至 1000mbit 并清零 shaperSpec,
// 防止关闭全局限速时将 1000000 写入 shaperSpec 污染后续 VectorExpress 重放误把 ifb0 1:9999 压至 85%。
func ResetGlobalShaperNative(hncDir string) error {
	return resetGlobalShaperOnActor(DefaultDataplaneActor(), hncDir)
}

func resetGlobalShaperOnActor(actor *DataplaneActor, hncDir string) error {
	if !useNativeDataplane(hncDir) {
		return errors.New("native dataplane disabled for test/compat environment")
	}
	iface := readHotspotIfaceName(hncDir)
	if iface == "" {
		return errors.New("ResetGlobalShaperNative: hotspot interface inactive")
	}
	h := getDPTierHooks()
	downIdx, _ := h.ifaceIndex(iface)
	ifbIdx, _ := h.ifaceIndex("ifb0")
	if downIdx <= 0 && ifbIdx <= 0 {
		return fmt.Errorf("ResetGlobalShaperNative: resolve %s/ifb0 ifindex failed", iface)
	}

	return actor.Do("reset_global_shaper", func(a *DataplaneActor) error {
		if a.reconcileMap == nil {
			a.reconcileMap = make(map[string]string, 16)
		}
		a.trackIfindexLocked(hncDir, iface, downIdx)
		a.trackIfindexLocked(hncDir, "ifb0", ifbIdx)

		unlock, lockErr := h.acquireLock(hncDir, "reset_global_shaper")
		if lockErr != nil {
			a.nlFallbacks.Add(1)
			a.publishSnapshotLocked()
			return lockErr
		}
		defer unlock()
		if !h.ownedRoot(hncDir, iface, downIdx) {
			downIdx = 0
		}
		if !h.ownedRoot(hncDir, "ifb0", ifbIdx) {
			ifbIdx = 0
		}
		if downIdx <= 0 && ifbIdx <= 0 {
			return errors.New("无法确认可复位的 HNC 根队列")
		}

		if a.nativeProbeAllowsRTNL(iface, downIdx) {
			nlErr := a.runWithPersistentSocket(h, func(fd int) error {
				_, err := h.tuneShaperOnSock(fd, downIdx, 0, ifbIdx, 0)
				return err
			})
			if nlErr == nil {
				delete(a.reconcileMap, "shaper:"+hncDir+":"+iface)
				delete(a.reconcileMap, "express:"+hncDir+":"+iface)
				a.shaperSpec = v6ShaperDesiredState{backend: "netlink_htb", status: actionStatusApplied}
				a.savedForks.Add(1)
				a.publishSnapshotLocked()
				return nil
			}
			a.nlFallbacks.Add(1)
			delete(a.reconcileMap, "express:"+hncDir+":"+iface)
			delete(a.reconcileMap, "leash:"+hncDir+":"+iface)
		}

		tcLines := buildTier3GlobalShaperBatchLinesWithReset(iface, 0, downIdx > 0, ifbIdx > 0, 0, ifbIdx > 0)
		if len(tcLines) > 0 {
			if bErr := execTier3AtomicBatch(h, tcLines, nil, nil); bErr != nil {
				a.publishSnapshotLocked()
				return errors.New("ResetGlobalShaperNative: both netlink and tier3 batch failed")
			}
			a.tier3Batches.Add(1)
		}
		delete(a.reconcileMap, "shaper:"+hncDir+":"+iface)
		delete(a.reconcileMap, "express:"+hncDir+":"+iface)
		a.shaperSpec = v6ShaperDesiredState{backend: "tc_batch", status: actionStatusApplied}
		a.publishSnapshotLocked()
		return nil
	})
}

func tuneGlobalShaperOnActor(actor *DataplaneActor, hncDir string, downKbps, upKbps int) error {
	if !useNativeDataplane(hncDir) {
		return errors.New("native dataplane disabled for test/compat environment")
	}
	if downKbps < 0 {
		downKbps = 0
	}
	if upKbps < 0 {
		upKbps = 0
	}
	if downKbps <= 0 && upKbps <= 0 {
		return errors.New("TuneGlobalShaperNative: both downKbps and upKbps are <= 0")
	}
	iface := readHotspotIfaceName(hncDir)
	if iface == "" {
		return errors.New("TuneGlobalShaperNative: hotspot interface inactive")
	}

	h := getDPTierHooks()
	downIdx := 0
	if idx, err := h.ifaceIndex(iface); err == nil && idx > 0 {
		downIdx = idx
	} else if downKbps > 0 {
		return fmt.Errorf("TuneGlobalShaperNative: resolve %s ifindex: %w", iface, err)
	}

	ifbIdx := 0
	if idx, err := h.ifaceIndex("ifb0"); err == nil && idx > 0 {
		ifbIdx = idx
	}
	if upKbps > 0 && ifbIdx <= 0 {
		return errGlobalShaperNeedIFBInit
	}

	downBps := kbpsToBytesPerSec(downKbps)
	upBps := kbpsToBytesPerSec(upKbps)

	return actor.Do("tune_global_shaper", func(a *DataplaneActor) error {
		if a.reconcileMap == nil {
			a.reconcileMap = make(map[string]string, 16)
		}
		a.trackIfindexLocked(hncDir, iface, downIdx)
		a.trackIfindexLocked(hncDir, "ifb0", ifbIdx)
		digestKey := "shaper:" + hncDir + ":" + iface
		digestVal := fmt.Sprintf("%d:%d:%d:%d", downIdx, ifbIdx, downKbps, upKbps)
		if prev, ok := a.reconcileMap[digestKey]; ok && prev == digestVal {
			a.dedupHits.Add(1)
			a.savedForks.Add(1)
			a.publishSnapshotLocked()
			return nil
		}

		prevDownHadShaper := a.shaperSpec.downKbps > 0
		prevUpHadShaper := a.shaperSpec.upKbps > 0

		unlock, lockErr := h.acquireLock(hncDir, "tune_global_shaper")
		if lockErr != nil {
			a.nlFallbacks.Add(1)
			a.publishSnapshotLocked()
			return lockErr
		}
		defer unlock()
		if !h.ownedRoot(hncDir, iface, downIdx) {
			if downKbps > 0 || prevDownHadShaper {
				return errors.New("热点根队列归属不明确")
			}
			downIdx = 0
		}
		if !h.ownedRoot(hncDir, "ifb0", ifbIdx) {
			if upKbps > 0 || (ifbIdx > 0 && prevUpHadShaper) {
				return errGlobalShaperNeedIFBInit
			}
			ifbIdx = 0
		}
		if upKbps > 0 && !h.ifbPathReady(downIdx, ifbIdx) {
			return errGlobalShaperNeedIFBInit
		}

		if a.nativeProbeAllowsRTNL(iface, downIdx) {
			nlErr := a.runWithPersistentSocket(h, func(fd int) error {
				_, err := h.tuneShaperOnSock(fd, downIdx, downBps, ifbIdx, upBps)
				return err
			})
			if nlErr == nil {
				if a.shaperSpec.downKbps != downKbps || a.shaperSpec.upKbps != upKbps {
					delete(a.reconcileMap, "express:"+hncDir+":"+iface)
				}
				a.reconcileMap[digestKey] = digestVal
				a.shaperSpec = v6ShaperDesiredState{
					backend: "netlink_htb", status: actionStatusApplied,
					iface:    iface,
					ifidx:    downIdx,
					ifbIdx:   ifbIdx,
					downKbps: downKbps,
					upKbps:   upKbps,
				}
				a.savedForks.Add(1)
				a.publishSnapshotLocked()
				return nil
			}
			a.nlFallbacks.Add(1)
			delete(a.reconcileMap, "express:"+hncDir+":"+iface)
			delete(a.reconcileMap, "leash:"+hncDir+":"+iface)
		}

		// Tier 3 内存原子批处理兜底 (单次 `tc -force -batch -` 管道, <= 1 次子进程)
		tcLines := buildTier3GlobalShaperBatchLinesWithReset(iface, downKbps, downIdx > 0, ifbIdx > 0, upKbps, ifbIdx > 0)
		if len(tcLines) > 0 {
			if bErr := execTier3AtomicBatch(h, tcLines, nil, nil); bErr == nil {
				a.tier3Batches.Add(1)
				if a.shaperSpec.downKbps != downKbps || a.shaperSpec.upKbps != upKbps {
					delete(a.reconcileMap, "express:"+hncDir+":"+iface)
				}
				a.reconcileMap[digestKey] = digestVal
				a.shaperSpec = v6ShaperDesiredState{
					backend: "tc_batch", status: actionStatusApplied,
					iface:    iface,
					ifidx:    downIdx,
					ifbIdx:   ifbIdx,
					downKbps: downKbps,
					upKbps:   upKbps,
				}
				a.publishSnapshotLocked()
				return nil
			}
		}
		a.publishSnapshotLocked()
		return errors.New("TuneGlobalShaperNative: both netlink and tier3 batch failed")
	})
}

// ── 导出接口 2: ApplyVectorExpressNative (1:8010 prio 0 特快通道) ────────────

// ApplyVectorExpressNative 在热点下行口与 ifb0(若就绪)上通过原生 Netlink 幂等激活或停用
// 1:8010 高优特快队列 (prio 0 + 浅驻留 fq_codel: target=2ms, interval=40ms, quantum=300)。
func ApplyVectorExpressNative(hncDir string, active bool, mark uint32, bgCeilKbps int, optUpBgCeilKbps ...int) error {
	return applyVectorExpressOnActor(DefaultDataplaneActor(), hncDir, active, mark, bgCeilKbps, optUpBgCeilKbps...)
}

func applyVectorExpressOnActor(actor *DataplaneActor, hncDir string, enable bool, gameMark uint32, bgCeilKbps int, optUpBgCeilKbps ...int) error {
	if !useNativeDataplane(hncDir) {
		return errors.New("native dataplane disabled for test/compat environment")
	}
	iface := readHotspotIfaceName(hncDir)
	if iface == "" {
		return errors.New("ApplyVectorExpressNative: hotspot interface inactive")
	}
	if gameMark == 0 {
		gameMark = v6ExpressDefaultMark
	}
	gameMark &^= uint32(0x0000ffff)
	gameMask := resolveOrthogonalFilterMask(gameMark, DefaultAppQoSMarkMask)
	if !enable || bgCeilKbps < 0 {
		bgCeilKbps = 0
	}
	reqUpBgCeilKbps := bgCeilKbps
	if len(optUpBgCeilKbps) > 0 {
		reqUpBgCeilKbps = optUpBgCeilKbps[0]
	}
	if !enable || reqUpBgCeilKbps < 0 {
		reqUpBgCeilKbps = 0
	}

	h := getDPTierHooks()
	downIdx, err := h.ifaceIndex(iface)
	if err != nil || downIdx <= 0 {
		return fmt.Errorf("ApplyVectorExpressNative: resolve %s ifindex: %w", iface, err)
	}
	ifbIdx := 0
	if idx, uErr := h.ifaceIndex("ifb0"); uErr == nil && idx > 0 {
		ifbIdx = idx
	}

	return actor.Do("vector_express", func(a *DataplaneActor) error {
		if a.reconcileMap == nil {
			a.reconcileMap = make(map[string]string, 16)
		}
		if a.expressLegacyCleaned == nil {
			a.expressLegacyCleaned = make(map[string]bool, 4)
		}
		a.trackIfindexLocked(hncDir, iface, downIdx)
		a.trackIfindexLocked(hncDir, "ifb0", ifbIdx)

		upKbps := resolveConfiguredUpShaperKbpsWithServer(nil, hncDir, a.shaperSpec.upKbps)
		downRootKbps := effectiveRootRateKbps(a.shaperSpec.downKbps)
		downRootBps := effectiveRootRateBps(a.shaperSpec.downKbps)
		upRootBps := effectiveRootRateBps(upKbps)
		bgCeilBps := kbpsToBytesPerSec(bgCeilKbps)
		upBgCeilBps := kbpsToBytesPerSec(reqUpBgCeilKbps)

		// 铁律: 仅当全局上行整形已启用(upKbps > 0)且 upBgCeilBps < upRootBps 时才收紧 ifb0 1:9999;
		// 当 upKbps == 0 时强制 effUpBgCeilKbps = 0, 且若此前 expressSpec.upBgCeilKbps > 0 转为 0, 将 ifb0 1:9999 复位回 1000mbit(upRootBps)!
		upBgCeil := uint64(0)
		effUpBgCeilKbps := 0
		if enable && upBgCeilBps > 0 && upKbps > 0 && upBgCeilBps < upRootBps {
			upBgCeil = upBgCeilBps
			effUpBgCeilKbps = reqUpBgCeilKbps
		} else if enable && a.expressSpec.upBgCeilKbps > 0 {
			upBgCeil = upRootBps
		}

		digestKey := "express:" + hncDir + ":" + iface
		digestVal := fmt.Sprintf("%d:%d:%t:0x%08x:%d:%d:%d:%d", downIdx, ifbIdx, enable, gameMark&gameMask, bgCeilKbps, effUpBgCeilKbps, downRootKbps, upKbps)
		if prev, ok := a.reconcileMap[digestKey]; ok && prev == digestVal {
			a.dedupHits.Add(1)
			a.savedForks.Add(1)
			a.publishSnapshotLocked()
			return nil
		}

		unlock, lockErr := h.acquireLock(hncDir, "vector_express")
		if lockErr != nil {
			a.nlFallbacks.Add(1)
			a.publishSnapshotLocked()
			return lockErr
		}
		defer unlock()

		tick := readPschedTickInUsec()

		legacyKey := fmt.Sprintf("%s:%s:%d:%d", hncDir, iface, downIdx, ifbIdx)
		needLegacyCleanup := !a.expressLegacyCleaned[legacyKey]

		var allMsgs [][]byte
		if needLegacyCleanup {
			allMsgs = append(allMsgs, buildVectorExpressLegacyCleanupBatch(hncDir, downIdx, false, gameMark, gameMask)...)
			if ifbIdx > 0 {
				allMsgs = append(allMsgs, buildVectorExpressLegacyCleanupBatch(hncDir, ifbIdx, true, gameMark, gameMask)...)
			}
		}
		if enable {
			allMsgs = append(allMsgs, buildVectorExpressUpsertBatch(downIdx, false, downRootBps, bgCeilBps, gameMark, gameMask, tick)...)
			if ifbIdx > 0 {
				allMsgs = append(allMsgs, buildVectorExpressUpsertBatch(ifbIdx, true, upRootBps, upBgCeil, gameMark, gameMask, tick)...)
			}
		} else {
			allMsgs = append(allMsgs, buildVectorExpressRemoveBatch(downIdx, false, downRootBps, gameMark, gameMask, tick)...)
			if ifbIdx > 0 {
				allMsgs = append(allMsgs, buildVectorExpressRemoveBatch(ifbIdx, true, upRootBps, gameMark, gameMask, tick)...)
			}
		}

		if a.nativeProbeAllowsRTNL(iface, downIdx) {
			nlErr := a.runWithPersistentSocket(h, func(fd int) error {
				_, bErr := h.applyBatchOnSock(fd, allMsgs)
				return bErr
			})
			if nlErr == nil {
				a.expressLegacyCleaned[legacyKey] = true
				a.reconcileMap[digestKey] = digestVal
				a.expressSpec = v6ExpressDesiredState{
					active:       enable,
					gameMark:     gameMark & gameMask,
					bgCeilKbps:   bgCeilKbps,
					upBgCeilKbps: effUpBgCeilKbps,
				}
				a.savedForks.Add(2)
				a.publishSnapshotLocked()
				return nil
			}
			a.nlFallbacks.Add(1)
		}

		// Tier 3 批处理管道兜底 (单次 `tc -force -batch -` <= 3 次外部调用)
		cleanLegacyCls := needLegacyCleanup && !rulesHasMarkID10(hncDir)
		if bErr := applyVectorExpressBatchFallbackWithDir(
			hncDir, h, iface, ifbIdx > 0, enable, needLegacyCleanup, cleanLegacyCls,
			gameMark&gameMask, gameMask, bgCeilKbps, effUpBgCeilKbps, downRootKbps, upKbps,
		); bErr == nil {
			a.tier3Batches.Add(1)
			a.expressLegacyCleaned[legacyKey] = true
			a.reconcileMap[digestKey] = digestVal
			a.expressSpec = v6ExpressDesiredState{
				active:       enable,
				gameMark:     gameMark & gameMask,
				bgCeilKbps:   bgCeilKbps,
				upBgCeilKbps: effUpBgCeilKbps,
			}
			a.publishSnapshotLocked()
			return nil
		}
		a.publishSnapshotLocked()
		return errors.New("ApplyVectorExpressNative: netlink and tier3 batch failed")
	})
}

func resolveActiveVectorExpressParamsFull(s *server, hncDir string) (active bool, gameMark uint32, bgCeilKbps int, upBgCeilKbps int) {
	if hncDir == "" && s != nil {
		hncDir = s.hncDir
	}
	gameMark = v6ExpressDefaultMark
	var globalDownKbps, globalUpKbps int

	if s != nil {
		arbDown, arbUp := s.shaperArbiter().EffectiveRateKbps()
		if arbDown > 0 {
			globalDownKbps = arbDown
		}
		if arbUp > 0 {
			globalUpKbps = arbUp
		}
	}

	if defaultDPActorReady.Load() {
		st := CurrentDataplaneTierStatus()
		if globalDownKbps <= 0 {
			globalDownKbps = st.GlobalDownKbps
		}
		if globalUpKbps <= 0 {
			globalUpKbps = st.GlobalUpKbps
		}
		if st.ExpressGameMark != 0 {
			gameMark = st.ExpressGameMark
		}
		if st.ExpressActive {
			active = true
			if st.ExpressBgCeilKbps > 0 {
				bgCeilKbps = st.ExpressBgCeilKbps
			}
			if st.ExpressUpBgCeilKbps > 0 {
				upBgCeilKbps = st.ExpressUpBgCeilKbps
			}
		}
	}

	bgPct := 0
	if s != nil {
		if v, ok := v6Registry.Load(s); ok {
			if vs, ok := v.(*v6ServerState); ok && vs != nil && vs.express != nil && vs.express.isActive() {
				active = true
				vs.express.mu.Lock()
				bgPct = vs.express.lastApplied.BgPoolCeilPct
				if bgPct <= 0 || bgPct >= 100 {
					bgPct = vs.express.cfg.BgCeilPct
				}
				vs.express.mu.Unlock()
			}
		}
	}
	if !active && hncDir != "" {
		if b, err := os.ReadFile(filepath.Join(hncDir, "run", "vector_express_state.json")); err == nil && len(b) > 0 {
			var spec VectorExpressDataplaneSpec
			if json.Unmarshal(b, &spec) == nil && spec.Active {
				active = true
				bgPct = spec.BgPoolCeilPct
			}
		}
	}
	if active && bgPct > 0 && bgPct < 100 {
		baseDownKbps := globalDownKbps
		if baseDownKbps <= 0 {
			diskDownMbps, _ := readAutorateDiskCurMbps(hncDir)
			if s != nil && s.autorate != nil {
				if ar := s.autorate.Snapshot(); ar.Enabled && ar.CurDownMbps > 0 && (diskDownMbps <= 0 || (ar.State != "sleeping" && ar.State != "disabled")) {
					baseDownKbps = int(math.Round(ar.CurDownMbps * 1000.0))
				}
			}
			if baseDownKbps <= 0 && diskDownMbps > 0 {
				baseDownKbps = int(math.Round(diskDownMbps * 1000.0))
			}
		}
		if baseDownKbps <= 0 {
			var downBps int64
			if s != nil && s.jsonCache != nil {
				downBps, _ = s.readStaticGlobalShaperBps()
			}
			if downBps <= 0 && hncDir != "" {
				downBps, _ = readStaticShaperDiskBps(hncDir)
			}
			if downBps > 0 {
				baseDownKbps = int((downBps * 8) / 1000)
			}
		}
		if baseDownKbps > 0 {
			bgCeilKbps = (baseDownKbps * bgPct) / 100
			if bgCeilKbps <= 0 {
				bgCeilKbps = 1
			}
		}
		baseUpKbps := resolveConfiguredUpShaperKbpsWithServer(s, hncDir, globalUpKbps)
		if baseUpKbps > 0 {
			upBgCeilKbps = (baseUpKbps * bgPct) / 100
			if upBgCeilKbps <= 0 {
				upBgCeilKbps = 1
			}
		}
	}
	return active, gameMark &^ uint32(0x0000ffff), bgCeilKbps, upBgCeilKbps
}

// resolveActiveVectorExpressParams 检查当前 Vector Express 是否处于活跃护航态,
// 聚合 DataplaneActor 内存期望、server.v6State().express 实时状态与 run/vector_express_state.json。
func resolveActiveVectorExpressParams(s *server, hncDir string) (active bool, gameMark uint32, bgCeilKbps int) {
	active, gameMark, bgCeilKbps, _ = resolveActiveVectorExpressParamsFull(s, hncDir)
	return active, gameMark, bgCeilKbps
}

// replayVectorExpressIfActive 在数据面 resync / 全量恢复后若 Vector Express 处于活跃态则幂等重放 1:8010。
func replayVectorExpressIfActive(s *server, hncDir string) (bool, error) {
	if hncDir == "" && s != nil {
		hncDir = s.hncDir
	}
	if hncDir == "" {
		return false, nil
	}
	active, gameMark, bgCeilKbps, upBgCeilKbps := resolveActiveVectorExpressParamsFull(s, hncDir)
	if !active {
		return false, nil
	}
	InvalidateDataplaneReconcileNative(hncDir, "")
	// HNC-07: 重放错误必须传播给恢复收尾, 不得吞掉后报完整成功。
	if err := ApplyVectorExpressNative(hncDir, true, gameMark, bgCeilKbps, upBgCeilKbps); err != nil {
		return true, err
	}
	return true, nil
}

// ── 导出接口 3: ApplyUpdateLeashNative (1:9990 后台细流限速类) ───────────────

// ApplyUpdateLeashNative 幂等维护 1:9990 后台更新细流限速类:
//   - rateKbps == 0 时默认采用 1500 Kbps (leashDefaultKbps);
//   - rateKbps < 0 时幂等拆除 1:9990 及其关联 fw 过滤器与 fq_codel 叶子。
func ApplyUpdateLeashNative(hncDir string, leashMark uint32, rateKbps int) error {
	return applyUpdateLeashOnActor(DefaultDataplaneActor(), hncDir, leashMark, rateKbps)
}

// RemoveUpdateLeashNative 幂等移除 1:9990 后台更新细流限速类。
func RemoveUpdateLeashNative(hncDir string, leashMark uint32) error {
	return ApplyUpdateLeashNative(hncDir, leashMark, -1)
}

func applyUpdateLeashOnActor(actor *DataplaneActor, hncDir string, leashMark uint32, rateKbps int) error {
	if !useNativeDataplane(hncDir) {
		return errors.New("native dataplane disabled for test/compat environment")
	}
	iface := readHotspotIfaceName(hncDir)
	if iface == "" {
		return errors.New("ApplyUpdateLeashNative: hotspot interface inactive")
	}
	if leashMark == 0 {
		leashMark = v6LeashDefaultMark
	}
	leashMask := resolveOrthogonalFilterMask(leashMark, DefaultAppQoSMarkMask)

	enable := true
	if rateKbps < 0 {
		enable = false
		rateKbps = 0
	} else if rateKbps == 0 {
		rateKbps = v6LeashDefaultKbps
	}

	h := getDPTierHooks()
	downIdx, err := h.ifaceIndex(iface)
	if err != nil || downIdx <= 0 {
		return fmt.Errorf("ApplyUpdateLeashNative: resolve %s ifindex: %w", iface, err)
	}
	ifbIdx := 0
	if idx, uErr := h.ifaceIndex("ifb0"); uErr == nil && idx > 0 {
		ifbIdx = idx
	}

	return actor.Do("update_leash", func(a *DataplaneActor) error {
		if a.reconcileMap == nil {
			a.reconcileMap = make(map[string]string, 16)
		}
		a.trackIfindexLocked(hncDir, iface, downIdx)
		a.trackIfindexLocked(hncDir, "ifb0", ifbIdx)
		aqmMode := readTCLeafAQMMode(hncDir)
		digestKey := "leash:" + hncDir + ":" + iface
		digestVal := fmt.Sprintf("%d:%d:%t:0x%08x:%d:%s", downIdx, ifbIdx, enable, leashMark&leashMask, rateKbps, aqmMode)
		if prev, ok := a.reconcileMap[digestKey]; ok && prev == digestVal {
			a.dedupHits.Add(1)
			a.savedForks.Add(1)
			a.publishSnapshotLocked()
			return nil
		}

		unlock, lockErr := h.acquireLock(hncDir, "update_leash")
		if lockErr != nil {
			a.nlFallbacks.Add(1)
			a.publishSnapshotLocked()
			return lockErr
		}
		defer unlock()

		rateBps := kbpsToBytesPerSec(rateKbps)
		tick := readPschedTickInUsec()
		var allMsgs [][]byte
		if enable {
			allMsgs = append(allMsgs, swapBatchLeafToScaledPfifoIfOff(buildUpdateLeashUpsertBatch(downIdx, false, rateBps, leashMark, leashMask, tick), downIdx, rtnlHtbRootMaj|uint32(v6LeashClassMinor), v6LeashLeafDown, rateBps, aqmMode)...)
			if ifbIdx > 0 {
				allMsgs = append(allMsgs, swapBatchLeafToScaledPfifoIfOff(buildUpdateLeashUpsertBatch(ifbIdx, true, rateBps, leashMark, leashMask, tick), ifbIdx, rtnlHtbRootMaj|uint32(v6LeashClassMinor), v6LeashLeafUp, rateBps, aqmMode)...)
			}
		} else {
			allMsgs = append(allMsgs, buildUpdateLeashRemoveBatch(downIdx, false, leashMark, leashMask)...)
			if ifbIdx > 0 {
				allMsgs = append(allMsgs, buildUpdateLeashRemoveBatch(ifbIdx, true, leashMark, leashMask)...)
			}
		}

		if a.nativeProbeAllowsRTNL(iface, downIdx) {
			nlErr := a.runWithPersistentSocket(h, func(fd int) error {
				_, bErr := h.applyBatchOnSock(fd, allMsgs)
				return bErr
			})
			if nlErr == nil {
				a.reconcileMap[digestKey] = digestVal
				a.leashSpec = v6LeashDesiredState{
					active:    enable,
					leashMark: leashMark & leashMask,
					rateKbps:  rateKbps,
				}
				a.savedForks.Add(2)
				a.publishSnapshotLocked()
				return nil
			}
			a.nlFallbacks.Add(1)
		}

		tcLines := buildTier3UpdateLeashBatchLines(iface, ifbIdx > 0, enable, leashMark&leashMask, leashMask, rateKbps, hncDir)
		if bErr := execTier3AtomicBatch(h, tcLines, nil, nil); bErr == nil {
			a.tier3Batches.Add(1)
			a.reconcileMap[digestKey] = digestVal
			a.leashSpec = v6LeashDesiredState{
				active:    enable,
				leashMark: leashMark & leashMask,
				rateKbps:  rateKbps,
			}
			a.publishSnapshotLocked()
			return nil
		}
		a.publishSnapshotLocked()
		return errors.New("ApplyUpdateLeashNative: netlink and tier3 batch failed")
	})
}

// ── Tier 3 原子批处理执行器 (严格封顶 <= 3 个逻辑提交阶段) ──────────────────────

func isTCBatchDelLine(line string) bool {
	fs := strings.Fields(strings.TrimSpace(line))
	return len(fs) >= 2 && (fs[1] == "del" || fs[1] == "delete")
}

func isTCBatchBusyOrPermError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, hard := range []string{
		"busy",
		"ebusy",
		"operation not permitted",
		"permission denied",
		"eperm",
		"eacces",
	} {
		if strings.Contains(lower, hard) {
			return true
		}
	}
	return false
}

func isIgnorableTCBatchDelError(err error) bool {
	if err == nil {
		return true
	}
	if isTCBatchBusyOrPermError(err) {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, pat := range []string{
		"no such file",
		"cannot find",
		"not found",
		"invalid argument",
		"does not exist",
		"doesn't exist",
		"cannot delete",
		"unknown filter",
		"enoent",
		"esrch",
		"einval",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

func stripFqCodelParamsInBatchLines(lines []string) ([]string, bool) {
	out := make([]string, len(lines))
	changed := false
	for i, ln := range lines {
		if idx := strings.Index(ln, " fq_codel target "); idx > 0 {
			out[i] = ln[:idx] + " fq_codel"
			changed = true
		} else {
			out[i] = ln
		}
	}
	return out, changed
}

func runTier3RestoreWithFallback(h dpTierHooks, binPath string, payload []byte) error {
	execWithWait := func(data []byte) error {
		err1 := h.runTier3Cmd(binPath, []string{"-w", "2", "--noflush"}, data)
		if err1 == nil {
			return nil
		}
		if isXtablesWaitFlagError(err1.Error()) {
			err2 := h.runTier3Cmd(binPath, []string{"-w", "--noflush"}, data)
			if err2 == nil {
				return nil
			}
			if isXtablesWaitFlagError(err2.Error()) {
				if err3 := h.runTier3Cmd(binPath, []string{"--noflush"}, data); err3 == nil {
					return nil
				}
			}
			return err2
		}
		return err1
	}
	err := execWithWait(payload)
	if err == nil {
		return nil
	}
	if bytes.Contains(payload, []byte("REJECT")) && isIptablesRejectMissingError(err.Error()) {
		rawStr := string(payload)
		if dropStr := replaceRejectWithDropInRestorePayload(rawStr); dropStr != rawStr {
			if dErr := execWithWait([]byte(dropStr)); dErr == nil {
				return nil
			}
		}
	}
	return err
}

// execTier3AtomicBatch 在内存拼装批处理缓冲并提交给:
//  1. `tc -force -batch -` (容忍幂等预清理 `del` 不存在节点的退出码, 但遇 busy/权限错误绝不静默吞掉)
//  2. `iptables-restore -w 2 -> -w -> 无 -w --noflush`
//  3. `ip6tables-restore -w 2 -> -w -> 无 -w --noflush`
func execTier3AtomicBatch(h dpTierHooks, tcLines []string, v4Restore, v6Restore []byte) error {
	subprocs := 0
	if len(tcLines) > 0 {
		if subprocs >= dpTier3MaxSubprocs {
			return errors.New("tier3 batch exceeded subprocess cap")
		}
		tcBin := h.resolveBin("tc")
		if tcBin == "" {
			return errors.New("tier3 batch: tc binary not found")
		}
		payload := []byte(strings.Join(tcLines, "\n") + "\n")
		subprocs++
		if err := h.runTier3Cmd(tcBin, []string{"-force", "-batch", "-"}, payload); err != nil {
			if isTCBatchBusyOrPermError(err) {
				return fmt.Errorf("tier3 tc -batch failed: %w", err)
			}
			var delLines, mainLines []string
			for _, ln := range tcLines {
				if strings.TrimSpace(ln) == "" {
					continue
				}
				if isTCBatchDelLine(ln) {
					delLines = append(delLines, ln)
				} else {
					mainLines = append(mainLines, ln)
				}
			}
			recovered := false
			if len(mainLines) == 0 && len(delLines) > 0 && isIgnorableTCBatchDelError(err) {
				recovered = true
			} else if len(mainLines) > 0 {
				if len(delLines) > 0 && isIgnorableTCBatchDelError(err) {
					mainPayload := []byte(strings.Join(mainLines, "\n") + "\n")
					if mErr := h.runTier3Cmd(tcBin, []string{"-force", "-batch", "-"}, mainPayload); mErr == nil {
						recovered = true
					} else {
						err = mErr
					}
				}
				if !recovered && !isTCBatchBusyOrPermError(err) {
					if stripped, changed := stripFqCodelParamsInBatchLines(mainLines); changed {
						fbPayload := []byte(strings.Join(stripped, "\n") + "\n")
						if fbErr := h.runTier3Cmd(tcBin, []string{"-force", "-batch", "-"}, fbPayload); fbErr == nil {
							recovered = true
						}
					}
				}
			}
			if !recovered {
				return fmt.Errorf("tier3 tc -batch failed: %w", err)
			}
		}
	}
	if len(v4Restore) > 0 {
		if subprocs >= dpTier3MaxSubprocs {
			return errors.New("tier3 batch exceeded subprocess cap")
		}
		v4Bin := h.resolveBin("iptables-restore")
		if v4Bin == "" {
			return errors.New("tier3 batch: iptables-restore binary not found")
		}
		subprocs++
		if err := runTier3RestoreWithFallback(h, v4Bin, v4Restore); err != nil {
			return fmt.Errorf("tier3 iptables-restore failed: %w", err)
		}
	}
	if len(v6Restore) > 0 {
		if subprocs >= dpTier3MaxSubprocs {
			return errors.New("tier3 batch exceeded subprocess cap")
		}
		if v6Bin := h.resolveBin("ip6tables-restore"); v6Bin != "" {
			subprocs++
			_ = runTier3RestoreWithFallback(h, v6Bin, v6Restore)
		}
	}
	return nil
}

func defaultRunTier3PipeCmd(binPath string, args []string, stdin []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), dpTier3BatchTimeout)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, binPath, args...))
	cmd.Env = subprocEnvWithFallbackPath()
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w (%s)", filepath.Base(binPath), args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func resolveDataplaneSystemBin(name string) string {
	if strings.Contains(name, "restore") {
		return resolveIptablesRestoreBin(name)
	}
	for _, p := range []string{
		"/system/bin/" + name,
		"/system/xbin/" + name,
		"/vendor/bin/" + name,
		"/usr/sbin/" + name,
		"/sbin/" + name,
		"/usr/bin/" + name,
		"/bin/" + name,
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

// readTCLeafAQMMode 与 bin/tc_manager.sh 的 leaf_aqm_mode 严格同源:
// 优先读取 <hncDir>/run/tc_leaf_aqm 首行, 其次回退 rules.json 顶层 tc_leaf_aqm (auto|on|off)。
func readTCLeafAQMMode(hncDir string) string {
	hncDir = strings.TrimSpace(hncDir)
	if hncDir == "" {
		hncDir = strings.TrimSpace(os.Getenv("HNC_DIR"))
	}
	if hncDir == "" {
		return "auto"
	}
	normalize := func(raw string) (string, bool) {
		v := strings.ToLower(strings.TrimSpace(raw))
		if idx := strings.IndexAny(v, "\r\n"); idx >= 0 {
			v = strings.TrimSpace(v[:idx])
		}
		switch v {
		case "on", "true", "1", "yes":
			return "on", true
		case "off", "false", "0", "no", "netem":
			return "off", true
		case "auto":
			return "auto", true
		default:
			return "", false
		}
	}
	if b, err := os.ReadFile(filepath.Join(hncDir, "run", "tc_leaf_aqm")); err == nil && len(b) > 0 {
		if m, ok := normalize(string(b)); ok {
			return m
		}
	}
	if root, err := rulesStore.ReadAll(hncDir); err == nil && len(root) > 0 {
		if rawVal, exists := root["tc_leaf_aqm"]; exists && rawVal != nil {
			if m, ok := normalize(fmt.Sprint(rawVal)); ok {
				return m
			}
		}
	} else if rb, rErr := os.ReadFile(filepath.Join(hncDir, "data", "rules.json")); rErr == nil && len(rb) > 0 {
		var parsed map[string]any
		if json.Unmarshal(rb, &parsed) == nil {
			if rawVal, exists := parsed["tc_leaf_aqm"]; exists && rawVal != nil {
				if m, ok := normalize(fmt.Sprint(rawVal)); ok {
					return m
				}
			}
		}
	}
	return "auto"
}

func swapBatchLeafToScaledPfifoIfOff(msgs [][]byte, ifindex int, parent, leafHandle uint32, rateBps uint64, aqmMode string) [][]byte {
	if aqmMode != "off" {
		return msgs
	}
	out := make([][]byte, 0, len(msgs))
	for _, m := range msgs {
		if len(m) >= rtnlMsgHdrLen && (uint16(m[4])|(uint16(m[5])<<8)) == rtnlNewQdisc {
			out = append(out, buildPfifoScaledLeafMsg(rtnlNextSeq(), ifindex, parent, leafHandle, rateBps))
			continue
		}
		out = append(out, m)
	}
	return out
}

func scaledPfifoSpecForRateKbps(rateKbps int) string {
	limitPkts := uint64(128)
	if rateBps := kbpsToBytesPerSec(rateKbps); rateBps > 0 {
		bdp := (rateBps * 40) / (1000 * 1500)
		if bdp < 16 {
			limitPkts = 16
		} else if bdp > 256 {
			limitPkts = 256
		} else {
			limitPkts = bdp
		}
	}
	return fmt.Sprintf("pfifo limit %d", limitPkts)
}

// resolveTier3LeafQdiscSpec 根据 <hncDir>/run/qdisc_caps.json 与 tc_leaf_aqm 动态选择 Tier 3 叶子队列:
// tc_leaf_aqm=off (非 Express) 时直接挂按速率缩放 pfifo; 默认或支持 fq_codel 时使用带参 fq_codel;
// 裁剪内核无 fq_codel 时按 fq -> sfq -> 按速率缩放 pfifo 自动降级。
func resolveTier3LeafQdiscSpec(hncDir string, isExpress bool, rateKbps int) string {
	defaultSpec := "fq_codel target 5ms interval 100ms quantum 1514 limit 1024"
	if isExpress {
		defaultSpec = "fq_codel target 2ms interval 40ms quantum 300 limit 512"
	}
	hncDir = strings.TrimSpace(hncDir)
	if !isExpress && readTCLeafAQMMode(hncDir) == "off" {
		return scaledPfifoSpecForRateKbps(rateKbps)
	}
	if hncDir == "" {
		return defaultSpec
	}
	b, err := os.ReadFile(filepath.Join(hncDir, "run", "qdisc_caps.json"))
	if err != nil || len(b) == 0 {
		return defaultSpec
	}
	var qc struct {
		Available []string `json:"available"`
		Chosen    string   `json:"chosen"`
	}
	if json.Unmarshal(b, &qc) != nil {
		return defaultSpec
	}
	sup := make(map[string]bool, len(qc.Available)+1)
	for _, item := range qc.Available {
		if name := strings.ToLower(strings.TrimSpace(item)); name != "" {
			sup[name] = true
		}
	}
	chosen := strings.ToLower(strings.TrimSpace(qc.Chosen))
	if chosen != "" {
		sup[chosen] = true
	}
	if len(sup) == 0 || sup["fq_codel"] {
		return defaultSpec
	}
	if sup["fq"] || sup["sch_fq"] {
		return "fq"
	}
	if sup["sfq"] {
		return "sfq perturb 10"
	}
	return scaledPfifoSpecForRateKbps(rateKbps)
}

func buildTier3GlobalShaperBatchLines(iface string, downKbps int, hasIFB bool, upKbps int) []string {
	return buildTier3GlobalShaperBatchLinesWithReset(iface, downKbps, false, hasIFB, upKbps, false)
}

func buildTier3GlobalShaperBatchLinesWithReset(iface string, downKbps int, resetDown bool, hasIFB bool, upKbps int, resetUp bool) []string {
	var lines []string
	effDown := downKbps
	if effDown <= 0 && resetDown {
		effDown = dpDefaultRootRateKbp
	}
	if effDown > 0 && iface != "" {
		bK := (hncBurstBytesForRate(kbpsToBytesPerSec(effDown), false) + 1023) / 1024
		rateStr := strconv.Itoa(effDown) + "kbit"
		bStr := strconv.FormatUint(uint64(bK), 10) + "k"
		lines = append(lines, fmt.Sprintf("class replace dev %s parent 1: classid 1:1 htb rate %s ceil %s burst %s cburst %s", iface, rateStr, rateStr, bStr, bStr))
	}
	effUp := upKbps
	if effUp <= 0 && resetUp {
		effUp = dpDefaultRootRateKbp
	}
	if hasIFB && effUp > 0 {
		bK := (hncBurstBytesForRate(kbpsToBytesPerSec(effUp), false) + 1023) / 1024
		rateStr := strconv.Itoa(effUp) + "kbit"
		bStr := strconv.FormatUint(uint64(bK), 10) + "k"
		lines = append(lines, fmt.Sprintf("class replace dev ifb0 parent 1: classid 1:1 htb rate %s ceil %s burst %s cburst %s", rateStr, rateStr, bStr, bStr))
	}
	return lines
}

func applyVectorExpressBatchFallback(
	h dpTierHooks,
	iface string,
	hasIFB, enable, cleanupLegacy, cleanLegacyClass bool,
	markVal, markMask uint32,
	bgCeilKbps, upBgCeilKbps, rootDownKbps, upKbps int,
) error {
	return applyVectorExpressBatchFallbackWithDir(
		"", h, iface, hasIFB, enable, cleanupLegacy, cleanLegacyClass,
		markVal, markMask, bgCeilKbps, upBgCeilKbps, rootDownKbps, upKbps,
	)
}

func applyVectorExpressBatchFallbackWithDir(
	hncDir string,
	h dpTierHooks,
	iface string,
	hasIFB, enable, cleanupLegacy, cleanLegacyClass bool,
	markVal, markMask uint32,
	bgCeilKbps, upBgCeilKbps, rootDownKbps, upKbps int,
) error {
	tcLines := buildTier3VectorExpressBatchLinesWithCaps(
		hncDir, iface, hasIFB, enable, cleanupLegacy, cleanLegacyClass,
		markVal, markMask, bgCeilKbps, rootDownKbps, upKbps, upBgCeilKbps,
	)
	return execTier3AtomicBatch(h, tcLines, nil, nil)
}

func buildTier3VectorExpressBatchLines(
	iface string,
	hasIFB, enable, cleanupLegacy, cleanLegacyClass bool,
	markVal, markMask uint32,
	bgCeilKbps, rootDownKbps, configuredUpKbps int,
	optUpBgCeilKbps ...int,
) []string {
	return buildTier3VectorExpressBatchLinesWithCaps(
		"", iface, hasIFB, enable, cleanupLegacy, cleanLegacyClass,
		markVal, markMask, bgCeilKbps, rootDownKbps, configuredUpKbps, optUpBgCeilKbps...,
	)
}

func buildTier3VectorExpressBatchLinesWithCaps(
	hncDir, iface string,
	hasIFB, enable, cleanupLegacy, cleanLegacyClass bool,
	markVal, markMask uint32,
	bgCeilKbps, rootDownKbps, configuredUpKbps int,
	optUpBgCeilKbps ...int,
) []string {
	const low16Mask = uint32(0x0000ffff)
	markVal &^= low16Mask
	markMask &^= low16Mask
	if markMask == 0 {
		markMask = DefaultAppQoSMarkMask
	}
	if rootDownKbps <= 0 {
		rootDownKbps = dpDefaultRootRateKbp
	}
	rootUpKbps := configuredUpKbps
	if rootUpKbps <= 0 {
		rootUpKbps = dpDefaultRootRateKbp
	}
	upBgCeilKbps := bgCeilKbps
	if len(optUpBgCeilKbps) > 0 {
		upBgCeilKbps = optUpBgCeilKbps[0]
	}
	if configuredUpKbps <= 0 || upBgCeilKbps <= 0 {
		upBgCeilKbps = 0
	}
	targets := []struct {
		dev          string
		leafID       string
		legacyLeafID string
		rootKbps     int
		isUplink     bool
	}{
		{dev: iface, leafID: "8010:", legacyLeafID: "1010:", rootKbps: rootDownKbps, isUplink: false},
	}
	if hasIFB {
		targets = append(targets, struct {
			dev          string
			leafID       string
			legacyLeafID string
			rootKbps     int
			isUplink     bool
		}{dev: "ifb0", leafID: "8110:", legacyLeafID: "1110:", rootKbps: rootUpKbps, isUplink: true})
	}

	legacyMark := v6ExpressDefaultMark & DefaultAppQoSMarkMask
	legacyMask := DefaultAppQoSMarkMask
	masked := markVal & markMask

	var lines []string
	for _, tg := range targets {
		if cleanupLegacy {
			lines = append(lines,
				fmt.Sprintf("filter del dev %s parent 1: protocol all prio 2 handle 0x%x/0x%x fw", tg.dev, legacyMark, legacyMask),
				fmt.Sprintf("filter del dev %s parent 1: protocol ip prio 2 handle 0x%x/0x%x fw", tg.dev, legacyMark, legacyMask),
				fmt.Sprintf("filter del dev %s parent 1: protocol ipv6 prio 4 handle 0x%x/0x%x fw", tg.dev, legacyMark, legacyMask),
			)
			if masked != 0 && masked != legacyMark {
				lines = append(lines,
					fmt.Sprintf("filter del dev %s parent 1: protocol all prio 2 handle 0x%x/0x%x fw", tg.dev, masked, markMask),
					fmt.Sprintf("filter del dev %s parent 1: protocol ip prio 2 handle 0x%x/0x%x fw", tg.dev, masked, markMask),
					fmt.Sprintf("filter del dev %s parent 1: protocol ipv6 prio 4 handle 0x%x/0x%x fw", tg.dev, masked, markMask),
				)
			}
			if cleanLegacyClass {
				lines = append(lines,
					fmt.Sprintf("qdisc del dev %s parent 1:10 handle %s", tg.dev, tg.legacyLeafID),
					fmt.Sprintf("class del dev %s parent 1:1 classid 1:10", tg.dev),
				)
			}
		}
		if enable {
			expRate := tg.rootKbps / 4
			if expRate < 20000 {
				expRate = 20000
			}
			if expRate > tg.rootKbps {
				expRate = tg.rootKbps
			}
			leafSpec := resolveTier3LeafQdiscSpec(hncDir, true, tg.rootKbps)
			lines = append(lines,
				fmt.Sprintf("class replace dev %s parent 1:1 classid 1:8010 htb rate %dkbit ceil %dkbit prio 0 quantum 1514", tg.dev, expRate, tg.rootKbps),
				fmt.Sprintf("qdisc replace dev %s parent 1:8010 handle %s %s", tg.dev, tg.leafID, leafSpec),
				fmt.Sprintf("filter replace dev %s parent 1: protocol ip prio 4 handle 0x%x/0x%x fw flowid 1:8010", tg.dev, masked, markMask),
				fmt.Sprintf("filter replace dev %s parent 1: protocol ipv6 prio 5 handle 0x%x/0x%x fw flowid 1:8010", tg.dev, masked, markMask),
			)
			if !tg.isUplink {
				if bgCeilKbps > 0 {
					lines = append(lines, fmt.Sprintf("class replace dev %s parent 1:1 classid 1:9999 htb rate %dkbit ceil %dkbit prio 7", tg.dev, bgCeilKbps, bgCeilKbps))
				}
			} else if configuredUpKbps > 0 && upBgCeilKbps > 0 && upBgCeilKbps < tg.rootKbps {
				lines = append(lines, fmt.Sprintf("class replace dev %s parent 1:1 classid 1:9999 htb rate %dkbit ceil %dkbit prio 7", tg.dev, upBgCeilKbps, upBgCeilKbps))
			} else {
				lines = append(lines, fmt.Sprintf("class replace dev %s parent 1:1 classid 1:9999 htb rate %dkbit ceil %dkbit prio 7", tg.dev, tg.rootKbps, tg.rootKbps))
			}
		} else {
			if masked != 0 {
				lines = append(lines,
					fmt.Sprintf("filter del dev %s parent 1: protocol all prio 4 handle 0x%x/0x%x fw", tg.dev, masked, markMask),
					fmt.Sprintf("filter del dev %s parent 1: protocol ip prio 4 handle 0x%x/0x%x fw", tg.dev, masked, markMask),
					fmt.Sprintf("filter del dev %s parent 1: protocol ipv6 prio 5 handle 0x%x/0x%x fw", tg.dev, masked, markMask),
				)
			}
			lines = append(lines,
				fmt.Sprintf("qdisc del dev %s parent 1:8010 handle %s", tg.dev, tg.leafID),
				fmt.Sprintf("class del dev %s parent 1:1 classid 1:8010", tg.dev),
				fmt.Sprintf("class replace dev %s parent 1:1 classid 1:9999 htb rate %dkbit ceil %dkbit prio 7", tg.dev, tg.rootKbps, tg.rootKbps),
			)
		}
	}
	return lines
}

func buildTier3UpdateLeashBatchLines(iface string, hasIFB, enable bool, markVal, markMask uint32, rateKbps int, optHNCDir ...string) []string {
	const low16Mask = uint32(0x0000ffff)
	markVal &^= low16Mask
	markMask &^= low16Mask
	if markMask == 0 {
		markMask = DefaultAppQoSMarkMask
	}
	masked := markVal & markMask
	if masked == 0 {
		masked = v6LeashDefaultMark & markMask
	}

	hncDir := ""
	if len(optHNCDir) > 0 {
		hncDir = optHNCDir[0]
	}
	leafSpec := resolveTier3LeafQdiscSpec(hncDir, false, rateKbps)
	targets := []struct {
		dev    string
		leafID string
	}{
		{dev: iface, leafID: "9990:"},
	}
	if hasIFB {
		targets = append(targets, struct {
			dev    string
			leafID string
		}{dev: "ifb0", leafID: "9991:"})
	}
	var lines []string
	for _, tg := range targets {
		if enable {
			lines = append(lines,
				fmt.Sprintf("class replace dev %s parent 1:1 classid 1:9990 htb rate %dkbit ceil %dkbit burst 16k cburst 16k prio 7 quantum 1514", tg.dev, rateKbps, rateKbps),
				fmt.Sprintf("qdisc replace dev %s parent 1:9990 handle %s %s", tg.dev, tg.leafID, leafSpec),
				fmt.Sprintf("filter replace dev %s parent 1: protocol ip prio 6 handle 0x%x/0x%x fw flowid 1:9990", tg.dev, masked, markMask),
				fmt.Sprintf("filter replace dev %s parent 1: protocol ipv6 prio 7 handle 0x%x/0x%x fw flowid 1:9990", tg.dev, masked, markMask),
			)
		} else {
			if masked != 0 {
				lines = append(lines,
					fmt.Sprintf("filter del dev %s parent 1: protocol all prio 6 handle 0x%x/0x%x fw", tg.dev, masked, markMask),
					fmt.Sprintf("filter del dev %s parent 1: protocol ip prio 6 handle 0x%x/0x%x fw", tg.dev, masked, markMask),
					fmt.Sprintf("filter del dev %s parent 1: protocol ipv6 prio 7 handle 0x%x/0x%x fw", tg.dev, masked, markMask),
				)
			}
			lines = append(lines,
				fmt.Sprintf("qdisc del dev %s parent 1:9990 handle %s", tg.dev, tg.leafID),
				fmt.Sprintf("class del dev %s parent 1:1 classid 1:9990", tg.dev),
			)
		}
	}
	return lines
}

// ── 辅助换算函数 ─────────────────────────────────────────────────────────────

func kbpsToBytesPerSec(kbps int) uint64 {
	if kbps <= 0 {
		return 0
	}
	bps := (uint64(kbps) * 1000) / 8
	if bps == 0 {
		return 1
	}
	return bps
}

func effectiveRootRateKbps(configuredKbps int) int {
	if configuredKbps > 0 {
		return configuredKbps
	}
	return dpDefaultRootRateKbp
}

func effectiveRootRateBps(configuredKbps int) uint64 {
	if configuredKbps > 0 {
		return kbpsToBytesPerSec(configuredKbps)
	}
	return DefaultHTBRootRateBps
}

func resolveOrthogonalFilterMask(markVal, preferredMask uint32) uint32 {
	const low16Mask = uint32(0x0000ffff)
	// 严禁任何过滤器掩码或标记值侵占低 16 位 (Android netd netId 保护区)
	markVal &^= low16Mask
	if preferredMask != 0 && (preferredMask&low16Mask) == 0 && (markVal&preferredMask) == markVal && (markVal&preferredMask) != 0 {
		return preferredMask
	}
	if markVal != 0 {
		// 按正交位域反推完整掩码, 严禁直接返回 markVal (防止 0x01000000/0x01000000 误匹配超集 0x03000000)
		var inferred uint32
		if (markVal & DefaultDevMarkMask) != 0 {
			inferred |= DefaultDevMarkMask
		}
		if (markVal & DefaultAppQoSMarkMask) != 0 {
			inferred |= DefaultAppQoSMarkMask
		}
		if (markVal & DefaultAppLimitMarkMask) != 0 {
			inferred |= DefaultAppLimitMarkMask
		}
		if inferred != 0 {
			return inferred
		}
		return DefaultConnmarkMask
	}
	if preferredMask != 0 && (preferredMask&low16Mask) == 0 {
		return preferredMask
	}
	return DefaultAppQoSMarkMask
}

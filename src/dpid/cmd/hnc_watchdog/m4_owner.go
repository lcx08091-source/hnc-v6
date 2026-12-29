// m4_owner.go — 设备发现写者(v5.31 迁移 M4 方案 A 起; v5.33 起唯一一份)。
//
// v5.31–v5.32 有两个写者: hotspotd(C)与本看门狗(Go), 开关 data/m4_owner 决定
// 谁写 data/devices.json, 另有影子比对(m4_shadow.go)和只写 run/devices.go.json 的
// 演练写者。v5.33 起 C 版发现删除(hotspotd 只剩硬件加速兜底和控制接口), 这里是唯一
// 的写者: 热点开着就跑, 关了就停。开关、切换、纠偏、影子、演练都已删; 旧版本留下的
// data/m4_owner / run/m4_owner.current / run/wd_m4_drill 不再读(post-fs-data 清掉)。
//
// 写节奏沿用 hotspotd rc30.9 的 sub-second de-bounce: 距上次写 ≥500ms 的首个事件
// 立即写; 否则等合并窗口(200ms 无新事件)或 30s 兜底; 距上次写 <200ms 硬限速不写。
// 内容没变不写。rx/tx 在写前读取两族计数，必要时调用 ./bin/iptables_manager.sh stats_all。
// 五秒缓存期内或证据不完整时，只为归属未变的设备沿用上次可信读数。
// WebUI 活跃且仍有有效地址时，邻居没有变化也按五秒间隔补采，供实时速率差分。
//
// v6.0 RC2 加固:
//   - 纯 Go 2s 进程组超时流式解析 iptables/ip6tables -nvxL HNC_STATS(兼容 legacy 9 列与
//     iptables-nft 8 列) + stats_v6_map / stats_v6_retired 聚合, 消灭每 5s 约 90 子进程风暴;
//   - writeDevicesAtomic 写完 data/devices.json 后同步原子写出 run/devices.flat;
//   - 生产默认 dumpIfFn 内置 SELinux AF_NETLINK 权限受限时的 /proc/net/arp 兜底, 主循环与
//     订阅重连遇权限错误退避 30s 并去重日志, 消灭 1Hz AVC 审计风暴;
//   - m4_go_write.log 封顶 256 KiB, 防止撑爆 32M tmpfs。
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hnc.io/dpid/devname"
	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
	"hnc.io/dpid/runfs"
	"hnc.io/dpid/safeexec"
)

const (
	m4DevicesLimit       = 4 << 20
	m4WriteHardRateMS    = 200              // 距上次写 <200ms 永不写(rc30.9 硬限速)
	m4IdleTickMS         = 500              // v5.32 T4: 空闲(无 dirty/待解析名字/在途解析)时主循环 500ms 醒一次(REFRESH 要在 1 秒内响应)
	m4WriteIdleMS        = 500              // 空闲后首事件立即写(rc30.9)
	m4WriteMergeMS       = 200              // 合并窗口: 200ms 无新事件(rc30.9)
	m4WriteMaxDirtyMS    = 30000            // dirty 兜底 30s(rc30.9)
	m4StatsTTL           = 5 * time.Second  // 流量字节 5s TTL(C update_traffic_stats)
	m4StatsTimeout       = 3 * time.Second  // 脚本兜底超时 hnc_run_cmd_timeout(..., 3000)
	m4IptablesTimeout    = 2 * time.Second  // 纯 Go 单次 iptables/ip6tables 进程组硬超时
	m4FullSyncEvery      = 30 * time.Second // 全量 dump 兜底(WORK T1)
	m4NonceMax           = 64               // run/devices.refresh 里 nonce 的长度上限
	m4GoWriteLogMaxBytes = 256 << 10        // m4_go_write.log 256 KiB 封顶(防撑爆 32M tmpfs)
)

// 路径与策略做成变量(单测重定向到临时目录)。
var (
	m4DevicesJSON  = dataDir + "/devices.json"        // 输出(唯一写者)
	m4DevicesTmpGo = dataDir + "/devices.json.tmp.go" // 临时文件
	m4DevicesFlat  = runDir + "/devices.flat"         // 同步原子写出的三列纯文本(<mac>\t<ipv4>\t<iface>)
	// v5.31 T4 / v5.33: 「立刻扫一次」的请求与回执(见文件头)。
	m4RefreshFile    = runDir + "/devices.refresh"
	m4RefreshAckFile = runDir + "/devices.refresh.ack"
	// v5.31 T5: 写出日志(每写一行时间戳; 排查「谁在什么时候写了 devices.json」)。
	m4GoWriteLog = runDir + "/m4_go_write.log"

	// v5.31 T2 / v6.0 RC2: devname 解析用到的路径(devname.Resolver 的注入字段)。
	m4NamesPath     = dataDir + "/device_names.json"
	m4DevIDPath     = runDir + "/dpi_devid.json"
	m4CachePath     = dataDir + "/hostname_cache.json"
	m4OverridesPath = dataDir + "/oui_overrides.json"
	m4MDNSBin       = binDir + "/mdns_resolve"

	// 双栈 IPv6 流量归属与退役临时地址结转文件(由 ensure_stats_online 维护, 纯 Go 流量统计只读聚合)。
	m4StatsV6Map     = runDir + "/stats_v6_map"
	m4StatsV6Retired = runDir + "/stats_v6_retired"

	// SELinux 拦截 AF_NETLINK 时的 /proc/net/arp 兜底与退避参数。
	m4ProcNetARP      = "/proc/net/arp"
	m4NetlinkDumpIfFn = neigh.DumpIf
	m4PermErrBackoff  = 30 * time.Second

	m4ReconnectBaseBackoff = time.Second
	m4ReconnectMaxBackoff  = 30 * time.Second
	m4StopWaitMax          = 2500 * time.Millisecond
)

// 看门狗动作 / 自检可见(actionstats 带出)。
var (
	m4GoWrites     atomic.Uint64
	m4GoWriteFails atomic.Uint64
)

// m4WriterStats 供 actionstats.snapshot 带出(写出次数 / 失败次数)。
func m4WriterStats() (writes, fails uint64) {
	return m4GoWrites.Load(), m4GoWriteFails.Load()
}

// wdActionsM4WriterExtra actionstats.snapshot 带出的设备发现字段(测试可替换)。
var wdActionsM4WriterExtra = m4WriterStats

// ─── 写者生命周期 ──────────────────────────────────────────────────

type m4WriterMgr struct {
	mu     sync.Mutex
	runner *m4GoRunner
}

var (
	m4Writer             = &m4WriterMgr{}
	newM4RunnerFn        = newM4GoRunner
	m4WriteMu            sync.Mutex
	m4CurrentWriteGen    uint64
	errM4StaleGen        = errors.New("m4_owner: stale runner generation")
	errM4SnapshotChanged = errors.New("刷新后设备表已变更")
)

func isWatchdogStopping() bool {
	select {
	case <-stopCh:
		return true
	default:
		return false
	}
}

// tick 主循环每轮调用(热点 ACTIVE 时 iface 非空): 起 / 换网卡重起 / 停写者并幂等归零在线态。
func (m *m4WriterMgr) tick(iface string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if iface == "" {
		m.stopGoRunnerWithModeLocked("热点未激活", true)
		clearOnlineDevicesIfNonEmpty()
		return
	}
	m.ensureGoRunnerLocked(iface)
}

// hotspotDown 热点没开(主循环探测失败 / PENDING / 退出)时调: 停写者并幂等归零非空在线态(待机已空则零写盘)。
func (m *m4WriterMgr) hotspotDown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	// 若看门狗自身收到信号退出(onExit)且热点仍处于 ACTIVE, 保留最后一次脏数据补写而不抹空在线态;
	// 其余所有关热点 / PENDING 路径均幂等归零非空在线态。
	clearOnline := !(isWatchdogStopping() && readState().kind == stateActive)
	m.stopGoRunnerWithModeLocked("热点未激活", clearOnline)
	if clearOnline {
		clearOnlineDevicesIfNonEmpty()
	}
}

// ─── Go 写者运行器 ────────────────────────────────────────────────

// m4NeighSource 订阅源(neigh.Sub 满足; 单测注入假实现)。
type m4NeighSource interface {
	Read() ([]neigh.Entry, error)
	Close() error
}

type m4GoRunner struct {
	// v5.32 T4: 主循环醒来次数(严格置于 offset 0 保 32 位 ARM 原子对齐)
	tickN atomic.Int64

	iface      string
	ifIdx      int
	stopCh     chan struct{}
	doneCh     chan struct{}
	stopCtx    context.Context
	stopCancel context.CancelFunc
	table      *devscan.Table

	// v5.31 T2: devname 全链解析(手动 → dpi_devid → DHCP → mDNS → 缓存 → 厂商 → MAC)。
	resolver *devname.Resolver

	// 名字解析钩子(测试注入; 生产在 newM4GoRunner 里由 resolver 提供)
	hooks struct {
		Fast func(mac string) (hostname, src string)
		Full func(mac, ip string) (hostname, src string)
	}

	// 注入点(单测替换)
	subscribeFn func() (m4NeighSource, error)
	dumpIfFn    func(int) ([]neigh.Entry, error)
	ifIndexFn   func(string) (int, error)
	statsOwners devscan.StatsOwners // 仅写者使用，与 lastStatsMap 同时更新
	statsCmdFn  func() (map[string][2]int64, error)
	statsFn     func() (map[string][2]int64, error) // 单测可选覆写钩子别名
	blacklistFn func() map[string]bool

	arpFallbackMu    sync.Mutex
	netlinkDenyUntil time.Time
	lastArpFallback  string

	// 新增字段一律置于结构体尾部(无 64 位原子字段, 严守 32 位 ARMv7 8 字节原子对齐铁律)
	atomicIfIdx            atomic.Int32
	clearOnStop            atomic.Bool
	stopMu                 sync.Mutex
	writeGen               uint64
	resyncCh               chan struct{}
	hadClients             bool         // 上一次成功落盘的在线状态，由 m4WriteMu 保护
	jsonSource, flatSource os.FileInfo  // 两表均已提交的代次，由 m4WriteMu 保护
	alertSyncIndex         atomic.Int32 // 最近完整同步的 ifindex，失败则暂停设备通知
	statsV6Paired          atomic.Bool  // 本轮热点是否已读到成对发布的 IPv6 结转文件
	nextStatsPoll          time.Time    // 仅写者使用，补采失败也要限频，不改上次成功采样时间
}

// 写盘和刷新回执分别退避，设备表成功时不重复采集来弥补回执故障。
type m4Retry struct {
	at    time.Time
	delay time.Duration
}

func (b *m4Retry) fail() {
	b.delay = min(max(2*b.delay, time.Second), 30*time.Second)
	b.at = time.Now().Add(b.delay)
}

func m4NextTickMS(dirty, hasPending, resolving bool) time.Duration {
	if dirty || hasPending || resolving {
		return m4WriteHardRateMS * time.Millisecond
	}
	return m4IdleTickMS * time.Millisecond
}

// newM4GoRunner 生产构造: 真订阅 / 真 dump(含 /proc/net/arp 兜底) / 纯 Go 流量统计。
func newM4GoRunner(iface string) *m4GoRunner {
	stopCtx, stopCancel := context.WithCancel(context.Background())
	m4WriteMu.Lock()
	m4CurrentWriteGen++
	gen := m4CurrentWriteGen
	m4WriteMu.Unlock()
	r := &m4GoRunner{
		iface:      iface,
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
		writeGen:   gen,
		resyncCh:   make(chan struct{}, 1),
	}
	r.subscribeFn = func() (m4NeighSource, error) { return neigh.Subscribe() }
	r.dumpIfFn = r.defaultDumpIf
	r.ifIndexFn = func(name string) (int, error) {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			return 0, err
		}
		return ifi.Index, nil
	}
	r.statsCmdFn = r.collectStats
	r.blacklistFn = readBlacklist
	r.resolver = &devname.Resolver{
		NamesPath:     m4NamesPath,
		DevIDPath:     m4DevIDPath,
		CachePath:     m4CachePath,
		OverridesPath: m4OverridesPath,
		MDNSBin:       m4MDNSBin,
	}
	r.table = devscan.NewTable(iface, 0)
	r.applyHooks()
	return r
}

// applyHooks 名字解析钩子注入(T2: devname 全链; 测试可整体替换)。
func (r *m4GoRunner) applyHooks() {
	fast, full := r.hooks.Fast, r.hooks.Full
	if fast == nil && r.resolver != nil {
		res := r.resolver
		fast = func(mac string) (string, string) {
			if hn, ok := devname.LookupManual(mac, res.NamesPath); ok {
				return hn, "manual"
			}
			return devname.MACFallback(mac), "mac"
		}
	}
	if full == nil && r.resolver != nil {
		res := r.resolver
		ctx := r.stopCtx
		if ctx == nil {
			ctx = context.Background()
		}
		full = func(mac, ip string) (string, string) {
			return res.LookupContext(ctx, mac, ip)
		}
	}
	if fast == nil {
		fast = func(mac string) (string, string) { return macFallback(mac), "mac" }
	}
	if full == nil {
		full = func(mac, ip string) (string, string) { return fast(mac) }
	}
	r.table.Fast = fast
	r.table.Full = full
	if r.table.Quiet == nil {
		r.table.Quiet = func() bool {
			s := actSnapshotFn()
			return s.OK && s.Quiet
		}
	}
}

func (r *m4GoRunner) start() {
	if r.ifIndexFn != nil {
		if idx, err := r.ifIndexFn(r.iface); err == nil {
			r.ifIdx = idx
		}
	}
	r.atomicIfIdx.Store(int32(r.ifIdx))
	if r.table != nil {
		r.table.SetIface(r.iface, r.ifIdx)
	}
	go r.run()
}

func (r *m4GoRunner) triggerResync() {
	if r == nil || r.resyncCh == nil {
		return
	}
	select {
	case r.resyncCh <- struct{}{}:
	default:
	}
}

// syncIfaceIndex 线程安全探测并原子同步同名热点口重建后的新 ifindex:
// 仅更新 atomicIfIdx(atomic.Int32) 与带互斥锁的 table.SetIface, 严禁跨协程改非原子 r.ifIdx。
func (r *m4GoRunner) syncIfaceIndex() (curIdx int, changed bool) {
	if r == nil {
		return 0, false
	}
	prev := int(r.atomicIfIdx.Load())
	if r.ifIndexFn == nil {
		return prev, false
	}
	idx, err := r.ifIndexFn(r.iface)
	if err != nil || idx <= 0 {
		// 订阅仍按已知编号过滤，完整补扫却不能把旧接口上的空表当成撤址证据。
		return 0, false
	}
	if idx == prev {
		return idx, false
	}
	r.atomicIfIdx.Store(int32(idx))
	if r.table != nil {
		r.table.SetIface(r.iface, idx)
	}
	logf("m4_owner: 热点网卡重建 %s ifindex=%d", r.iface, idx)
	return idx, true
}

// 手动刷新、例行补扫和地址复核共用成功条件。读错、接口换代都不能提交空表。
func (r *m4GoRunner) syncNeighbors(now time.Time) (int, bool, error) {
	idx, _ := r.syncIfaceIndex()
	if idx == 0 {
		return 0, false, errors.New("无法确认热点接口编号")
	}
	es, err := r.dumpIfFn(idx)
	if err != nil {
		return 0, false, err
	}
	changed, current := r.table.FullSyncIf(idx, es, now)
	if !current {
		return 0, false, errors.New("读取邻居表期间热点接口已重建")
	}
	return idx, changed, nil
}

// Stop 幂等停止运行器: 先调 stopCancel() 立即中断在途子进程与阻塞解析, 再关闭 stopCh。
func (r *m4GoRunner) Stop() {
	if r == nil {
		return
	}
	if r.stopCancel != nil {
		r.stopCancel()
	}
	r.stopMu.Lock()
	defer r.stopMu.Unlock()
	if r.stopCh != nil {
		select {
		case <-r.stopCh:
		default:
			close(r.stopCh)
		}
	}
}

func (m *m4WriterMgr) ensureGoRunnerLocked(iface string) {
	if m.runner != nil && m.runner.iface == iface {
		select {
		case <-m.runner.doneCh:
			// 旧写者已退出, 置空重建以恢复首屏与持续刷新
			m.runner = nil
		default:
			if _, changed := m.runner.syncIfaceIndex(); changed {
				m.runner.triggerResync()
			}
			return
		}
	}
	m.stopGoRunnerWithModeLocked("网卡变了", false)
	r := newM4RunnerFn(iface)
	m.runner = r
	r.start()
}

func (m *m4WriterMgr) stopGoRunnerLocked(reason string) {
	m.stopGoRunnerWithModeLocked(reason, false)
}

func (m *m4WriterMgr) stopGoRunnerWithModeLocked(reason string, clearOnline bool) {
	if m.runner == nil {
		return
	}
	r := m.runner
	if clearOnline {
		r.clearOnStop.Store(true)
	}
	logf("m4_owner: 停 Go 写者(%s)", reason)
	r.Stop()
	tmr := time.NewTimer(m4StopWaitMax)
	defer tmr.Stop()
	select {
	case <-r.doneCh: // 等它当前这次写完
	case <-tmr.C:
		logf("m4_owner: 停 Go 写者等待超时(%v), 推进写代际锁拦截旧运行器残留写盘", m4StopWaitMax)
	}
	m4WriteMu.Lock()
	if m4CurrentWriteGen <= r.writeGen {
		m4CurrentWriteGen = r.writeGen + 1
		offloadFirstClient.Store(false)
	}
	m4WriteMu.Unlock()
	m.runner = nil
}

// run 主循环: 订阅事件 + 200ms tick(去抖 / 30s 全量 + 离线检查 /
// 1s pending 派发)。退出前把 dirty 的内容补写一次(对齐 C 关机行为)。
func (r *m4GoRunner) run() {
	defer close(r.doneCh)
	if r.stopCancel != nil {
		defer r.stopCancel()
	}
	if r.atomicIfIdx.Load() == 0 && r.ifIdx > 0 {
		r.atomicIfIdx.Store(int32(r.ifIdx))
	}
	bootAt := time.Now()
	monoMs := func() int64 {
		d := time.Since(bootAt).Milliseconds()
		if d < 0 {
			return 1
		}
		return 1 + d
	}
	events := make(chan []neigh.Entry, 64)
	resyncCh := r.resyncCh
	if resyncCh == nil {
		resyncCh = make(chan struct{}, 1)
	}
	var (
		subMu        sync.Mutex
		stopping     bool
		closeSub     func()
		readWG       sync.WaitGroup
		needResync   bool
		checkRemoval bool // 最后一个候选被回收，合并为一次复核，不单独加速空闲节拍
	)
	bindSub := func(src m4NeighSource) (func(), bool) {
		once := sync.OnceFunc(func() { _ = src.Close() })
		subMu.Lock()
		if stopping {
			subMu.Unlock()
			once()
			return once, false
		}
		closeSub = once
		subMu.Unlock()
		return once, true
	}
	stopSub := func() {
		subMu.Lock()
		stopping = true
		fn := closeSub
		closeSub = nil
		subMu.Unlock()
		if fn != nil {
			fn()
		}
	}
	isStopping := func() bool {
		subMu.Lock()
		s := stopping
		subMu.Unlock()
		return s
	}
	triggerResync := func() {
		select {
		case resyncCh <- struct{}{}:
		default:
		}
	}

	initSrc, err := r.subscribeFn()
	initSubErrMsg := ""
	if err != nil {
		initSubErrMsg = err.Error()
		logf("m4_owner: 初始订阅邻居表失败: %v(转入后台退避重连 + 全量兜底)", err)
	}
	readWG.Add(1)
	go func(src m4NeighSource, initErr error, firstErrMsg string) {
		defer readWG.Done()
		var closeCurr func()
		if src != nil {
			var ok bool
			closeCurr, ok = bindSub(src)
			if !ok {
				return
			}
		}
		defer func() {
			if closeCurr != nil {
				closeCurr()
			}
			subMu.Lock()
			closeSub = nil
			subMu.Unlock()
		}()

		backoff := m4ReconnectBaseBackoff
		if isNetlinkPermErr(initErr) {
			backoff = m4PermErrBackoff
		}
		lastSubErrMsg := firstErrMsg
		var lastEnobufsLog time.Time
		var lastIdxProbe time.Time
		for {
			select {
			case <-r.stopCh:
				return
			default:
			}
			if isStopping() {
				return
			}
			if src == nil {
				wait := backoff
				if backoff < m4ReconnectMaxBackoff {
					backoff *= 2
					if backoff > m4ReconnectMaxBackoff {
						backoff = m4ReconnectMaxBackoff
					}
				}
				tmr := time.NewTimer(wait)
				select {
				case <-tmr.C:
				case <-r.stopCh:
					tmr.Stop()
					return
				}
				if isStopping() {
					return
				}
				next, sErr := r.subscribeFn()
				if sErr != nil {
					if isNetlinkPermErr(sErr) {
						backoff = m4PermErrBackoff
					}
					if msg := sErr.Error(); msg != lastSubErrMsg {
						lastSubErrMsg = msg
						logf("m4_owner: 重连邻居表订阅失败(wait=%v): %v", wait, sErr)
					}
					continue
				}
				lastSubErrMsg = ""
				var ok bool
				closeCurr, ok = bindSub(next)
				if !ok {
					return
				}
				src = next
				logf("m4_owner: 邻居表订阅已恢复, 触发全量重同步")
				triggerResync()
			}

			es, rErr := src.Read()
			if rErr != nil {
				select {
				case <-r.stopCh:
					return
				default:
				}
				if isStopping() {
					return
				}
				if errors.Is(rErr, syscall.ENOBUFS) {
					if now := time.Now(); now.Sub(lastEnobufsLog) >= 5*time.Second {
						lastEnobufsLog = now
						logf("m4_owner: 邻居订阅缓冲区溢出(ENOBUFS), 原位触发 1Hz 全量重同步")
					}
					triggerResync()
					tmr := time.NewTimer(100 * time.Millisecond)
					select {
					case <-tmr.C:
					case <-r.stopCh:
						tmr.Stop()
						return
					}
					continue
				}
				logf("m4_owner: 邻居订阅读取异常: %v(关闭旧连接并退避重连)", rErr)
				closeCurr()
				subMu.Lock()
				closeSub = nil
				subMu.Unlock()
				src, closeCurr = nil, nil
				if isNetlinkPermErr(rErr) {
					backoff = m4PermErrBackoff
				}
				continue
			}
			backoff = m4ReconnectBaseBackoff
			hotIdx := int(r.atomicIfIdx.Load())
			needProbe := hotIdx <= 0
			if !needProbe {
				for _, e := range es {
					if e.IfIndex > 0 && e.IfIndex != hotIdx {
						needProbe = true
						break
					}
				}
			}
			if needProbe && (lastIdxProbe.IsZero() || time.Since(lastIdxProbe) >= 500*time.Millisecond) {
				lastIdxProbe = time.Now()
				if curIdx, changed := r.syncIfaceIndex(); curIdx > 0 {
					hotIdx = curIdx
					if changed {
						triggerResync()
					}
				}
			}
			es = filterHotspotNeighEvents(es, hotIdx)
			if len(es) == 0 {
				continue
			}
			select {
			case events <- es:
			case <-r.stopCh:
				return
			}
		}
	}(initSrc, err, initSubErrMsg)

	var (
		dirty           bool
		firstDirtyMs    int64 // 首次 dirty 的毫秒时刻(0 = 无)
		lastEventMs     int64
		lastWriteMs     int64
		lastWritten     []byte
		lastStatsAt     time.Time
		lastStatsMap    = map[string][2]int64{}
		lastSync        time.Time
		lastSyncAttempt time.Time
		syncRetryWait   = time.Second
		lastDumpErrMsg  string
		initialWritten  bool
		lastPending     time.Time
		inFlightMu      sync.Mutex
		inFlight        = map[string]bool{}
		resolved        = make(chan struct{}, 1)
		resolveWG       sync.WaitGroup
	)
	markDirty := func() {
		dirty = true
		lastEventMs = monoMs()
		if firstDirtyMs == 0 {
			firstDirtyMs = lastEventMs
		}
	}
	var writeRetry, ackRetry m4Retry
	period := m4WriteHardRateMS * time.Millisecond
	tick := time.NewTicker(period)
	defer tick.Stop()
	retune := func(onlyFaster bool) {
		inFlightMu.Lock()
		n := len(inFlight)
		inFlightMu.Unlock()
		want := m4NextTickMS((dirty && writeRetry.at.IsZero()) || needResync, r.table.HasPendingAt(time.Now()), n > 0)
		if want == period || (onlyFaster && want > period) {
			return
		}
		tick.Reset(want)
		period = want
	}
	var (
		lastRefreshNano     int64
		lastRefreshNonce    string
		hasInitRefresh      bool
		lastRefreshTryAt    time.Time
		lastRefreshTryNano  int64
		lastRefreshTryNonce string
	)
	if fi, err := os.Lstat(m4RefreshFile); err == nil && runfs.ValidRegular(fi) {
		reqNonce := readNonce(m4RefreshFile)
		ackNonce := readNonce(m4RefreshAckFile)
		// 仅当该请求已被回执(或无 nonce 的旧 touch 残留)才记为已消费,
		// 防止写者刚启动时吞掉 UI/scan 已写入的首屏刷新请求。
		if reqNonce == "" || reqNonce == ackNonce {
			hasInitRefresh = true
			lastRefreshNano = fi.ModTime().UnixNano()
			lastRefreshNonce = reqNonce
		}
	}
	sendAck := func(nonce string, modNano int64) {
		ackRetry.at = time.Time{}
		if nonce != "" {
			if err := r.ackRefresh(nonce, modNano); err != nil {
				if errors.Is(err, errM4SnapshotChanged) {
					// 已发布的表丢失或换代，不可只补发凭据。让原请求重新采集并发布。
					hasInitRefresh = false
					writeRetry.fail()
					logf("m4_owner: %v，%v 后恢复设备表", err, writeRetry.delay)
					return
				}
				ackRetry.fail()
				logf("m4_owner: 写刷新回执失败，%v 后重试: %v", ackRetry.delay, err)
				return
			}
		}
		ackRetry = m4Retry{}
	}
	refreshDue := func(now time.Time) (nonce string, modNano int64, due bool) {
		if now.Before(writeRetry.at) {
			return "", 0, false
		}
		fi, err := os.Lstat(m4RefreshFile)
		if err != nil || !runfs.ValidRegular(fi) || fi.Size() > 128 {
			return "", 0, false
		}
		modNano = fi.ModTime().UnixNano()
		curNonce := readNonce(m4RefreshFile)
		if hasInitRefresh && modNano == lastRefreshNano && curNonce == lastRefreshNonce {
			if !ackRetry.at.IsZero() && !now.Before(ackRetry.at) {
				sendAck(curNonce, modNano)
			}
			return "", 0, false
		}
		ackRetry = m4Retry{}
		if modNano == lastRefreshTryNano && curNonce == lastRefreshTryNonce &&
			!lastRefreshTryAt.IsZero() && now.Sub(lastRefreshTryAt) < time.Second {
			return "", 0, false
		}
		lastRefreshTryAt = now
		lastRefreshTryNano = modNano
		lastRefreshTryNonce = curNonce
		return curNonce, modNano, true
	}

	for {
		ticked := false
		select {
		case <-r.stopCh:
			if r.stopCancel != nil {
				r.stopCancel()
			}
			stopSub()
			readWG.Wait()
			resolveWG.Wait()
			select {
			case <-resolved:
				dirty = true
			default:
			}
			if dirty && !r.clearOnStop.Load() {
				lastWritten, _ = r.writeOutErr(lastWritten, &lastStatsAt, &lastStatsMap, false)
			}
			return
		case <-resyncCh:
			needResync = true
		case <-resolved:
			markDirty()
		case es := <-events:
			curIdx := int(r.atomicIfIdx.Load())
			if curIdx == 0 {
				curIdx, _ = r.syncIfaceIndex()
			}
			if curIdx != 0 {
				changed := false
				for _, e := range es {
					if e.IfIndex > 0 && e.IfIndex != curIdx {
						if nextIdx, upd := r.syncIfaceIndex(); upd && nextIdx > 0 {
							curIdx = nextIdx
						}
					}
					update, recheck := r.table.ApplyEvent(e, time.Now())
					if update || recheck {
						// 复核前也要发布统计缺测，不能让旧字节留到下一次成功扫描。
						changed = true
					}
					checkRemoval = checkRemoval || recheck
				}
				// 同批次或等待期间已经恢复的地址不再触发额外补扫。
				checkRemoval = checkRemoval && r.table.NeedsIPv4Check()
				if changed {
					markDirty()
				}
			}
		case <-tick.C:
			ticked = true
			r.tickN.Add(1)
			now := time.Now()
			if nonce, modNano, due := refreshDue(now); due {
				curIdx, _, dumpErr := r.syncNeighbors(now)
				if dumpErr != nil {
					r.alertSyncIndex.Store(0)
				} else {
					r.alertSyncIndex.Store(int32(curIdx))
					r.table.EvictOffline(now)
					var writeErr error
					lastWritten, writeErr = r.writeOutErr(lastWritten, &lastStatsAt, &lastStatsMap, true)
					needResync = false
					checkRemoval = false
					lastSync = now
					lastSyncAttempt = now
					if writeErr != nil {
						writeRetry.fail()
						markDirty()
					} else {
						writeRetry = m4Retry{}
						dirty = false
						firstDirtyMs = 0
						lastWriteMs = monoMs()
						initialWritten = true
						hasInitRefresh = true
						lastRefreshNano = modNano
						lastRefreshNonce = nonce
						sendAck(nonce, modNano)
					}
				}
			}
			syncDue := false
			if lastSync.IsZero() {
				syncDue = lastSyncAttempt.IsZero() || now.Sub(lastSyncAttempt) >= syncRetryWait
			} else if now.Sub(lastSync) >= m4FullSyncEvery {
				syncDue = now.Sub(lastSyncAttempt) >= syncRetryWait
			} else if (needResync || checkRemoval) && now.Sub(lastSync) >= time.Second {
				syncDue = now.Sub(lastSyncAttempt) >= syncRetryWait
			}
			if syncDue {
				// 一次性复核失败时保留展示地址，等待常规补扫，避免持续快拍重试。
				checkRemoval = false
				lastSyncAttempt = now
				var synced int32
				curIdx, changed, dumpErr := r.syncNeighbors(now)
				if dumpErr == nil {
					needResync = false
					lastSync = now
					syncRetryWait = time.Second
					lastDumpErrMsg = ""
					synced = int32(curIdx)
					if changed || !initialWritten || r.alertSyncIndex.Load() != synced {
						markDirty()
					}
				} else if isNetlinkPermErr(dumpErr) {
					syncRetryWait = m4PermErrBackoff
					if msg := dumpErr.Error(); msg != lastDumpErrMsg {
						lastDumpErrMsg = msg
						logf("m4_owner: 邻居表全量同步受限(退避 %v): %v", m4PermErrBackoff, dumpErr)
					}
				} else {
					syncRetryWait = time.Second
				}
				r.alertSyncIndex.Store(synced)
				if r.table.EvictOffline(now) > 0 {
					dirty = true
					if firstDirtyMs == 0 {
						firstDirtyMs = monoMs()
					}
				}
			}
			if now.Sub(lastPending) >= time.Second {
				lastPending = now
				if r.atomicIfIdx.Load() == 0 {
					r.syncIfaceIndex()
				}
				if job, ok := r.table.PendingResolution(now); ok {
					mac := job.MAC
					inFlightMu.Lock()
					busy := inFlight[mac]
					if !busy {
						inFlight[mac] = true
					}
					inFlightMu.Unlock()
					if !busy {
						resolveWG.Add(1)
						go func(job devscan.Resolution) {
							mac, ip := job.MAC, job.IP
							defer resolveWG.Done()
							defer func() {
								inFlightMu.Lock()
								delete(inFlight, mac)
								inFlightMu.Unlock()
							}()
							hn, src := r.table.Full(mac, ip)
							if r.stopCtx != nil && r.stopCtx.Err() != nil && r.hooks.Full == nil {
								return
							}
							// 慢查询期间用户可能刚保存了备注，不要用旧结果改回去或写入缓存。
							if r.hooks.Full == nil && r.resolver != nil && src != "manual" {
								if name, ok := devname.LookupManual(mac, r.resolver.NamesPath); ok {
									hn, src = name, "manual"
								}
							}
							changed, accepted := r.table.CommitResolution(job, hn, src, time.Now())
							if !accepted {
								return
							}
							if changed {
								select {
								case resolved <- struct{}{}:
								default:
								}
							}
							if r.resolver != nil && r.hooks.Full == nil {
								r.resolver.Remember(mac, hn, src)
								if err := r.resolver.CacheSave(); err != nil {
									logf("m4_owner: hostname_cache 落盘失败: %v", err)
								}
							}
						}(job)
					}
				}
			}
			// 正常事件与手动刷新优先。稳定邻居也需要第二份计数，复用原节拍、合并和去重路径。
			if initialWritten && !dirty && !now.Before(writeRetry.at) && !now.Before(r.nextStatsPoll) {
				r.nextStatsPoll = now.Add(m4StatsTTL)
				if r.table.Count() > 0 {
					s := actSnapshotFn()
					if s.OK && s.Hotspot && s.WebUI && s.Clients > 0 && len(r.table.SnapshotStatsOwners()) > 0 {
						markDirty()
					}
				}
			}
			if dirty && !now.Before(writeRetry.at) {
				if nowMs := monoMs(); m4ShouldWrite(firstDirtyMs, lastEventMs, lastWriteMs, nowMs) {
					var writeErr error
					lastWritten, writeErr = r.writeOutErr(lastWritten, &lastStatsAt, &lastStatsMap, false)
					if writeErr != nil {
						writeRetry.fail()
					} else {
						writeRetry = m4Retry{}
						dirty = false
						firstDirtyMs = 0
						lastWriteMs = monoMs()
						initialWritten = true
					}
				}
			}
		}
		retune(!ticked)
	}
}

// filterHotspotNeighEvents 在订阅读协程按动态原子热点 ifIdx(>0)预筛非热点口蜂窝/上游 NDP 事件,
// 空闲时零唤醒主循环, 同时避免内核固定 BPF 在同名热点口重建换 ifindex 后失明。
func filterHotspotNeighEvents(es []neigh.Entry, hotIfIdx int) []neigh.Entry {
	if hotIfIdx <= 0 || len(es) == 0 {
		return es
	}
	n := 0
	for _, e := range es {
		if e.IfIndex == 0 || e.IfIndex == hotIfIdx {
			es[n] = e
			n++
		}
	}
	return es[:n]
}

func (r *m4GoRunner) refreshIface() {
	_, _ = r.syncIfaceIndex()
}

func (r *m4GoRunner) writeOut(lastWritten []byte, lastStatsAt *time.Time, lastStatsMap *map[string][2]int64, force bool) []byte {
	b, _ := r.writeOutErr(lastWritten, lastStatsAt, lastStatsMap, force)
	return b
}

func (r *m4GoRunner) writeOutErr(lastWritten []byte, lastStatsAt *time.Time, lastStatsMap *map[string][2]int64, force bool) ([]byte, error) {
	now := time.Now()
	stopping := r.stopCtx != nil && r.stopCtx.Err() != nil
	if !stopping && (force || now.Sub(*lastStatsAt) >= m4StatsTTL) {
		statsFn := r.statsFn
		if statsFn == nil {
			statsFn = r.statsCmdFn
		}
		if statsFn != nil {
			owners := r.table.SnapshotStatsOwners()
			if s, err := statsFn(); err == nil {
				*lastStatsMap, *lastStatsAt, r.statsOwners = s, now, owners
			}
			r.nextStatsPoll = time.Now().Add(m4StatsTTL)
		}
	}
	b := r.table.RenderObservedJSON(*lastStatsMap, r.blacklistFn(), r.statsOwners)
	if err := r.publishDevices(b, !force && bytes.Equal(b, lastWritten)); err != nil {
		// 失败有可能发生在权威表提交后。不能用新旧任一份缓存跳过下一次恢复。
		return nil, err
	}
	return b, nil
}

func (r *m4GoRunner) writeDevicesAtomic(b []byte) error {
	return r.publishDevices(b, false)
}

func (r *m4GoRunner) currentFilesLocked() bool {
	return r != nil && runfs.StillSource(m4DevicesJSON, r.jsonSource) &&
		(m4DevicesFlat == "" || runfs.StillSource(m4DevicesFlat, r.flatSource))
}

// 代际写锁同时保护权威设备表和派生表。一份被替换、丢失或部分提交时都必须恢复。
func (r *m4GoRunner) publishDevices(b []byte, unchanged bool) error {
	m4WriteMu.Lock()
	defer m4WriteMu.Unlock()
	if r != nil && r.writeGen != 0 && r.writeGen < m4CurrentWriteGen {
		return errM4StaleGen
	}
	if unchanged && r.currentFilesLocked() {
		// A failed dump may have produced this exact table. Once a full
		// resync confirms it, allow alerts without rewriting either file.
		if r.table != nil && (alertLatest.index != r.alertSyncIndex.Load() || !seenFileEqual(alertLatest.source, r.jsonSource)) {
			r.publishAlertsLocked(r.table.SnapshotLastSeen())
		}
		return nil
	}
	var flat []byte
	if m4DevicesFlat != "" && r != nil && r.table != nil {
		flat = r.table.RenderFlat()
	}
	var seen map[string]int64
	track := r != nil && r.table != nil
	if track {
		m4Seen.paths(filepath.Dir(m4DevicesJSON), filepath.Dir(m4RefreshAckFile))
		// 先保护已观测的设备。即使在发布两表之间退出，重启也不会丢失这次观测。
		// 派生记录故障由 update 暂停清理，不能因此阻断在线状态更新。
		seen = r.table.SnapshotLastSeen()
		_ = m4Seen.update(time.Now().Unix(), seenBootSec(), seen, false)
	}
	if err := writeDevicesPayloadLocked(b, flat); err != nil {
		if track {
			m4Seen.suspend(seenBootSec(), err)
		}
		return err
	}
	if r != nil {
		var err error
		r.jsonSource, err = deviceFileInfo(m4DevicesJSON, len(b))
		if err == nil && m4DevicesFlat != "" {
			r.flatSource, err = deviceFileInfo(m4DevicesFlat, len(flat))
		}
		if err != nil {
			m4GoWriteFails.Add(1)
			logf("m4_owner: 设备表提交后核对失败: %v", err)
			return err
		}
	}
	// 仅确认设备表已写入后通知，避免反复刷新流量或名称也唤醒巡检。
	if r != nil && r.table != nil && (r.stopCtx == nil || r.stopCtx.Err() == nil) {
		r.publishAlertsLocked(seen)
		online := r.table.Count() > 0
		if online != r.hadClients {
			r.hadClients = online
			offloadFirstClient.Store(online)
			if online {
				wakeOffloadPlan()
			}
		}
	}
	return nil
}

func deviceFileInfo(path string, size int) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !runfs.ValidRegular(info) || info.Size() != int64(size) {
		return nil, errM4SnapshotChanged
	}
	return info, nil
}

func checkDeviceTarget(path string) error {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !runfs.ValidRegular(fi) {
		return fmt.Errorf("设备文件类型异常 %s", path)
	}
	return nil
}

func writeDevicesPayloadLocked(b, flat []byte) error {
	out := m4DevicesJSON
	if len(b) > m4DevicesLimit || len(flat) > m4DevicesLimit {
		m4GoWriteFails.Add(1)
		return errors.New("设备表超出读取上限")
	}
	if err := checkDeviceTarget(out); err != nil {
		m4GoWriteFails.Add(1)
		logf("m4_owner: %v", err)
		return err
	}
	tmp := fmt.Sprintf("%s.%d.%d", m4DevicesTmpGo, os.Getpid(), wdAtomicSeq.Add(1))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		m4GoWriteFails.Add(1)
		logf("m4_owner: 打开 %s 失败: %v", tmp, err)
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		m4GoWriteFails.Add(1)
		logf("m4_owner: 写 %s 失败: %v", tmp, err)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		m4GoWriteFails.Add(1)
		logf("m4_owner: sync %s 失败: %v", tmp, err)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		m4GoWriteFails.Add(1)
		logf("m4_owner: close %s 失败: %v", tmp, err)
		return err
	}
	m4Log(time.Now().Format("2006-01-02T15:04:05") + ": " + out)
	if err := os.Rename(tmp, out); err != nil {
		_ = os.Remove(tmp)
		m4GoWriteFails.Add(1)
		logf("m4_owner: rename %s 失败: %v", out, err)
		return err
	}
	m4GoWrites.Add(1)
	if m4DevicesFlat != "" {
		return publishDevicesFlatLocked(flat)
	}
	return nil
}

func publishDevicesFlatLocked(flat []byte) error {
	err := checkDeviceTarget(m4DevicesFlat)
	if err == nil {
		err = wdWriteAtomic(m4DevicesFlat, flat, 0644)
	}
	if err != nil {
		m4GoWriteFails.Add(1)
		logf("m4_owner: 写 %s 失败: %v", m4DevicesFlat, err)
	}
	return err
}

func isDevicesJSONAlreadyEmpty(b []byte) bool {
	s := bytes.TrimSpace(b)
	if string(s) == "{}" {
		return true
	}
	if len(s) < 2 || s[0] != '{' {
		return false
	}
	var m map[string]json.RawMessage
	return json.Unmarshal(s, &m) == nil && len(m) == 0
}

// clearOnlineDevicesIfNonEmpty 关热点时由 m4_owner 唯一写者幂等归零非空在线态;
// 若待机已空(文件不存在或已为 "{}" 且 devices.flat 已空)则零写盘。
func clearOnlineDevicesIfNonEmpty() {
	m4WriteMu.Lock()
	defer m4WriteMu.Unlock()
	m4CurrentWriteGen++

	if err := clearDeviceFilesLocked(); err != nil {
		m4Seen.paths(filepath.Dir(m4DevicesJSON), filepath.Dir(m4RefreshAckFile))
		m4Seen.suspend(seenBootSec(), err)
	} else if !isWatchdogStopping() {
		publishAlertsLocked(alertPublication{gen: m4CurrentWriteGen})
	}
}

func clearDeviceFilesLocked() error {
	if m4DevicesJSON != "" {
		b, err := runfs.ReadRegular(m4DevicesJSON, m4DevicesLimit)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil && !isDevicesJSONAlreadyEmpty(b) {
			m4Seen.paths(filepath.Dir(m4DevicesJSON), filepath.Dir(m4RefreshAckFile))
			_ = m4Seen.update(time.Now().Unix(), seenBootSec(), nil, false)
			return writeDevicesPayloadLocked([]byte("{}"), nil)
		}
	}
	if m4DevicesFlat != "" {
		fi, err := os.Lstat(m4DevicesFlat)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !runfs.ValidRegular(fi) {
			return errors.New("设备派生表类型异常")
		}
		if fi.Size() != 0 {
			return publishDevicesFlatLocked(nil)
		}
	}
	return nil
}

var m4LogWarnAt time.Time // 同 m4Log 由 m4WriteMu 保护

// m4Log 写入 m4_go_write.log 并封顶 256 KiB(超限时保留最近一半完整行, 防撑爆 32M tmpfs)。
func m4Log(line string) {
	if m4GoWriteLog == "" {
		return
	}
	payload := []byte(line + "\n")
	if err := appendCappedLogLine(m4GoWriteLog, payload, m4GoWriteLogMaxBytes); err != nil {
		if now := time.Now(); now.Sub(m4LogWarnAt) >= time.Minute {
			m4LogWarnAt = now
			logf("m4_owner: 追加诊断日志失败，保留历史: %v", err)
		}
	}
}

// ─── SELinux AF_NETLINK 权限识别与 /proc/net/arp 兜底 ──────────────

func isNetlinkPermErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EPROTONOSUPPORT) ||
		errors.Is(err, syscall.EAFNOSUPPORT) ||
		errors.Is(err, syscall.ESOCKTNOSUPPORT) ||
		errors.Is(err, os.ErrPermission) {
		return true
	}
	msg := err.Error()
	return strings.HasSuffix(msg, "netlink error -1") ||
		strings.HasSuffix(msg, "netlink error -13") ||
		strings.HasSuffix(msg, "netlink error -93")
}

// defaultDumpIf 生产默认邻居表全量读取: 仅在 neigh.DumpIf 遭遇权限/不支持错误时
// 回退读取 /proc/net/arp(单测覆写 r.dumpIfFn 时不经过本函数, 保持错误门控语义)。
func (r *m4GoRunner) defaultDumpIf(ifIdx int) ([]neigh.Entry, error) {
	now := time.Now()
	r.arpFallbackMu.Lock()
	inCooldown := !r.netlinkDenyUntil.IsZero() && now.Before(r.netlinkDenyUntil)
	r.arpFallbackMu.Unlock()

	var nlErr error
	if !inCooldown {
		es, err := m4NetlinkDumpIfFn(ifIdx)
		if err == nil {
			r.arpFallbackMu.Lock()
			r.netlinkDenyUntil = time.Time{}
			r.lastArpFallback = ""
			r.arpFallbackMu.Unlock()
			return es, nil
		}
		if !isNetlinkPermErr(err) {
			return nil, err
		}
		nlErr = err
		r.arpFallbackMu.Lock()
		r.netlinkDenyUntil = now.Add(m4PermErrBackoff)
		if msg := err.Error(); msg != r.lastArpFallback {
			r.lastArpFallback = msg
			logf("m4_owner: netlink 邻居表受限, 回退 %s: %v", m4ProcNetARP, err)
		}
		r.arpFallbackMu.Unlock()
	}

	es, arpErr := readProcNetARP(m4ProcNetARP, r.iface, ifIdx)
	if arpErr != nil {
		if nlErr != nil {
			return nil, fmt.Errorf("%w (arp fallback: %v)", nlErr, arpErr)
		}
		return nil, fmt.Errorf("netlink denied (%w) and arp fallback failed: %v", syscall.EACCES, arpErr)
	}
	return es, nil
}

func isValidClientMAC(mac string) bool {
	if len(mac) != 17 || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
		return false
	}
	for i := 0; i < 17; i++ {
		c := mac[i]
		if i%3 == 2 {
			if c != ':' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func readProcNetARP(path, iface string, ifIdx int) ([]neigh.Entry, error) {
	if iface == "" {
		return nil, errors.New("arp fallback: empty iface")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []neigh.Entry
	sc := bufio.NewScanner(f)
	// 真正空的 ARP 表也有表头。零字节、截断或无法解析的记录不能证明设备消失。
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return nil, err
		}
		return nil, errors.New("ARP 表缺失")
	}
	if header := strings.Fields(sc.Text()); len(header) < 6 || header[0] != "IP" || header[len(header)-1] != "Device" {
		return nil, errors.New("ARP 表头不完整")
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			return nil, errors.New("ARP 记录不完整")
		}
		if fields[5] != iface {
			continue
		}
		flags, fErr := strconv.ParseUint(fields[2], 0, 32)
		if fErr != nil {
			return nil, errors.New("ARP 状态无效")
		}
		if flags&0x2 == 0 {
			continue
		}
		mac := strings.ToLower(fields[3])
		if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
			continue
		}
		if !isValidClientMAC(mac) {
			return nil, errors.New("ARP 链路地址无效")
		}
		ip := net.ParseIP(fields[0])
		if ip == nil || ip.To4() == nil {
			return nil, errors.New("ARP 地址无效")
		}
		out = append(out, neigh.Entry{
			IfIndex: ifIdx,
			Family:  syscall.AF_INET,
			IP:      ip.To4(),
			MAC:     mac,
			State:   neigh.NUDReachable,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ─── 纯函数 / 流量统计(纯 Go 流式解析 + 平滑兜底) ─────────────────

func m4ShouldWrite(firstDirtyMs, lastEventMs, lastWriteMs, nowMs int64) bool {
	if firstDirtyMs == 0 {
		return false
	}
	if lastWriteMs == 0 {
		return true
	}
	if nowMs-lastWriteMs < m4WriteHardRateMS {
		return false
	}
	if nowMs-lastWriteMs >= m4WriteIdleMS {
		return true
	}
	if nowMs-lastEventMs >= m4WriteMergeMS {
		return true
	}
	return nowMs-firstDirtyMs >= m4WriteMaxDirtyMS
}

func macFallback(mac string) string {
	nc := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(mac)), ":", "")
	if len(nc) > 8 {
		return nc[len(nc)-8:]
	}
	return nc
}

// 测试可显式指定解释器。生产环境与看门狗主程序使用相同的固定路径，
// 不搜索继承的 PATH。
func resolveM4ShellPath() string {
	if shBin != "" && shBin != "/system/bin/sh" && filepath.IsAbs(shBin) {
		if st, err := os.Stat(shBin); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			return shBin
		}
	}
	return shellPath()
}

func resolveIptablesBin(name string) string { return resolveSysBinPath(name) }

// m4IptablesExecFn 执行单次 iptables / ip6tables 子进程(单测可注入替换)。
var m4IptablesExecFn = execIptablesRaw

func execIptablesRaw(parentCtx context.Context, nameOrPath string, args ...string) (stdout, stderr string, rc int, err error) {
	binPath := resolveIptablesBin(nameOrPath)
	if binPath == "" {
		return "", "binary not found", -1, os.ErrNotExist
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, m4IptablesTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, args...)
	safeexec.Harden(cmd, 500*time.Millisecond)
	out, code, runErr := watchdogCapture(ctx, cmd, wdDumpLimit, true)
	if code != 0 {
		return "", string(out), code, runErr
	}
	return string(out), "", 0, nil
}

func isIptablesUnsupportedWaitOpt(rc int, stderr string) bool {
	if rc != 2 && rc != 1 {
		return false
	}
	s := strings.ToLower(stderr)
	if strings.Contains(s, "no chain") || strings.Contains(s, "does not exist") || strings.Contains(s, "xtables lock") {
		return false
	}
	return strings.Contains(s, "unknown option") ||
		strings.Contains(s, "unrecognized option") ||
		strings.Contains(s, "invalid option") ||
		strings.Contains(s, "bad argument") ||
		strings.Contains(s, "try '") ||
		strings.Contains(s, "usage:")
}

// 只有明确不支持 IPv6 才能按纯 IPv4 采样。链不存在还可能是正在重建，
// 交给 ./bin/iptables_manager.sh 的整表核验，不能直接按零字节处理。
var errM4NoIPv6 = errors.New("ip6tables 不可用")
var errM4NoChain = errors.New("HNC_STATS 尚未创建")

func runIptablesChainStats(ctx context.Context, name string) (string, error) {
	for _, wait := range [][]string{{"-w", "2"}, {"-w"}, nil} {
		args := append(wait, "-t", "mangle", "-L", "HNC_STATS", "-nvx")
		out, stderr, rc, err := m4IptablesExecFn(ctx, name, args...)
		if err == nil && rc == 0 {
			return out, nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		msg := strings.ToLower(stderr)
		if name == "ip6tables" && out == "" && (rc < 0 && (errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound)) ||
			(rc == 1 || rc == 3) && (strings.Contains(msg, "table does not exist") || strings.Contains(msg, "address family not supported"))) {
			return "", errM4NoIPv6
		}
		if out == "" && rc == 1 && (strings.Contains(msg, "no chain/target/match") || strings.Contains(msg, "chain 'hnc_stats' does not exist")) {
			return "", errM4NoChain
		}
		if out != "" || len(wait) == 0 || !isIptablesUnsupportedWaitOpt(rc, stderr) {
			if rc < 0 && err != nil {
				return "", err
			}
			return "", fmt.Errorf("%s rc=%d: %s", name, rc, strings.TrimSpace(stderr))
		}
	}
	return "", os.ErrInvalid
}

func (r *m4GoRunner) collectStats() (map[string][2]int64, error) {
	return collectStatsWithTable(r.stopCtx, r.table, &r.statsV6Paired)
}

// runStatsAll 保留旧调用方和离线测试入口。
func runStatsAll() (map[string][2]int64, error) {
	return collectStatsWithTable(context.Background(), nil, nil)
}

// ./bin/iptables_manager.sh 在 stats_v6.lock 内原子替换两份结转表。
// 原生读端不在持锁时运行外部命令，前后复核锁和两份文件，丢弃跨代读数。
func m4StatsSources() ([2]os.FileInfo, error) {
	var files [2]os.FileInfo
	lock := filepath.Join(filepath.Dir(m4StatsV6Map), "stats_v6.lock")
	if _, err := os.Lstat(lock); !os.IsNotExist(err) {
		return files, errors.New("统计结转中或无法核实统计锁")
	}
	for i, p := range []string{m4StatsV6Map, m4StatsV6Retired} {
		st, err := os.Lstat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return files, err
		}
		if !runfs.ValidRegular(st) || st.Size() > wdDumpLimit {
			return files, os.ErrInvalid
		}
		files[i] = st
	}
	return files, nil
}

func collectStatsWithTable(ctx context.Context, table *devscan.Table, paired *atomic.Bool) (map[string][2]int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cmdStr := strings.TrimSpace(os.Getenv("STATS_ALL_CMD")); cmdStr != "" {
		return runStatsAllOverrideCmd(ctx, cmdStr)
	}
	before, err := m4StatsSources()
	if err != nil {
		return nil, err
	}
	// 正常清场与重建会同时删除两份文件。曾经成对发布后只缺一份，
	// 不能把它视为归零。旧版首次采样允许只有一份文件。
	if paired != nil && paired.Load() && (before[0] == nil) != (before[1] == nil) {
		return nil, errors.New("IPv6 结转表不完整")
	}
	fallback := func(cause error) (map[string][2]int64, error) {
		if ctx.Err() == nil && iptablesMgrPath != "" {
			if fi, err := os.Stat(iptablesMgrPath); err == nil && fi.Mode().IsRegular() {
				return runStatsAllScript(ctx)
			}
		}
		return nil, cause
	}
	v4Out, err := runIptablesChainStats(ctx, "iptables")
	if err != nil {
		return fallback(err)
	}
	v6Out, err := runIptablesChainStats(ctx, "ip6tables")
	if err != nil {
		if before[0] != nil || before[1] != nil {
			return nil, err
		}
		if errors.Is(err, errM4NoChain) {
			return fallback(err)
		}
		if !errors.Is(err, errM4NoIPv6) {
			return nil, err
		}
	} else if strings.TrimSpace(v6Out) == "" {
		return nil, os.ErrInvalid
	}

	macIP := map[string]string{}
	if table != nil {
		macIP = table.SnapshotStatsMACIP()
	} else if m4DevicesJSON != "" {
		// 仅无在线表的兼容入口读磁盘。写者的旧文件可能仍将刚转让的 IP 分给前一设备。
		if b, err := runfs.ReadRegular(m4DevicesJSON, m4DevicesLimit); err == nil && len(b) > 0 {
			var diskDevs map[string]struct {
				IP string `json:"ip"`
			}
			if json.Unmarshal(b, &diskDevs) == nil {
				for mac, d := range diskDevs {
					m := strings.ToLower(strings.TrimSpace(mac))
					if m != "" && d.IP != "" {
						if _, exists := macIP[m]; !exists {
							macIP[m] = d.IP
						}
					}
				}
			}
		}
	}

	var side [2][]byte
	for i, p := range []string{m4StatsV6Map, m4StatsV6Retired} {
		if before[i] == nil {
			continue
		}
		b, err := runfs.ReadRegularTail(p, before[i], wdDumpLimit)
		if err != nil {
			return nil, err
		}
		side[i] = b
	}
	after, err := m4StatsSources()
	if err != nil {
		return nil, err
	}
	for i, old := range before {
		cur := after[i]
		if (old == nil) != (cur == nil) || old != nil && (!os.SameFile(old, cur) || old.Size() != cur.Size() || !old.ModTime().Equal(cur.ModTime())) {
			return nil, errors.New("IPv6 结转表已更换，稍后重采")
		}
	}
	stats, err := aggregateDualStackStats(v4Out, v6Out, macIP, side[0], side[1])
	if err == nil && paired != nil {
		paired.Store(before[0] != nil && before[1] != nil)
	}
	return stats, err
}

func addSatInt64(a, b int64) int64 {
	if b <= 0 {
		return a
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// 与统计脚本一致，只接收至多 20 位无符号十进制整数，再按 int64 饱和。
func parseStatsCountInt64(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 20 {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		d := s[i] - '0'
		if d > 9 {
			return 0, false
		}
		if n > (math.MaxInt64-int64(d))/10 {
			n = math.MaxInt64
		} else {
			n = n*10 + int64(d)
		}
	}
	return n, true
}

func walkM4Stats(raw string, visit func([]string) bool) error {
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 0 && !visit(f) {
			return errors.New("统计记录残缺或格式无效")
		}
	}
	return sc.Err()
}

func m4StatsIPv6(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSuffix(s, "/128"))
	return ip, err == nil && ip.Is6() && !ip.Is4In6() && ip.Zone() == "" && !ip.IsUnspecified()
}

// 同时兼容带 -- 列的 legacy 和省略该列的 nft 输出。空链须有表头，
// 其余非空行都要符合统计规则，避免把截断的最后一条误作计数器复位。
func walkM4Chain(raw string, v6 bool, add func(string, int, int64)) error {
	var chain, columns, rows bool
	err := walkM4Stats(raw, func(f []string) bool {
		if len(f) >= 2 && f[0] == "Chain" && f[1] == "HNC_STATS" && !chain && !rows {
			chain = true
			return true
		}
		if len(f) >= 4 && f[0] == "pkts" && f[1] == "bytes" && f[2] == "target" && f[len(f)-1] == "destination" && chain && !columns && !rows {
			columns = true
			return true
		}
		if len(f) < 8 || f[2] != "RETURN" {
			return false
		}
		_, pkts := parseStatsCountInt64(f[0])
		b, valid := parseStatsCountInt64(f[1])
		if !pkts || !valid {
			return false
		}
		rows = true
		offset := 6
		if f[4] == "--" {
			offset++
		}
		fields := f[offset:]
		if v6 {
			if len(fields) == 4 && fields[0] == "::/0" && fields[1] == "::/0" && fields[2] == "MAC" {
				mac := strings.ToLower(fields[3])
				if !isValidClientMAC(mac) {
					return false
				}
				add(mac, 1, b)
				return true
			}
			if len(fields) != 2 || fields[0] != "::/0" {
				return false
			}
			ip, ok := m4StatsIPv6(fields[1])
			if ok {
				add(ip.String(), 0, b)
			}
			return ok
		}
		if len(fields) != 2 {
			return false
		}
		var ip string
		var direction int
		switch {
		case fields[0] == "0.0.0.0/0":
			ip = fields[1]
		case fields[1] == "0.0.0.0/0":
			ip, direction = fields[0], 1
		default:
			return false
		}
		addr, err := netip.ParseAddr(strings.TrimSuffix(ip, "/32"))
		if err != nil || !addr.Is4() {
			return false
		}
		add(addr.String(), direction, b)
		return true
	})
	if err != nil {
		return err
	}
	if !rows && !(chain && columns) {
		return errors.New("缺少统计链读回")
	}
	return nil
}

func aggregateDualStackStats(v4Out, v6Out string, macIP map[string]string, v6MapRaw, v6RetRaw []byte) (map[string][2]int64, error) {
	stats := map[string][2]int64{}
	add := func(ip string, direction int, b int64) {
		if ip == "" {
			return
		}
		current := stats[ip]
		current[direction] = addSatInt64(current[direction], b)
		stats[ip] = current
	}
	if err := walkM4Chain(v4Out, false, add); err != nil {
		return nil, err
	}
	owners := map[string]string{}
	if err := walkM4Stats(string(v6MapRaw), func(f []string) bool {
		if len(f) != 2 {
			return false
		}
		addr, ok := m4StatsIPv6(f[0])
		mac := strings.ToLower(f[1])
		if !ok || !isValidClientMAC(mac) {
			return false
		}
		key := addr.String()
		if old := owners[key]; old != "" && old != mac {
			return false
		}
		owners[key] = mac
		return true
	}); err != nil {
		return nil, err
	}
	if v6Out != "" {
		missingMap := false
		err := walkM4Chain(v6Out, true, func(owner string, dir int, b int64) {
			if dir == 0 {
				// 有实际下行字节时，缺表与已发布的空表含义不同。
				if b > 0 && v6MapRaw == nil {
					missingMap = true
				}
				owner = owners[owner]
			}
			add(macIP[owner], dir, b)
		})
		if err != nil {
			return nil, err
		}
		if missingMap {
			return nil, errors.New("IPv6 下行缺少地址归属表")
		}
	}
	retired := map[string]bool{}
	if err := walkM4Stats(string(v6RetRaw), func(f []string) bool {
		if len(f) != 2 && len(f) != 3 {
			return false
		}
		mac := strings.ToLower(f[0])
		if !isValidClientMAC(mac) || retired[mac] {
			return false
		}
		retired[mac] = true
		for dir, s := range f[1:] {
			n, ok := parseStatsCountInt64(s)
			if !ok {
				return false
			}
			add(macIP[mac], dir, n)
		}
		return true
	}); err != nil {
		return nil, err
	}
	return stats, nil
}

// 兼容测试只接受形如 "cat /absolute/file" 的普通文件快照，并限制读取大小。
// 禁止将无法识别的环境变量内容交给 Root Shell 执行。
func runStatsAllOverrideCmd(parentCtx context.Context, cmdStr string) (map[string][2]int64, error) {
	if err := parentCtx.Err(); err != nil {
		return nil, err
	}
	fields := strings.Fields(cmdStr)
	if len(fields) != 2 || fields[0] != "cat" || !filepath.IsAbs(fields[1]) {
		return nil, errors.New("invalid STATS_ALL_CMD fixture")
	}
	b, err := readWDFile(fields[1], wdDumpLimit)
	if err != nil {
		return nil, err
	}
	return parseStatsAllLines(string(b))
}

func runStatsAllScript(parentCtx context.Context) (map[string][2]int64, error) {
	ctx, cancel := context.WithTimeout(parentCtx, m4StatsTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, resolveM4ShellPath(), iptablesMgrPath, "stats_all")
	cmd.Env = os.Environ()
	safeexec.Harden(cmd, time.Second)
	out, _, err := watchdogCapture(ctx, cmd, wdDumpLimit, false)
	if err != nil {
		return nil, err
	}
	return parseStatsAllLines(string(out))
}

func parseStatsAllLines(raw string) (map[string][2]int64, error) {
	stats := map[string][2]int64{}
	err := walkM4Stats(raw, func(f []string) bool {
		if len(f) != 3 {
			return false
		}
		addr, err := netip.ParseAddr(f[0])
		if err != nil || !addr.Is4() {
			return false
		}
		if _, ok := stats[f[0]]; ok {
			return false
		}
		rx, ok1 := parseStatsCountInt64(f[1])
		tx, ok2 := parseStatsCountInt64(f[2])
		if !ok1 || !ok2 {
			return false
		}
		stats[f[0]] = [2]int64{rx, tx}
		return true
	})
	if err != nil {
		return nil, err
	}
	return stats, nil
}

// readBlacklist 读 rules.json 的 blacklist(JSON 解析, 失败 = 空)。
func readBlacklist() map[string]bool {
	out := map[string]bool{}
	b, err := readWDFile(rulesJSONPath, 16<<20)
	if err != nil {
		return out
	}
	var rules struct {
		Blacklist []string `json:"blacklist"`
	}
	if json.Unmarshal(b, &rules) != nil {
		return out
	}
	for _, m := range rules.Blacklist {
		out[strings.ToLower(strings.TrimSpace(m))] = true
	}
	return out
}

// ─── 生产接线用的小工具 ──────────────────────────────────────────

var (
	shBin           = "/system/bin/sh"
	iptablesMgrPath = binDir + "/iptables_manager.sh"
	rulesJSONPath   = dataDir + "/rules.json"
)

func appendLine(p, line string) error {
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line + "\n")
	return err
}

func readNonce(p string) string {
	b, err := runfs.ReadRegular(p, 128)
	if err != nil {
		return ""
	}
	n := string(b)
	if i := strings.IndexAny(n, "\r\n"); i >= 0 {
		n = n[:i]
	}
	n = strings.TrimSpace(n)
	if len(n) > m4NonceMax {
		n = n[:m4NonceMax]
	}
	return n
}

func (r *m4GoRunner) ackRefresh(nonce string, modNano int64) error {
	m4WriteMu.Lock()
	defer m4WriteMu.Unlock()
	if r.writeGen != 0 && r.writeGen < m4CurrentWriteGen {
		return errM4StaleGen
	}
	info, err := os.Lstat(m4RefreshFile)
	if err != nil || !runfs.ValidRegular(info) || info.ModTime().UnixNano() != modNano || readNonce(m4RefreshFile) != nonce {
		return errors.New("刷新请求已换代")
	}
	if !r.currentFilesLocked() {
		return errM4SnapshotChanged
	}
	if err := checkDeviceTarget(m4RefreshAckFile); err != nil {
		return err
	}
	if err := wdWriteAtomic(m4RefreshAckFile, []byte(nonce+"\n"), 0644); err != nil {
		return err
	}
	if readNonce(m4RefreshAckFile) != nonce {
		return errors.New("刷新回执写后核对失败")
	}
	return nil
}

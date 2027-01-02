// v6_host_guardian.go — HNC v6.1 本机守护核心引擎:
//   1. GET /api/local_apps/traffic       eBPF 实时应用网速 + 8s 短租约零空转采样 + 前后台真实耗流排行
//   2. GET /api/local_apps/power         流式解析 batterystats --charged 后台耗电与硬件唤醒排行
//   3. GET /api/local_apps/privacy_audit L1 零抓包本机明文 HTTP / 旁路 DNS / 追踪 SDK / 后台外发实时安检
//
// 核心工程铁律:
//   - 所有 64 位原子字段严格置于结构体 offset 0, 100% 兼容 32 位 armeabi-v7a (GOARCH=arm)。
//   - 未停留在本机守护页时: 0 常驻协程、0 定时唤醒、0 BPF fd 占用、0 run/ tmpfs 写入。
//   - 严禁拿开机均速冒充实时网速, 严禁拿 CPU/锁时长比例乘算假后台毫安时, 无权限时诚实返回 available=false。
//   - RegisterServerVectorSyncProvider("host_guardian", ...) 仅返回纯无副作用内存只读摘要。

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"hnc.io/dpid/appmeta"
	"hnc.io/dpid/bytestats"
	"hnc.io/dpid/shm"
)

const (
	guardianDefaultLeaseTTL     = 8 * time.Second
	guardianDefaultTickInterval = 2 * time.Second
	guardianNetstatsBootTTL     = 15 * time.Second
	guardianNetstatsFullTTL     = 60 * time.Second
	guardianPowerCacheTTL       = 45 * time.Second
	guardianPowerRefreshMinCool = 15 * time.Second
	guardianPowerCmdTimeout     = 5 * time.Second
	guardianNetstatsCmdTimeout  = 8 * time.Second
	guardianSingleFlightTimeout = 8 * time.Second
	guardianMaxStreamBytes      = 32 << 20 // 32 MiB hard stream cap
)

func init() {
	RegisterServerVectorSyncProvider("host_guardian", guardianVectorSyncSummary)
}

// ─── SingleFlight (零外部依赖并发合并器, 独立后台超时防首连接取消连坐) ──────────

type guardianSFCall struct {
	done chan struct{}
	val  any
	err  error
}

type guardianSingleFlight struct {
	mu sync.Mutex
	m  map[string]*guardianSFCall
}

func (g *guardianSingleFlight) DoCtx(callerCtx context.Context, key string, timeout time.Duration, fn func(ctx context.Context) (any, error)) (any, error) {
	if callerCtx == nil {
		callerCtx = context.Background()
	}
	if err := callerCtx.Err(); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = guardianSingleFlightTimeout
	}

	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*guardianSFCall)
	}
	c, dup := g.m[key]
	if !dup {
		c = &guardianSFCall{done: make(chan struct{})}
		g.m[key] = c
		g.mu.Unlock()

		go func(call *guardianSFCall) {
			execCtx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			defer func() {
				g.mu.Lock()
				delete(g.m, key)
				g.mu.Unlock()
				close(call.done)
			}()
			call.val, call.err = fn(execCtx)
		}(c)
	} else {
		g.mu.Unlock()
	}

	select {
	case <-c.done:
		return c.val, c.err
	case <-callerCtx.Done():
		return nil, callerCtx.Err()
	}
}

func (g *guardianSingleFlight) Do(key string, fn func() (any, error)) (any, error) {
	return g.DoCtx(context.Background(), key, guardianSingleFlightTimeout, func(_ context.Context) (any, error) {
		return fn()
	})
}

// ─── BPF 采样器抽象接口 (支持单测无 Root 注入真实行为状态机) ──────────

type guardianBPFSampler interface {
	SampleDetail() (*bytestats.NetdDetailSnapshot, error)
	Close() error
}

type guardianRealBPFSampler struct {
	inner *bytestats.NetdDetailSampler
}

func (r *guardianRealBPFSampler) SampleDetail() (*bytestats.NetdDetailSnapshot, error) {
	return r.inner.SampleDetail()
}

func (r *guardianRealBPFSampler) Close() error {
	if r == nil || r.inner == nil {
		return nil
	}
	return r.inner.Close()
}

// ─── 核心引擎实例与按 *server 惰性注册表 ──────────────────────────────

type guardianUIDRate struct {
	rxBps int64
	txBps int64
}

type guardianUIDSplitBytes struct {
	bgRx uint64
	bgTx uint64
	fgRx uint64
	fgTx uint64
}

type guardianHistorySpan struct {
	start, through int64
	latestBucket   int64 // 尚未结束的桶不能证明在窗口内已发生归档
}

type guardianNetstatsCacheEntry struct {
	owners        *appPackageCatalog // 归档读取时的只读包表，与本轮展示的包名一致
	fetchedMonoNs int64
	fetchedAt     int64
	dump          *nsDump
	abEpoch       uint64
	full          bool
	coverage      map[string]guardianHistorySpan
	bootFrom      int64
}

type guardianPowerCacheEntry struct {
	owners        *appPackageCatalog
	fetchedMonoNs int64
	generatedAt   int64
	parsed        *guardianParsedBatteryStats
}

type guardianHostEngine struct {
	// 铁律: 所有 64 位原子字段严格置于结构体起始 offset 0, 8, 16... 保证 32 位 ARMv7 8 字节对齐
	leaseUntilMonoNs   atomic.Int64  // offset 0
	lastPowerFetchMono atomic.Int64  // offset 8
	trafficHits        atomic.Uint64 // offset 16
	powerHits          atomic.Uint64 // offset 24
	privacyHits        atomic.Uint64 // offset 32
	leaseStarts        atomic.Uint64 // offset 40
	leaseStops         atomic.Uint64 // offset 48
	totalRxBpsSnap     atomic.Int64  // offset 56
	totalTxBpsSnap     atomic.Int64  // offset 64
	lastPrivacyRisky   atomic.Int64  // offset 72
	lastBPFSampleNs    atomic.Int64  // offset 80
	rateEpoch          atomic.Uint64 // offset 88，停采、重建基准和采样失败都撤销旧摘要

	leaseRunning      atomic.Bool
	rateWarmingUp     atomic.Bool
	powerCachedFlag   atomic.Bool
	privacyCachedFlag atomic.Bool
	trackedAppsSnap   atomic.Int32

	srv *server

	// 8s 短租约 eBPF 实时流量采样状态
	trafficMu     sync.Mutex
	bpfSampler    guardianBPFSampler
	latestBPFSnap *bytestats.NetdDetailSnapshot
	prevBPFSnap   *bytestats.NetdDetailSnapshot
	abEpoch       uint64 // 仅在 trafficMu 内更新，0 表示无 A/B 源
	abBounds      guardianABBounds
	liveRates     map[int]guardianUIDRate
	lastBPFErr    error
	stopLeaseCh   chan struct{}
	leaseDoneCh   chan struct{}

	// netstats 按需缓存与并发合并
	netstatsMu sync.Mutex
	bootCache  *guardianNetstatsCacheEntry
	fullCache  *guardianNetstatsCacheEntry
	netstatsSF guardianSingleFlight

	// batterystats 按需缓存与并发合并
	powerMu    sync.RWMutex
	powerCache *guardianPowerCacheEntry
	powerSF    guardianSingleFlight

	// 应用包名与中文名零 app_process 解析缓存
	pkgMu           sync.RWMutex
	pkgLoadedMonoNs int64
	pkgCatalog      *appPackageCatalog
	bootHighWater   map[string]map[int]guardianUIDSplitBytes // 与包归属共用 pkgMu，按完整 UID 和网络分别保存
	labelResolver   *appmeta.Resolver
	liveLabelCache  map[string]string
	liveLabelMtime  int64
	liveLabelPath   string
	vpnExcludeUser  map[string]bool

	// DPI 广告/追踪 SDK 规则缓存
	ruleMu          sync.RWMutex
	ruleLoadedMono  int64
	trackerExact    map[string]guardianTrackerRule
	trackerSuffixes []guardianTrackerRule

	// 单测可覆盖钩子(生产环境均为零值)
	leaseTTL             time.Duration
	tickInterval         time.Duration
	bpfSamplerFactory    func() (guardianBPFSampler, error)
	netstatsStreamFn     func(ctx context.Context, full bool) (io.ReadCloser, error)
	batterystatsStreamFn func(ctx context.Context) (io.ReadCloser, error)
	procNetDir           string
	packagesListPath     string
	fgUIDsFallbackFn     func() (map[int]bool, bool)
	vpnActiveFn          func() bool
	nowFn                func() time.Time
	bootTimeNsFn         func() (int64, bool)
}

// 编译期 32 位 / 64 位对齐断言
var (
	_ [0 - int(unsafe.Offsetof(guardianHostEngine{}.leaseUntilMonoNs))]byte
	_ [8 - int(unsafe.Alignof(guardianHostEngine{}))]byte
	_ [int(unsafe.Alignof(guardianHostEngine{})) - 8]byte
)

var guardianRegistry sync.Map // map[*server]*guardianHostEngine

func newGuardianHostEngine(s *server) *guardianHostEngine {
	var overridePath string
	if s != nil && s.hncDir != "" {
		overridePath = filepath.Join(s.hncDir, "etc", "app_labels.json")
	}
	return &guardianHostEngine{
		srv:           s,
		liveRates:     make(map[int]guardianUIDRate),
		bootHighWater: make(map[string]map[int]guardianUIDSplitBytes),
		labelResolver: appmeta.NewResolver(overridePath),
	}
}

func (s *server) guardianEngine() *guardianHostEngine {
	if s == nil {
		return newGuardianHostEngine(nil)
	}
	if v, ok := guardianRegistry.Load(s); ok {
		return v.(*guardianHostEngine)
	}
	ne := newGuardianHostEngine(s)
	actual, _ := guardianRegistry.LoadOrStore(s, ne)
	return actual.(*guardianHostEngine)
}

func guardianPeekEngine(s *server) *guardianHostEngine {
	if s == nil {
		return nil
	}
	if v, ok := guardianRegistry.Load(s); ok {
		return v.(*guardianHostEngine)
	}
	return nil
}

func (s *server) guardianClose() {
	e := guardianPeekEngine(s)
	if e != nil {
		e.stopTrafficLeaseNow()
	}
}

// guardianVectorSyncSummary 供 /api/vector_sync 读取纯无副作用内存快照摘要。
// 严禁在此函数内续租、打开 BPF fd、扫描 /proc 或拉起任何子进程!
func guardianVectorSyncSummary(s *server) any {
	scEnabled, _ := s.guardianReadSelfCaptureStatus()
	e := guardianPeekEngine(s)
	if e == nil {
		return map[string]any{
			"lease_active":         false,
			"rate_source":          "unavailable",
			"rate_warming_up":      false,
			"tracked_apps":         0,
			"total_rx_bps":         int64(0),
			"total_tx_bps":         int64(0),
			"power_cached":         false,
			"privacy_cached":       false,
			"risky_apps_count":     int64(0),
			"self_capture_enabled": scEnabled,
		}
	}
	now, _ := e.trafficTime()
	leaseActive := e.leaseActiveAt(now)
	var rxBps, txBps int64
	var tracked int32
	warming := false
	source := "unavailable"
	at := e.lastBPFSampleNs.Load()
	if e.frameLifetime(now, at) > 0 {
		rx, tx := e.totalRxBpsSnap.Load(), e.totalTxBpsSnap.Load()
		n, warm := e.trackedAppsSnap.Load(), e.rateWarmingUp.Load()
		if e.lastBPFSampleNs.Load() == at {
			source = "ebpf_uid_map"
			rxBps, txBps, tracked, warming = rx, tx, n, warm
		}
	}
	return map[string]any{
		"lease_active":         leaseActive,
		"rate_source":          source,
		"rate_warming_up":      warming,
		"tracked_apps":         int(tracked),
		"total_rx_bps":         rxBps,
		"total_tx_bps":         txBps,
		"power_cached":         e.powerCachedFlag.Load(),
		"privacy_cached":       e.privacyCachedFlag.Load(),
		"risky_apps_count":     e.lastPrivacyRisky.Load(),
		"self_capture_enabled": scEnabled,
	}
}

func (e *guardianHostEngine) now() time.Time {
	if e != nil && e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

func (e *guardianHostEngine) effectiveLeaseTTL() time.Duration {
	if e != nil && e.leaseTTL > 0 {
		return e.leaseTTL
	}
	return guardianDefaultLeaseTTL
}

func (e *guardianHostEngine) effectiveTickInterval() time.Duration {
	if e != nil && e.tickInterval > 0 {
		return e.tickInterval
	}
	return guardianDefaultTickInterval
}

func (e *guardianHostEngine) effectiveProcNetDir() string {
	if e != nil && e.procNetDir != "" {
		return e.procNetDir
	}
	return "/proc/net"
}

func (e *guardianHostEngine) effectivePackagesListPath() string {
	if e != nil && e.packagesListPath != "" {
		return e.packagesListPath
	}
	return "/data/system/packages.list"
}

func (e *guardianHostEngine) openBPFSampler() (guardianBPFSampler, error) {
	if e != nil && e.bpfSamplerFactory != nil {
		return e.bpfSamplerFactory()
	}
	ds, err := bytestats.NewNetdDetailSampler()
	if err != nil {
		return nil, err
	}
	return &guardianRealBPFSampler{inner: ds}, nil
}

// ─── 零 app_process 应用元数据解析 (/data/system/packages.list + appmeta) ───

type guardianAppMeta struct {
	Packages []string
	Package  string
	AppName  string
	IsSystem bool
}

var guardianWellKnownSystemUIDs = map[int]struct {
	pkg  string
	name string
}{
	0:    {"root", "Root / 内核系统"},
	1000: {"android", "Android 系统"},
	1001: {"com.android.phone", "电话与蜂窝服务"},
	1010: {"wifi", "系统 Wi-Fi 服务"},
	1013: {"media", "多媒体服务"},
	1014: {"dhcp", "DHCP 网络服务"},
	1019: {"drm", "DRM 数字版权服务"},
	1021: {"gps", "GNSS 定位服务"},
	1027: {"nfc", "NFC 服务"},
	1036: {"logd", "系统日志服务"},
	1041: {"audioserver", "音频服务"},
	1046: {"mediacodec", "媒体编解码服务"},
	1051: {"netd", "系统网络守护 (netd)"},
	1052: {"dnsmasq", "热点 DNS/DHCP (dnsmasq)"},
	1066: {"statsd", "系统统计守护 (statsd)"},
	1068: {"incidentd", "系统诊断服务"},
	1073: {"com.android.networkstack", "系统网络栈"},
	1082: {"artd", "ART 运行时服务"},
	2000: {"com.android.shell", "ADB Shell"},
	9999: {"nobody", "Nobody"},
}

func guardianIsCoreSystemAppID(uid int) bool {
	if uid < 0 {
		return true
	}
	return (uid % 100000) < 10000
}

func guardianIsSystemAppID(uid int) bool {
	if uid < 0 {
		return true
	}
	appID := uid % 100000
	return appID < 10000 || appID >= 90000
}

func (e *guardianHostEngine) refreshPkgCatalogIfNeeded() {
	nowMono := monoNowNs()
	e.pkgMu.RLock()
	fresh := e.pkgLoadedMonoNs > 0 && nowMono-e.pkgLoadedMonoNs < int64(15*time.Second)
	previous := e.pkgCatalog
	e.pkgMu.RUnlock()
	if fresh {
		return
	}

	pPath := e.effectivePackagesListPath()
	// 包表可能以同尺寸、同时间戳原子替换；只有完整读取才能确认成员变化。
	var catalog *appPackageCatalog
	if st, err := statusFileInfo(pPath, selfFirewallFileMaxBytes); err == nil && (previous == nil || !sameStatusFile(st, previous.source)) {
		catalog, _ = readSelfFirewallPackages(pPath, "")
	}

	var liveLabelsPath string
	var liveMtime int64
	var userExclude map[string]bool
	if e.srv != nil && e.srv.hncDir != "" {
		for _, sub := range []string{"data", "run"} {
			cand := filepath.Join(e.srv.hncDir, sub, "app_labels_live.json")
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				liveLabelsPath = cand
				liveMtime = st.ModTime().UnixNano()
				break
			}
		}
		if exList := loadFlywheelExcludeUser(e.srv.hncDir); len(exList) > 0 {
			userExclude = make(map[string]bool, len(exList))
			for _, p := range exList {
				p = strings.TrimSpace(p)
				if p != "" {
					userExclude[p] = true
				}
			}
		}
	}

	e.pkgMu.Lock()
	defer e.pkgMu.Unlock()
	if e.pkgLoadedMonoNs > 0 && nowMono-e.pkgLoadedMonoNs < int64(15*time.Second) {
		return
	}
	e.pkgLoadedMonoNs = nowMono
	e.vpnExcludeUser = userExclude

	if catalog != nil {
		for _, hw := range e.bootHighWater {
			for uid := range hw {
				if !e.pkgCatalog.sameUIDMembers(uid, catalog) {
					delete(hw, uid)
				}
			}
		}
		e.rebaseChangedTrafficLocked(catalog)
		e.pkgCatalog = catalog
	}

	if liveLabelsPath != "" && (liveLabelsPath != e.liveLabelPath || liveMtime != e.liveLabelMtime) {
		if raw, err := os.ReadFile(liveLabelsPath); err == nil && len(raw) <= 4<<20 {
			var parsed map[string]string
			if json.Unmarshal(raw, &parsed) == nil && len(parsed) > 0 {
				e.liveLabelCache = parsed
				e.liveLabelMtime = liveMtime
				e.liveLabelPath = liveLabelsPath
			}
		}
	}
}

func (e *guardianHostEngine) isVPNConduitUID(uid int) bool {
	if uid < 0 {
		return false
	}
	if uid%100000 == 1016 {
		return true
	}
	e.refreshPkgCatalogIfNeeded()

	e.pkgMu.RLock()
	members := e.pkgCatalog.byUID(uid)
	userEx := e.vpnExcludeUser
	e.pkgMu.RUnlock()
	for _, pkg := range members {
		if builtinVPNConduitPkgs[pkg] || userEx[pkg] {
			return true
		}
	}
	return false
}

func (e *guardianHostEngine) isHostVPNActive() bool {
	if e == nil {
		return false
	}
	if e.vpnActiveFn != nil {
		return e.vpnActiveFn()
	}
	if e.srv != nil && e.srv.hncDir != "" {
		detPath := filepath.Join(e.srv.hncDir, "run", "iface_detect.json")
		if raw, err := os.ReadFile(detPath); err == nil && len(raw) > 0 {
			var det struct {
				VPNActive     bool   `json:"vpn_active"`
				LocalUpstream string `json:"local_upstream"`
			}
			if json.Unmarshal(raw, &det) == nil {
				return det.VPNActive || isVPNIface(strings.TrimSpace(det.LocalUpstream))
			}
		}
	}
	// 单测注入模拟 packages.list 时不扫描宿主机真实网卡，保持测试可重复性
	if e.packagesListPath != "" {
		return false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp != 0 && isVPNIface(ifc.Name) {
			return true
		}
	}
	return false
}

func (e *guardianHostEngine) currentPkgCatalog() *appPackageCatalog {
	e.refreshPkgCatalogIfNeeded()
	e.pkgMu.RLock()
	defer e.pkgMu.RUnlock()
	return e.pkgCatalog
}

func (e *guardianHostEngine) resolveAppMeta(uid int) guardianAppMeta {
	return e.resolveAppMetaFrom(uid, e.currentPkgCatalog())
}

func (e *guardianHostEngine) resolveAppMetaFrom(uid int, catalog *appPackageCatalog) guardianAppMeta {
	userProfile := 0
	baseUID := uid
	if uid >= 100000 {
		userProfile = uid / 100000
		baseUID = uid % 100000
	}

	if wk, ok := guardianWellKnownSystemUIDs[baseUID]; ok {
		name := wk.name
		if userProfile > 0 {
			name = fmt.Sprintf("%s (用户%d)", name, userProfile)
		}
		return guardianAppMeta{
			Package:  wk.pkg,
			AppName:  name,
			IsSystem: true,
		}
	}

	if baseUID >= 90000 {
		name := fmt.Sprintf("隔离沙盒进程 (UID %d)", uid)
		if userProfile == 999 {
			name += " (应用分身)"
		} else if userProfile > 0 {
			name = fmt.Sprintf("%s (用户%d)", name, userProfile)
		}
		return guardianAppMeta{
			Package:  fmt.Sprintf("isolated:%d", baseUID),
			AppName:  name,
			IsSystem: true,
		}
	}

	members := catalog.byUID(uid)
	pkg := representativePackage(members)
	isSys := catalog != nil && catalog.system[catalog.key(selfHostUID(uid))]
	e.pkgMu.RLock()
	var liveName string
	if pkg != "" && e.liveLabelCache != nil {
		liveName = e.liveLabelCache[pkg]
	}
	resolver := e.labelResolver
	e.pkgMu.RUnlock()

	if guardianIsSystemAppID(uid) {
		isSys = true
	}

	var appName string
	if liveName != "" {
		appName = liveName
	} else if pkg != "" && resolver != nil {
		appName = resolver.Display(pkg)
	}
	if appName == "" {
		if pkg != "" {
			appName = pkg
		} else if isSys {
			appName = fmt.Sprintf("系统服务 (UID %d)", uid)
		} else {
			appName = fmt.Sprintf("UID %d", uid)
		}
	}
	if userProfile > 0 && !strings.Contains(appName, "分身") && !strings.Contains(appName, "用户") {
		if userProfile == 999 {
			appName += " (应用分身)"
		} else {
			appName = fmt.Sprintf("%s (用户%d)", appName, userProfile)
		}
	}
	if pkg == "" {
		pkg = fmt.Sprintf("uid:%d", uid)
	}
	return guardianAppMeta{
		Packages: members,
		Package:  pkg,
		AppName:  appName,
		IsSystem: isSys,
	}
}

// ─── /proc/net/{tcp,tcp6,udp,udp6} 零抓包本机活跃套接字扫描器 ──────────

type guardianSocketEntry struct {
	Proto      string
	LocalIP    string
	LocalPort  int
	RemoteIP   string
	RemotePort int
	StateHex   string
	UID        int
	TxQueue    uint64
}

func (sk *guardianSocketEntry) ctKey() string {
	return sk.Proto + "|" + sk.LocalIP + "|" + strconv.Itoa(sk.LocalPort) + "|" + sk.RemoteIP + "|" + strconv.Itoa(sk.RemotePort)
}

func guardianParseProcHexAddrPort(token string, ipv6 bool) (netip.Addr, int, bool) {
	hostHex, portHex, ok := strings.Cut(token, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !ipv6 {
		if len(hostHex) != 8 {
			return netip.Addr{}, 0, false
		}
		v, err := strconv.ParseUint(hostHex, 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		var b4 [4]byte
		binary.NativeEndian.PutUint32(b4[:], uint32(v))
		return netip.AddrFrom4(b4), int(portVal), true
	}
	if len(hostHex) != 32 {
		return netip.Addr{}, 0, false
	}
	var b16 [16]byte
	for i := 0; i < 4; i++ {
		w, err := strconv.ParseUint(hostHex[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		binary.NativeEndian.PutUint32(b16[i*4:(i+1)*4], uint32(w))
	}
	// Unmap ::ffff:a.b.c.d dual-stack sockets so IPv4 DNS/SNI/CIDR tables hit cleanly.
	return netip.AddrFrom16(b16).Unmap(), int(portVal), true
}

func guardianIsTCPOrphanCloseState(stHex string) bool {
	switch strings.ToUpper(stHex) {
	case "04", "05", "06", "07", "09", "0B", "0C":
		return true
	}
	return false
}

func guardianIsActiveSocketState(proto, stHex string) bool {
	stHex = strings.ToUpper(stHex)
	if proto == "tcp" {
		// Exclude 0A (LISTEN), 06 (TIME_WAIT — kernel zeroes sk_uid to 0!),
		// 03 (SYN_RECV), 07 (CLOSE), 0B (CLOSING), and 0C (NEW_SYN_RECV).
		switch stHex {
		case "01", "02", "04", "05", "08", "09":
			return true
		}
		return false
	}
	// UDP: 01 (ESTABLISHED/connected) or 07 (unconnected with non-zero remote peer).
	return stHex != "0A"
}

func guardianScanProcSocketsDir(procDir string) ([]guardianSocketEntry, bool) {
	specs := []struct {
		file  string
		proto string
		ipv6  bool
	}{
		{"tcp", "tcp", false},
		{"tcp6", "tcp", true},
		{"udp", "udp", false},
		{"udp6", "udp", true},
	}

	out := make([]guardianSocketEntry, 0, 128)
	anyReadable := false
	var fieldsBuf [16]string

	for _, sp := range specs {
		f, err := os.Open(filepath.Join(procDir, sp.file))
		if err != nil {
			continue
		}
		anyReadable = true
		sc := bufio.NewScanner(f)
		buf := make([]byte, 32*1024)
		sc.Buffer(buf, 256*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			if lineNo == 1 {
				continue // header line
			}
			if lineNo > 8192 {
				break
			}
			fields := splitASCIIFieldsInto(fieldsBuf[:0], sc.Text())
			if len(fields) < 8 {
				continue
			}
			stHex := strings.ToUpper(fields[3])
			if !guardianIsActiveSocketState(sp.proto, stHex) {
				continue
			}
			remAddr, remPort, ok := guardianParseProcHexAddrPort(fields[2], sp.ipv6)
			if !ok || remPort <= 0 || !remAddr.IsValid() || remAddr.IsUnspecified() {
				continue
			}
			locAddr, locPort, ok := guardianParseProcHexAddrPort(fields[1], sp.ipv6)
			if !ok {
				continue
			}
			uid, err := strconv.Atoi(fields[7])
			if err != nil || uid < 0 {
				continue
			}
			if sp.proto == "tcp" && guardianIsTCPOrphanCloseState(stHex) {
				if uid == 0 {
					continue
				}
				if len(fields) >= 10 {
					if inode, iErr := strconv.ParseUint(fields[9], 10, 64); iErr == nil && inode == 0 {
						continue
					}
				}
			}
			var txQ uint64
			if txHex, _, ok := strings.Cut(fields[4], ":"); ok {
				txQ, _ = strconv.ParseUint(txHex, 16, 64)
			}
			out = append(out, guardianSocketEntry{
				Proto:      sp.proto,
				LocalIP:    locAddr.String(),
				LocalPort:  locPort,
				RemoteIP:   remAddr.String(),
				RemotePort: remPort,
				StateHex:   strings.ToUpper(stHex),
				UID:        uid,
				TxQueue:    txQ,
			})
		}
		_ = f.Close()
	}
	return out, anyReadable
}

// ─── DPI 追踪器 / 广告 SDK 域名分类器 ────────────────────────────────

type guardianTrackerRule struct {
	ID       string
	SDKName  string
	Category string
	Suffix   string
}

var guardianBuiltinTrackerRules = []guardianTrackerRule{
	{ID: "adjust", SDKName: "Adjust 归因统计 SDK", Category: "ads", Suffix: "adjust.com"},
	{ID: "adjust", SDKName: "Adjust 归因统计 SDK", Category: "ads", Suffix: "adjust.net"},
	{ID: "appsflyer", SDKName: "AppsFlyer 统计 SDK", Category: "ads", Suffix: "appsflyer.com"},
	{ID: "appsflyer", SDKName: "AppsFlyer 统计 SDK", Category: "ads", Suffix: "appsflyersdk.com"},
	{ID: "doubleclick", SDKName: "Google DoubleClick 广告", Category: "ads", Suffix: "doubleclick.net"},
	{ID: "googlesyndication", SDKName: "Google AdSense/AdMob", Category: "ads", Suffix: "googlesyndication.com"},
	{ID: "app_measurement", SDKName: "Firebase Analytics 统计", Category: "ads", Suffix: "app-measurement.com"},
	{ID: "crashlytics", SDKName: "Firebase Crashlytics 遥测", Category: "third_party_telemetry", Suffix: "crashlytics.com"},
	{ID: "sensorsdata", SDKName: "神策数据埋点 SDK", Category: "ads", Suffix: "sensorsdata.cn"},
	{ID: "sensorsdata", SDKName: "神策数据埋点 SDK", Category: "ads", Suffix: "sensorsdata.com"},
	{ID: "umeng", SDKName: "友盟统计/推送 SDK", Category: "third_party_telemetry", Suffix: "umeng.com"},
	{ID: "umeng", SDKName: "友盟统计/推送 SDK", Category: "third_party_telemetry", Suffix: "umengcloud.com"},
	{ID: "pangolin", SDKName: "穿山甲广告 SDK", Category: "ads", Suffix: "pangolin-sdk-toutiao.com"},
	{ID: "pangolin", SDKName: "穿山甲广告 SDK", Category: "ads", Suffix: "pglstatp-toutiao.com"},
	{ID: "gdt_qq", SDKName: "腾讯优量汇广告 SDK", Category: "ads", Suffix: "gdt.qq.com"},
	{ID: "e_qq", SDKName: "腾讯广点通广告 SDK", Category: "ads", Suffix: "e.qq.com"},
	{ID: "bugly", SDKName: "腾讯 Bugly 崩溃遥测 SDK", Category: "third_party_telemetry", Suffix: "bugly.qq.com"},
	{ID: "sentry", SDKName: "Sentry 错误监控 SDK", Category: "third_party_telemetry", Suffix: "sentry.io"},
	{ID: "segment", SDKName: "Segment 行为分析 SDK", Category: "third_party_telemetry", Suffix: "segment.io"},
	{ID: "datadog", SDKName: "Datadog RUM 监控 SDK", Category: "third_party_telemetry", Suffix: "datadoghq.com"},
	{ID: "talkingdata", SDKName: "TalkingData 统计 SDK", Category: "third_party_telemetry", Suffix: "talkingdata.com"},
	{ID: "growingio", SDKName: "GrowingIO 增长统计 SDK", Category: "third_party_telemetry", Suffix: "growingio.com"},
	{ID: "jiguang", SDKName: "极光统计/推送 SDK", Category: "third_party_telemetry", Suffix: "jiguang.cn"},
	{ID: "getui", SDKName: "个推 SDK", Category: "third_party_telemetry", Suffix: "getui.com"},
	{ID: "mob_sdk", SDKName: "MobTech SDK", Category: "third_party_telemetry", Suffix: "mob.com"},
	{ID: "branch_io", SDKName: "Branch 深度链接归因 SDK", Category: "ads", Suffix: "branch.io"},
}

func guardianIsTrackerCategory(cat string) bool {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "ads", "ad", "advertising", "tracker", "analytics", "third_party_telemetry", "telemetry":
		return true
	}
	return false
}

func (e *guardianHostEngine) ensureTrackerRulesLoaded() {
	nowMono := monoNowNs()
	e.ruleMu.RLock()
	fresh := e.ruleLoadedMono > 0 && nowMono-e.ruleLoadedMono < int64(60*time.Second)
	e.ruleMu.RUnlock()
	if fresh {
		return
	}

	exact := make(map[string]guardianTrackerRule, 64)
	suffixes := make([]guardianTrackerRule, 0, 128)
	seenSuffix := make(map[string]bool, 128)

	addSuffix := func(r guardianTrackerRule) {
		sfx := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(r.Suffix)), ".")
		if sfx == "" || seenSuffix[sfx] {
			return
		}
		seenSuffix[sfx] = true
		r.Suffix = sfx
		exact[sfx] = r
		suffixes = append(suffixes, r)
	}

	if e.srv != nil && e.srv.hncDir != "" {
		for _, rf := range dpiRuleFiles(e.srv.hncDir) {
			raw, err := os.ReadFile(rf)
			if err != nil || len(raw) == 0 || len(raw) > 2<<20 {
				continue
			}
			var doc struct {
				Rules []struct {
					ID       string   `json:"id"`
					App      string   `json:"app"`
					Category string   `json:"category"`
					Domains  []string `json:"domains"`
					Suffixes []string `json:"suffixes"`
				} `json:"rules"`
			}
			if json.Unmarshal(raw, &doc) != nil {
				continue
			}
			for _, rl := range doc.Rules {
				if !guardianIsTrackerCategory(rl.Category) {
					continue
				}
				label := rl.App
				if label == "" {
					label = rl.ID
				}
				for _, d := range rl.Domains {
					d = strings.ToLower(strings.TrimSpace(d))
					if d != "" {
						exact[d] = guardianTrackerRule{ID: rl.ID, SDKName: label, Category: rl.Category, Suffix: d}
					}
				}
				for _, sfx := range rl.Suffixes {
					addSuffix(guardianTrackerRule{ID: rl.ID, SDKName: label, Category: rl.Category, Suffix: sfx})
				}
			}
		}
	}

	for _, br := range guardianBuiltinTrackerRules {
		addSuffix(br)
	}

	e.ruleMu.Lock()
	e.trackerExact = exact
	e.trackerSuffixes = suffixes
	e.ruleLoadedMono = nowMono
	e.ruleMu.Unlock()
}

func (e *guardianHostEngine) matchTrackerDomain(domain string) (guardianTrackerRule, bool) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return guardianTrackerRule{}, false
	}
	e.ensureTrackerRulesLoaded()

	e.ruleMu.RLock()
	defer e.ruleMu.RUnlock()

	if r, ok := e.trackerExact[domain]; ok {
		return r, true
	}
	// Walk parent labels from specific to apex for O(labels) exact suffix lookup.
	for idx := strings.IndexByte(domain, '.'); idx >= 0 && idx+1 < len(domain); {
		sub := domain[idx+1:]
		if r, ok := e.trackerExact[sub]; ok {
			return r, true
		}
		next := strings.IndexByte(sub, '.')
		if next < 0 {
			break
		}
		idx += 1 + next
	}
	return guardianTrackerRule{}, false
}

// 系统网络连通性探测域名白名单(仅豁免 uid < 10000 的系统连通性自检 HTTP 80 探针)
var guardianCaptivePortalAllowDomains = []string{
	"connectivitycheck.gstatic.com",
	"clients3.google.com",
	"clients4.google.com",
	"www.google.cn",
	"g.cn",
	"captive.apple.com",
	"connect.rom.miui.com",
	"wifi.vivo.com.cn",
	"conn1.oppomobile.com",
	"conn2.oppomobile.com",
	"connectivitycheck.platform.hicloud.com",
	"msftconnecttest.com",
	"nmcheck.gnome.org",
}

var (
	guardianFakeIPPrefixV4 = netip.MustParsePrefix("198.18.0.0/15")
	guardianFakeIPPrefixV6 = netip.MustParsePrefix("fc00::/18")
)

// isBenchmarkOrFakeIP 判定地址是否属于代理/TUN 常用 Fake-IP 虚拟地址池 (198.18.0.0/15 或 fc00::/18)。
func isBenchmarkOrFakeIP(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return guardianFakeIPPrefixV4.Contains(addr)
	}
	return guardianFakeIPPrefixV6.Contains(addr)
}

func guardianIsSystemCaptivePortalProbe(uid int, domain string) bool {
	if !guardianIsCoreSystemAppID(uid) {
		return false
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return false
	}
	for _, allow := range guardianCaptivePortalAllowDomains {
		if d == allow || strings.HasSuffix(d, "."+allow) {
			return true
		}
	}
	return false
}

func guardianIsPublicRoutableIP(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if isBenchmarkOrFakeIP(ipStr) {
		return false
	}
	// Carrier-grade NAT 100.64.0.0/10 is upstream WAN on cellular networks, keep routable;
	// benchmarking/Fake-IP ranges (198.18.0.0/15, fc00::/18) are excluded above.
	return true
}

func guardianIsNonLoopbackExternalIP(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsLoopback() && !addr.IsUnspecified() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast()
}

// ─── 引擎一: 8 秒短租约零空转 eBPF 采样 + 前后台真实耗流排行 ─────────

func (e *guardianHostEngine) stopTrafficLeaseNow() {
	e.trafficMu.Lock()
	stopCh := e.stopLeaseCh
	doneCh := e.leaseDoneCh
	e.stopLeaseCh = nil
	e.trafficMu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if doneCh != nil {
		<-doneCh
	}
}

// 用含挂起时间的设备时钟计算租约和帧龄。只有已核验的设备时钟才能裁剪开机历史。
func (e *guardianHostEngine) trafficTime() (int64, bool) {
	if e.bootTimeNsFn != nil {
		return e.bootTimeNsFn()
	}
	if now, ok := shm.BoottimeNs(); ok {
		return now, true
	}
	return monoNowNs(), false
}

func (e *guardianHostEngine) leaseActiveAt(now int64) bool {
	remaining := e.leaseUntilMonoNs.Load() - now
	return e.leaseRunning.Load() && remaining > 0 && remaining <= int64(e.effectiveLeaseTTL())
}

// 即便页面持续续租，错过两个采样周期也要撤下旧帧。旧租约不可覆盖新请求。
func (e *guardianHostEngine) frameLifetime(now, at int64) time.Duration {
	if at <= 0 || now < at || !e.leaseActiveAt(now) {
		return 0
	}
	return min(e.effectiveTickInterval()*2-time.Duration(now-at), time.Duration(e.leaseUntilMonoNs.Load()-now))
}

// 同一轮 A/B 的只读快照。首次接入和跨日时，已有字节可能早于查询窗口。
type guardianABBounds struct {
	day             int64
	first, midnight *bytestats.NetdDetailSnapshot
}

type guardianTrafficFrame struct {
	abBounds guardianABBounds
	bootFrom int64
	owners   *appPackageCatalog
	snap     *bytestats.NetdDetailSnapshot
	rates    map[int]guardianUIDRate
	abEpoch  uint64
	validFor time.Duration
	warming  bool
	err      error
}

// 发布后的计数和速率表只读。历史查询与实时采样可以共享同一帧，无需持锁读归档。
func (e *guardianHostEngine) trafficFrame() guardianTrafficFrame {
	e.refreshPkgCatalogIfNeeded()
	e.pkgMu.RLock()
	defer e.pkgMu.RUnlock()
	e.trafficMu.Lock()
	defer e.trafficMu.Unlock()
	now, verified := e.trafficTime()
	life := e.frameLifetime(now, e.lastBPFSampleNs.Load())
	if life <= 0 || e.latestBPFSnap == nil {
		err := e.lastBPFErr
		if err == nil {
			err = errors.New("实时速率已过期")
		}
		return guardianTrafficFrame{owners: e.pkgCatalog, err: err}
	}
	f := guardianTrafficFrame{owners: e.pkgCatalog, snap: e.latestBPFSnap, rates: e.liveRates, validFor: life, warming: e.rateWarmingUp.Load()}
	if f.snap.HasStatsAB {
		f.abEpoch = e.abEpoch
		f.abBounds = e.abBounds
		if verified && now > 0 {
			f.bootFrom = e.now().Add(-time.Duration(now)).Unix()
		}
	}
	return f
}

func (e *guardianHostEngine) clearTrafficLocked(err error) {
	e.lastBPFSampleNs.Store(0)
	e.rateEpoch.Add(1)
	// 速率过期不影响当日已确认的待归档边界。再次采样时仍需复核轮换。
	e.latestBPFSnap = nil
	e.prevBPFSnap = nil
	e.liveRates = nil
	e.lastBPFErr = err
	e.rateWarmingUp.Store(false)
	e.totalRxBpsSnap.Store(0)
	e.totalTxBpsSnap.Store(0)
	e.trackedAppsSnap.Store(0)
}

func (e *guardianHostEngine) publishRatesLocked(snap *bytestats.NetdDetailSnapshot, at int64, rates map[int]guardianUIDRate, rx, tx int64) {
	e.lastBPFSampleNs.Store(0)
	e.prevBPFSnap = snap
	e.liveRates = rates
	e.lastBPFErr = nil
	e.rateWarmingUp.Store(rates == nil)
	e.totalRxBpsSnap.Store(rx)
	e.totalTxBpsSnap.Store(tx)
	e.trackedAppsSnap.Store(int32(len(snap.ByUID)))
	e.lastBPFSampleNs.Store(at)
}

// 采样器复用内核读取缓冲。初次采样、定时采样和归档后的复核串行访问。
// 复核只更新归档增量，不推进实时差分的时间与计数基准。
func (e *guardianHostEngine) sampleBPFLocked() (*bytestats.NetdDetailSnapshot, error) {
	snap, err := e.bpfSampler.SampleDetail()
	if err == nil && snap == nil {
		err = errors.New("未收到实时采样帧")
	}
	if err != nil {
		e.clearTrafficLocked(err)
		return nil, err
	}
	if snap.HasStatsAB {
		day := localDayStart(e.now()).Unix()
		switch {
		case guardianABRotated(e.latestBPFSnap, snap):
			e.abEpoch++
			if day == e.abBounds.day {
				e.abBounds.first = guardianCarryBoundary(e.abBounds.first, e.latestBPFSnap, snap)
				e.abBounds.midnight = guardianCarryBoundary(e.abBounds.midnight, e.latestBPFSnap, snap)
			} else {
				e.abBounds = guardianABBounds{day: day, first: snap}
			}
		case day != e.abBounds.day:
			// 两次采样间的跨日流量无法精确切开，只计新日首帧之后的增量。
			e.abBounds.day = day
			e.abBounds.midnight = snap
		}
	} else {
		e.abBounds = guardianABBounds{}
	}
	e.latestBPFSnap = snap
	return snap, nil
}

// pkgMu 已锁定。在发布新包表前撤销旧差分。已有活跃租约立即重采基准，
// 让同一轮归档重试使用新成员的 A/B 计数，不延长租约。
func (e *guardianHostEngine) rebaseChangedTrafficLocked(catalog *appPackageCatalog) {
	e.trafficMu.Lock()
	defer e.trafficMu.Unlock()
	for _, snap := range [...]*bytestats.NetdDetailSnapshot{e.latestBPFSnap, e.prevBPFSnap, e.abBounds.first, e.abBounds.midnight} {
		if snap == nil {
			continue
		}
		for uid := range snap.ByUID {
			if e.pkgCatalog.sameUIDMembers(uid, catalog) {
				continue
			}
			e.clearTrafficLocked(nil)
			e.abBounds = guardianABBounds{}
			now, _ := e.trafficTime()
			if e.leaseActiveAt(now) {
				if fresh, err := e.sampleBPFLocked(); err == nil {
					at, _ := e.trafficTime()
					e.publishRatesLocked(fresh, at, nil, 0, 0)
				}
			}
			return
		}
	}
}

func (e *guardianHostEngine) touchAndSampleTrafficLease() (*bytestats.NetdDetailSnapshot, map[int]guardianUIDRate, bool, error) {
	e.refreshPkgCatalogIfNeeded()
	e.trafficMu.Lock()
	defer e.trafficMu.Unlock()

	now, _ := e.trafficTime()
	ttl := int64(e.effectiveLeaseTTL())
	running := e.bpfSampler != nil && e.leaseRunning.Load()
	if running && e.leaseActiveAt(now) && (e.lastBPFErr != nil || e.frameLifetime(now, e.lastBPFSampleNs.Load()) > 0) {
		// 已失败的读数继续按正常周期重试，续租不能使旧速率重新生效。
		e.leaseUntilMonoNs.Store(now + ttl)
		return e.latestBPFSnap, e.liveRates, e.rateWarmingUp.Load(), e.lastBPFErr
	}

	e.clearTrafficLocked(nil)
	if !running {
		sampler, err := e.openBPFSampler()
		if err != nil {
			e.lastBPFErr = err
			return nil, nil, false, err
		}
		e.bpfSampler = sampler
	}
	snap, err := e.sampleBPFLocked()
	if err != nil {
		if !running {
			_ = e.bpfSampler.Close()
			e.bpfSampler = nil
		}
		return nil, nil, false, err
	}
	at, _ := e.trafficTime()
	e.leaseUntilMonoNs.Store(at + ttl)
	e.publishRatesLocked(snap, at, nil, 0, 0)
	if !running {
		e.leaseRunning.Store(true)
		e.leaseStarts.Add(1)
		stopCh, doneCh := make(chan struct{}), make(chan struct{})
		e.stopLeaseCh, e.leaseDoneCh = stopCh, doneCh
		go e.runTrafficLeaseLoop(stopCh, doneCh, e.bpfSampler, e.effectiveTickInterval())
	}
	return snap, nil, true, nil
}

func (e *guardianHostEngine) runTrafficLeaseLoop(stopCh <-chan struct{}, doneCh chan<- struct{}, mySampler guardianBPFSampler, tickDur time.Duration) {
	defer close(doneCh)
	tk := time.NewTicker(tickDur)
	defer tk.Stop()
	for {
		forced := false
		select {
		case <-stopCh:
			forced = true
		case <-tk.C:
		}
		// 在同一把锁内复核截止时间与关闭句柄，避免续租和回收交错。
		e.trafficMu.Lock()
		now, _ := e.trafficTime()
		if e.bpfSampler != mySampler {
			e.trafficMu.Unlock()
			_ = mySampler.Close()
			return
		}
		if forced || !e.leaseActiveAt(now) {
			e.clearTrafficLocked(nil)
			e.leaseRunning.Store(false)
			e.leaseStops.Add(1)
			e.stopLeaseCh = nil
			e.bpfSampler = nil
			_ = mySampler.Close()
			e.trafficMu.Unlock()
			return
		}
		prev, prevAt := e.prevBPFSnap, e.lastBPFSampleNs.Load()
		snap, err := e.sampleBPFLocked()
		at, _ := e.trafficTime()
		if err != nil {
			e.trafficMu.Unlock()
			continue
		}
		if prev == nil || e.frameLifetime(at, prevAt) <= 0 || at-prevAt < int64(5*time.Millisecond) {
			e.publishRatesLocked(snap, at, nil, 0, 0)
			e.trafficMu.Unlock()
			continue
		}
		e.trafficMu.Unlock()

		// VPN 判定会读取应用信息，必须在采样锁外执行。
		dt := float64(at-prevAt) / float64(time.Second)
		rates := make(map[int]guardianUIDRate, len(snap.ByUID))
		var sumRx, sumTx int64
		vpnActive := e.isHostVPNActive()
		for uid, cur := range snap.ByUID {
			old, ok := prev.ByUID[uid]
			if !ok {
				continue
			}
			var rx, tx int64
			if cur.Total.RxBytes >= old.Total.RxBytes {
				rx = int64(float64(cur.Total.RxBytes-old.Total.RxBytes) / dt)
			}
			if cur.Total.TxBytes >= old.Total.TxBytes {
				tx = int64(float64(cur.Total.TxBytes-old.Total.TxBytes) / dt)
			}
			if rx > 0 || tx > 0 {
				rates[uid] = guardianUIDRate{rxBps: rx, txBps: tx}
				if !(vpnActive && e.isVPNConduitUID(uid)) {
					sumRx += rx
					sumTx += tx
				}
			}
		}

		e.trafficMu.Lock()
		if e.bpfSampler == mySampler && e.prevBPFSnap == prev && e.lastBPFSampleNs.Load() == prevAt {
			e.publishRatesLocked(snap, at, rates, sumRx, sumTx)
		}
		e.trafficMu.Unlock()
	}
}

func (e *guardianHostEngine) execDumpsysStream(parentCtx context.Context, timeout time.Duration, parseFn func(r io.Reader) error, args ...string) error {
	var hub *CoreHub
	if e.srv != nil {
		hub = e.srv.CoreHub()
	}
	runTask := func(ctx context.Context) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		cmd := hardenCmd(exec.CommandContext(ctx, "dumpsys", args...))
		cmd.Env = hubSanitizedAndroidEnv()
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf
		if err := cmd.Start(); err != nil {
			return err
		}
		stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
		defer stop()
		parseErr := guardianReadBounded(stdout, parseFn)
		if parseErr != nil {
			cancel()
		}
		waitErr := cmd.Wait()
		if parseErr != nil {
			return parseErr
		}
		if waitErr != nil {
			errMsg := strings.TrimSpace(stderrBuf.String())
			if errMsg != "" {
				return fmt.Errorf("%w: %s", waitErr, errMsg)
			}
			return waitErr
		}
		return nil
	}

	if hub != nil && hub.AndroidBridgeBulkhead != nil {
		return hub.AndroidBridgeBulkhead.Execute(parentCtx, timeout, runTask)
	}
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	return runTask(ctx)
}

var (
	errGuardianOversize       = errors.New("系统统计超过 32 MiB，未能完整读取")
	errGuardianBootUnknown    = errors.New("无法核验设备的开机时间")
	errGuardianHistoryUnknown = errors.New("系统未返回可识别的 UID 历史段")
	errGuardianABUncertain    = errors.New("系统统计正在归档，无法确认实时增量，请稍后重试")
	errGuardianOwnerChanged   = errors.New("读取系统统计时应用归属已变化，请稍后重试")
)

// 多读一字节才能区分恰好达到上限与截断。解析器提前完成时也必须检查尾部。
func guardianReadBounded(r io.Reader, parse func(io.Reader) error) error {
	input := &io.LimitedReader{R: r, N: guardianMaxStreamBytes + 1}
	err := parse(input)
	if err == nil {
		_, err = io.Copy(io.Discard, input)
	}
	if input.N == 0 {
		return errGuardianOversize
	}
	return err
}

func guardianABRotated(old, cur *bytestats.NetdDetailSnapshot) bool {
	if old == nil || !old.HasStatsAB || cur.StatsABTotalBytes < old.StatsABTotalBytes ||
		cur.StatsABytes < old.StatsABytes || cur.StatsBBytes < old.StatsBBytes {
		return true
	}
	// 另一个 UID 的新增量可能盖住本次归档，收发和前后台也要分别比较。
	dropped := func(a, b bytestats.ByteCounts) bool { return b.RxBytes < a.RxBytes || b.TxBytes < a.TxBytes }
	for uid, a := range old.ByUID {
		b := cur.ByUID[uid]
		if dropped(a.BgAll, b.BgAll) || dropped(a.FgAll, b.FgAll) ||
			dropped(a.BgMobile, b.BgMobile) || dropped(a.FgMobile, b.FgMobile) ||
			dropped(a.BgWiFi, b.BgWiFi) || dropped(a.FgWiFi, b.FgWiFi) {
			return true
		}
	}
	return false
}

// 租约中断时先用原边界核对。若只有一张表归档，另一张表可能仍含昨日用量。
// 每个方向只扣除确实下降的部分，不能在旧快照上原地修改。
func guardianCarryBoundary(base, prev, cur *bytestats.NetdDetailSnapshot) *bytestats.NetdDetailSnapshot {
	if base == nil {
		return nil
	}
	if prev == nil {
		if !guardianABRotated(base, cur) {
			return base
		}
		prev = base
	}
	next := &bytestats.NetdDetailSnapshot{HasStatsAB: true}
	if cur.StatsABytes >= prev.StatsABytes {
		next.StatsABytes = base.StatsABytes
	}
	if cur.StatsBBytes >= prev.StatsBBytes {
		next.StatsBBytes = base.StatsBBytes
	}
	if next.StatsABytes == 0 && next.StatsBBytes == 0 {
		return nil
	}
	keep := func(b, p, c uint64) uint64 {
		if c >= p {
			return b
		}
		return b - min(b, p-c)
	}
	counts := func(b, p, c bytestats.ByteCounts) bytestats.ByteCounts {
		return bytestats.ByteCounts{RxBytes: keep(b.RxBytes, p.RxBytes, c.RxBytes), TxBytes: keep(b.TxBytes, p.TxBytes, c.TxBytes)}
	}
	next.ByUID = make(map[int]bytestats.NetdUIDDetail)
	for uid, b := range base.ByUID {
		p, c := prev.ByUID[uid], cur.ByUID[uid]
		d := bytestats.NetdUIDDetail{
			BgAll: counts(b.BgAll, p.BgAll, c.BgAll), FgAll: counts(b.FgAll, p.FgAll, c.FgAll),
			BgMobile: counts(b.BgMobile, p.BgMobile, c.BgMobile), FgMobile: counts(b.FgMobile, p.FgMobile, c.FgMobile),
			BgWiFi: counts(b.BgWiFi, p.BgWiFi, c.BgWiFi), FgWiFi: counts(b.FgWiFi, p.FgWiFi, c.FgWiFi),
		}
		if d != (bytestats.NetdUIDDetail{}) {
			next.ByUID[uid] = d
		}
	}
	return next
}

func (e *guardianHostEngine) confirmArchiveEpoch(epoch uint64) bool {
	e.trafficMu.Lock()
	defer e.trafficMu.Unlock()
	now, _ := e.trafficTime()
	if e.frameLifetime(now, e.lastBPFSampleNs.Load()) <= 0 || e.latestBPFSnap == nil || !e.latestBPFSnap.HasStatsAB {
		return epoch == 0
	}
	if epoch == 0 || epoch != e.abEpoch {
		return false
	}
	after, err := e.sampleBPFLocked()
	return err == nil && after.HasStatsAB && e.abEpoch == epoch
}

// 包表和归档的缓存时间不同。只要归档涉及的任一 UID 换了成员，就不能
// 再将这份归档算给新包。无关安装和成员换序可沿用原始数据，不重读系统。
func (c *guardianNetstatsCacheEntry) forOwners(owners *appPackageCatalog) *guardianNetstatsCacheEntry {
	if c.owners == owners {
		return c
	}
	for _, k := range c.dump.Keys {
		if !c.owners.sameUIDMembers(k.UID, owners) {
			return nil
		}
	}
	next := *c
	next.owners = owners
	return &next
}

func (e *guardianHostEngine) cachedHistory(full bool, epoch uint64, owners *appPackageCatalog) *guardianNetstatsCacheEntry {
	now, _ := e.trafficTime()
	e.netstatsMu.Lock()
	defer e.netstatsMu.Unlock()
	slot, ttl := &e.bootCache, guardianNetstatsBootTTL
	if full {
		slot = &e.fullCache
		if *slot != nil && (*slot).full {
			ttl = guardianNetstatsFullTTL
		}
	}
	cached := *slot
	if cached == nil || cached.abEpoch != epoch || now < cached.fetchedMonoNs || now-cached.fetchedMonoNs >= int64(ttl) {
		return nil
	}
	*slot = cached.forOwners(owners)
	return *slot
}

func (e *guardianHostEngine) fetchNetstatsDumpCached(ctx context.Context, full bool) (*guardianNetstatsCacheEntry, guardianTrafficFrame, error) {
	frame := e.trafficFrame()
	if cached := e.cachedHistory(full, frame.abEpoch, frame.owners); cached != nil {
		return cached, frame, nil
	}
	key := "boot"
	if full {
		key = "full"
	}
	val, err := e.netstatsSF.DoCtx(ctx, key, guardianNetstatsCmdTimeout, func(sfCtx context.Context) (any, error) {
		retryErr := errGuardianABUncertain
		for range 2 {
			current := e.trafficFrame()
			owners, epoch := current.owners, current.abEpoch
			// 进入合并请求前，另一个读取者可能已经完成了同一轮刷新。
			if cached := e.cachedHistory(full, epoch, owners); cached != nil {
				return cached, nil
			}
			entry, err := e.readGuardianHistory(sfCtx, full)
			if err != nil {
				return nil, err
			}
			// 两种变化可能同时发生。先取归档后的 A/B 帧，第二次读取
			// 才能同时使用最新计数和归属，不会分别消耗一次重试。
			confirmed := e.confirmArchiveEpoch(epoch)
			entry.owners = owners
			entry = entry.forOwners(e.currentPkgCatalog())
			if entry == nil {
				retryErr = errGuardianOwnerChanged
				continue
			}
			if !confirmed {
				retryErr = errGuardianABUncertain
				continue
			}
			if err := sfCtx.Err(); err != nil {
				return nil, err
			}
			entry.abEpoch = epoch
			e.netstatsMu.Lock()
			if full {
				e.fullCache = entry
			} else {
				e.bootCache = entry
			}
			e.netstatsMu.Unlock()
			return entry, nil
		}
		return nil, retryErr
	})
	// dumpsys 期间可能跨过定时采样、停采或归档，不能再用发起请求时的旧帧。
	if err != nil {
		return nil, e.trafficFrame(), err
	}
	frame = e.trafficFrame()
	entry := val.(*guardianNetstatsCacheEntry).forOwners(frame.owners)
	if entry == nil {
		return nil, frame, errGuardianOwnerChanged
	}
	if entry.abEpoch != frame.abEpoch {
		return nil, frame, errGuardianABUncertain
	}
	return entry, frame, nil
}

func (e *guardianHostEngine) readGuardianHistory(ctx context.Context, full bool) (*guardianNetstatsCacheEntry, error) {
	var dump *nsDump
	parse := func(r io.Reader) error {
		var head bytes.Buffer
		stream := io.MultiReader(io.TeeReader(io.LimitReader(r, 512), &head), r)
		d, err := parseNetstatsDump(stream, func(section string, uid int) bool {
			return section == "uid" && uid >= 0 && uid <= 100_000_000
		})
		if err != nil {
			return err
		}
		if !d.Sections["uid"] && (strings.Contains(head.String(), "Permission Denial") || strings.Contains(head.String(), "SecurityException")) {
			return errors.New("permission_denied: dumpsys netstats denied")
		}
		dump = d
		return nil
	}
	if e.netstatsStreamFn != nil {
		rc, err := e.netstatsStreamFn(ctx, full)
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		if err := guardianReadBounded(rc, parse); err != nil {
			return nil, err
		}
	} else {
		args := []string{"netstats", "--uid"}
		if full {
			args = append(args, "--full")
		}
		if err := e.execDumpsysStream(ctx, guardianNetstatsCmdTimeout, parse, args...); err != nil {
			return nil, err
		}
	}
	// 开机查询优先开机段，仅有完整段时按开机时间切窗。守护页不采用无段头记录。
	history := dump.windowHistory("uid")
	if !full && dump.BootSec["uid"] {
		history = bytestats.HistorySinceBoot
	}
	if history == bytestats.HistoryUnspecified {
		return nil, errGuardianHistoryUnknown
	}
	keys := dump.Keys[:0]
	for _, k := range dump.Keys {
		if k.History != history {
			continue
		}
		if _, ok := guardianNetstatsUIDSet(k); ok {
			keys = append(keys, k)
		}
	}
	clear(dump.Keys[len(keys):])
	dump.Keys = keys
	at, verified := e.trafficTime()
	now := e.now()
	entry := &guardianNetstatsCacheEntry{
		dump: dump, full: history == bytestats.HistoryComplete, fetchedAt: now.Unix(), fetchedMonoNs: at,
		coverage: guardianHistorySpans(keys, now.Unix()),
	}
	if !full && entry.full {
		if !verified || at <= 0 || at > now.UnixNano() {
			return nil, errGuardianBootUnknown
		}
		entry.bootFrom = now.Add(-time.Duration(at)).Unix()
	}
	return entry, nil
}

// 以实际可见的历史桶为界。其他网络的旧记录不能延长本网络的覆盖范围。
func guardianHistorySpans(keys []*nsKey, now int64) map[string]guardianHistorySpan {
	spans := make(map[string]guardianHistorySpan, 3)
	for _, k := range keys {
		dur := k.BucketSec
		if dur <= 0 {
			dur = 3600
		}
		var from, through, latest int64
		for _, b := range k.Buckets {
			if b.St <= 0 || b.St > now {
				continue
			}
			if from == 0 || b.St < from {
				from = b.St
			}
			latest = max(latest, b.St)
			through = max(through, b.St+min(now-b.St, dur))
		}
		if from == 0 {
			continue
		}
		for _, network := range [...]string{"all", "mobile", "wifi"} {
			if !guardianMatchNetType(k.Primary(), network) {
				continue
			}
			c := spans[network]
			if c.start == 0 || from < c.start {
				c.start = from
			}
			c.through = max(c.through, through)
			c.latestBucket = max(c.latestBucket, latest)
			spans[network] = c
		}
	}
	return spans
}

func guardianSelectBPFCountsByNet(det bytestats.NetdUIDDetail, netFilter string) (bg, fg bytestats.ByteCounts) {
	switch netFilter {
	case "mobile":
		return det.BgMobile, det.FgMobile
	case "wifi":
		return det.BgWiFi, det.FgWiFi
	default:
		return det.BgAll, det.FgAll
	}
}

func guardianIsVPNIdent(id nsIdent) bool {
	return id.Type == "VPN" || strings.HasPrefix(id.Type, "TYPE_VPN")
}

func guardianHasVPNIdent(k *nsKey) bool {
	if k == nil {
		return false
	}
	for _, id := range k.Idents {
		if guardianIsVPNIdent(id) {
			return true
		}
	}
	return false
}

func guardianMatchNetType(id nsIdent, netFilter string) bool {
	if guardianIsVPNIdent(id) {
		return false
	}
	switch netFilter {
	case "mobile":
		return id.Type == "MOBILE"
	case "wifi":
		return id.Type == "WIFI"
	default:
		return true
	}
}

func guardianNetstatsUIDSet(k *nsKey) (bool, bool) {
	if k.Section != "uid" || k.UID < 0 || !nsCountable(k) || guardianHasVPNIdent(k) {
		return false, false
	}
	return bytestats.UIDCounterSet(k.Set)
}

func guardianWindowStart(period string, now time.Time) int64 {
	switch period {
	case "today":
		return localDayStart(now).Unix()
	case "7d":
		return now.Unix() - 7*86400
	case "30d":
		return now.Unix() - 30*86400
	default:
		return 0
	}
}

func guardianAggregateNetstatsSplits(
	entry *guardianNetstatsCacheEntry,
	frame *guardianTrafficFrame,
	period string,
	netFilter string,
	now time.Time,
) map[int]guardianUIDSplitBytes {
	out := make(map[int]guardianUIDSplitBytes, 128)
	if entry == nil || entry.dump == nil {
		return out
	}
	nowUnix := now.Unix()
	if entry.fetchedAt > 0 {
		// 缓存中尚未结束的历史桶只能分摊到实际读取时刻。
		nowUnix = min(nowUnix, entry.fetchedAt)
	}
	winFrom := guardianWindowStart(period, now)
	if period == "boot" {
		winFrom = entry.bootFrom
	}
	for _, k := range entry.dump.Keys {
		isFg, valid := guardianNetstatsUIDSet(k)
		if !valid || !guardianMatchNetType(k.Primary(), netFilter) {
			continue
		}

		var rx, tx uint64
		if period == "boot" && k.History != bytestats.HistoryComplete {
			for _, b := range k.Buckets {
				rx += b.Rx
				tx += b.Tx
			}
		} else {
			wrx, wtx := nsWindowBytes(k, winFrom, nowUnix+1, nowUnix)
			rx = uint64(math.Round(wrx))
			tx = uint64(math.Round(wtx))
		}
		if rx == 0 && tx == 0 {
			continue
		}
		cur := out[k.UID]
		if isFg {
			cur.fgRx += rx
			cur.fgTx += tx
		} else {
			cur.bgRx += rx
			cur.bgTx += tx
		}
		out[k.UID] = cur
	}

	if frame != nil && frame.snap != nil && frame.snap.HasStatsAB {
		var base *bytestats.NetdDetailSnapshot
		switch {
		case period == "boot" || frame.bootFrom >= winFrom:
			// 查询窗口覆盖本次开机，整张待归档表都在窗口内。
		case period == "today" && frame.abBounds.day != winFrom:
			return out // 新日首帧尚未到达
		case period == "today" && frame.abBounds.midnight != nil:
			base = frame.abBounds.midnight
		case entry.coverage[netFilter].latestBucket < winFrom:
			base = frame.abBounds.first
		}
		for uid, curDet := range frame.snap.ByUID {
			curBg, curFg := guardianSelectBPFCountsByNet(curDet, netFilter)
			if base != nil {
				// 同代计数不会倒退，轮换已在 guardianABRotated 中按方向检查。
				bg, fg := guardianSelectBPFCountsByNet(base.ByUID[uid], netFilter)
				curBg.RxBytes -= bg.RxBytes
				curBg.TxBytes -= bg.TxBytes
				curFg.RxBytes -= fg.RxBytes
				curFg.TxBytes -= fg.TxBytes
			}
			if curBg.RxBytes == 0 && curBg.TxBytes == 0 && curFg.RxBytes == 0 && curFg.TxBytes == 0 {
				continue
			}
			sp := out[uid]
			sp.bgRx += curBg.RxBytes
			sp.bgTx += curBg.TxBytes
			sp.fgRx += curFg.RxBytes
			sp.fgTx += curFg.TxBytes
			out[uid] = sp
		}
	}

	return out
}

func (sp guardianUIDSplitBytes) withFloor(prev guardianUIDSplitBytes) guardianUIDSplitBytes {
	sp.bgRx = max(prev.bgRx, sp.bgRx)
	sp.bgTx = max(prev.bgTx, sp.bgTx)
	sp.fgRx = max(prev.fgRx, sp.fgRx)
	sp.fgTx = max(prev.fgTx, sp.fgTx)
	return sp
}

// 仅同一用户、同一成员集合沿用归档下限。并发换包时不把旧请求写入新包的基准。
func (e *guardianHostEngine) applyBootFloor(net string, uid int, members []string, sp guardianUIDSplitBytes, bpf *bytestats.NetdDetailSnapshot) guardianUIDSplitBytes {
	e.pkgMu.Lock()
	defer e.pkgMu.Unlock()
	if !slices.Equal(members, e.pkgCatalog.byUID(uid)) {
		return sp
	}
	hw := e.bootHighWater[net]
	if hw == nil {
		hw = make(map[int]guardianUIDSplitBytes)
		e.bootHighWater[net] = hw
	}
	// 尚未识别的接口可能是隧道副本。本次展示原读数，只有已确认的部分能抬高下限。
	stable := sp
	if net == "all" && bpf != nil && bpf.HasStatsAB {
		d := bpf.ByUID[uid]
		stable.bgRx -= d.UnresolvedBg.RxBytes
		stable.bgTx -= d.UnresolvedBg.TxBytes
		stable.fgRx -= d.UnresolvedFg.RxBytes
		stable.fgTx -= d.UnresolvedFg.TxBytes
	}
	prev := hw[uid]
	hw[uid] = stable.withFloor(prev)
	return sp.withFloor(prev)
}

// LocalAppTrafficRow 表示单个本机应用的实时网速、前后台累计字节与连接态势。
type LocalAppTrafficRow struct {
	Packages       []string `json:"packages,omitempty"`
	SharedUID      bool     `json:"shared_uid"`
	UID            int      `json:"uid"`
	Package        string   `json:"package"`
	AppName        string   `json:"app_name"`
	IsSystem       bool     `json:"is_system"`
	CurrentState   string   `json:"current_state"`
	RxBps          int64    `json:"rx_bps"`
	TxBps          int64    `json:"tx_bps"`
	TotalBps       int64    `json:"total_bps"`
	BgRxBytes      uint64   `json:"bg_rx_bytes"`
	BgTxBytes      uint64   `json:"bg_tx_bytes"`
	BgTotalBytes   uint64   `json:"bg_total_bytes"`
	FgRxBytes      uint64   `json:"fg_rx_bytes"`
	FgTxBytes      uint64   `json:"fg_tx_bytes"`
	FgTotalBytes   uint64   `json:"fg_total_bytes"`
	TotalBytes     uint64   `json:"total_bytes"`
	BgRatioPct     float64  `json:"bg_ratio_pct"`
	ActiveConns    int      `json:"active_conns"`
	TopDomains     []string `json:"top_domains"`
	CleartextFlags []string `json:"cleartext_flags"`
}

func guardianRound1(v float64) float64 {
	return math.Round(v*10) / 10
}

type guardianUIDConnEnrich struct {
	activeConns int
	domains     []string
	flags       []string
}

func (e *guardianHostEngine) collectUIDConnEnrichment() map[int]*guardianUIDConnEnrich {
	sockets, ok := guardianScanProcSocketsDir(e.effectiveProcNetDir())
	if !ok || len(sockets) == 0 {
		return nil
	}
	var names map[string]ipName
	var apps map[string]ipApp
	if e.srv != nil {
		names = e.srv.loadIPNames()
		apps = e.srv.loadIPApps()
	}

	byUID := make(map[int]*guardianUIDConnEnrich, 64)
	domainSeen := make(map[int]map[string]bool, 64)
	flagSeen := make(map[int]map[string]bool, 32)

	addFlag := func(uid int, fl string) {
		m := flagSeen[uid]
		if m == nil {
			m = make(map[string]bool, 2)
			flagSeen[uid] = m
		}
		if !m[fl] {
			m[fl] = true
			en := byUID[uid]
			en.flags = append(en.flags, fl)
		}
	}

	addDomain := func(uid int, dom string) {
		dom = strings.TrimSpace(dom)
		if dom == "" {
			return
		}
		en := byUID[uid]
		if len(en.domains) >= 3 {
			return
		}
		m := domainSeen[uid]
		if m == nil {
			m = make(map[string]bool, 4)
			domainSeen[uid] = m
		}
		if !m[dom] {
			m[dom] = true
			en.domains = append(en.domains, dom)
		}
	}

	for _, sk := range sockets {
		if !guardianIsNonLoopbackExternalIP(sk.RemoteIP) {
			continue
		}
		en := byUID[sk.UID]
		if en == nil {
			en = &guardianUIDConnEnrich{}
			byUID[sk.UID] = en
		}
		en.activeConns++

		var dom string
		apps, names := dpiFlowEvidence(selfDPIClient, "", sk.RemoteIP, apps, names)
		if n, exists := names[sk.RemoteIP]; exists && n.Name != "" {
			dom = n.Name
		} else if a, exists := apps[sk.RemoteIP]; exists && a.Name != "" {
			dom = a.Name
		} else if org, exists := ipOwnerLookup(sk.RemoteIP); exists && org.Name != "" {
			dom = org.Name
		}
		if dom != "" {
			addDomain(sk.UID, dom)
		}

		if sk.Proto == "tcp" && (sk.RemotePort == 80 || sk.RemotePort == 8080 || sk.RemotePort == 8000) &&
			guardianIsPublicRoutableIP(sk.RemoteIP) && !guardianIsSystemCaptivePortalProbe(sk.UID, dom) {
			addFlag(sk.UID, "http_cleartext")
		}
		if sk.RemotePort == 53 && !guardianIsSystemAppID(sk.UID) && !isBenchmarkOrFakeIP(sk.RemoteIP) {
			addFlag(sk.UID, "dns_direct")
		}
	}
	return byUID
}

func guardianClassifyReasonCode(err error, fallback string) string {
	if err == nil {
		return fallback
	}
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, errGuardianOversize):
		if fallback == "batterystats_unavailable" {
			return "batterystats_too_large"
		}
		return "netstats_too_large"
	case errors.Is(err, errGuardianBootUnknown):
		return "netstats_boot_boundary_unknown"
	case errors.Is(err, errGuardianHistoryUnknown):
		return "netstats_history_missing"
	case errors.Is(err, errGuardianABUncertain):
		return "netstats_rotation_uncertain"
	case errors.Is(err, errGuardianOwnerChanged):
		if fallback == "batterystats_unavailable" {
			return "batterystats_owner_changed"
		}
		return "netstats_owner_changed"
	case strings.Contains(msg, "permission") || strings.Contains(msg, "eacces") || strings.Contains(msg, "eperm") ||
		errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM):
		return "permission_denied"
	case strings.Contains(msg, "circuit breaker"):
		return "bulkhead_circuit_open"
	case strings.Contains(msg, "timed out") || strings.Contains(msg, "deadline exceeded"):
		return "command_timeout"
	case strings.Contains(msg, "not found") || strings.Contains(msg, "no such file") || errors.Is(err, os.ErrNotExist):
		return "kernel_map_missing"
	default:
		return fallback
	}
}

// 归档和当次速率帧经过同一轮归属与轮转校验。只有开机归档可沿用下限，
// 只有开机全网查询可参考 app_uid_stats_map 的累计值。
type guardianTrafficWindow struct {
	frame        guardianTrafficFrame
	owners       *appPackageCatalog
	splits       map[int]guardianUIDSplitBytes // nil 表示没有拆分能力。空表表示有能力但本窗口无记录。
	source       string
	span         guardianHistorySpan
	limited      bool
	bootFloorNet string
	bootTotals   map[int]bytestats.NetdUIDDetail
}

func guardianTrafficWindowFor(entry *guardianNetstatsCacheEntry, frame guardianTrafficFrame, period, network string, now time.Time) (guardianTrafficWindow, bool) {
	w := guardianTrafficWindow{frame: frame}
	snap := frame.snap
	if period == "boot" && network == "all" && snap != nil {
		w.bootTotals = snap.ByUID
	}
	if entry == nil {
		// 无归档时，开机全网总量不能代替指定时段或指定网络的用量。
		if snap == nil || period != "boot" {
			return w, false
		}
		w.owners = frame.owners
		if !snap.HasStatsAB {
			if network != "all" {
				return w, false
			}
			w.source = "ebpf_boot_total_only"
			return w, true
		}
		w.source = "ebpf_unarchived_only"
		w.limited = true
		w.splits = make(map[int]guardianUIDSplitBytes, len(snap.ByUID))
		for uid, det := range snap.ByUID {
			bg, fg := guardianSelectBPFCountsByNet(det, network)
			w.splits[uid] = guardianUIDSplitBytes{
				bgRx: bg.RxBytes, bgTx: bg.TxBytes,
				fgRx: fg.RxBytes, fgTx: fg.TxBytes,
			}
		}
		return w, true
	}

	w.owners = entry.owners
	w.splits = guardianAggregateNetstatsSplits(entry, &frame, period, network, now)
	w.span = entry.coverage[network]
	if period == "boot" {
		w.bootFloorNet = network
	}
	switch {
	case entry.full:
		start := entry.bootFrom
		w.source = "netstats_full_boot_window"
		if period != "boot" {
			start = guardianWindowStart(period, now)
			w.source = "netstats_full"
		}
		w.limited = w.span.start == 0 || w.span.start > start || w.span.through < entry.fetchedAt
		if period != "boot" && w.span.latestBucket < start || period == "today" && frame.abBounds.midnight != nil {
			w.limited = true
		}
	case period != "boot":
		w.source = "netstats_boot_limited"
		w.limited = true
	case snap != nil && snap.HasStatsAB:
		w.source = "netstats_ebpf_hybrid"
	default:
		w.source = "netstats_boot"
	}
	return w, true
}

func (f guardianTrafficFrame) trafficRow(uid int, meta guardianAppMeta, sp guardianUIDSplitBytes, minTotal uint64, conn *guardianUIDConnEnrich) LocalAppTrafficRow {
	rate := f.rates[uid]
	row := LocalAppTrafficRow{
		UID:            uid,
		Package:        meta.Package,
		Packages:       meta.Packages,
		SharedUID:      len(meta.Packages) > 1,
		AppName:        meta.AppName,
		IsSystem:       meta.IsSystem,
		CurrentState:   "unknown",
		RxBps:          rate.rxBps,
		TxBps:          rate.txBps,
		TotalBps:       rate.rxBps + rate.txBps,
		BgRxBytes:      sp.bgRx,
		BgTxBytes:      sp.bgTx,
		BgTotalBytes:   sp.bgRx + sp.bgTx,
		FgRxBytes:      sp.fgRx,
		FgTxBytes:      sp.fgTx,
		FgTotalBytes:   sp.fgRx + sp.fgTx,
		TopDomains:     []string{},
		CleartextFlags: []string{},
	}
	// 未归档差额只补总数，不能据此推算前后台拆分。
	row.TotalBytes = max(minTotal, row.BgTotalBytes+row.FgTotalBytes)
	if row.TotalBytes > 0 && row.BgTotalBytes > 0 {
		row.BgRatioPct = min(100, guardianRound1(float64(row.BgTotalBytes)*100/float64(row.TotalBytes)))
	}
	if f.snap != nil && f.snap.HasCounterSetMap {
		row.CurrentState = "background"
		if f.snap.ForegroundUIDs[uid] {
			row.CurrentState = "foreground"
		}
	}
	if conn != nil {
		row.ActiveConns = conn.activeConns
		if len(conn.domains) > 0 {
			row.TopDomains = conn.domains
		}
		if len(conn.flags) > 0 {
			row.CleartextFlags = conn.flags
		}
	}
	return row
}

type guardianTrafficSummary struct {
	ActiveConnApps int     `json:"active_conn_apps"`
	AppCount       int     `json:"app_count"`
	BgRatioPct     float64 `json:"bg_ratio_pct"`
	BgTotalBytes   uint64  `json:"bg_total_bytes"`
	FgTotalBytes   uint64  `json:"fg_total_bytes"`
	TotalBps       int64   `json:"total_bps"`
	TotalBytes     uint64  `json:"total_bytes"`
	TotalRxBps     int64   `json:"total_rx_bps"`
	TotalTxBps     int64   `json:"total_tx_bps"`
}

func (e *guardianHostEngine) localTrafficRows(window *guardianTrafficWindow, includeSystem bool) ([]LocalAppTrafficRow, guardianTrafficSummary) {
	frame := window.frame
	connEnrich := e.collectUIDConnEnrichment()
	uidSet := make(map[int]struct{}, 256)
	for uid := range window.splits {
		uidSet[uid] = struct{}{}
	}
	if frame.snap != nil {
		for uid, det := range frame.snap.ByUID {
			if det.Total.RxBytes == 0 && det.Total.TxBytes == 0 {
				continue
			}
			rate := frame.rates[uid]
			if window.bootTotals != nil || rate.rxBps > 0 || rate.txBps > 0 {
				uidSet[uid] = struct{}{}
			}
		}
	}
	for uid, ce := range connEnrich {
		if ce.activeConns > 0 {
			uidSet[uid] = struct{}{}
		}
	}

	rows := make([]LocalAppTrafficRow, 0, len(uidSet))
	var sum guardianTrafficSummary
	vpnActive := e.isHostVPNActive()
	for uid := range uidSet {
		if uid < 0 || uid > 100_000_000 {
			continue
		}
		meta := e.resolveAppMetaFrom(uid, window.owners)
		if !includeSystem && meta.IsSystem {
			continue
		}

		sp, hasSplit := window.splits[uid]
		if window.bootFloorNet != "" && hasSplit {
			sp = e.applyBootFloor(window.bootFloorNet, uid, meta.Packages, sp, frame.snap)
		}
		conduit := e.isVPNConduitUID(uid)
		var minTotal uint64
		if det, ok := window.bootTotals[uid]; ok {
			// 无拆分时总量直接取自内核。有归档但无 A/B 时，仅对无隧道重复风险的 UID 补差。
			if window.splits == nil || (!frame.snap.HasStatsAB && !vpnActive && !conduit) {
				minTotal = det.Total.RxBytes + det.Total.TxBytes
			}
		}
		row := frame.trafficRow(uid, meta, sp, minTotal, connEnrich[uid])
		if row.TotalBytes == 0 && row.RxBps == 0 && row.TxBps == 0 && row.ActiveConns == 0 {
			continue
		}
		rows = append(rows, row)
		if row.ActiveConns > 0 {
			sum.ActiveConnApps++
		}

		// 导管仍在列表和连接数中。VPN 活跃时排除重复速率和字节，
		// 只有开机总量可用时，即使 VPN 当前已停也要排除导管累计值。
		if conduit && vpnActive {
			continue
		}
		sum.TotalRxBps += row.RxBps
		sum.TotalTxBps += row.TxBps
		if conduit && window.splits == nil {
			continue
		}
		sum.TotalBytes += row.TotalBytes
		sum.BgTotalBytes += row.BgTotalBytes
		sum.FgTotalBytes += row.FgTotalBytes
	}
	sum.AppCount = len(rows)
	sum.TotalBps = sum.TotalRxBps + sum.TotalTxBps
	if window.splits != nil && sum.TotalBytes > 0 {
		sum.BgRatioPct = guardianRound1(float64(sum.BgTotalBytes) * 100 / float64(sum.TotalBytes))
	}
	return rows, sum
}

func rankGuardianTrafficRows(rows []LocalAppTrafficRow, sortBy string, limit int) []LocalAppTrafficRow {
	sort.Slice(rows, func(i, j int) bool {
		a, b := &rows[i], &rows[j]
		switch sortBy {
		case "bg_bytes":
			if a.BgTotalBytes != b.BgTotalBytes {
				return a.BgTotalBytes > b.BgTotalBytes
			}
			if a.TotalBytes != b.TotalBytes {
				return a.TotalBytes > b.TotalBytes
			}
		case "total_bytes":
			if a.TotalBytes != b.TotalBytes {
				return a.TotalBytes > b.TotalBytes
			}
			if a.TotalBps != b.TotalBps {
				return a.TotalBps > b.TotalBps
			}
		default: // "rate"
			if a.TotalBps != b.TotalBps {
				return a.TotalBps > b.TotalBps
			}
			if a.TotalBytes != b.TotalBytes {
				return a.TotalBytes > b.TotalBytes
			}
		}
		return a.UID < b.UID
	})

	return rows[:min(limit, len(rows))]
}

func (s *server) apiLocalAppsTraffic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}

	e := s.guardianEngine()
	e.trafficHits.Add(1)

	q := r.URL.Query()
	period := strings.ToLower(strings.TrimSpace(q.Get("period")))
	switch period {
	case "", "boot":
		period = "boot"
	case "today", "7d", "30d":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "invalid period: want boot|today|7d|30d",
		})
		return
	}

	netFilter := strings.ToLower(strings.TrimSpace(q.Get("net")))
	switch netFilter {
	case "", "all":
		netFilter = "all"
	case "mobile", "wifi":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "invalid net: want all|mobile|wifi",
		})
		return
	}

	sortBy := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	switch sortBy {
	case "", "rate":
		sortBy = "rate"
	case "bg_bytes", "total_bytes":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "invalid sort: want rate|bg_bytes|total_bytes",
		})
		return
	}

	includeSystem := q.Get("include_system") == "1" || strings.EqualFold(q.Get("include_system"), "true")
	limit := 100
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = min(n, 500)
		}
	}

	// 先续租，读取历史后再取同一轮 A/B 增量和仍有效的实时速率。
	e.touchAndSampleTrafficLease()
	needFull := period != "boot"
	nsEntry, frame, nsErr := e.fetchNetstatsDumpCached(r.Context(), needFull)
	now := e.now()
	rateReason, historyReason := "", ""
	if frame.err != nil {
		rateReason = guardianClassifyReasonCode(frame.err, "ebpf_sample_unavailable")
	}
	if nsErr != nil {
		historyReason = guardianClassifyReasonCode(nsErr, "netstats_unavailable")
	}

	window, available := guardianTrafficWindowFor(nsEntry, frame, period, netFilter, now)
	if !available {
		resp := map[string]any{
			"ok":             true,
			"available":      false,
			"generated_at":   now.Unix(),
			"period":         period,
			"net":            netFilter,
			"sort":           sortBy,
			"include_system": includeSystem,
			"apps":           []LocalAppTrafficRow{},
		}
		switch {
		case frame.snap == nil:
			reasonErr := frame.err
			if reasonErr == nil || needFull || errors.Is(nsErr, errGuardianBootUnknown) || errors.Is(nsErr, errGuardianOversize) ||
				errors.Is(nsErr, errGuardianABUncertain) || errors.Is(nsErr, errGuardianOwnerChanged) {
				reasonErr = nsErr
			}
			resp["reason_code"] = guardianClassifyReasonCode(reasonErr, "ebpf_and_netstats_unavailable")
			resp["reason"] = fmt.Sprintf("bpf=%v; netstats=%v", frame.err, nsErr)
			resp["rate_source"] = "unavailable"
			resp["rate_reason_code"] = rateReason
			resp["history_source"] = "none"
			resp["history_reason_code"] = historyReason
		case needFull:
			resp["reason_code"] = guardianClassifyReasonCode(nsErr, "netstats_full_unavailable")
			resp["reason"] = nsErr.Error()
			resp["history_source"] = "none"
			resp["history_reason_code"] = historyReason
			resp["rate_warming_up"] = frame.warming
		default:
			resp["reason_code"] = guardianClassifyReasonCode(nsErr, "netstats_unavailable_for_iface_filter")
			resp["reason"] = fmt.Sprintf("net=%s requires netstats or stats_map_A/B: %v", netFilter, nsErr)
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	rows, summary := e.localTrafficRows(&window, includeSystem)
	rateSource := "unavailable"
	if frame.snap != nil {
		rateSource = "ebpf_uid_map"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"available":           true,
		"generated_at":        now.Unix(),
		"period":              period,
		"net":                 netFilter,
		"sort":                sortBy,
		"include_system":      includeSystem,
		"rate_source":         rateSource,
		"rate_reason_code":    rateReason,
		"rate_valid_for_ms":   frame.validFor.Milliseconds(),
		"history_source":      window.source,
		"history_reason_code": historyReason,
		"history_limited":     window.limited,
		"history_start":       window.span.start,
		"history_through":     window.span.through,
		"rate_warming_up":     frame.warming,
		"bg_split_available":  window.splits != nil,
		"lease_ttl_ms":        e.effectiveLeaseTTL().Milliseconds(),
		"summary":             summary,
		"apps":                rankGuardianTrafficRows(rows, sortBy, limit),
	})
}

// ─── 引擎二: 本机后台耗电与硬件唤醒排行 (batterystats --charged 流式解析) ───

type LocalAppWakelockItem struct {
	Name       string `json:"name"`
	DurationMs int64  `json:"duration_ms"`
	Count      int    `json:"count"`
}

type LocalAppAlarmItem struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type LocalAppDevicePowerSummary struct {
	BatteryCapacityMah    float64 `json:"battery_capacity_mah"`
	ComputedDrainMah      float64 `json:"computed_drain_mah"`
	ActualDischargeMah    float64 `json:"actual_discharge_mah"`
	ScreenOffDischargeMah float64 `json:"screen_off_discharge_mah"`
	TimeOnBatteryMs       int64   `json:"time_on_battery_ms"`
	ScreenOffOnBatteryMs  int64   `json:"screen_off_on_battery_ms"`
}

type LocalAppPowerRow struct {
	Packages               []string               `json:"packages,omitempty"`
	SharedUID              bool                   `json:"shared_uid"`
	UID                    int                    `json:"uid"`
	Package                string                 `json:"package"`
	AppName                string                 `json:"app_name"`
	IsSystem               bool                   `json:"is_system"`
	TotalMah               float64                `json:"total_mah"`
	FgMah                  float64                `json:"fg_mah"`
	BgMah                  float64                `json:"bg_mah"`
	FgsMah                 float64                `json:"fgs_mah"`
	CachedMah              float64                `json:"cached_mah"`
	ScreenOffMah           float64                `json:"screen_off_mah"`
	BgMahAvailable         bool                   `json:"bg_mah_available"`
	BgMahReason            string                 `json:"bg_mah_reason,omitempty"`
	BgComponentsMah        map[string]float64     `json:"bg_components_mah,omitempty"`
	WakelockPartialMs      int64                  `json:"wakelock_partial_ms"`
	WakelockBgMs           int64                  `json:"wakelock_bg_ms"`
	WakelockBgAvailable    bool                   `json:"wakelock_bg_available"`
	WakelockCount          int                    `json:"wakelock_count"`
	TopWakelocks           []LocalAppWakelockItem `json:"top_wakelocks"`
	MobileRadioActiveMs    int64                  `json:"mobile_radio_active_ms"`
	MobileRadioWakeupCount int                    `json:"mobile_radio_wakeup_count"`
	WifiRunningMs          int64                  `json:"wifi_running_ms"`
	WifiBgScanCount        int                    `json:"wifi_bg_scan_count"`
	CPUTotalMs             int64                  `json:"cpu_total_ms"`
	CPUFgMs                int64                  `json:"cpu_fg_ms"`
	CPUBgMs                int64                  `json:"cpu_bg_ms"`
	WakeupAlarmsCount      int                    `json:"wakeup_alarms_count"`
	TopWakeupAlarms        []LocalAppAlarmItem    `json:"top_wakeup_alarms"`
	BgJobsMs               int64                  `json:"bg_jobs_ms"`
	BgJobsCount            int                    `json:"bg_jobs_count"`
}

type guardianUIDPowerAccum struct {
	uid             int
	hasPowerRow     bool
	hasMultiStateBg bool
	hasLegacySipper bool
	totalMah        float64
	fgMah           float64
	bgMah           float64
	fgsMah          float64
	cachedMah       float64
	screenOffMah    float64
	hasScreenOffMah bool
	bgComponents    map[string]float64

	sumWakelockMs   int64
	totalWakeLineMs int64
	wakelockBgMs    int64
	hasWakelockBg   bool
	hasTotalWakeBg  bool
	wakelockCount   int
	topWakelocks    []LocalAppWakelockItem

	radioActiveMs int64
	radioWakeups  int
	wifiRunningMs int64
	wifiBgScans   int

	uidCPUTotalMs  int64
	uidCPUFgMs     int64
	hasUIDCPUFg    bool
	procCPUTotalMs int64
	procCPUFgMs    int64
	hasProcCPUFg   bool

	apkWakeupsSum int
	alarmItemsSum int
	topAlarms     []LocalAppAlarmItem

	bgJobsMs    int64
	bgJobsCount int

	pendingAlarmName string
	pendingJobName   string
	procHostPkg      string
}

type guardianParsedBatteryStats struct {
	Summary               LocalAppDevicePowerSummary
	ByUID                 map[int]*guardianUIDPowerAccum
	AnyMultiStatePower    bool
	AnyLegacySipperPower  bool
	AnyScreenOffUIDPower  bool
	SawSinceChargeSection bool
	SawEstimatedPowerSec  bool
}

var guardianBatteryScanBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

// guardianParseBatteryUID parses Android batterystats UID tokens:
// "0" -> 0, "1000" -> 1000, "u0a245" -> 10245, "u10a245" -> 1010245, "u0s1000" -> 1000,
// "u0sdk20245" / "u0sdk245" / "u0a245s" -> 10245 (SDK sandbox mapped -10000 to host app),
// "u0i12" -> 99012, "u0ai5" -> 90005 (isolated processes).
func guardianParseBatteryUID(tok string) (int, bool) {
	tok = strings.TrimSpace(strings.TrimSuffix(tok, ":"))
	if tok == "" {
		return 0, false
	}
	if tok[0] >= '0' && tok[0] <= '9' {
		for i := 1; i < len(tok); i++ {
			if tok[i] < '0' || tok[i] > '9' {
				return 0, false
			}
		}
		v, err := strconv.Atoi(tok)
		if err != nil || v < 0 || v > 100_000_000 {
			return 0, false
		}
		if appID := v % 100000; appID >= 20000 && appID <= 29999 {
			return v - 10000, true
		}
		return v, true
	}
	if tok[0] != 'u' {
		return 0, false
	}
	i := 1
	for i < len(tok) && tok[i] >= '0' && tok[i] <= '9' {
		i++
	}
	if i == 1 || i >= len(tok) {
		return 0, false
	}
	userID, err := strconv.Atoi(tok[1:i])
	if err != nil || userID < 0 || userID > 9999 {
		return 0, false
	}
	tail := tok[i:]
	kindTag := ""
	rest := ""
	switch {
	case strings.HasPrefix(tail, "sdk"):
		kindTag = "sdk"
		rest = tail[3:]
	case strings.HasPrefix(tail, "ai"):
		kindTag = "ai"
		rest = tail[2:]
	case len(tail) >= 2 && tail[0] == 'a' && tail[len(tail)-1] == 's':
		kindTag = "as"
		rest = tail[1 : len(tail)-1]
	default:
		kindTag = tail[:1]
		rest = tail[1:]
	}
	if rest == "" {
		return 0, false
	}
	for j := 0; j < len(rest); j++ {
		if rest[j] < '0' || rest[j] > '9' {
			return 0, false
		}
	}
	idNum, err := strconv.Atoi(rest)
	if err != nil || idNum < 0 || idNum >= 100000 {
		return 0, false
	}
	switch kindTag {
	case "a", "as":
		if idNum >= 10000 {
			return 0, false
		}
		return userID*100000 + 10000 + idNum, true
	case "sdk":
		switch {
		case idNum >= 20000 && idNum <= 29999:
			return userID*100000 + (idNum - 10000), true
		case idNum >= 10000 && idNum < 20000:
			return userID*100000 + idNum, true
		case idNum < 10000:
			return userID*100000 + 10000 + idNum, true
		default:
			return 0, false
		}
	case "s":
		return userID*100000 + idNum, true
	case "ai":
		if idNum >= 90000 && idNum < 99000 {
			return userID*100000 + idNum, true
		}
		if idNum < 9000 {
			return userID*100000 + 90000 + idNum, true
		}
		return 0, false
	case "i":
		if idNum >= 90000 && idNum < 100000 {
			return userID*100000 + idNum, true
		}
		if idNum < 10000 {
			return userID*100000 + 99000 + idNum, true
		}
		return 0, false
	default:
		return 0, false
	}
}

// guardianParseBatteryDurationMs parses AOSP formatTimeMs strings such as
// "2d 5h 14m 32s 410ms", "12m 3s 0ms", or "450ms" into milliseconds.
func guardianParseBatteryDurationMs(s string) int64 {
	ms, _ := guardianBatteryDuration(s)
	return ms
}

// 解析出显式 0 秒也算有效，缺失和无法解析的字段必须在列表中标明。
func guardianBatteryDuration(s string) (int64, bool) {
	var totalMs int64
	found := false
	n := len(s)
	i := 0
	for i < n {
		// Stop before parenthesized ratios/counts like "(98.5%)" or "(12 times)"
		if s[i] == '(' || s[i] == ';' || s[i] == ',' {
			break
		}
		if s[i] < '0' || s[i] > '9' {
			i++
			continue
		}
		numStart := i
		for i < n && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
			i++
		}
		numStr := s[numStart:i]
		unitStart := i
		for i < n && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
			i++
		}
		unit := strings.ToLower(s[unitStart:i])
		if unit == "" {
			continue
		}
		val, err := strconv.ParseFloat(numStr, 64)
		if err != nil {
			continue
		}
		switch unit {
		case "d":
			totalMs += int64(math.Round(val * 86400 * 1000))
		case "h":
			totalMs += int64(math.Round(val * 3600 * 1000))
		case "m":
			totalMs += int64(math.Round(val * 60 * 1000))
		case "s":
			totalMs += int64(math.Round(val * 1000))
		case "ms":
			totalMs += int64(math.Round(val))
		default:
			continue
		}
		found = true
	}
	return totalMs, found
}

func guardianParseLeadingFloat(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	i := 0
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	start := i
	for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
		i++
	}
	if i == start {
		return 0, false
	}
	v, err := strconv.ParseFloat(s[:i], 64)
	return v, err == nil
}

// guardianParseDrainRange parses "1380-1450" -> midpoint 1415, or single float "1420" -> 1420.
func guardianParseDrainValue(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if a, b, ok := strings.Cut(s, "-"); ok {
		va, okA := guardianParseLeadingFloat(a)
		vb, okB := guardianParseLeadingFloat(b)
		if okA && okB && vb >= va {
			return guardianRound2((va + vb) / 2), true
		}
	}
	v, ok := guardianParseLeadingFloat(s)
	return guardianRound2(v), ok
}

func guardianRound2(v float64) float64 {
	return math.Round(v*100) / 100
}

// 只有新名称入榜时按次级条件打破并列。同名累计只按主指标重排。
func guardianInsertTopThree[T any](list []T, item T, compare func(a, b T) int) []T {
	list = append(list, item)
	slices.SortFunc(list, compare)
	return list[:min(3, len(list))]
}

func guardianPushTopWakelock(list []LocalAppWakelockItem, item LocalAppWakelockItem) []LocalAppWakelockItem {
	if item.Name == "" || item.DurationMs <= 0 {
		return list
	}
	for i := range list {
		if list[i].Name == item.Name {
			list[i].DurationMs += item.DurationMs
			list[i].Count += item.Count
			slices.SortFunc(list, func(a, b LocalAppWakelockItem) int { return cmp.Compare(b.DurationMs, a.DurationMs) })
			return list
		}
	}
	return guardianInsertTopThree(list, item, func(a, b LocalAppWakelockItem) int {
		return cmp.Or(cmp.Compare(b.DurationMs, a.DurationMs), cmp.Compare(b.Count, a.Count))
	})
}

func guardianPushTopAlarm(list []LocalAppAlarmItem, item LocalAppAlarmItem) []LocalAppAlarmItem {
	if item.Name == "" || item.Count <= 0 {
		return list
	}
	for i := range list {
		if list[i].Name == item.Name {
			list[i].Count += item.Count
			slices.SortFunc(list, func(a, b LocalAppAlarmItem) int { return cmp.Compare(b.Count, a.Count) })
			return list
		}
	}
	return guardianInsertTopThree(list, item, func(a, b LocalAppAlarmItem) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name))
	})
}

func guardianExtractParensCount(s string) int {
	// Matches "(45 times)" or "38x"
	if idx := strings.Index(s, " times)"); idx > 0 {
		open := strings.LastIndexByte(s[:idx], '(')
		if open >= 0 {
			if n, err := strconv.Atoi(strings.TrimSpace(s[open+1 : idx])); err == nil && n >= 0 {
				return n
			}
		}
	}
	fields := strings.Fields(s)
	for _, f := range fields {
		f = strings.Trim(f, "(),;")
		if strings.HasSuffix(f, "x") && len(f) > 1 {
			if n, err := strconv.Atoi(f[:len(f)-1]); err == nil && n >= 0 {
				return n
			}
		}
	}
	return 0
}

func guardianParsePowerCapacityLine(trimmed string, sum *LocalAppDevicePowerSummary, screenOffTable bool) {
	// Format: "Capacity: 5000, Computed drain: 1395.4, actual drain: 1380-1450"
	parts := strings.Split(trimmed, ",")
	for _, p := range parts {
		k, v, ok := strings.Cut(strings.TrimSpace(p), ":")
		if !ok {
			continue
		}
		kl := strings.ToLower(strings.TrimSpace(k))
		switch kl {
		case "capacity":
			if !screenOffTable {
				if f, ok := guardianParseLeadingFloat(v); ok && f > 0 {
					sum.BatteryCapacityMah = guardianRound2(f)
				}
			}
		case "computed drain":
			if f, ok := guardianParseLeadingFloat(v); ok && f >= 0 {
				if screenOffTable {
					if sum.ScreenOffDischargeMah <= 0 {
						sum.ScreenOffDischargeMah = guardianRound2(f)
					}
				} else {
					sum.ComputedDrainMah = guardianRound2(f)
				}
			}
		case "actual drain":
			if f, ok := guardianParseDrainValue(v); ok && f >= 0 {
				if screenOffTable {
					sum.ScreenOffDischargeMah = f
				} else {
					sum.ActualDischargeMah = f
				}
			}
		}
	}
}

func guardianParsePowerUIDLine(trimmed string, screenOffTable bool, parsed *guardianParsedBatteryStats) {
	// Android 14~16 multi-state format:
	//   UID u0a245: 128.4 fg: 42.1 bg: 68.3 fgs: 15.2 cached: 2.8 ( cpu=85.0 cpu:fg=30.0 cpu:bg=45.0 wakelock:bg=11.8 ... )
	// Android 9~13 legacy BatterySipper format:
	//   Uid u0a245: 45.6 ( cpu=30.2 wake=5.4 radio=8.0 wifi=2.0 )
	isUpperUID := strings.HasPrefix(trimmed, "UID ")
	isLegacyUid := !isUpperUID && strings.HasPrefix(trimmed, "Uid ")
	if !isUpperUID && !isLegacyUid {
		return
	}

	rest := strings.TrimSpace(trimmed[4:])
	uidTok, afterUID, ok := strings.Cut(rest, ":")
	if !ok {
		return
	}
	uid, ok := guardianParseBatteryUID(uidTok)
	if !ok {
		return
	}

	afterUID = strings.TrimSpace(afterUID)
	totalVal, ok := guardianParseLeadingFloat(afterUID)
	if !ok {
		return
	}

	acc := parsed.ByUID[uid]
	if acc == nil {
		acc = &guardianUIDPowerAccum{uid: uid}
		parsed.ByUID[uid] = acc
	}
	acc.hasPowerRow = true

	if screenOffTable {
		acc.screenOffMah = guardianRound2(acc.screenOffMah + totalVal)
		acc.hasScreenOffMah = true
		parsed.AnyScreenOffUIDPower = true
		return
	}

	acc.totalMah = guardianRound2(acc.totalMah + totalVal)

	headPart := afterUID
	var parenPart string
	if pIdx := strings.IndexByte(afterUID, '('); pIdx >= 0 {
		headPart = afterUID[:pIdx]
		if endIdx := strings.LastIndexByte(afterUID, ')'); endIdx > pIdx {
			parenPart = afterUID[pIdx+1 : endIdx]
		} else {
			parenPart = afterUID[pIdx+1:]
		}
	}

	// Parse multi-state header tokens: fg: <v> bg: <v> fgs: <v> cached: <v>
	headFields := strings.Fields(headPart)
	sawStateSplit := false
	for i := 1; i+1 < len(headFields); i++ {
		tok := headFields[i]
		if !strings.HasSuffix(tok, ":") {
			continue
		}
		val, ok := guardianParseLeadingFloat(headFields[i+1])
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSuffix(tok, ":")) {
		case "fg":
			acc.fgMah = guardianRound2(acc.fgMah + val)
			sawStateSplit = true
		case "bg":
			acc.bgMah = guardianRound2(acc.bgMah + val)
			sawStateSplit = true
		case "fgs":
			acc.fgsMah = guardianRound2(acc.fgsMah + val)
			sawStateSplit = true
		case "cached":
			acc.cachedMah = guardianRound2(acc.cachedMah + val)
			sawStateSplit = true
		}
		i++
	}

	// Parse component breakdown inside parentheses: cpu:bg=45.0 wakelock:bg=11.8 mobile_radio:bg=12.0 ...
	if parenPart != "" {
		for _, kv := range strings.Fields(parenPart) {
			k, vStr, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			comp, state, hasColon := strings.Cut(strings.ToLower(k), ":")
			if !hasColon || state != "bg" || comp == "" {
				continue
			}
			if fv, ok := guardianParseLeadingFloat(vStr); ok && fv > 0 {
				if acc.bgComponents == nil {
					acc.bgComponents = make(map[string]float64, 4)
				}
				acc.bgComponents[comp] = guardianRound2(acc.bgComponents[comp] + fv)
				sawStateSplit = true
			}
		}
	}

	if sawStateSplit {
		acc.hasMultiStateBg = true
		parsed.AnyMultiStatePower = true
	} else {
		acc.hasLegacySipper = true
		parsed.AnyLegacySipperPower = true
	}
}

func guardianExtractProcHostPkg(trimmed string) string {
	// Matches "Proc <pkg>:<subproc>:" or "Proc <pkg>:"
	after := strings.TrimSpace(strings.TrimPrefix(trimmed, "Proc "))
	colonIdx := strings.IndexByte(after, ':')
	if colonIdx <= 0 {
		return ""
	}
	cand := strings.TrimSpace(after[:colonIdx])
	if !strings.Contains(cand, ".") || cand[0] == '.' || cand[len(cand)-1] == '.' {
		return ""
	}
	for i := 0; i < len(cand); i++ {
		c := cand[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.') {
			return ""
		}
	}
	return cand
}

// AOSP 在每段时长后标明类型，部分系统把后台时长放在 background: 后。
// 实际持锁时间优先于分摊值，显式零值也表示系统提供了后台计时。
func guardianPartialWakeTimes(text string) (total, bg int64, hasBg bool) {
	if _, value, ok := strings.Cut(text, "background:"); ok {
		bg, hasBg = guardianBatteryDuration(value)
	}
	actual := false
	for field := range strings.SplitSeq(text, ",") {
		before, _, ok := strings.Cut(field, " partial")
		if !ok {
			continue
		}
		ms, ok := guardianBatteryDuration(before)
		if !ok {
			continue
		}
		switch {
		case strings.HasSuffix(before, " background"):
			bg, hasBg = ms, true
		case strings.HasSuffix(before, " actual"):
			total, actual = ms, true
		case !actual:
			total = ms
		}
	}
	return total, bg, hasBg
}

func guardianParseUIDDetailLine(acc *guardianUIDPowerAccum, indent int, trimmed string) {
	// Handle 2-line pending Alarm / Job continuations first
	if acc.pendingAlarmName != "" {
		name := acc.pendingAlarmName
		acc.pendingAlarmName = ""
		if indent >= 6 {
			cnt := guardianExtractAlarmCount(trimmed)
			if cnt > 0 {
				acc.alarmItemsSum += cnt
				acc.topAlarms = guardianPushTopAlarm(acc.topAlarms, LocalAppAlarmItem{Name: name, Count: cnt})
				return
			}
		}
	}
	if acc.pendingJobName != "" {
		acc.pendingJobName = ""
		if indent >= 6 {
			dur := guardianParseBatteryDurationMs(trimmed)
			cnt := guardianExtractParensCount(trimmed)
			if dur > 0 || cnt > 0 {
				acc.bgJobsMs += dur
				acc.bgJobsCount += cnt
				return
			}
		}
	}

	switch {
	case strings.HasPrefix(trimmed, "Proc "):
		if acc.procHostPkg == "" {
			if pkg := guardianExtractProcHostPkg(trimmed); pkg != "" {
				acc.procHostPkg = pkg
			}
		}

	case strings.HasPrefix(trimmed, "Wake lock "):
		details := strings.TrimPrefix(trimmed, "Wake lock ")
		prefix, afterPartial, ok := strings.Cut(details, " partial")
		if !ok {
			return
		}
		// 锁名本身可含冒号。
		colonIdx := strings.LastIndex(prefix, ": ")
		if colonIdx < 0 {
			return
		}
		lockName := strings.TrimSpace(prefix[:colonIdx])
		durMs, bg, hasBg := guardianPartialWakeTimes(details[colonIdx+2:])
		cnt := guardianExtractParensCount(afterPartial)
		acc.sumWakelockMs += durMs
		acc.wakelockCount += cnt
		acc.topWakelocks = guardianPushTopWakelock(acc.topWakelocks, LocalAppWakelockItem{
			Name:       lockName,
			DurationMs: durMs,
			Count:      cnt,
		})
		if hasBg && !acc.hasTotalWakeBg {
			acc.hasWakelockBg = true
			acc.wakelockBgMs += bg
		}

	case strings.HasPrefix(trimmed, "TOTAL wake:") || strings.HasPrefix(trimmed, "Total wake:"):
		_, after, _ := strings.Cut(trimmed, ":")
		total, bg, hasBg := guardianPartialWakeTimes(after)
		acc.totalWakeLineMs += total
		if hasBg {
			// 多把锁的持有区间可以重叠，UID 汇总替代明细之和。
			acc.hasTotalWakeBg = true
			acc.hasWakelockBg = true
			acc.wakelockBgMs = bg
		}

	case strings.Contains(trimmed, "Mobile radio active:"):
		idx := strings.Index(trimmed, "Mobile radio active:")
		after := strings.TrimSpace(trimmed[idx+len("Mobile radio active:"):])
		acc.radioActiveMs += guardianParseBatteryDurationMs(after)
		acc.radioWakeups += guardianExtractParensCount(after)

	case strings.HasPrefix(trimmed, "Wifi Running:"):
		after := strings.TrimSpace(strings.TrimPrefix(trimmed, "Wifi Running:"))
		acc.wifiRunningMs += guardianParseBatteryDurationMs(after)

	case strings.HasPrefix(trimmed, "Wifi Scan:"):
		after := strings.TrimSpace(strings.TrimPrefix(trimmed, "Wifi Scan:"))
		if bgIdx := strings.Index(after, "background:"); bgIdx >= 0 {
			bgPart := strings.TrimSpace(after[bgIdx+len("background:"):])
			acc.wifiBgScans += guardianExtractParensCount(bgPart)
		} else {
			acc.wifiBgScans += guardianExtractParensCount(after)
		}

	case strings.HasPrefix(trimmed, "Total cpu time:"):
		// "Total cpu time: u=4m 10s 200ms s=2m 05s 100ms"
		after := strings.TrimSpace(strings.TrimPrefix(trimmed, "Total cpu time:"))
		var uMs, sMs int64
		if uIdx := strings.Index(after, "u="); uIdx >= 0 {
			uPart := after[uIdx+2:]
			if sIdx := strings.Index(uPart, " s="); sIdx >= 0 {
				uMs = guardianParseBatteryDurationMs(uPart[:sIdx])
				sMs = guardianParseBatteryDurationMs(uPart[sIdx+3:])
			} else {
				uMs = guardianParseBatteryDurationMs(uPart)
			}
		}
		if uMs+sMs > 0 {
			acc.uidCPUTotalMs += uMs + sMs
		}

	case strings.HasPrefix(trimmed, "CPU:"):
		// "CPU: 2m 50s 200ms usr + 1m 35s 100ms krnl ; 1m 30s 0ms fg"
		after := strings.TrimSpace(strings.TrimPrefix(trimmed, "CPU:"))
		mainPart, fgPart, hasSemi := strings.Cut(after, ";")
		var usrMs, krnlMs int64
		if uPart, kPart, hasPlus := strings.Cut(mainPart, "+"); hasPlus {
			usrMs = guardianParseBatteryDurationMs(uPart)
			krnlMs = guardianParseBatteryDurationMs(kPart)
		} else {
			usrMs = guardianParseBatteryDurationMs(mainPart)
		}
		tot := usrMs + krnlMs
		var fgMs int64
		hasFg := false
		if hasSemi && strings.Contains(fgPart, "fg") {
			fgMs = guardianParseBatteryDurationMs(fgPart)
			hasFg = true
		}
		if indent >= 6 {
			acc.procCPUTotalMs += tot
			if hasFg {
				acc.procCPUFgMs += fgMs
				acc.hasProcCPUFg = true
			}
		} else {
			if tot > 0 {
				acc.uidCPUTotalMs += tot
			}
			if hasFg {
				acc.uidCPUFgMs += fgMs
				acc.hasUIDCPUFg = true
			}
		}

	case strings.HasPrefix(trimmed, "Wakeups:"):
		after := strings.TrimSpace(strings.TrimPrefix(trimmed, "Wakeups:"))
		if n, err := strconv.Atoi(strings.Fields(after)[0]); err == nil && n > 0 {
			acc.apkWakeupsSum += n
		}

	case strings.HasPrefix(trimmed, "Wakeup alarm ") || strings.HasPrefix(trimmed, "Alarm "):
		// Examples:
		//   Wakeup alarm *walarm*:com.tencent.mm.HEARTBEAT: 25 times
		//   Alarm *walarm*:com.tencent.mm.HEARTBEAT:
		//     25 times, ... (25 wakeups)
		isWakeupPrefix := strings.HasPrefix(trimmed, "Wakeup alarm ")
		body := trimmed
		if isWakeupPrefix {
			body = strings.TrimSpace(strings.TrimPrefix(trimmed, "Wakeup alarm "))
		} else {
			body = strings.TrimSpace(strings.TrimPrefix(trimmed, "Alarm "))
		}
		if !isWakeupPrefix && !strings.Contains(body, "*walarm*:") {
			return
		}
		bodyClean := strings.TrimPrefix(body, "*walarm*:")
		if strings.HasSuffix(bodyClean, ":") {
			acc.pendingAlarmName = strings.TrimSuffix(bodyClean, ":")
			return
		}
		if sep := strings.LastIndex(bodyClean, ": "); sep > 0 {
			name := strings.TrimSpace(bodyClean[:sep])
			cnt := guardianExtractAlarmCount(bodyClean[sep+2:])
			if cnt > 0 {
				acc.alarmItemsSum += cnt
				acc.topAlarms = guardianPushTopAlarm(acc.topAlarms, LocalAppAlarmItem{Name: name, Count: cnt})
			}
		}

	case strings.HasPrefix(trimmed, "Job "):
		// Examples:
		//   Job com.example/.SyncJob: 1m 20s 300ms (12 times)
		//   Job com.example/.SyncJob:
		//     1m 20s 300ms realtime (12 times)
		body := strings.TrimSpace(strings.TrimPrefix(trimmed, "Job "))
		if strings.HasSuffix(body, ":") {
			acc.pendingJobName = strings.TrimSuffix(body, ":")
			return
		}
		if sep := strings.LastIndex(body, ": "); sep > 0 {
			tail := body[sep+2:]
			if strings.Contains(tail, "not running") || strings.Contains(tail, "nothing executed") {
				return
			}
			dur := guardianParseBatteryDurationMs(tail)
			cnt := guardianExtractParensCount(tail)
			acc.bgJobsMs += dur
			acc.bgJobsCount += cnt
		}
	}
}

func guardianExtractAlarmCount(s string) int {
	// 同一行有多种次数时优先使用 wakeups，找不到才使用 times。
	fields := strings.Fields(s)
	for _, unit := range [...]string{"wakeup", "time"} {
		for i := 0; i+1 < len(fields); i++ {
			if !strings.HasPrefix(strings.Trim(fields[i+1], "(),:"), unit) {
				continue
			}
			if n, err := strconv.Atoi(strings.Trim(fields[i], "(),:")); err == nil && n >= 0 {
				return n
			}
		}
	}
	return guardianExtractParensCount(s)
}

func guardianCountLeadingSpaces(b []byte) int {
	n := 0
	for i := 0; i < len(b); i++ {
		if b[i] == ' ' {
			n++
		} else if b[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

// parseBatterystatsChargedStream streams `dumpsys batterystats --charged` with O(UIDs)
// memory (< 256KB peak), fast-skipping `Battery History` / `History:` / `Per-PID Stats:` /
// `Daily stats:` blocks without allocating strings for skipped lines.
func parseBatterystatsChargedStream(r io.Reader) (*guardianParsedBatteryStats, error) {
	parsed := &guardianParsedBatteryStats{
		ByUID: make(map[int]*guardianUIDPowerAccum, 128),
	}

	bufPtr := guardianBatteryScanBufPool.Get().(*[]byte)
	defer func() {
		if cap(*bufPtr) <= 256*1024 {
			guardianBatteryScanBufPool.Put(bufPtr)
		}
	}()

	sc := bufio.NewScanner(r)
	sc.Buffer(*bufPtr, 256*1024)

	const (
		topSkip = iota
		topSinceCharge
		topStandalonePower
	)
	const (
		subNone = iota
		subPowerAll
		subPowerScreenOff
		subUIDDetail
	)

	topState := topSkip
	subState := subNone
	var curUIDAcc *guardianUIDPowerAccum
	var screenOnMs int64
	permissionDenied := false

	for sc.Scan() {
		raw := sc.Bytes()
		if len(raw) > 0 && raw[len(raw)-1] == '\r' {
			raw = raw[:len(raw)-1]
		}
		indent := guardianCountLeadingSpaces(raw)
		if indent >= len(raw) {
			continue // blank line
		}

		if !parsed.SawSinceChargeSection && !parsed.SawEstimatedPowerSec {
			if bytes.Contains(raw, []byte("Permission Denial")) || bytes.Contains(raw, []byte("SecurityException")) {
				permissionDenied = true
			}
		}

		// 只有顶层标题可以切换统计区段。历史区的缩进行不转成字符串。
		if indent == 0 {
			subState = subNone
			curUIDAcc = nil
			switch {
			case bytes.HasPrefix(raw, []byte("Statistics since last charge:")):
				topState = topSinceCharge
				parsed.SawSinceChargeSection = true
			case bytes.HasPrefix(raw, []byte("Estimated power use (mAh)")):
				topState = topStandalonePower
				hdrLower := strings.ToLower(string(raw))
				subState = subPowerAll
				if strings.Contains(hdrLower, "screen off") || strings.Contains(hdrLower, "doze") {
					subState = subPowerScreenOff
				}
				parsed.SawEstimatedPowerSec = true
			default:
				topState = topSkip
			}
			continue
		}
		if topState == topSkip {
			continue
		}

		trimmed := strings.TrimSpace(string(raw[indent:]))
		if trimmed == "" {
			continue
		}

		// 独立的耗电表允许两格缩进的 UID 行。充电统计内的两格缩进则是段标题。
		if topState == topSinceCharge && indent == 2 {
			curUIDAcc = nil
			if strings.HasPrefix(trimmed, "Estimated power use (mAh)") ||
				strings.HasPrefix(trimmed, "Screen-off estimated power use (mAh)") {
				hdrLower := strings.ToLower(trimmed)
				if strings.Contains(hdrLower, "screen off") || strings.Contains(hdrLower, "screen-off") || strings.Contains(hdrLower, "doze") {
					subState = subPowerScreenOff
				} else {
					subState = subPowerAll
				}
				parsed.SawEstimatedPowerSec = true
				continue
			}

			// Explicit fast-skip of embedded History: if any ROM indents it at level 2
			if trimmed == "History:" || strings.HasPrefix(trimmed, "Battery History") {
				subState = subNone
				continue
			}

			// Check if this 2-space line is a UID header (`0:`, `1000:`, `u0a245:`)
			if strings.HasSuffix(trimmed, ":") && strings.IndexByte(trimmed, ' ') < 0 {
				if uid, ok := guardianParseBatteryUID(trimmed); ok {
					acc := parsed.ByUID[uid]
					if acc == nil {
						acc = &guardianUIDPowerAccum{uid: uid}
						parsed.ByUID[uid] = acc
					}
					curUIDAcc = acc
					subState = subUIDDetail
					continue
				}
			}

			subState = subNone
			// Device-level summary lines at indent == 2
			switch {
			case strings.HasPrefix(trimmed, "Estimated battery capacity:"):
				after := strings.TrimPrefix(trimmed, "Estimated battery capacity:")
				if f, ok := guardianParseLeadingFloat(after); ok && f > 0 && parsed.Summary.BatteryCapacityMah <= 0 {
					parsed.Summary.BatteryCapacityMah = guardianRound2(f)
				}
			case strings.HasPrefix(trimmed, "Time on battery:"):
				after := strings.TrimSpace(strings.TrimPrefix(trimmed, "Time on battery:"))
				parsed.Summary.TimeOnBatteryMs = guardianParseBatteryDurationMs(after)
			case strings.HasPrefix(trimmed, "Time on battery screen off:") || strings.HasPrefix(trimmed, "Screen off time:"):
				_, after, _ := strings.Cut(trimmed, ":")
				parsed.Summary.ScreenOffOnBatteryMs = guardianParseBatteryDurationMs(strings.TrimSpace(after))
			case strings.HasPrefix(trimmed, "Screen on:"):
				after := strings.TrimSpace(strings.TrimPrefix(trimmed, "Screen on:"))
				screenOnMs = guardianParseBatteryDurationMs(after)
			case strings.HasPrefix(trimmed, "Discharge:"):
				after := strings.TrimSpace(strings.TrimPrefix(trimmed, "Discharge:"))
				if f, ok := guardianParseLeadingFloat(after); ok && f > 0 && parsed.Summary.ActualDischargeMah <= 0 {
					parsed.Summary.ActualDischargeMah = guardianRound2(f)
				}
			case strings.HasPrefix(trimmed, "Screen off discharge:"):
				after := strings.TrimSpace(strings.TrimPrefix(trimmed, "Screen off discharge:"))
				if f, ok := guardianParseLeadingFloat(after); ok && f >= 0 {
					parsed.Summary.ScreenOffDischargeMah = guardianRound2(f)
				}
			}
			continue
		}

		// 独立耗电表和充电统计内的耗电表共用容量与 UID 行解析。
		switch subState {
		case subPowerAll, subPowerScreenOff:
			if topState == topSinceCharge && indent == 4 && strings.HasSuffix(trimmed, ":") {
				header := strings.ToLower(trimmed)
				if strings.Contains(header, "screen off") || strings.Contains(header, "doze") {
					subState = subPowerScreenOff
					continue
				}
			}
			if strings.HasPrefix(trimmed, "Capacity:") {
				guardianParsePowerCapacityLine(trimmed, &parsed.Summary, subState == subPowerScreenOff)
			} else if strings.HasPrefix(trimmed, "UID ") || strings.HasPrefix(trimmed, "Uid ") {
				guardianParsePowerUIDLine(trimmed, subState == subPowerScreenOff, parsed)
			}
		case subUIDDetail:
			if curUIDAcc != nil {
				guardianParseUIDDetailLine(curUIDAcc, indent, trimmed)
			}
		}
	}

	if err := sc.Err(); err != nil {
		return nil, err
	}
	if permissionDenied && !parsed.SawSinceChargeSection && !parsed.SawEstimatedPowerSec {
		return nil, errors.New("permission_denied: dumpsys batterystats denied")
	}
	if !parsed.SawSinceChargeSection && !parsed.SawEstimatedPowerSec {
		return nil, errors.New("batterystats_empty_or_unrecognized")
	}

	if parsed.Summary.ScreenOffOnBatteryMs <= 0 && parsed.Summary.TimeOnBatteryMs > 0 && screenOnMs > 0 &&
		parsed.Summary.TimeOnBatteryMs >= screenOnMs {
		parsed.Summary.ScreenOffOnBatteryMs = parsed.Summary.TimeOnBatteryMs - screenOnMs
	}

	return parsed, nil
}

// 耗电按 UID 缓存。隔离进程另按进程名归并，宿主改号或共享成员变化也须重读。
func (c *guardianPowerCacheEntry) sameOwners(owners *appPackageCatalog) bool {
	if c.owners == owners {
		return true
	}
	for uid, acc := range c.parsed.ByUID {
		if uid%100000 >= 90000 && acc.procHostPkg != "" {
			old, wasMapped := c.owners.lookupPkgUID(acc.procHostPkg, uid/100000)
			next, mapped := owners.lookupPkgUID(acc.procHostPkg, uid/100000)
			if old != next || wasMapped != mapped {
				return false
			}
			if !mapped {
				continue
			}
			uid = next
		}
		if !c.owners.sameUIDMembers(uid, owners) {
			return false
		}
	}
	return true
}

func (e *guardianHostEngine) cachedPower(owners *appPackageCatalog, refresh bool) *guardianPowerCacheEntry {
	e.powerMu.RLock()
	cached := e.powerCache
	e.powerMu.RUnlock()
	ttl := guardianPowerCacheTTL
	if refresh {
		ttl = guardianPowerRefreshMinCool
	}
	if cached == nil || monoNowNs()-cached.fetchedMonoNs >= int64(ttl) || !cached.sameOwners(owners) {
		return nil
	}
	return cached
}

func (e *guardianHostEngine) fetchPowerStatsCached(parentCtx context.Context, wantRefresh bool) (*guardianPowerCacheEntry, bool, bool, error) {
	if cached := e.cachedPower(e.currentPkgCatalog(), wantRefresh); cached != nil {
		return cached, true, wantRefresh, nil
	}
	val, err := e.powerSF.DoCtx(parentCtx, "batterystats", guardianSingleFlightTimeout, func(sfCtx context.Context) (any, error) {
		for range 2 {
			owners := e.currentPkgCatalog()
			if cached := e.cachedPower(owners, wantRefresh); cached != nil {
				return cached, nil
			}
			parsed, err := e.readGuardianPower(sfCtx)
			if err != nil {
				return nil, err
			}
			entry := &guardianPowerCacheEntry{
				owners: owners, fetchedMonoNs: monoNowNs(), generatedAt: e.now().Unix(), parsed: parsed,
			}
			if !entry.sameOwners(e.currentPkgCatalog()) {
				continue
			}
			e.powerMu.Lock()
			e.powerCache = entry
			e.powerMu.Unlock()
			e.lastPowerFetchMono.Store(entry.fetchedMonoNs)
			e.powerCachedFlag.Store(true)
			return entry, nil
		}
		return nil, errGuardianOwnerChanged
	})
	if err != nil {
		return nil, false, false, err
	}
	entry := val.(*guardianPowerCacheEntry)
	if !entry.sameOwners(e.currentPkgCatalog()) {
		return nil, false, false, errGuardianOwnerChanged
	}
	return entry, false, false, nil
}

func (e *guardianHostEngine) readGuardianPower(ctx context.Context) (*guardianParsedBatteryStats, error) {
	var parsed *guardianParsedBatteryStats
	parse := func(r io.Reader) error {
		var err error
		parsed, err = parseBatterystatsChargedStream(r)
		return err
	}
	var err error
	if e.batterystatsStreamFn != nil {
		rc, openErr := e.batterystatsStreamFn(ctx)
		if openErr != nil {
			return nil, openErr
		}
		defer rc.Close()
		err = guardianReadBounded(rc, parse)
	} else {
		err = e.execDumpsysStream(ctx, guardianPowerCmdTimeout, parse, "batterystats", "--charged")
	}
	if err != nil {
		return nil, err
	}
	return parsed, nil
}

func (s *server) apiLocalAppsPower(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}

	e := s.guardianEngine()
	e.powerHits.Add(1)
	now := e.now()

	q := r.URL.Query()
	sortBy := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	switch sortBy {
	case "", "bg_mah":
		sortBy = "bg_mah"
	case "screen_off_mah", "total_mah", "wakelock_ms", "radio_ms", "cpu_bg_ms", "alarms":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "invalid sort: want bg_mah|screen_off_mah|total_mah|wakelock_ms|radio_ms|cpu_bg_ms|alarms",
		})
		return
	}

	includeSystem := q.Get("include_system") == "1" || strings.EqualFold(q.Get("include_system"), "true")
	wantRefresh := q.Get("refresh") == "1" || strings.EqualFold(q.Get("refresh"), "true")
	limit := 100
	if rawLim := q.Get("limit"); rawLim != "" {
		if n, err := strconv.Atoi(rawLim); err == nil && n > 0 {
			if n > 500 {
				n = 500
			}
			limit = n
		}
	}

	entry, fromCache, refreshThrottled, err := e.fetchPowerStatsCached(r.Context(), wantRefresh)
	if err != nil || entry == nil || entry.parsed == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"available":      false,
			"reason_code":    guardianClassifyReasonCode(err, "batterystats_unavailable"),
			"reason":         fmt.Sprintf("%v", err),
			"generated_at":   now.Unix(),
			"sort":           sortBy,
			"include_system": includeSystem,
			"apps":           []LocalAppPowerRow{},
		})
		return
	}

	parsed := entry.parsed
	globalBgMahAvail := parsed.AnyMultiStatePower
	globalBgMahReason := ""
	powerFormat := "a14_multi_state"
	if !globalBgMahAvail {
		if parsed.AnyLegacySipperPower {
			globalBgMahReason = "rom_uid_power_no_bg_split"
			powerFormat = "legacy_sipper"
		} else {
			globalBgMahReason = "power_profile_uid_split_missing"
			powerFormat = "hardware_timers_only"
		}
	}

	rows := e.buildConsolidatedPowerRows(entry, includeSystem, globalBgMahAvail, globalBgMahReason)

	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch sortBy {
		case "bg_mah":
			if globalBgMahAvail && a.BgMah != b.BgMah {
				return a.BgMah > b.BgMah
			}
			if a.TotalMah != b.TotalMah {
				return a.TotalMah > b.TotalMah
			}
			if a.WakelockPartialMs != b.WakelockPartialMs {
				return a.WakelockPartialMs > b.WakelockPartialMs
			}
		case "screen_off_mah":
			if parsed.AnyScreenOffUIDPower && a.ScreenOffMah != b.ScreenOffMah {
				return a.ScreenOffMah > b.ScreenOffMah
			}
			if a.TotalMah != b.TotalMah {
				return a.TotalMah > b.TotalMah
			}
		case "total_mah":
			if a.TotalMah != b.TotalMah {
				return a.TotalMah > b.TotalMah
			}
		case "wakelock_ms":
			if a.WakelockBgAvailable != b.WakelockBgAvailable {
				return a.WakelockBgAvailable
			}
			if a.WakelockBgMs != b.WakelockBgMs {
				return a.WakelockBgMs > b.WakelockBgMs
			}
			if a.WakelockPartialMs != b.WakelockPartialMs {
				return a.WakelockPartialMs > b.WakelockPartialMs
			}
		case "radio_ms":
			if a.MobileRadioActiveMs != b.MobileRadioActiveMs {
				return a.MobileRadioActiveMs > b.MobileRadioActiveMs
			}
		case "cpu_bg_ms":
			if a.CPUBgMs != b.CPUBgMs {
				return a.CPUBgMs > b.CPUBgMs
			}
			if a.CPUTotalMs != b.CPUTotalMs {
				return a.CPUTotalMs > b.CPUTotalMs
			}
		case "alarms":
			if a.WakeupAlarmsCount != b.WakeupAlarmsCount {
				return a.WakeupAlarmsCount > b.WakeupAlarmsCount
			}
		}
		return a.UID < b.UID
	})

	totalMatched := len(rows)
	if len(rows) > limit {
		rows = rows[:limit]
	}

	resp := map[string]any{
		"ok":                       true,
		"available":                true,
		"generated_at":             entry.generatedAt,
		"cached":                   fromCache,
		"refresh_throttled":        refreshThrottled,
		"sort":                     sortBy,
		"include_system":           includeSystem,
		"power_model_format":       powerFormat,
		"bg_mah_available":         globalBgMahAvail,
		"screen_off_mah_available": parsed.AnyScreenOffUIDPower,
		"app_count":                totalMatched,
		"device_summary":           parsed.Summary,
		"apps":                     rows,
	}
	if globalBgMahReason != "" {
		resp["bg_mah_reason"] = globalBgMahReason
	}
	writeJSON(w, http.StatusOK, resp)
}

func guardianClonePowerAccum(src *guardianUIDPowerAccum, targetUID int) *guardianUIDPowerAccum {
	if src == nil {
		return &guardianUIDPowerAccum{uid: targetUID}
	}
	cp := *src
	cp.uid = targetUID
	if src.bgComponents != nil {
		cp.bgComponents = make(map[string]float64, len(src.bgComponents))
		for k, v := range src.bgComponents {
			cp.bgComponents[k] = v
		}
	}
	if len(src.topWakelocks) > 0 {
		cp.topWakelocks = append([]LocalAppWakelockItem(nil), src.topWakelocks...)
	}
	if len(src.topAlarms) > 0 {
		cp.topAlarms = append([]LocalAppAlarmItem(nil), src.topAlarms...)
	}
	return &cp
}

func guardianEffectiveWakeMs(a *guardianUIDPowerAccum) int64 {
	if a.totalWakeLineMs > 0 {
		return a.totalWakeLineMs
	}
	return a.sumWakelockMs
}

func guardianEffectiveCPUTotalMs(a *guardianUIDPowerAccum) int64 {
	if a.uidCPUTotalMs > 0 {
		return a.uidCPUTotalMs
	}
	return a.procCPUTotalMs
}

// 仅有总时长时无法归因到前后台。明确的前台零值也属于有效读数。
func guardianEffectiveCPUFgMs(a *guardianUIDPowerAccum) (int64, bool) {
	if a.hasUIDCPUFg {
		return a.uidCPUFgMs, true
	}
	if a.hasProcCPUFg {
		return a.procCPUFgMs, true
	}
	return 0, false
}

func guardianMergePowerAccum(dst, src *guardianUIDPowerAccum) {
	if dst == nil || src == nil {
		return
	}
	dst.hasPowerRow = dst.hasPowerRow || src.hasPowerRow
	dst.hasMultiStateBg = dst.hasMultiStateBg || src.hasMultiStateBg
	dst.hasLegacySipper = dst.hasLegacySipper || src.hasLegacySipper
	dst.totalMah = guardianRound2(dst.totalMah + src.totalMah)
	dst.fgMah = guardianRound2(dst.fgMah + src.fgMah)
	dst.bgMah = guardianRound2(dst.bgMah + src.bgMah)
	dst.fgsMah = guardianRound2(dst.fgsMah + src.fgsMah)
	dst.cachedMah = guardianRound2(dst.cachedMah + src.cachedMah)
	dst.screenOffMah = guardianRound2(dst.screenOffMah + src.screenOffMah)
	dst.hasScreenOffMah = dst.hasScreenOffMah || src.hasScreenOffMah
	for k, v := range src.bgComponents {
		if dst.bgComponents == nil {
			dst.bgComponents = make(map[string]float64, len(src.bgComponents))
		}
		dst.bgComponents[k] = guardianRound2(dst.bgComponents[k] + v)
	}

	if dst.totalWakeLineMs > 0 || src.totalWakeLineMs > 0 {
		dst.totalWakeLineMs = guardianEffectiveWakeMs(dst) + guardianEffectiveWakeMs(src)
	}
	dst.sumWakelockMs += src.sumWakelockMs
	dst.wakelockBgMs += src.wakelockBgMs
	dst.hasWakelockBg = dst.hasWakelockBg || src.hasWakelockBg
	dst.wakelockCount += src.wakelockCount
	for _, wl := range src.topWakelocks {
		dst.topWakelocks = guardianPushTopWakelock(dst.topWakelocks, wl)
	}

	dst.radioActiveMs += src.radioActiveMs
	dst.radioWakeups += src.radioWakeups
	dst.wifiRunningMs += src.wifiRunningMs
	dst.wifiBgScans += src.wifiBgScans

	if dst.uidCPUTotalMs > 0 || src.uidCPUTotalMs > 0 {
		dst.uidCPUTotalMs = guardianEffectiveCPUTotalMs(dst) + guardianEffectiveCPUTotalMs(src)
	}
	dst.procCPUTotalMs += src.procCPUTotalMs
	if dst.hasUIDCPUFg || src.hasUIDCPUFg {
		dfg, _ := guardianEffectiveCPUFgMs(dst)
		sfg, _ := guardianEffectiveCPUFgMs(src)
		dst.uidCPUFgMs = dfg + sfg
		dst.hasUIDCPUFg = true
	} else if src.hasProcCPUFg {
		dst.procCPUFgMs += src.procCPUFgMs
		dst.hasProcCPUFg = true
	}

	dst.apkWakeupsSum += src.apkWakeupsSum
	dst.alarmItemsSum += src.alarmItemsSum
	for _, al := range src.topAlarms {
		dst.topAlarms = guardianPushTopAlarm(dst.topAlarms, al)
	}
	dst.bgJobsMs += src.bgJobsMs
	dst.bgJobsCount += src.bgJobsCount
}

func (p *appPackageCatalog) lookupPkgUID(pkg string, userProfile int) (int, bool) {
	if pkg == "" {
		return 0, false
	}
	if p == nil {
		return 0, false
	}
	profile := userProfile
	if !p.profiles[profile] {
		profile = 0
	}
	u, ok := p.byName[appPackageKey{profile, pkg}]
	if !ok {
		return 0, false
	}
	return userProfile*100000 + u%100000, true
}

func (e *guardianHostEngine) resolveMetaForExplicitPkg(pkg string, userProfile int) guardianAppMeta {
	e.refreshPkgCatalogIfNeeded()
	e.pkgMu.RLock()
	var liveName string
	if e.liveLabelCache != nil {
		liveName = e.liveLabelCache[pkg]
	}
	resolver := e.labelResolver
	e.pkgMu.RUnlock()

	appName := liveName
	if appName == "" && resolver != nil {
		appName = resolver.Display(pkg)
	}
	if appName == "" {
		low := strings.ToLower(pkg)
		if strings.Contains(low, "webview") {
			appName = "Android System WebView"
		} else {
			appName = pkg
		}
	}
	if userProfile > 0 && !strings.Contains(appName, "分身") && !strings.Contains(appName, "用户") {
		if userProfile == 999 {
			appName += " (应用分身)"
		} else {
			appName = fmt.Sprintf("%s (用户%d)", appName, userProfile)
		}
	}
	lowPkg := strings.ToLower(pkg)
	isSys := lowPkg == "android" ||
		strings.HasPrefix(lowPkg, "com.android.") ||
		strings.HasPrefix(lowPkg, "com.google.android.webview") ||
		strings.HasPrefix(lowPkg, "com.google.android.trichromelibrary")
	return guardianAppMeta{
		Package:  pkg,
		AppName:  appName,
		IsSystem: isSys,
	}
}

func guardianBuildPowerRowFromAccum(uid int, meta guardianAppMeta, acc *guardianUIDPowerAccum, globalBgMahAvail bool, globalBgMahReason string) (LocalAppPowerRow, bool) {
	wlMs := guardianEffectiveWakeMs(acc)
	wlBgMs := min(acc.wakelockBgMs, wlMs)
	cpuTotal := guardianEffectiveCPUTotalMs(acc)
	cpuFg, hasFg := guardianEffectiveCPUFgMs(acc)
	var cpuBg int64
	if hasFg && cpuTotal >= cpuFg {
		cpuBg = cpuTotal - cpuFg
	}
	alarmsCnt := max(acc.apkWakeupsSum, acc.alarmItemsSum)
	if acc.totalMah <= 0 && acc.screenOffMah <= 0 && wlMs <= 0 &&
		acc.radioActiveMs <= 0 && cpuTotal <= 0 && alarmsCnt <= 0 && acc.bgJobsMs <= 0 {
		return LocalAppPowerRow{}, false
	}

	rowBgAvail := acc.hasMultiStateBg
	rowBgReason := ""
	var rowBgMah float64
	if rowBgAvail {
		rowBgMah = acc.bgMah
	} else if acc.hasLegacySipper {
		// 严禁使用 CPU / Wakelock 时长比例伪造假毫安时!
		rowBgMah = 0
		rowBgReason = "rom_uid_power_no_bg_split"
	} else if !globalBgMahAvail {
		rowBgReason = globalBgMahReason
	}

	topWL := acc.topWakelocks
	if topWL == nil {
		topWL = []LocalAppWakelockItem{}
	}
	topAL := acc.topAlarms
	if topAL == nil {
		topAL = []LocalAppAlarmItem{}
	}

	return LocalAppPowerRow{
		UID:                    uid,
		Package:                meta.Package,
		Packages:               meta.Packages,
		SharedUID:              len(meta.Packages) > 1,
		AppName:                meta.AppName,
		IsSystem:               meta.IsSystem,
		TotalMah:               acc.totalMah,
		FgMah:                  acc.fgMah,
		BgMah:                  rowBgMah,
		FgsMah:                 acc.fgsMah,
		CachedMah:              acc.cachedMah,
		ScreenOffMah:           acc.screenOffMah,
		BgMahAvailable:         rowBgAvail,
		BgMahReason:            rowBgReason,
		BgComponentsMah:        acc.bgComponents,
		WakelockPartialMs:      wlMs,
		WakelockBgMs:           wlBgMs,
		WakelockBgAvailable:    acc.hasWakelockBg,
		WakelockCount:          acc.wakelockCount,
		TopWakelocks:           topWL,
		MobileRadioActiveMs:    acc.radioActiveMs,
		MobileRadioWakeupCount: acc.radioWakeups,
		WifiRunningMs:          acc.wifiRunningMs,
		WifiBgScanCount:        acc.wifiBgScans,
		CPUTotalMs:             cpuTotal,
		CPUFgMs:                cpuFg,
		CPUBgMs:                cpuBg,
		WakeupAlarmsCount:      alarmsCnt,
		TopWakeupAlarms:        topAL,
		BgJobsMs:               acc.bgJobsMs,
		BgJobsCount:            acc.bgJobsCount,
	}, true
}

func (e *guardianHostEngine) buildConsolidatedPowerRows(
	entry *guardianPowerCacheEntry,
	includeSystem bool,
	globalBgMahAvail bool,
	globalBgMahReason string,
) []LocalAppPowerRow {
	parsed := entry.parsed
	if parsed == nil || len(parsed.ByUID) == 0 {
		return []LocalAppPowerRow{}
	}
	mergedByUID := make(map[int]*guardianUIDPowerAccum, len(parsed.ByUID))
	type pkgProfileKey struct {
		pkg     string
		profile int
	}
	unmappedPkgAcc := make(map[pkgProfileKey]*guardianUIDPowerAccum)
	unmappedPkgUID := make(map[pkgProfileKey]int)
	var orphanIsolatedAcc *guardianUIDPowerAccum

	addToUID := func(targetUID int, src *guardianUIDPowerAccum) {
		if dst, exists := mergedByUID[targetUID]; exists {
			guardianMergePowerAccum(dst, src)
		} else {
			mergedByUID[targetUID] = guardianClonePowerAccum(src, targetUID)
		}
	}

	uids := make([]int, 0, len(parsed.ByUID))
	for uid := range parsed.ByUID {
		uids = append(uids, uid)
	}
	sort.Ints(uids)

	for _, uid := range uids {
		if uid < 0 || uid > 100_000_000 {
			continue
		}
		acc := parsed.ByUID[uid]
		if acc == nil {
			continue
		}
		userProfile := uid / 100000
		appID := uid % 100000
		if appID >= 20000 && appID <= 29999 {
			addToUID(uid-10000, acc)
			continue
		}
		if appID >= 90000 {
			if acc.procHostPkg != "" {
				if hostUID, ok := entry.owners.lookupPkgUID(acc.procHostPkg, userProfile); ok {
					addToUID(hostUID, acc)
				} else {
					pk := pkgProfileKey{pkg: acc.procHostPkg, profile: userProfile}
					if dst, exists := unmappedPkgAcc[pk]; exists {
						guardianMergePowerAccum(dst, acc)
					} else {
						unmappedPkgAcc[pk] = guardianClonePowerAccum(acc, uid)
						unmappedPkgUID[pk] = uid
					}
				}
			} else {
				if orphanIsolatedAcc == nil {
					orphanIsolatedAcc = guardianClonePowerAccum(acc, 99000)
				} else {
					guardianMergePowerAccum(orphanIsolatedAcc, acc)
				}
			}
			continue
		}
		addToUID(uid, acc)
	}

	rows := make([]LocalAppPowerRow, 0, len(mergedByUID)+len(unmappedPkgAcc)+1)
	appendRow := func(uid int, meta guardianAppMeta, acc *guardianUIDPowerAccum) {
		if !includeSystem && meta.IsSystem {
			return
		}
		if row, ok := guardianBuildPowerRowFromAccum(uid, meta, acc, globalBgMahAvail, globalBgMahReason); ok {
			rows = append(rows, row)
		}
	}
	for uid, acc := range mergedByUID {
		appendRow(uid, e.resolveAppMetaFrom(uid, entry.owners), acc)
	}
	for pk, acc := range unmappedPkgAcc {
		appendRow(unmappedPkgUID[pk], e.resolveMetaForExplicitPkg(pk.pkg, pk.profile), acc)
	}
	if includeSystem && orphanIsolatedAcc != nil {
		appendRow(99000, guardianAppMeta{
			Package:  "isolated:summary",
			AppName:  "系统隔离沙盒汇总",
			IsSystem: true,
		}, orphanIsolatedAcc)
	}
	return rows
}

// ─── 引擎三: L1 零抓包本机隐私与明文连接实时安检 (/api/local_apps/privacy_audit) ───

type LocalAppPrivacySummary struct {
	CleartextHTTPConns int `json:"cleartext_http_conns"`
	DirectDNSConns     int `json:"direct_dns_conns"`
	TrackerSDKConns    int `json:"tracker_sdk_conns"`
	BgActiveConns      int `json:"bg_active_conns"`
	RiskyAppsCount     int `json:"risky_apps_count"`
}

type LocalAppPrivacyFinding struct {
	Packages   []string `json:"packages,omitempty"`
	SharedUID  bool     `json:"shared_uid"`
	RiskType   string   `json:"risk_type"`
	Severity   string   `json:"severity"`
	UID        int      `json:"uid"`
	Package    string   `json:"package"`
	AppName    string   `json:"app_name"`
	IsSystem   bool     `json:"is_system"`
	AppState   string   `json:"app_state"`
	Proto      string   `json:"proto"`
	RemoteIP   string   `json:"remote_ip"`
	RemotePort int      `json:"remote_port"`
	Domain     string   `json:"domain,omitempty"`
	OwnerOrg   string   `json:"owner_org,omitempty"`
	SDKName    string   `json:"sdk_name,omitempty"`
	UpBytes    uint64   `json:"up_bytes,omitempty"`
	DownBytes  uint64   `json:"down_bytes,omitempty"`
	UpBps      int64    `json:"up_bps,omitempty"`
	Detail     string   `json:"detail"`
}

// 护航页开关反映用户选择。亮屏模式熄屏时会暂时撤下运行标记，不能据此显示已关闭。
// 只读快照不能通过 reconcile 修改开关、写入文件或重新安排定时器。
func (s *server) guardianReadSelfCaptureStatus() (enabled bool, mode string) {
	if s == nil || s.hncDir == "" {
		return false, "off"
	}
	raw, err := s.readCachedJSON(selfPolicyPath(s.hncDir))
	if os.IsNotExist(err) {
		// 兼容尚无持久策略的旧版本。仅展示运行开关，不将其升级为常驻授权。
		if st, err := os.Lstat(s.selfFlagPath()); err == nil && st.Mode().IsRegular() {
			return true, "smart_screen"
		}
		if loadStudioPolicy(s.hncDir).Mode == "smart_screen" {
			return true, "smart_screen"
		}
		return false, "off"
	}
	m, ok := raw.(map[string]any)
	if err != nil || !ok {
		return false, "off"
	}
	mode = asString(m["mode"])
	switch mode {
	case "smart_screen":
		return true, mode
	case "lease_15m":
		now := time.Now().Unix()
		end, ok := m["lease_end_unix"].(float64)
		if ok && end == float64(int64(end)) && int64(end) > now && int64(end) <= now+180*60 {
			return true, mode
		}
		if m["prev_mode"] == "smart_screen" {
			return true, "smart_screen"
		}
	case "", "always":
		// 沿用自训迁移的显式授权校验，兼容旧接口返回的 always 名称。
		if loadStudioPolicy(s.hncDir).Mode == "smart_screen" {
			if mode == "always" {
				return true, mode
			}
			return true, "smart_screen"
		}
	}
	// 配置已关闭、无法识别或快训已到期，不能再由陈旧的临时开关或旧授权覆盖。
	return false, "off"
}

func (e *guardianHostEngine) snapshotForegroundUIDsReadonly(frame guardianTrafficFrame) (fgUIDs map[int]bool, liveRates map[int]guardianUIDRate, known bool) {
	if frame.snap != nil && frame.snap.HasCounterSetMap {
		return frame.snap.ForegroundUIDs, frame.rates, true
	}
	if e.fgUIDsFallbackFn != nil {
		fg, ok := e.fgUIDsFallbackFn()
		return fg, nil, ok
	}
	fg, ok := bytestats.ReadNetdForegroundUIDs()
	return fg, nil, ok
}

// 同一应用的同类记录按远端去重。保留首次出现的数据，不合并不同本地端口的字节数。
type guardianFindingKey struct {
	kind, proto, ip string
	uid, port       int
}

type guardianPrivacyReport struct {
	summary   LocalAppPrivacySummary
	findings  []LocalAppPrivacyFinding
	seen      map[guardianFindingKey]bool
	riskyUIDs map[int]bool
}

func (r *guardianPrivacyReport) add(f LocalAppPrivacyFinding, kind, detail string) {
	key := guardianFindingKey{kind, f.Proto, f.RemoteIP, f.UID, f.RemotePort}
	if r.seen[key] {
		return
	}
	r.seen[key] = true
	r.riskyUIDs[f.UID] = true
	f.RiskType, f.Detail = kind, detail
	switch kind {
	case "http_cleartext":
		f.Severity = "high"
		r.summary.CleartextHTTPConns++
	case "dns_direct":
		f.Severity = "high"
		r.summary.DirectDNSConns++
	case "tracker_sdk":
		f.Severity = "medium"
		r.summary.TrackerSDKConns++
	case "bg_silent_uplink":
		f.Severity = "medium"
		r.summary.BgActiveConns++
	}
	r.findings = append(r.findings, f)
}

// 同一连接可出现多种记录。只有追踪项显示 SDK 名称，只有后台项可用 UID 速率补值。
func (s *server) guardianPrivacyFindings(e *guardianHostEngine, sockets []guardianSocketEntry, includeSystem bool) (LocalAppPrivacySummary, []LocalAppPrivacyFinding) {
	ctSnap := conntrackSnapshot()
	type ctFlowStat struct {
		upBytes   uint64
		downBytes uint64
		upBps     int64 // bytes/sec
	}
	ctBy5Tuple := make(map[string]ctFlowStat)
	ctByPeer := make(map[string]ctFlowStat)
	if ctSnap != nil && ctSnap.readable {
		for _, ce := range ctSnap.entries {
			k5 := ce.key()
			// conntrackSnapshot stores upBps in bits/sec; convert to bytes/sec for consistency
			var uBps int64
			if bpsBits, ok := ctSnap.upBps[k5]; ok && bpsBits > 0 {
				uBps = int64(bpsBits / 8)
			}
			st := ctFlowStat{upBytes: ce.UpB, downBytes: ce.DnB, upBps: uBps}
			ctBy5Tuple[k5] = st
			peerKey := ce.Proto + "|" + strconv.Itoa(ce.Sport) + "|" + ce.Dst + "|" + strconv.Itoa(ce.Dport)
			if prev, exists := ctByPeer[peerKey]; !exists || st.upBytes > prev.upBytes {
				ctByPeer[peerKey] = st
			}
		}
	}

	names := s.loadIPNames()
	apps := s.loadIPApps()
	frame := e.trafficFrame()
	fgUIDs, liveRates, fgKnown := e.snapshotForegroundUIDsReadonly(frame)

	report := guardianPrivacyReport{
		findings:  make([]LocalAppPrivacyFinding, 0, 32),
		riskyUIDs: make(map[int]bool, 16),
		seen:      make(map[guardianFindingKey]bool, 64),
	}
	for _, sk := range sockets {
		if !guardianIsNonLoopbackExternalIP(sk.RemoteIP) {
			continue
		}
		meta := e.resolveAppMetaFrom(sk.UID, frame.owners)
		apps, names := dpiFlowEvidence(selfDPIClient, "", sk.RemoteIP, apps, names)
		name, app := names[sk.RemoteIP], apps[sk.RemoteIP]
		domain := name.Name
		var ownerName string
		if org, ok := ipOwnerLookup(sk.RemoteIP); ok {
			ownerName = org.Name
		}
		flowSt, hasCT := ctBy5Tuple[sk.ctKey()]
		if !hasCT {
			peerKey := sk.Proto + "|" + strconv.Itoa(sk.LocalPort) + "|" + sk.RemoteIP + "|" + strconv.Itoa(sk.RemotePort)
			flowSt = ctByPeer[peerKey]
		}
		base := LocalAppPrivacyFinding{
			UID: sk.UID, Package: meta.Package, Packages: meta.Packages,
			SharedUID: len(meta.Packages) > 1, AppName: meta.AppName, IsSystem: meta.IsSystem,
			AppState: "unknown", Proto: sk.Proto, RemoteIP: sk.RemoteIP, RemotePort: sk.RemotePort,
			Domain: domain, OwnerOrg: ownerName,
			UpBytes: flowSt.upBytes, DownBytes: flowSt.downBytes, UpBps: flowSt.upBps,
		}
		if fgKnown {
			base.AppState = "background"
			if fgUIDs[sk.UID] {
				base.AppState = "foreground"
			}
		}

		showApp := includeSystem || !meta.IsSystem
		if sk.Proto == "tcp" && (sk.RemotePort == 80 || sk.RemotePort == 8080 || sk.RemotePort == 8000) &&
			guardianIsPublicRoutableIP(sk.RemoteIP) && !guardianIsSystemCaptivePortalProbe(sk.UID, domain) && showApp {
			target := sk.RemoteIP
			if domain != "" {
				target = domain + " (" + sk.RemoteIP + ")"
			}
			report.add(base, "http_cleartext", fmt.Sprintf("明文 HTTP 未加密传输至 %s:%d", target, sk.RemotePort))
		}

		// 直连 DNS 单独按系统 UID 和代理虚拟地址排除，不沿用系统应用显示选项。
		if sk.RemotePort == 53 && !guardianIsSystemAppID(sk.UID) && !isBenchmarkOrFakeIP(sk.RemoteIP) {
			report.add(base, "dns_direct", fmt.Sprintf("绕过系统 netd DNS 代理直连外部明文 DNS %s:53", sk.RemoteIP))
		}
		if !showApp {
			continue
		}

		var sdkName string
		if tr, matched := e.matchTrackerDomain(domain); matched {
			sdkName = tr.SDKName
		} else if guardianIsTrackerCategory(cmp.Or(name.Category, app.Category)) {
			sdkName = cmp.Or(name.AppName, app.Name)
		}
		if sdkName != "" {
			tracker := base
			tracker.SDKName = sdkName
			report.add(tracker, "tracker_sdk", fmt.Sprintf("连接第三方追踪/广告 SDK [%s] (%s)", sdkName, domain))
		}

		if base.AppState != "background" || !guardianIsPublicRoutableIP(sk.RemoteIP) {
			continue
		}
		uidRate := liveRates[sk.UID]
		if flowSt.upBps > 0 || flowSt.upBytes >= 4096 || sk.TxQueue > 0 || uidRate.txBps >= 512 {
			uplink := base
			if uplink.UpBps <= 0 && uidRate.txBps > 0 {
				uplink.UpBps = uidRate.txBps
			}
			target := sk.RemoteIP
			if domain != "" {
				target = domain
			} else if ownerName != "" {
				target = sk.RemoteIP + " [" + ownerName + "]"
			}
			report.add(uplink, "bg_silent_uplink", fmt.Sprintf("应用处于后台静默状态持续向 %s:%d 外发数据", target, sk.RemotePort))
		}
	}

	// 报表只有 high 和 medium 两档。相同严重度按上行字节降序，再按 UID 升序。
	sort.Slice(report.findings, func(i, j int) bool {
		a, b := &report.findings[i], &report.findings[j]
		if a.Severity != b.Severity {
			return a.Severity == "high"
		}
		if a.UpBytes != b.UpBytes {
			return a.UpBytes > b.UpBytes
		}
		return a.UID < b.UID
	})
	report.summary.RiskyAppsCount = len(report.riskyUIDs)
	return report.summary, report.findings
}

func (s *server) apiLocalAppsPrivacyAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}

	e := s.guardianEngine()
	e.privacyHits.Add(1)
	now := e.now()
	include := r.URL.Query().Get("include_system")
	includeSystem := include == "1" || strings.EqualFold(include, "true")
	selfEnabled, selfMode := s.guardianReadSelfCaptureStatus()

	sockets, readable := guardianScanProcSocketsDir(e.effectiveProcNetDir())
	var summary LocalAppPrivacySummary
	findings := []LocalAppPrivacyFinding{}
	if readable {
		summary, findings = s.guardianPrivacyFindings(e, sockets, includeSystem)
		e.lastPrivacyRisky.Store(int64(summary.RiskyAppsCount))
		e.privacyCachedFlag.Store(true)
	}
	resp := map[string]any{
		"ok":                   true,
		"available":            readable,
		"generated_at":         now.Unix(),
		"self_capture_enabled": selfEnabled,
		"self_capture_mode":    selfMode,
		"summary":              summary,
		"findings":             findings,
	}
	if !readable {
		resp["reason_code"] = "proc_net_unreadable"
	}
	writeJSON(w, http.StatusOK, resp)
}

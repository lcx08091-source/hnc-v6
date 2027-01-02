// hnc_dpid: HNC DPI daemon, AppSense-lite rc1.2-fixed / v6.0.0 Vector.
//
// rc19 adds L2 per-client DNS/SNI attribution:
// capability probe -> mode decision -> raw AF_PACKET socket -> DNS/TLS events -> per-client metadata -> dpi_state.json.
//
// It does NOT do: NFQUEUE, DNS hijacking, automatic limit/mark, or offload
// modification. (v5.14 added QUIC Initial SNI; v5.18 added plain-HTTP Host,
// multi-segment ClientHello reassembly, and conntrack-driven keep-alive of
// the IP→name table — dpid is now the only IP→name source, nDPI is gone.)
// v6.0.0 Vector adds 16KB seqcount_latch shared memory snapshot (shm_vector.bin)
// and LeakGuard real-time cleartext privacy leak sniffer.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/apkscan"
	"hnc.io/dpid/appmeta"
	"hnc.io/dpid/bytestats"
	"hnc.io/dpid/capture"
	"hnc.io/dpid/ifacehint"
	"hnc.io/dpid/internal/engineversion"
	"hnc.io/dpid/leakguard"
	"hnc.io/dpid/output"
	"hnc.io/dpid/probe"
	"hnc.io/dpid/rebind"
	"hnc.io/dpid/shm"
	"hnc.io/dpid/tzlocal"

	"hnc.io/dpid/runfs"
)

const engineVersion = "0.5.4"

var (
	moduleVersion = "dev"
	versionCode   = "0"
)

func dpidVersion(dir string) (engineversion.Module, string) {
	module := engineversion.Resolve(dir, moduleVersion, versionCode, runfs.ReadRegular)
	return module.ForEngine(engineVersion + "-")
}

// v5.22 功耗: hnc_httpd 写的 run/activity.json(热点/在线设备/亮屏/界面)。
// 文件缺失或过期时一律按基准间隔(旧行为)。
var actReader *activity.Reader

const (
	defaultConfigPath = "/data/local/hnc/etc/dpi_config.json"
	defaultRunDir     = "/data/local/hnc/run"

	pidFileName   = "dpid.pid"
	lockFileName  = "dpid.lock"
	probeFileName = "dpid.probe.json"
	stateFileName = "dpi_state.json"
	// v5.13: 被动设备识别结果 / IP→域名反查表, 与 dpi_state.json 同目录。
	devIDFileName  = "dpi_devid.json"
	ipNameFileName = "dpi_ipname.json"
	// v5.15: 未知应用发现(聚类结果 / JA4 家族学习表)与本机安装包域名索引。
	discoverFileName  = "dpi_discover.json"
	ja4FamilyFileName = "dpi_ja4family.json"
	flowLogFileName   = "dpi_flows.json" // v6.x DPI v2: 每连接 JA4(flowlog.go)
	apkDomainsFile    = "apk_domains.json"
	apkScanRequest    = "apk_scan.request"
	crashFlagFile     = "dpid.crashflag"

	maxCrashesWindow  = runfs.CrashWindow
	maxCrashesAllowed = 3
	crashLoopCooldown = 2 * time.Minute

	debugEventsPerSec = 20

	shmFlowTTLSec      = 60
	shmOnlineWindowSec = output.ClientIPWindowSec
	shmMaxFlowsPerDev  = 64
	shmMaxIPv6PerDev   = 16

	// appLabelDexName is the dex helper shipped alongside the dpid binary
	// (in the module bin/ dir). Run via app_process to read real PM labels.
	appLabelDexName = "hnc_applabel.dex"
	// appLabelDexModulePrimary and appLabelDexModuleLegacy are on-device
	// fallback paths if dpid's own directory cannot be determined.
	appLabelDexModulePrimary = "/data/adb/modules/hotspot_net_ctl/bin/" + appLabelDexName
	appLabelDexModuleLegacy  = "/data/adb/modules/hotspot_network_control/bin/" + appLabelDexName
)

// shmDevEntry tracks per-device live telemetry for 16KB shm_vector.bin snapshots.
// ipv6s retains multiple concurrent SLAAC / RFC 4941 privacy IPv6 addresses in memory
// for conntrack & FlowScalpel attribution while keeping shm.DeviceSlot layout intact.
type shmDevEntry struct {
	mac      [6]byte
	ipv4     [4]byte
	v4Seen   int64
	ipv6     [16]byte
	rxBytes  uint64
	txBytes  uint64
	lastSeen int64
	leakHit  bool
	flows    map[uint64]int64
	ipv6s    map[[16]byte]int64
}

func isLinkLocalV6Bytes(v6 [16]byte) bool {
	return v6[0] == 0xfe && (v6[1]&0xc0) == 0x80
}

// shmRuntimeTracker aggregates downstream client slots without contending on output.Writer.
type shmRuntimeTracker struct {
	// Placed at offset 0 for 32-bit ARM 64-bit atomic alignment.
	conntrackHotspotFlows atomic.Uint64
	conntrackHostFlows    atomic.Uint64
	conntrackUpdatedUnix  atomic.Int64
	sleeping              atomic.Bool
	dataPending           atomic.Bool

	// 两个发布协程仅在 conntrackScanMu 内更新采样代次、时间和连续出现的 ARP。
	scanSession string
	scanEnded   time.Time
	scanARP     map[arpNeighbor]arpLifetime

	mu            sync.Mutex
	hotspotOff    <-chan struct{}
	devs          map[[6]byte]*shmDevEntry
	ctClientFlows map[[6]byte]uint32
	poke          chan struct{}
}

func newSHMRuntimeTracker() *shmRuntimeTracker {
	return &shmRuntimeTracker{
		devs:          make(map[[6]byte]*shmDevEntry, shm.MaxDevices),
		ctClientFlows: make(map[[6]byte]uint32, shm.MaxDevices),
		poke:          make(chan struct{}, 1),
	}
}

func (t *shmRuntimeTracker) notifyPoke() {
	if t == nil {
		return
	}
	t.dataPending.Store(true)
	t.notifyStatus()
}

func (t *shmRuntimeTracker) notifyStatus() {
	select {
	case t.poke <- struct{}{}:
	default:
	}
}

func (t *shmRuntimeTracker) bindCapture(off <-chan struct{}) {
	t.mu.Lock()
	// 无采集句柄时，旧的 ARP 记录也可能跨过一次关停。
	if t.hotspotOff != nil && t.hotspotOff != off {
		t.resetIdleLocked(true)
	}
	t.hotspotOff = off
	t.mu.Unlock()
}

func (t *shmRuntimeTracker) resetIdle(clearDevs bool) {
	t.mu.Lock()
	t.resetIdleLocked(clearDevs)
	t.mu.Unlock()
}

func (t *shmRuntimeTracker) resetIdleLocked(clearDevs bool) {
	t.conntrackHotspotFlows.Store(0)
	clear(t.ctClientFlows)
	if clearDevs {
		clear(t.devs)
	} else {
		for _, d := range t.devs {
			clear(d.flows)
		}
	}
}

func isGatewayMgmtPacket(remoteIP string, port uint16) bool {
	if port == 67 || port == 68 {
		return true
	}
	switch port {
	case 53, 8443, 8444, 8080:
	default:
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(remoteIP))
	if ip == nil {
		return false
	}
	return ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsLoopback() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		ip.Equal(net.IPv4bcast)
}

func (t *shmRuntimeTracker) observePacket(macRaw, clientIP, remoteIP string, isUDP bool, port uint16, pktBytes int, txFromClient bool, nowUnix int64) {
	macBytes, ok := shm.ParseMAC(macRaw)
	if !ok || !macOwnedByClient(macBytes) {
		return
	}
	v4, v6, isV4, isV6 := shm.ParseIPAddr(clientIP)
	var fhash uint64
	if remoteIP != "" && port > 0 && !isGatewayMgmtPacket(remoteIP, port) {
		h := fnv.New64a()
		if isUDP {
			_, _ = h.Write([]byte{'U'})
		} else {
			_, _ = h.Write([]byte{'T'})
		}
		_, _ = h.Write([]byte(remoteIP))
		_, _ = h.Write([]byte{byte(port >> 8), byte(port)})
		fhash = h.Sum64()
	}

	t.mu.Lock()
	d := t.devs[macBytes]
	if d == nil {
		if len(t.devs) >= shm.MaxDevices {
			var oldestKey [6]byte
			var oldestTs int64
			first := true
			for k, v := range t.devs {
				if first || v.lastSeen < oldestTs {
					oldestKey, oldestTs, first = k, v.lastSeen, false
				}
			}
			if !first {
				delete(t.devs, oldestKey)
			}
		}
		d = &shmDevEntry{
			mac:   macBytes,
			flows: make(map[uint64]int64, 16),
			ipv6s: make(map[[16]byte]int64, 4),
		}
		t.devs[macBytes] = d
	}
	if nowUnix > d.lastSeen {
		d.lastSeen = nowUnix
	}
	if isV4 {
		t.bindIPv4Locked(d, v4, nowUnix)
	}
	if isV6 {
		t.bindIPv6Locked(d, v6, nowUnix)
	}
	if pktBytes > 0 {
		if txFromClient {
			d.txBytes += uint64(pktBytes)
		} else {
			d.rxBytes += uint64(pktBytes)
		}
	}
	if fhash != 0 {
		if _, exists := d.flows[fhash]; !exists && len(d.flows) >= shmMaxFlowsPerDev {
			for fk, ts := range d.flows {
				if nowUnix-ts > shmFlowTTLSec {
					delete(d.flows, fk)
				}
			}
			if len(d.flows) >= shmMaxFlowsPerDev {
				for fk := range d.flows {
					delete(d.flows, fk)
					break
				}
			}
		}
		d.flows[fhash] = nowUnix
	}
	t.mu.Unlock()
	if t.sleeping.CompareAndSwap(true, false) {
		t.notifyPoke()
	}
}

func (t *shmRuntimeTracker) seedARPClient(macRaw, clientIP string, nowUnix int64) {
	if t == nil {
		return
	}
	macBytes, ok := shm.ParseMAC(macRaw)
	if !ok || !macOwnedByClient(macBytes) {
		return
	}
	v4, _, isV4, _ := shm.ParseIPAddr(clientIP)
	if !isV4 || v4 == ([4]byte{}) {
		return
	}
	t.mu.Lock()
	d := t.devs[macBytes]
	if d == nil {
		if len(t.devs) >= shm.MaxDevices {
			t.mu.Unlock()
			return
		}
		d = &shmDevEntry{
			mac:   macBytes,
			flows: make(map[uint64]int64, 16),
			ipv6s: make(map[[16]byte]int64, 4),
		}
		t.devs[macBytes] = d
	}
	if nowUnix > d.lastSeen {
		d.lastSeen = nowUnix
	}
	t.bindIPv4Locked(d, v4, nowUnix)
	t.mu.Unlock()
}

func seedSHMTrackerFromARP(t *shmRuntimeTracker, iface string, nowUnix int64) {
	// ARP 表没有会话时间。即使已有其他客户端在线，后续重绑也不能复用上次热点的地址。
	if t == nil || iface == "" || actReader.SawHotspotOff() {
		return
	}
	b, err := readARPFn()
	if err != nil {
		return
	}
	lines := strings.Split(string(b), "\n")
	for i := 1; i < len(lines); i++ {
		fields := strings.Fields(lines[i])
		if len(fields) < 6 || fields[5] != iface || fields[2] == "0x0" || fields[3] == "00:00:00:00:00:00" {
			continue
		}
		t.seedARPClient(fields[3], fields[0], nowUnix)
	}
}

func (t *shmRuntimeTracker) markLeak(macRaw string) {
	macBytes, ok := shm.ParseMAC(macRaw)
	if ok {
		t.mu.Lock()
		if d := t.devs[macBytes]; d != nil {
			d.leakHit = true
		}
		t.mu.Unlock()
	}
	t.notifyPoke()
}

func hotspotStopped(off <-chan struct{}) bool {
	select {
	case <-off:
		return true
	default:
		return false
	}
}

func (t *shmRuntimeTracker) conntrackClients(nowUnix int64) (online []output.ConntrackClient, inactiveIPs []string) {
	if t == nil {
		return nil, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	stopped := hotspotStopped(t.hotspotOff)
	for _, d := range t.devs {
		ips := make([]string, 0, 1+len(d.ipv6s))
		seen := make(map[string]struct{}, 1+len(d.ipv6s))
		addIP := func(s string) {
			if s == "" {
				return
			}
			if _, dup := seen[s]; !dup {
				seen[s] = struct{}{}
				ips = append(ips, s)
			}
		}
		if d.ipv4 != ([4]byte{}) {
			addr := net.IPv4(d.ipv4[0], d.ipv4[1], d.ipv4[2], d.ipv4[3]).String()
			if nowUnix-d.v4Seen > shmOnlineWindowSec || d.v4Seen > nowUnix+5 {
				inactiveIPs = append(inactiveIPs, addr)
			} else {
				addIP(addr)
			}
		}
		for v6, ts6 := range d.ipv6s {
			if v6 == ([16]byte{}) {
				continue
			}
			if nowUnix-ts6 > shmOnlineWindowSec*4 {
				delete(d.ipv6s, v6)
				continue
			}
			addr := net.IP(v6[:]).String()
			if nowUnix-ts6 > shmOnlineWindowSec || ts6 > nowUnix+5 {
				inactiveIPs = append(inactiveIPs, addr)
			} else {
				addIP(addr)
			}
		}
		if len(ips) == 0 {
			continue
		}
		if !stopped && nowUnix-d.lastSeen <= shmOnlineWindowSec {
			slot := shm.DeviceSlot{MAC: d.mac}
			online = append(online, output.ConntrackClient{
				MAC: slot.MACString(),
				IPs: ips,
			})
		} else {
			inactiveIPs = append(inactiveIPs, ips...)
		}
	}
	return online, inactiveIPs
}

func (t *shmRuntimeTracker) updateConntrackSplit(split output.ConntrackFlowSplit, nowUnix int64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.conntrackHotspotFlows.Store(uint64(split.HotspotFlows))
	t.conntrackHostFlows.Store(uint64(split.HostFlows))
	clear(t.ctClientFlows)
	for macStr, cnt := range split.PerClientFlows {
		if mb, ok := shm.ParseMAC(macStr); ok && cnt > 0 {
			t.ctClientFlows[mb] = cnt
		}
	}
	t.conntrackUpdatedUnix.Store(nowUnix)
	t.mu.Unlock()
}

// 从组帧、读取精确会话号到写入之间不能换代，否则上一代地址会带上新会话。
// 只覆盖有上限的设备快照和写入，慢速连接表扫描留在锁外。
func (g *hotspotLease) publishFrame(t *shmRuntimeTracker, act activity.Snapshot, write func([]shm.DeviceSlot, uint32, uint32) error) error {
	if g != nil {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.stopped {
			return nil
		}
	}
	return write(t.snapshot(time.Now().Unix(), act))
}

func (t *shmRuntimeTracker) snapshot(nowUnix int64, act activity.Snapshot) (slots []shm.DeviceSlot, hotspotFlows uint32, hostFlows uint32) {
	hotspotZero := act.OK && (!act.Hotspot || act.Clients <= 0)

	t.mu.Lock()
	// 组帧只读取这轮采样，过期时不带入连接表计数。独立包计数沿用自己的窗口。
	var ctHotspot uint32
	var clientFlows map[[6]byte]uint32
	if at := t.conntrackUpdatedUnix.Load(); at > 0 && at >= nowUnix-output.CaptureStaleSeconds && at <= nowUnix+5 {
		ctHotspot = uint32(t.conntrackHotspotFlows.Load())
		hostFlows = uint32(t.conntrackHostFlows.Load())
		clientFlows = t.ctClientFlows
	}
	// 即使页面仍在刷新且已重新开热点，旧采集回调退出前也不能发布其地址。
	if hotspotStopped(t.hotspotOff) {
		t.mu.Unlock()
		return nil, 0, hostFlows
	}
	slots = make([]shm.DeviceSlot, 0, len(t.devs))
	var sumFlows uint32
	onlineCount := 0
	for _, d := range t.devs {
		for fk, ts := range d.flows {
			if nowUnix-ts > shmFlowTTLSec {
				delete(d.flows, fk)
			}
		}
		v4 := d.ipv4
		if nowUnix-d.v4Seen > shmOnlineWindowSec || d.v4Seen > nowUnix+5 {
			v4 = [4]byte{}
		}
		v6 := d.bestIPv6(nowUnix)
		isOnline := !act.HotspotOff() && nowUnix-d.lastSeen <= shmOnlineWindowSec && d.lastSeen <= nowUnix+5 && (v4 != ([4]byte{}) || v6 != ([16]byte{}))
		var af uint32
		if isOnline && !hotspotZero {
			onlineCount++
			af = uint32(len(d.flows))
			if ctAF := clientFlows[d.mac]; ctAF > af {
				af = ctAF
			}
			sumFlows += af
		}
		var flags uint32
		if isOnline {
			flags |= shm.FlagOnline
		}
		if v4 != ([4]byte{}) {
			flags |= shm.FlagIPv4
		}
		if v6 != ([16]byte{}) {
			flags |= shm.FlagIPv6
		}
		if d.leakHit {
			flags |= shm.FlagLeakHit
		}
		slots = append(slots, shm.DeviceSlot{
			MAC:         d.mac,
			IPv4:        v4,
			IPv6:        v6,
			RxBytes:     d.rxBytes,
			TxBytes:     d.txBytes,
			ActiveFlows: af,
			Flags:       flags,
		})
	}
	t.mu.Unlock()

	sort.Slice(slots, func(i, j int) bool {
		totI := slots[i].RxBytes + slots[i].TxBytes
		totJ := slots[j].RxBytes + slots[j].TxBytes
		if totI != totJ {
			return totI > totJ
		}
		return string(slots[i].MAC[:]) < string(slots[j].MAC[:])
	})

	if hotspotZero {
		return slots, 0, hostFlows
	}
	if onlineCount == 0 && ctHotspot == 0 {
		return slots, 0, hostFlows
	}
	if ctHotspot > sumFlows {
		hotspotFlows = ctHotspot
	} else if onlineCount > 0 {
		hotspotFlows = sumFlows
	}
	return slots, hotspotFlows, hostFlows
}

// resolveAppLabelDex locates the app-label dex helper. Prefers a file next
// to the running dpid binary (where the module ships it), then hotspot_net_ctl
// and legacy hotspot_network_control module paths.
func resolveAppLabelDex() string {
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), appLabelDexName)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	for _, modCand := range []string{appLabelDexModulePrimary, appLabelDexModuleLegacy} {
		if _, err := os.Stat(modCand); err == nil {
			return modCand
		}
	}
	return ""
}

type Config struct {
	invalidConfig  bool
	manual         *manualRebind
	lease          *hotspotLease
	sampleWake     wakeSignal
	hotspotOff     <-chan struct{}
	selfHandles    *atomic.Int32
	Iface          string `json:"iface,omitempty"`
	Snaplen        int    `json:"snaplen,omitempty"`
	RcvBufBytes    int    `json:"rcv_buf_bytes,omitempty"`
	LogLevel       string `json:"log_level,omitempty"`
	RunDir         string `json:"run_dir,omitempty"`
	DisableCapture bool   `json:"disable_capture,omitempty"`
}

func defaultConfig() Config {
	return Config{
		Snaplen:     1024,
		RcvBufBytes: 4 << 20,
		LogLevel:    "info",
		RunDir:      defaultRunDir,
	}
}

type Mode string

const (
	ModeOK        Mode = "ok"
	ModeBlind     Mode = "blind"
	ModeDisabled  Mode = "disabled"
	ModeCrashLoop Mode = "crash_loop"
)

func main() {
	// 在首个时间戳前初始化 Android 本地时区。
	time.Local = tzlocal.Location()

	cfgPath := flag.String("config", defaultConfigPath, "path to dpi_config.json")
	showVer := flag.Bool("version", false, "print version and exit")
	lockRules := flag.Bool("lock-rules", false, "为 Shell 继承的规则目录描述符 8 加锁后退出")
	mergeBlocklist := flag.String("merge-blocklist", "", "合并出厂拒绝清单后退出")
	checkRules := flag.String("check-rules", "", "仅校验规则文件并退出")
	mergeBase := flag.Bool("merge-base", false, "校验追加前的已有规则库，允许空 rules 数组")
	manualTarget := flag.String("manual-rebind", "", "请求当前采集器重绑，仅接受热点接口名或 auto")
	requestID := flag.String("rebind-id", "", "手动重绑请求标识")
	flag.Parse()

	manualCLI := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "manual-rebind" || f.Name == "rebind-id" {
			manualCLI = true
		}
	})
	var err error
	switch {
	case manualCLI:
		result := requestManualRebind(*cfgPath, *manualTarget, *requestID)
		fmt.Println("DPI_REBIND=" + result)
		if result != rebind.Bound {
			os.Exit(1)
		}
	case *lockRules:
		err = syscall.Flock(8, syscall.LOCK_EX|syscall.LOCK_NB)
	case *mergeBlocklist != "":
		dst := filepath.Join(filepath.Dir(*cfgPath), "auto_expand_blocklist.json")
		_, err = output.MergeAutoExpandBlocklist(dst, []string{*mergeBlocklist}, "")
	case *mergeBase:
		err = output.CheckRuleMergeBase(*checkRules)
	case *checkRules != "":
		err = output.CheckRuleFile(*checkRules)
	case *showVer:
		_, version := dpidVersion(filepath.Dir(filepath.Dir(filepath.Clean(*cfgPath))))
		fmt.Println("hnc_dpid", version)
	default:
		runDaemon(*cfgPath)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runDaemon(cfgPath string) {
	cfg := loadConfig(cfgPath)
	if err := os.MkdirAll(cfg.RunDir, 0o750); err != nil {
		log.Fatalf("mkdir run_dir %s: %v", cfg.RunDir, err)
	}

	root := filepath.Dir(filepath.Clean(cfg.RunDir))
	dataDir := filepath.Join(root, "data")
	module, version := dpidVersion(root)

	lockPath := filepath.Join(cfg.RunDir, lockFileName)
	lockFD, err := acquireLock(lockPath)
	if errors.Is(err, syscall.ENOSPC) {
		rescueTmpfsRunDir(cfg.RunDir, dataDir)
		lockFD, err = acquireLock(lockPath)
	}
	if err != nil {
		log.Fatalf("lock: %v", err)
	}
	// 清理录制、PID 和实例锁期间继续接收信号，避免第二次终止请求中断收尾。
	signals := make(chan os.Signal, 4)
	defer func() {
		signal.Stop(signals)
		close(signals)
	}()
	defer releaseLock(lockFD)
	cfg.lease = &hotspotLease{fd: lockFD, run: cfg.RunDir}
	cfg.lease.begin()
	defer cfg.lease.stop()

	// 先迁走旧版遗留在 tmpfs 的历史文件，为 PID 与状态快照留出空间。
	rescueTmpfsRunDir(cfg.RunDir, dataDir)

	log.Printf("hnc_dpid %s starting, pid=%d", version, os.Getpid())

	// 崩溃保护和禁用模式也要发布 PID。
	if retire, err := publishDpidPID(filepath.Join(cfg.RunDir, pidFileName), os.Getpid()); err != nil {
		log.Printf("WARN: write pid: %v", err)
	} else {
		defer retire()
	}

	statePath := filepath.Join(cfg.RunDir, stateFileName)
	sw := output.NewWriter(statePath, version)
	// 取得 dpid.lock 后才能接管上一次录制。所有退出路径都在释放锁前完成收尾。
	recorder := cfg.newRecorder(sw)
	capture.DefaultRecorder.Store(recorder)
	defer recorder.Close()
	sw.SetModuleVersion(module.Name, module.Code)
	ipNames := output.NewIPNameTable()
	ipNames.SetPath(filepath.Join(cfg.RunDir, ipNameFileName))
	sw.SetIPNameTable(ipNames)
	flowLog = output.NewFlowLog()
	flowLog.SetPath(filepath.Join(cfg.RunDir, flowLogFileName))
	cfg.lease.resetHotspotSession(sw, nil)

	if reason := checkCrashLoop(cfg.RunDir); reason != "" {
		log.Printf("ERROR: %s", reason)
		sw.SetMode(string(ModeCrashLoop), reason, "", false, false, false)
		_ = sw.Flush()
		idleUntilSignal(cfg.RunDir, sw)
		return
	}

	actReader = activity.NewReader(cfg.RunDir)
	pr, mode := startupProbe(cfg, sw)
	// 接口重试和状态采样分别接收唤醒，避免彼此抢走通知。
	cfg.sampleWake = newWakeSignal()
	if !cfg.DisableCapture {
		cfg.manual = newManualRebind(cfg.RunDir, cfgPath)
	}
	s := daemon{
		root: root, cfg: cfg, sw: sw, ipNames: ipNames, tracker: newSHMRuntimeTracker(),
		events: newSelfEvents(), history: newWakeSignal(), appMap: newWakeSignal(),
		self: newWakeSignal(), labels: newWakeSignal(), capture: newWakeSignal(),
	}
	s.serve(recorder, signals, pr, mode)
}

func startupProbe(cfg Config, sw *output.Writer) (probe.Result, Mode) {
	pr := probe.Run(probe.Options{IfaceOverride: cfg.Iface})
	if fresh := resolveCurrentIface(cfg); fresh != "" && fresh != pr.APIface {
		pr.APIface = fresh
		pr.APIfaceSource = "ifacehint"
	} else if pr.APIface == "wlan0" && !isWlan0AllowedAsAP(cfg.RunDir) {
		pr.APIface = ""
		pr.APIfaceSource = ""
	}
	if err := probe.WriteJSON(filepath.Join(cfg.RunDir, probeFileName), pr); err != nil {
		log.Printf("WARN: write probe: %v", err)
	}
	log.Printf("probe: af_packet=%v iface=%q src=%s offload_hint=%v conntrack=%v ipv6_capture=%v",
		pr.AFPacketAvailable, pr.APIface, pr.APIfaceSource, pr.OffloadHint, pr.ConntrackReadable, pr.IPv6Capture)

	if pr.APIface != "" {
		nets := refreshHotspotContext(pr.APIface)
		if len(nets) > 0 {
			names := make([]string, 0, len(nets))
			for _, n := range nets {
				names = append(names, n.String())
			}
			log.Printf("hotspot nets on %s: %s", pr.APIface, strings.Join(names, " "))
		} else {
			log.Printf("WARN: no IP addrs detected on %s; client/server direction inference pending", pr.APIface)
		}
	}

	mode, reason := decideMode(cfg, pr)
	published, detail := mode, reason
	if mode == ModeOK {
		published, detail = ModeBlind, "opening capture"
	}
	sw.SetMode(string(published), detail, pr.APIface, pr.TLSReassembly, pr.OffloadHint, pr.IPv6Capture)
	_ = sw.Flush()
	if reason != "" {
		log.Printf("startup mode: %s: %s", mode, reason)
	} else {
		log.Printf("startup mode: %s", mode)
	}
	return pr, mode
}

// 这些依赖在整个服务期内复用。手动重绑只替换当前 captureAttempt。
type daemon struct {
	workers sync.WaitGroup
	root    string
	cfg     Config
	sw      *output.Writer
	ipNames *output.IPNameTable
	tracker *shmRuntimeTracker
	leaks   *leakguard.Engine
	events  *selfEvents

	history, appMap, self, labels, capture wakeSignal
}

func (s *daemon) wakeSelf() {
	s.self.notify()
	s.labels.notify()
}

func (s *daemon) wakePeers() {
	s.history.notify()
	s.appMap.notify()
	s.wakeSelf()
	s.cfg.sampleWake.notify()
	s.tracker.notifyStatus()
}

func (s *daemon) wakeAll() {
	s.wakePeers()
	s.capture.notify()
}

func (s *daemon) serve(recorder *capture.Recorder, signals chan os.Signal, pr probe.Result, mode Mode) {
	cfg, sw := s.cfg, s.sw
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	context.AfterFunc(ctx, recorder.Close)
	output.SetCompiledFPPath(cfg.RunDir)

	watcher := runDirWatch{
		dir: cfg.RunDir, reader: actReader, onWake: s.wakeAll, onShm: s.tracker.notifyStatus,
		onSelf: s.wakeSelf, selfEvents: s.events, manual: cfg.manual,
	}
	watcher.start(ctx, &s.workers)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go s.handleSignals(signals, cancel)
	bumpStartCount(cfg.RunDir)

	go flushEvery(ctx, 10*time.Second, "dpi_ipname", s.ipNames.Flush)
	s.leaks = s.startLeakGuard(ctx)
	defer s.leaks.Close()
	s.workers.Go(func() { s.runSHM(ctx) })

	// 首次采样同步建立历史基线。最后一次采样必须晚于最后一个采集回调。
	initHistoryStorage(cfg.RunDir)
	finishHistory := startHistorySampler(sw, s.history, &s.workers)
	if m := sw.IPAppMap; m != nil {
		go runActivityTicker(ctx.Done(), s.appMap, ipAppMapFlushEvery, func(time.Time) {
			if err := m.Flush(time.Now()); err != nil {
				log.Printf("ip_app_map flush: %v", err)
			}
		})
	}
	resolver := s.startSelf(ctx, pr.APIface)
	devID, disc := s.startDiscovery(ctx, resolver)

	if cfg.DisableCapture {
		clearCrashFlag(cfg.RunDir)
		log.Printf("no capture in %s mode; idling for state writes", mode)
		idleWithFlush(ctx, sw, s.wakeAll)
	} else {
		superviseCapture(ctx, cfg, pr, sw, 30*time.Second, probe.CheckAFPacket, func(current probe.Result) error {
			return runCapture(ctx, cfg, current, sw, devID, s.ipNames, s.leaks, s.tracker, s.capture, s.wakePeers)
		})
	}

	cancel()
	recorder.Close()
	finishHistory()
	captureStopped := make(chan struct{})
	go func() { s.workers.Wait(); close(captureStopped) }()
	select {
	case <-captureStopped:
	case <-time.After(1200 * time.Millisecond):
		log.Print("WARN: capture, shared memory or history shutdown timed out")
	}
	sw.SetSelf(nil)
	if !cfg.DisableCapture {
		sw.SetMode(string(ModeBlind), "capture stopped", "", false, false, false)
	}
	_ = sw.Flush()
	_ = devID.Flush(time.Now())
	_ = s.ipNames.Flush(time.Now())
	_ = flowLog.Flush(time.Now())
	_ = disc.Flush(time.Now())
	clearCrashFlag(cfg.RunDir)
	log.Printf("hnc_dpid exited cleanly")
}

func (s *daemon) handleSignals(signals <-chan os.Signal, cancel context.CancelFunc) {
	for sig := range signals {
		switch sig {
		case syscall.SIGTERM, syscall.SIGINT:
			log.Printf("received %v, shutting down", sig)
			cancel()
			return
		case syscall.SIGHUP:
			output.InvalidateRuleCache()
			// 立即用同一快照重算反查与限速输入，无需等待新流量。
			if err := s.ipNames.Flush(time.Now()); err != nil {
				log.Printf("规则刷新后发布地址归属失败: %v", err)
			}
			s.wakeAll()
			log.Printf("SIGHUP received: invalidated DPI rule & compiled FP caches")
		}
	}
}

func (s *daemon) startLeakGuard(ctx context.Context) *leakguard.Engine {
	cfg := s.cfg
	leakEngine := leakguard.NewEngine(cfg.RunDir)
	seedKnownARPClients(leakEngine)
	// 即使采集不可用，启动时导入的 ARP 也受关停通知约束。
	s.tracker.bindCapture(actReader.NextHotspotOff())
	if initAP := resolveCurrentIface(cfg); initAP != "" && isHotspotActiveOrUnknown(cfg.RunDir) {
		seedSHMTrackerFromARP(s.tracker, initAP, time.Now().Unix())
	}
	leakEngine.SetIdleCheck(func() bool {
		act := actReader.Get()
		return act.OK && (!act.Hotspot || (act.Clients <= 0 && !act.WebUI))
	})
	leakEngine.SetAlertHook(func(ev leakguard.LeakEvent) {
		s.tracker.markLeak(ev.MAC)
	})
	leakEngine.Start(ctx)
	return leakEngine
}

func (s *daemon) startDiscovery(ctx context.Context, resolver *appmeta.Resolver) (*output.DeviceIdentifier, *output.Discoverer) {
	cfg, sw := s.cfg, s.sw
	devID := output.NewDeviceIdentifier()
	devID.SetPath(filepath.Join(cfg.RunDir, devIDFileName))
	_ = devID.Load()
	sw.SetDeviceIdentifier(devID)
	go flushEvery(ctx, 15*time.Second, "dpi_devid", devID.Flush)
	go flushEvery(ctx, 10*time.Second, "dpi_flows", func(t time.Time) error {
		return cfg.lease.flush(sw, flowLog, t)
	})

	disc := output.NewDiscoverer()
	disc.SetPath(filepath.Join(cfg.RunDir, discoverFileName))
	disc.SetFamilyPath(filepath.Join(cfg.RunDir, ja4FamilyFileName))
	disc.SetSharedInfraPath(filepath.Join(s.root, "etc", "dpi_rules.d", output.SharedInfraFileName))
	if err := disc.Load(); err != nil {
		log.Printf("WARN: discover load: %v", err)
	}
	sw.SetDiscoverer(disc)
	go flushEvery(ctx, 30*time.Second, "dpi_discover", disc.Flush)

	apkScanner := apkscan.New(apkscan.Options{OutPath: filepath.Join(s.root, "data", apkDomainsFile), Label: resolver.Display})
	go apkscan.RunDaemon(ctx, apkScanner, apkscan.DaemonOptions{RequestFile: filepath.Join(cfg.RunDir, apkScanRequest)})
	return devID, disc
}

func (s *daemon) runSHM(ctx context.Context) {
	publisher := shmPublisher{runDir: s.cfg.RunDir}
	defer func() {
		if err := publisher.close(); err != nil {
			log.Printf("WARN: shm close: %v", err)
		}
	}()
	publishSHM := func() {
		now := time.Now()
		_, err := publisher.flush(now, func(w *shm.Writer) error {
			act := actReader.Get()
			if ctx.Err() == nil && !act.ShmShouldSleep() {
				scanConntrackOrthogonal(s.cfg, s.sw, s.ipNames, s.tracker)
			}
			return s.cfg.lease.publishFrame(s.tracker, act, func(slots []shm.DeviceSlot, hotspotFlows, hostFlows uint32) error {
				sessionNS, iface := s.sw.HotspotBinding()
				return w.WriteSession(shm.MonotonicNs(), hotspotFlows, hostFlows, s.leaks.TotalLeaks(), 0, slots, sessionNS, iface)
			})
		})
		if err != nil {
			log.Printf("WARN: shm publication deferred for %s: %v", publisher.cooldown, err)
		}
	}
	s.tracker.runPublisher(ctx, actReader, publishSHM, s.wakeAll)
}

// 每个消费者只需保留一次唤醒，醒来后重新读取当前状态。
type wakeSignal chan struct{}

func newWakeSignal() wakeSignal { return make(wakeSignal, 1) }

func (w wakeSignal) notify() {
	select {
	case w <- struct{}{}:
	default:
	}
}

// seedKnownARPClients primes LeakGuard's known-MAC table from /proc/net/arp at startup.
func seedKnownARPClients(eng *leakguard.Engine) {
	if eng == nil {
		return
	}
	b, err := readARPFn()
	if err != nil {
		return
	}
	lines := strings.Split(string(b), "\n")
	for i := 1; i < len(lines); i++ {
		fields := strings.Fields(lines[i])
		if len(fields) >= 4 {
			eng.RegisterKnownMAC(fields[3])
		}
	}
}

const conntrackScanWindow = 10 * time.Second

var conntrackScanMu sync.Mutex

func localInterfaceIPs(iface string) []string {
	if iface == "" {
		return nil
	}
	ifc, err := net.InterfaceByName(iface)
	if err != nil || ifc == nil {
		return nil
	}
	addrs, err := ifc.Addrs()
	if err != nil || len(addrs) == 0 {
		return nil
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		switch v := a.(type) {
		case *net.IPNet:
			if v.IP != nil {
				out = append(out, v.IP.String())
			}
		case *net.IPAddr:
			if v.IP != nil {
				out = append(out, v.IP.String())
			}
		}
	}
	return out
}

type arpNeighbor struct {
	iface, ip string
	mac       [6]byte
}

type arpLifetime struct {
	firstSeen, rejected <-chan struct{}
}

func (t *shmRuntimeTracker) appendARPClientsForIface(iface string, act activity.Snapshot, opts *output.ConntrackFlowOptions) {
	off := actReader.NextHotspotOff()
	b, err := readARPFn()
	if err != nil {
		return
	}
	observed := make(map[string]string, len(opts.Clients))
	for _, c := range opts.Clients {
		for _, ip := range c.IPs {
			observed[ip] = c.MAC
		}
	}
	complete := act.OK && act.Hotspot && act.Clients > 0 && act.Clients == len(opts.Clients) &&
		(act.HotspotIface == "" || act.HotspotIface == iface)
	current := make(map[arpNeighbor]arpLifetime)
	lines := strings.Split(string(b), "\n")
	for i := 1; i < len(lines); i++ {
		fields := strings.Fields(lines[i])
		if len(fields) < 6 || fields[5] != iface || fields[2] == "0x0" {
			continue
		}
		ipStr := strings.TrimSpace(fields[0])
		macBytes, ok := shm.ParseMAC(fields[3])
		if !ok || !macOwnedByClient(macBytes) || net.ParseIP(ipStr) == nil {
			continue
		}
		key := arpNeighbor{iface, ipStr, macBytes}
		if _, duplicate := current[key]; duplicate {
			continue
		}
		slot := shm.DeviceSlot{MAC: macBytes}
		mac := slot.MACString()
		current[key] = arpLifetime{firstSeen: off}
		if observed[ipStr] == mac {
			continue
		}
		// 仅当新包已覆盖可信在线数时，排除跨关停未变的旧项。
		// 同一热点重绑不撤销判断。新包确认或表项消失后重新采信。
		if t != nil && hotspotStopped(t.scanARP[key].firstSeen) {
			prior := t.scanARP[key]
			if complete {
				prior.rejected = off
			}
			current[key] = prior
			if prior.rejected == off {
				opts.InactiveClientIPs = append(opts.InactiveClientIPs, ipStr)
				continue
			}
		}
		opts.Clients = append(opts.Clients, output.ConntrackClient{MAC: mac, IPs: []string{ipStr}})
	}
	if t != nil {
		t.scanARP = current
	}
}

func scanConntrackOrthogonal(
	cfg Config,
	sw *output.Writer,
	ipNames *output.IPNameTable,
	shmTracker *shmRuntimeTracker,
) {
	// 与 resetHotspotSession 保持同一锁序。取到扫描锁后换代只能等本轮
	// 提交完再清空，因此读取连接表时不必一直持有热点锁。
	var session string
	if g := cfg.lease; g != nil {
		g.mu.Lock()
		if g.stopped {
			g.mu.Unlock()
			return
		}
		conntrackScanMu.Lock()
		session = g.session
		g.mu.Unlock()
	} else {
		conntrackScanMu.Lock()
	}
	defer conntrackScanMu.Unlock()

	now := time.Now()
	nowUnix := now.Unix()
	// 等锁后再核对，命中时两个通道直接读上次提交的快照，不给旧证据续期。
	// 未绑定会话不能复用。换代清掉时间戳，深睡或墙钟大幅回拨也要求重采。
	if t := shmTracker; t != nil && session != "" && t.scanSession == session {
		last := t.conntrackUpdatedUnix.Load()
		if last > 0 && last <= nowUnix+5 && nowUnix-last <= int64(conntrackScanWindow/time.Second) &&
			now.Sub(t.scanEnded) < conntrackScanWindow {
			return
		}
	}
	act := actReader.Get()

	apIface := resolveCurrentIface(cfg)
	if apIface != "" && !isIfaceAliveUp(apIface) {
		apIface = ""
	}

	opts := output.ConntrackFlowOptions{HotspotActive: apIface != "" && (!act.OK || act.Hotspot && act.Clients > 0)}
	opts.Clients, opts.InactiveClientIPs = shmTracker.conntrackClients(nowUnix)
	if apIface != "" {
		opts.GatewayIPs = localInterfaceIPs(apIface)
		opts.HotspotNets = ifaceNetsFn(apIface)
		shmTracker.appendARPClientsForIface(apIface, act, &opts)
	}
	split := sw.ObserveConntrack(opts, ipNames, now)
	// 即使读取失败也记录本轮结束时间并撤销过期连接数。SHM 的秒级刷新
	// 不能绕开连接表扫描的间隔，独立抓包的流量和连接证据仍然保留。
	if shmTracker != nil {
		shmTracker.scanSession = session
		shmTracker.scanEnded = time.Now()
		shmTracker.updateConntrackSplit(split, shmTracker.scanEnded.Unix())
	}
}

func runFixedTicker(ctx context.Context, every time.Duration, tick func()) {
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			tick()
		}
	}
}

func flushEvery(ctx context.Context, every time.Duration, name string, flush func(time.Time) error) {
	runFixedTicker(ctx, every, func() {
		if err := flush(time.Now()); err != nil {
			log.Printf("WARN: %s flush: %v", name, err)
		}
	})
}

type captureRunner interface {
	Run(ctx context.Context, onEvent func(capture.Event)) error
	Close()
	Iface() string
	CurrentIfindex() int
	Stats() capture.Stats
	Rebind(newIface string) error
}

// Runtime hooks (overridable in unit tests for deterministic self-healing verification).
var (
	readARPFn            = func() ([]byte, error) { return os.ReadFile("/proc/net/arp") }
	openCaptureFn        = func(opts capture.Options) (captureRunner, error) { return capture.Open(opts) }
	ifaceNetsFn          = capture.InterfaceNets
	ifaceByNameFn        = net.InterfaceByName
	discoverAPFn         = capture.DiscoverAPCandidates
	hasDefaultRouteFn    = capture.HasDefaultRoute
	rebindHandleFn       = func(h captureRunner, newIface string) error { return h.Rebind(newIface) }
	rebindCheckTickEvery = 15 * time.Second
)

// setLocalMACsFor 把抓包接口自身的 MAC 告诉 capture, 避免把本机发出的
// mDNS/SSDP 公告识别成一台客户端(v5.13)。
func setLocalMACsFor(iface string) {
	if iface == "" {
		capture.SetLocalMACs(nil)
		return
	}
	ifc, err := ifaceByNameFn(iface)
	if err != nil || ifc == nil || len(ifc.HardwareAddr) != 6 {
		capture.SetLocalMACs(nil)
		return
	}
	capture.SetLocalMACs([]net.HardwareAddr{ifc.HardwareAddr})
}

// refreshHotspotContext atomically refreshes both local AP MACs and hotspot
// subnets (IPv4 + IPv6) for capture direction inference.
func refreshHotspotContext(iface string) []*net.IPNet {
	if iface == "" {
		capture.SetLocalMACs(nil)
		capture.SetHotspotNets(nil)
		return nil
	}
	setLocalMACsFor(iface)
	nets := ifaceNetsFn(iface)
	capture.SetHotspotNets(nets)
	return nets
}

func netsSignature(nets []*net.IPNet) string {
	if len(nets) == 0 {
		return ""
	}
	parts := make([]string, 0, len(nets))
	for _, n := range nets {
		if n != nil {
			parts = append(parts, n.String())
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// toDeviceHint 把 capture.DevHint 转成 output.DeviceHint(output 不依赖 capture)。
func toDeviceHint(h *capture.DevHint) output.DeviceHint {
	return output.DeviceHint{
		MAC:         h.MAC,
		Source:      h.Source,
		Hostname:    h.Hostname,
		VendorClass: h.VendorClass,
		ParamList:   h.ParamList,
		Model:       h.Model,
		OSHint:      h.OSHint,
		UserAgent:   h.UserAgent,
		Services:    append([]string(nil), h.Services...),
	}
}

func runCapture(
	ctx context.Context,
	cfg Config,
	pr probe.Result,
	sw *output.Writer,
	devID *output.DeviceIdentifier,
	ipNames *output.IPNameTable,
	leakEngine *leakguard.Engine,
	shmTracker *shmRuntimeTracker,
	wakeCaptureCh <-chan struct{},
	wakeStandbyLoops func(),
) error {
	iface := sanitizeResolvedIface(cfg.RunDir, pr.APIface)
	// 监督器在首次打开前已预记。驱逐与正常热切换也沿用上次的预记。
	skipNextArmCrash := iface != ""
	if cfg.manual != nil {
		defer cfg.manual.discard()
	}
	var attempt int
	var rebindCount atomic.Int64
	var retry time.Duration
	waitForRetry := func(reason string) {
		sw.SetMode(string(ModeBlind), reason, iface, pr.TLSReassembly, pr.OffloadHint, pr.IPv6Capture)
		_ = sw.Flush()
		clearCrashFlag(cfg.RunDir)
		skipNextArmCrash = false
		retry = activity.CaptureRetryBackoff(retry, actReader.Get())
		if _, woken := sleepOrWake(ctx, retry, wakeCaptureCh); woken && isHotspotActiveOrUnknown(cfg.RunDir) {
			retry = 0
		}
	}
	for ctx.Err() == nil {
		cfg.hotspotOff = actReader.NextHotspotOff()
		if cfg.manual != nil && !cfg.manual.prepare(ctx, cfg, sw) {
			return nil
		}
		iface = cfg.captureIface(iface)
		if iface == "" {
			cfg.manual.finish(rebind.Idle, nil)
			refreshHotspotContext("")
			waitForRetry("no hotspot iface detected")
			continue
		}

		attempt++
		refreshHotspotContext(iface)
		h := cfg.manual.candidate(iface)
		var err error
		if h == nil {
			h, err = openCaptureFn(capture.Options{Iface: iface, Snaplen: cfg.Snaplen, RcvBufBytes: cfg.RcvBufBytes})
		}
		opened := err == nil
		if opened {
			openedAt := time.Now()
			if !skipNextArmCrash {
				armCrashFlag(cfg.RunDir)
			}
			a := captureAttempt{
				cfg: cfg, handle: h, sw: sw, devID: devID, ipNames: ipNames,
				leaks: leakEngine, tracker: shmTracker,
			}
			var evicted bool
			evicted, err = a.run(ctx, pr, iface, attempt, &rebindCount, wakeStandbyLoops)
			if ctx.Err() != nil {
				return nil
			}
			if time.Since(openedAt) >= 30*time.Second {
				retry = 0
			}
			switch {
			case err == nil && !evicted:
				return errors.New("capture stopped unexpectedly")
			case err == nil:
				iface, skipNextArmCrash = "", true
				continue
			case errors.Is(err, capture.ErrRebound):
				iface, skipNextArmCrash = h.Iface(), true
				refreshHotspotContext(iface)
				log.Printf("capture rebound to %s, retrying (attempt=%d)", iface, attempt+1)
				sleepOrWake(ctx, 100*time.Millisecond, wakeCaptureCh)
				continue
			}
		}

		if !isRecoverableCaptureError(err) {
			if !opened {
				return fmt.Errorf("open capture: %w", err)
			}
			return err
		}
		reason := "interface down/rebind retry: " + err.Error()
		log.Printf("WARN: %s", reason)
		waitForRetry(reason)
	}
	return nil
}

func (cfg Config) captureIface(previous string) string {
	iface := resolveCurrentIface(cfg)
	if iface == "" && previous != "" && isIfaceAliveUp(previous) {
		iface = sanitizeResolvedIface(cfg.RunDir, previous)
	}
	if iface != "" && !isHotspotActiveOrUnknown(cfg.RunDir) {
		return ""
	}
	return sanitizeResolvedIface(cfg.RunDir, iface)
}

func isRecoverableCaptureError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.ENODEV) ||
		errors.Is(err, syscall.ENETRESET) ||
		errors.Is(err, syscall.ENXIO) {
		return true
	}

	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such network interface") ||
		strings.Contains(msg, "no such device") ||
		strings.Contains(msg, "network is down") ||
		strings.Contains(msg, "network is unreachable")
}

func sleepOrWake(ctx context.Context, d time.Duration, wakeCh <-chan struct{}) (cont bool, woken bool) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false, false
	case <-wakeCh:
		return true, true
	case <-t.C:
		return true, false
	}
}

// 只为活跃界面补发本机采样。工作台的立即采样请求也会走这里，合并密集通知。
// 正常采样间隔为 5 秒，允许调度抖动，避免隔轮才发布。
func selfPublishDue(s activity.Snapshot, last, now time.Time) bool {
	return s.OK && s.WebUI && !s.Quiet && (last.IsZero() || now.Sub(last) >= output.SelfAttribInterval-time.Second)
}

func ipAppMapFlushEvery(s activity.Snapshot) time.Duration {
	if s.OK && !s.Hotspot {
		return 120 * time.Second
	}
	return 30 * time.Second
}

func historySampleEvery(s activity.Snapshot, base time.Duration) time.Duration {
	if base <= 0 {
		base = output.HistorySampleEvery
	}
	if s.OK && !s.Hotspot {
		idle := 300 * time.Second
		if stretched := base * 5; stretched > idle {
			idle = stretched
		}
		if idle > time.Hour {
			idle = time.Hour
		}
		return idle
	}
	return base
}

func idleWithFlush(ctx context.Context, sw *output.Writer, wakeStandbyLoops func()) {
	wasOff := actReader.Get().HotspotOff()
	for {
		s := actReader.Get()
		off := s.HotspotOff()
		if wasOff && !off && wakeStandbyLoops != nil {
			wakeStandbyLoops()
		}
		wasOff = off
		if cont, _ := sleepOrWake(ctx, activity.BlindFlushEvery(s), nil); !cont {
			return
		}
		_ = sw.Flush()
	}
}

func idleUntilSignal(runDir string, sw *output.Writer) {
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)
	tk := time.NewTicker(30 * time.Second)
	defer tk.Stop()
	deadline := time.NewTimer(crashLoopCooldown)
	defer deadline.Stop()
	for {
		select {
		case <-sigCh:
			return
		case <-deadline.C:
			clearCrashFlag(runDir)
			log.Printf("crash-loop cooldown (%s) elapsed; exiting for launcher re-evaluation", crashLoopCooldown)
			return
		case <-tk.C:
			_ = sw.Flush()
		}
	}
}

// canCapture reports whether dpid has kernel AF_PACKET capability and capture
// is not explicitly disabled. When true, dpid enters runCapture even if no
// hotspot interface exists yet at cold boot (standby-for-iface), preventing
// permanent startup blindness.
func canCapture(cfg Config, pr probe.Result) bool {
	return !cfg.DisableCapture && pr.AFPacketAvailable
}

func decideMode(cfg Config, pr probe.Result) (Mode, string) {
	if cfg.invalidConfig {
		return ModeBlind, "invalid capture configuration"
	}
	if cfg.DisableCapture {
		return ModeDisabled, "disable_capture=true"
	}
	if !pr.AFPacketAvailable {
		return ModeBlind, "AF_PACKET unavailable: " + pr.AFPacketError
	}
	if pr.APIface == "" {
		return ModeBlind, "no hotspot iface detected"
	}
	return ModeOK, ""
}

func initHistoryStorage(runDir string) string {
	cleanRun := filepath.Clean(runDir)
	histDir := filepath.Join(filepath.Dir(cleanRun), "data", "dpi_history")
	output.HistoryDir = histDir
	if err := output.MigrateLegacyHistory(cleanRun, histDir); err != nil {
		log.Printf("WARN: migrate legacy history from %s to %s: %v", cleanRun, histDir, err)
	}
	return histDir
}

// isHotspotActiveOrUnknown returns true when hotspot state is unknown or active.
// If actReader returns a cached hotspot-off snapshot (5s cacheTTL), it double-checks
// runDir/activity.json directly so rapid <5s hotspot re-enables are never missed.
func isHotspotActiveOrUnknown(runDir string) bool {
	act := actReader.Get()
	if !act.OK || act.Hotspot {
		return true
	}
	if runDir == "" {
		return false
	}
	fresh := activity.Read(runDir, time.Now())
	return !fresh.OK || fresh.Hotspot
}

func loadConfig(path string) Config {
	cfg, err := readCaptureConfig(path)
	if err == nil {
		return cfg
	}
	// 配置存在但损坏时不能推测用户同意抓包，恢复合法配置并重启即可重新评估。
	log.Printf("WARN: invalid capture config %s: %v; hotspot capture suspended", path, err)
	cfg = defaultConfig()
	cfg.invalidConfig = true
	cfg.DisableCapture = true
	return cfg
}

func readCaptureConfig(path string) (Config, error) {
	cfg := defaultConfig()
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	const maxBytes = 1 << 20
	info, err := f.Stat()
	if err != nil {
		return cfg, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return cfg, errors.New("invalid capture configuration file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return cfg, err
	}
	if len(b) > maxBytes {
		return cfg, errors.New("capture configuration too large")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return cfg, err
	}
	if fields == nil {
		return cfg, errors.New("capture configuration must be an object")
	}
	for key, value := range fields {
		if strings.EqualFold(key, "disable_capture") && string(value) == "null" {
			return cfg, errors.New("invalid disable_capture value")
		}
	}
	var raw Config
	if err := json.Unmarshal(b, &raw); err != nil {
		return cfg, err
	}
	if err := capture.ValidateOptions(capture.Options{Iface: raw.Iface, Snaplen: raw.Snaplen, RcvBufBytes: raw.RcvBufBytes}); err != nil {
		return cfg, err
	}
	if raw.RunDir != "" {
		clean := filepath.Clean(raw.RunDir)
		if !filepath.IsAbs(raw.RunDir) || clean == "/" || clean != strings.TrimRight(raw.RunDir, "/") || strings.IndexByte(clean, 0) >= 0 {
			return cfg, errors.New("invalid run_dir path")
		}
		if fi, err := os.Lstat(clean); err == nil && !fi.IsDir() || err != nil && !os.IsNotExist(err) {
			return cfg, errors.New("invalid run_dir directory")
		}
		cfg.RunDir = clean
	}
	cfg.Iface = raw.Iface
	cfg.DisableCapture = raw.DisableCapture
	if raw.Snaplen > 0 {
		cfg.Snaplen = raw.Snaplen
	}
	if raw.RcvBufBytes > 0 {
		cfg.RcvBufBytes = raw.RcvBufBytes
	}
	if raw.LogLevel != "" {
		cfg.LogLevel = raw.LogLevel
	}
	return cfg, nil
}

func acquireLock(path string) (int, error) {
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o644)
	if err != nil {
		return -1, fmt.Errorf("open %s: %w", path, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("invalid lock file: %s", path)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = syscall.Close(fd)
		if err == syscall.EWOULDBLOCK {
			return -1, fmt.Errorf("another hnc_dpid is running (%s held)", path)
		}
		return -1, fmt.Errorf("flock %s: %w", path, err)
	}
	var current syscall.Stat_t
	if err := syscall.Lstat(path, &current); err != nil || current.Dev != st.Dev || current.Ino != st.Ino || current.Nlink != 1 {
		releaseLock(fd)
		return -1, fmt.Errorf("lock changed while acquiring: %s", path)
	}
	return fd, nil
}

func publishDpidPID(path string, pid int) (func(), error) {
	if prior, err := os.Lstat(path); err == nil {
		if !runfs.ValidRegular(prior) {
			return nil, errors.New("invalid PID file")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	value := strconv.Itoa(pid) + "\n"
	if err := atomicWriteString(path, value); err != nil {
		return nil, err
	}
	published, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if b, err := runfs.ReadRegularTail(path, published, 64); err != nil || published.Size() != int64(len(value)) || string(b) != value {
		return nil, errors.New("PID file changed after write")
	}
	return func() {
		if runfs.StillSource(path, published) {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				log.Printf("WARN: retire pid: %v", err)
			}
		}
	}, nil
}

func releaseLock(fd int) {
	if fd >= 0 {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = syscall.Close(fd)
	}
}

func atomicWriteBytes(path string, data []byte) error {
	return runfs.WriteAtomic(path, data, 0o644, true)
}

func atomicWriteString(path, data string) error {
	return atomicWriteBytes(path, []byte(data))
}

// 两个开关循环各自持有一个任务。取消后等上一轮释放资源再重启。
type samplerTask struct {
	worker sync.WaitGroup // 含 64 位原子计数，置首使 32 位平台也不依赖隐式填充。
	cancel context.CancelFunc
}

func (s *samplerTask) start(ctx context.Context, run func(context.Context)) {
	ctx, s.cancel = context.WithCancel(ctx)
	s.worker.Go(func() { run(ctx) })
}

func (s *samplerTask) stop() {
	if s.cancel != nil {
		s.cancel()
		s.worker.Wait()
		s.cancel = nil
	}
}

// 复用本机归因的开关通知。未开启时不探测后端（部分设备会执行 dumpsys），也不启动定时器。
func runByteSampler(ctx context.Context, agg *output.SelfAttribAggregator, enabled func() bool, changed <-chan struct{}, detect func(context.Context) bytestats.ByteSampler) {
	var sampler samplerTask
	defer sampler.stop()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-changed:
			sampler.stop()
			if !ok || ctx.Err() != nil {
				return
			}
			if !enabled() {
				continue
			}
			// 独立处理本次开启，令关闭通知也能立即取消正在执行的 dumpsys。
			sampler.start(ctx, func(ctx context.Context) {
				sampleUIDBytes(ctx, agg, enabled, detect)
			})
		}
	}
}

func sampleUIDBytes(ctx context.Context, agg *output.SelfAttribAggregator, enabled func() bool, detect func(context.Context) bytestats.ByteSampler) {
	var sampler bytestats.ByteSampler
	defer func() {
		if sampler != nil {
			_ = sampler.Close()
		}
	}()
	var backoff time.Duration
	for ctx.Err() == nil && enabled() {
		if sampler == nil {
			sampler = detect(ctx)
			if sampler.Source() == "none" {
				_ = sampler.Close()
				sampler = nil
				backoff = min(time.Minute, max(5*time.Second, 2*backoff))
			}
		}
		if ctx.Err() != nil || !enabled() {
			return
		}
		next := backoff
		if sampler != nil {
			raw, err := sampler.Sample()
			if ctx.Err() != nil || !enabled() {
				return
			}
			if err != nil {
				log.Printf("byteSampler: sample failed (source=%s): %v", sampler.Source(), err)
			} else {
				out := make(map[int]output.ByteSample, len(raw))
				for uid, bc := range raw {
					out[uid] = output.ByteSample{RxBytes: bc.RxBytes, TxBytes: bc.TxBytes}
				}
				agg.RecordBytes(out, sampler.Source(), time.Now().Unix())
			}
			next = activity.ByteSampleEvery(actReader.Get(), true)
		}
		timer := time.NewTimer(next)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func isIfaceAliveUp(name string) bool {
	if name == "" {
		return false
	}
	ifc, err := ifaceByNameFn(name)
	return err == nil && ifc != nil && ifc.Flags&net.FlagUp != 0
}

func isFreshEmptyIfaceDetect(runDir string, now time.Time) bool {
	if runDir == "" {
		return false
	}
	iface, ok := ifacehint.ReadDetectState(runDir, now, ifacehint.FreshWindow)
	return ok && iface == ""
}

// isWlan0AllowedAsAP protects single-chip devices from capturing STA wlan0:
//   - Rejects wlan0 whenever it holds a default route (Wi-Fi STA upstream).
//   - Rejects wlan0 when activity.json explicitly reports hotspot OFF.
//   - Rejects wlan0 when iface_detect.json is fresh with an empty iface.
func isWlan0AllowedAsAP(runDir string) bool {
	if hasDefaultRouteFn("wlan0") {
		return false
	}
	now := time.Now()
	if actReader != nil {
		if !isHotspotActiveOrUnknown(runDir) {
			return false
		}
	} else if runDir != "" {
		if activity.Read(runDir, now).HotspotOff() {
			return false
		}
	}
	if isFreshEmptyIfaceDetect(runDir, now) {
		return false
	}
	return true
}

func sanitizeResolvedIface(runDir, iface string) string {
	if iface == "wlan0" && !isWlan0AllowedAsAP(runDir) {
		return ""
	}
	return iface
}

func resolveCurrentIface(cfg Config) string {
	now := time.Now()
	// 1. Fresh iface_detect.json (within 10m) takes top priority so band-switching
	// (e.g. wlan2 -> ap0) never gets stuck on a stale cfg.Iface from dpi_config.json.
	if s, ok := ifacehint.ReadDetect(cfg.RunDir, now, ifacehint.FreshWindow); ok {
		if s = sanitizeResolvedIface(cfg.RunDir, s); s != "" {
			return s
		}
	}
	// 2. Fallback hotspot_iface via ifacehint.ReadLegacy unless cfg.Iface explicitly
	// names a live UP interface while the fallback hint does not.
	cfgIface := sanitizeResolvedIface(cfg.RunDir, cfg.Iface)
	if s, ok := ifacehint.ReadLegacy(cfg.RunDir); ok {
		s = sanitizeResolvedIface(cfg.RunDir, s)
		if s != "" && (cfgIface == "" || isIfaceAliveUp(s) || !isIfaceAliveUp(cfgIface)) {
			return s
		}
	}
	// 配置接口不在线时优先尝试可用候选，保留原配置供后续重试。
	if cfgIface != "" && isIfaceAliveUp(cfgIface) {
		return cfgIface
	}
	cands, _ := discoverAPFn()
	for _, c := range cands {
		if s := sanitizeResolvedIface(cfg.RunDir, c.Name); s != "" {
			return s
		}
	}
	return cfgIface
}

func readIfaceRxBytes(iface string) uint64 {
	data, err := os.ReadFile("/sys/class/net/" + iface + "/statistics/rx_bytes")
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	return n
}

func rebindCheckLoop(ctx context.Context, h captureRunner, cfg Config, pr probe.Result, sw *output.Writer, rebindCount *atomic.Int64, onEvict ...func()) {
	tickDur := rebindCheckTickEvery
	if tickDur <= 0 {
		tickDur = 15 * time.Second
	}
	ticker := time.NewTicker(tickDur)
	defer ticker.Stop()

	progress := captureProgress{rx: readIfaceRxBytes(h.Iface())}
	lastNetsSig := netsSignature(ifaceNetsFn(h.Iface()))
	evict := func(reason string) bool {
		if len(onEvict) == 0 || onEvict[0] == nil {
			return false
		}
		log.Printf("REBIND-EVICT: stopping capture on %s (%s)", h.Iface(), reason)
		sw.SetMode(string(ModeBlind), reason, h.Iface(), pr.TLSReassembly, pr.OffloadHint, pr.IPv6Capture)
		onEvict[0]()
		_ = sw.Flush()
		return true
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-cfg.hotspotOff:
			evict("hotspot inactive")
			return
		case <-cfg.manual.events():
			if cfg.manual.begin(cfg) {
				if rebindCount != nil && cfg.manual.next != nil {
					sw.SetRebindCount(int(rebindCount.Add(1)))
				}
				evict("manual capture rebind")
				return
			}
		case <-ticker.C:
			if cfg.lease.clockNeedsReset(time.Now()) && evict("hotspot clock corrected") {
				return
			}
			if !isHotspotActiveOrUnknown(cfg.RunDir) && evict("hotspot inactive") {
				return
			}
			currentIface := resolveCurrentIface(cfg)
			if currentIface == "" {
				if (!isIfaceAliveUp(h.Iface()) || h.Iface() == "wlan0" && !isWlan0AllowedAsAP(cfg.RunDir)) && evict("hotspot interface unavailable") {
					return
				}
				continue
			}

			handleIface := h.Iface()
			handleIfindex := h.CurrentIfindex()

			ifc, err := ifaceByNameFn(currentIface)
			if err != nil || ifc == nil || ifc.Flags&net.FlagUp == 0 {
				if (handleIface == currentIface || !isIfaceAliveUp(handleIface)) && evict("hotspot interface down") {
					return
				}
				continue
			}

			var reason string
			switch {
			case currentIface != handleIface:
				reason = fmt.Sprintf("iface name changed: %s -> %s", handleIface, currentIface)
			case ifc.Index != handleIfindex:
				reason = fmt.Sprintf("ifindex changed on %s: %d -> %d", currentIface, handleIfindex, ifc.Index)
			default:
				s := h.Stats()
				rxBytes := readIfaceRxBytes(currentIface)
				act := actReader.Get()
				if progress.stalled(time.Now(), s.Packets, rxBytes, !act.OK || act.Clients > 0) {
					reason = fmt.Sprintf("DPI packet counter stuck at %d for 3m while %s rx_bytes grew", s.Packets, currentIface)
				}
			}

			if reason != "" {
				log.Printf("REBIND: %s", reason)
				if err := rebindHandleFn(h, currentIface); err != nil {
					log.Printf("REBIND FAILED: %v", err)
					if evict("rebind failed: " + err.Error()) {
						return
					}
				} else {
					nets := refreshHotspotContext(currentIface)
					lastNetsSig = netsSignature(nets)
					var cnt int
					if rebindCount != nil {
						cnt = int(rebindCount.Add(1))
					}
					// 旧回调尚未退出，设备和地址仍属于旧接口。新接口在清空旧会话并重新打开采集后发布。
					sw.SetMode(string(ModeBlind), "capture rebinding", handleIface, pr.TLSReassembly, pr.OffloadHint, pr.IPv6Capture)
					sw.SetRebindCount(cnt)
					_ = sw.Flush()
					log.Printf("REBIND OK: now on %s (ifindex=%d, rebind_count=%d)",
						currentIface, ifc.Index, cnt)
				}
				progress = captureProgress{}
				continue
			}

			// Same interface & ifindex: detect randomized subnet or delayed IPv4/IPv6 assignment.
			curNets := ifaceNetsFn(currentIface)
			if curSig := netsSignature(curNets); curSig != lastNetsSig {
				setLocalMACsFor(currentIface)
				capture.SetHotspotNets(curNets)
				lastNetsSig = curSig
				log.Printf("REBIND-NETS: hotspot subnet updated on %s: %s", currentIface, curSig)
			}
		}
	}
}

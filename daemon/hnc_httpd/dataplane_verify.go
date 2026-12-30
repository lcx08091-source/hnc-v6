// dataplane_verify.go — v5.40.0 T2#9 真机数据面命中自检接口 & T1 Go 1.27 goroutineleak 诊断接入
//
// 端点与动作契约(三处轻量接线钩子):
//   1. server.go -> handler():
//        mux.HandleFunc("/api/dataplane_verify", s.apiDataplaneVerify)
//   2. action.go -> handleAction()(锁外只读诊断, 紧随 dispatchSelfcheckAction) & dispatchAction() 兜底:
//        if resp, ok := dispatchDataplaneVerifyAction(s, req.Action, req.Params); ok { ... }
//   3. selfcheck.go -> scSectionProcess(c *scCtx)(return items 前):
//        if glItem, ok := scGoroutineLeakItem(c); ok { items = append(items, glItem) }
//   4. 若 netlink_tc.go 另行导出同名函数, 可将 dpVerifyHTBDumpHook 直接指向其实现避免同包重复定义。
//
// 设计原则:
//   1. 零盲猜内核实证: 优先通过纯 Go 原生 AF_NETLINK (RTM_GETTCLASS / TCA_STATS2) 读取下行热点口与上行 ifb0
//      全部 HTB 类真实计数(SentBytes/SentPkts/Drops/Overlimits), 环境不支持时自动无缝回退解析 tc -s 文本。
//   2. 32/64 位双架构安全(GOARCH=arm64 & GOARCH=arm): 零 unsafe, 全部 32 位掩码显式使用 uint32,
//      任何 atomic.Int64 严格置于 struct 偏移 0, 快照差分表由 sync.Mutex 并发保护。
//   3. Go 1.27 goroutineleak 默认零闲置开销: 普通高频轮询绝不触发 GC/STW 扫描, 仅在显式请求参数或
//      诊断开关文件 run/diag_goroutineleak.enabled 存在时按需采样并精准过滤 "(leaked)" 阻塞栈。

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hnc_httpd/internal/tcstats"
)

// ── 常量定义(显式无符号宽度, 严防 32 位 GOARCH=arm 常量溢出) ────────────

const (
	dpMarkLayoutV540        = "orthogonal_v540_0xffff0000"
	dpMarkLayoutLegacy      = "legacy_low16_overlap"
	dpEngineNativeNetlink   = "go_native_netlink"
	dpEngineShellCompat     = "shell_compat"
	dpDefaultUplinkIFB      = "ifb0"
	dpDiagLeakFlagRelPath   = "run/diag_goroutineleak.enabled"
	dpBPFMACMapPath         = "/sys/fs/bpf/hnc/mac_mark_map"
	dpBPFIPMapPath          = "/sys/fs/bpf/hnc/ip_mark_map"
	dpBPFAppPolicyPath      = "/sys/fs/bpf/hnc_app_policy"
	dpBPFTetherLimitPath    = "/sys/fs/bpf/tethering/map_offload_tether_limit_map"
	dpCmdTimeout            = 3 * time.Second
	dpActiveTrafficBytes    = 4096
	dpBypassWindowMinBytes  = 64 * 1024
	dpBypassCaptureMinRatio = 0.30
	dpLeakMaxPreviewStacks  = 5
	dpLeakMaxLinesPerStack  = 6
	dpLeakMaxCharsPerStack  = 480

	dpBypassDualPathAdvice = "本次窗口内设备计数明显高于对应的流控队列。请在持续传输时再采样，核对分类规则、计数刷新间隔和热点硬件加速。仅凭计数差无法确定芯片或绕过原因。"

	// 32 位正交 skb->mark 掩码常量: 高 16 位归 HNC 流控/QoS, 低 16 位归 Android netd netId
	dpMarkHighMask32  uint32 = uint32(0xffff0000)
	dpNetdLow16Mask32 uint32 = uint32(0x0000ffff)
	dpV540DevMarkBase uint32 = DefaultDevMarkBase

	dpAppClassMinBase int = 0x9000 // 36864: 单应用限速子类起点(1:9001 .. 1:9998)
	dpAppClassMinMax  int = 0x9998 // 39320: 避开默认类 1:9999
	dpAppQosMinorBase int = 0xa000 // 40960: 应用感知三档 QoS 子类基址
)

// ── 核心数据结构与前后端 JSON 契约 ────────────────────────────────────

type DPQueueStats = tcstats.Queue
type TCClassStats = tcstats.Class

// DataplaneBPFMaps BPF Map 与 clsact / ifb0 挂载核验状态。
type DataplaneBPFMaps struct {
	BpfMapReadable       bool   `json:"bpf_map_readable"`
	MACMarkEntries       int    `json:"mac_mark_entries"`
	IPMarkEntries        int    `json:"ip_mark_entries"`
	AppPolicyEntries     int    `json:"app_policy_entries"`
	TetherLimitReadable  bool   `json:"tether_limit_readable"`
	TetherLimitZeroed    bool   `json:"tether_limit_zeroed"`
	TetherBPFDetected    bool   `json:"tether_bpf_detected,omitempty"`
	TetherFlowEntries    int    `json:"tether_flow_entries,omitempty"`
	ClsactAttached       bool   `json:"clsact_attached"`
	ClsactCheckAvailable bool   `json:"clsact_check_available"`
	ClsactReason         string `json:"clsact_reason"`
	IFBRedirectPrio2     bool   `json:"ifb_redirect_prio2"`
}

// DataplaneOffloadGuard 硬件卸载慢路径压制核验状态。
type DataplaneOffloadGuard struct {
	Mode                  string `json:"mode,omitempty"`
	SlowpathActive        bool   `json:"slowpath_active"`
	Stale                 bool   `json:"stale"`
	TetherOffloadDisabled bool   `json:"tether_offload_disabled"`
	HWNAT                 string `json:"hwnat"`
}

// DataplaneSummary 数据面命中自检全局汇总。
type DataplaneSummary struct {
	ControlledDevices    int    `json:"controlled_devices"`
	RuleReadyCount       int    `json:"rule_ready_count"`
	HittingCount         int    `json:"hitting_count"`
	IdleCount            int    `json:"idle_count"`
	UnavailableCount     int    `json:"unavailable_count,omitempty"`
	BypassOrMissingCount int    `json:"bypass_or_missing_count"`
	OverallStatus        string `json:"overall_status"` // ok | idle | warn | fail | unavailable
	ReasonCode           string `json:"reason_code,omitempty"`
	Headline             string `json:"headline"`
	Advice               string `json:"advice,omitempty"`
}

// DataplaneAppClassEntry 单设备下属单应用限速 HTB 子类命中明细。
type DataplaneAppClassEntry struct {
	Queue             *DPQueueStats `json:"queue"`
	ObservedKbpsReady bool          `json:"observed_kbps_ready"`
	AppID             string        `json:"app_id"`
	ClassID           string        `json:"class_id"`
	ParentClassID     string        `json:"parent_class_id,omitempty"`
	DownLimitMbps     float64       `json:"down_limit_mbps"`
	ClassPresent      bool          `json:"class_present"`
	SentBytes         uint64        `json:"sent_bytes"`
	DeltaBytes        uint64        `json:"delta_bytes"`
	Drops             uint64        `json:"drops"`
	DeltaDrops        uint64        `json:"delta_drops"`
	Overlimits        uint64        `json:"overlimits"`
	ObservedKbps      float64       `json:"observed_kbps"`
	Verdict           string        `json:"verdict"` // hit | idle | missing_class
}

// DataplaneDeviceEntry 单台受控设备的数据面核验结果。
type DataplaneDeviceEntry struct {
	DownCalibratedKbps    uint64                   `json:"down_calibrated_kbps,omitempty"`
	DownScalePercent      int                      `json:"down_scale_percent,omitempty"`
	DownKernelCeilKbps    uint64                   `json:"down_kernel_ceil_kbps,omitempty"`
	UpKernelCeilKbps      uint64                   `json:"up_kernel_ceil_kbps,omitempty"`
	DownQueue             *DPQueueStats            `json:"down_queue"`
	UpQueue               *DPQueueStats            `json:"up_queue"`
	DownObservedKbpsReady bool                     `json:"down_observed_kbps_ready"`
	UpObservedKbpsReady   bool                     `json:"up_observed_kbps_ready"`
	MAC                   string                   `json:"mac"`
	Name                  string                   `json:"name"`
	IP                    string                   `json:"ip"`
	Online                bool                     `json:"online"`
	Blacklisted           bool                     `json:"blacklisted,omitempty"`
	MarkID                int                      `json:"mark_id"`
	MarkHex               string                   `json:"mark_hex"`
	ClassID               string                   `json:"class_id"`
	DownLimitMbps         float64                  `json:"down_limit_mbps"`
	UpLimitMbps           float64                  `json:"up_limit_mbps"`
	AppQoS                bool                     `json:"app_qos"`
	AppLimitsCount        int                      `json:"app_limits_count"`
	DevDeltaBytes         uint64                   `json:"dev_delta_bytes,omitempty"`
	CaptureRatio          float64                  `json:"capture_ratio,omitempty"`
	DownSentBytes         uint64                   `json:"down_sent_bytes"`
	DownDeltaBytes        uint64                   `json:"down_delta_bytes"`
	DownDrops             uint64                   `json:"down_drops"`
	DownDeltaDrops        uint64                   `json:"down_delta_drops"`
	DownOverlimits        uint64                   `json:"down_overlimits"`
	DownObservedKbps      float64                  `json:"down_observed_kbps"`
	UpSentBytes           uint64                   `json:"up_sent_bytes"`
	UpDeltaBytes          uint64                   `json:"up_delta_bytes"`
	UpDrops               uint64                   `json:"up_drops"`
	UpDeltaDrops          uint64                   `json:"up_delta_drops"`
	UpOverlimits          uint64                   `json:"up_overlimits"`
	UpObservedKbps        float64                  `json:"up_observed_kbps"`
	Verdict               string                   `json:"verdict"`            // hit | idle | bypass | missing_class | missing_rule | unavailable
	Evidence              string                   `json:"evidence,omitempty"` // HNC-02: 黑名单 hit 只证明「规则就绪」(rule_ready), 不代表真实流量命中
	ReasonCode            string                   `json:"reason_code,omitempty"`
	StatusLabel           string                   `json:"status_label"`
	Reason                string                   `json:"reason"`
	Advice                string                   `json:"advice,omitempty"`
	Fix                   string                   `json:"fix,omitempty"`
	AppClasses            []DataplaneAppClassEntry `json:"app_classes"`
}

// GoroutineLeakSummary Go 1.27 runtime/pprof goroutineleak 按需采样诊断摘要。
type GoroutineLeakSummary struct {
	Sampled         bool     `json:"sampled"`
	Supported       bool     `json:"supported"`
	Trigger         string   `json:"trigger,omitempty"`
	TotalGoroutines int      `json:"total_goroutines"`
	LeakedCount     int      `json:"leaked_count"`
	DurationMs      int64    `json:"duration_ms"`
	Status          string   `json:"status"` // clean | leak_detected | unsupported | error
	Message         string   `json:"message"`
	PreviewStacks   []string `json:"preview_stacks,omitempty"`
}

// DataplaneVerifyReport /api/dataplane_verify 顶层 JSON 响应结构。
type DataplaneVerifyReport struct {
	OK                 bool                   `json:"ok"`
	CheckedAt          int64                  `json:"checked_at"`
	Iface              string                 `json:"iface"`
	HotspotActive      bool                   `json:"hotspot_active"`
	EngineMode         string                 `json:"engine_mode"`
	MarkLayout         string                 `json:"mark_layout"`
	NetdLow16Protected bool                   `json:"netd_low16_protected"`
	IPv6QUICControlled bool                   `json:"ipv6_quic_controlled"`
	ReasonCode         string                 `json:"reason_code,omitempty"`
	Advice             string                 `json:"advice,omitempty"`
	BPFMaps            DataplaneBPFMaps       `json:"bpf_maps"`
	OffloadGuard       DataplaneOffloadGuard  `json:"offload_guard"`
	Summary            DataplaneSummary       `json:"summary"`
	Devices            []DataplaneDeviceEntry `json:"devices"`
	GoroutineLeak      *GoroutineLeakSummary  `json:"goroutineleak,omitempty"`
}

// ── 内存上一帧快照差分存储(64 位原子字段严格位于偏移 0 + Mutex 保护) ──

type dpCounterSnap struct {
	observedAt time.Time
	sentBytes  uint64
	drops      uint64
}

type dpDevByteSnap struct {
	tsNano     int64
	totalBytes uint64
}

// dpVerifySnapshotStore 维护 HTB 类计数与设备流量计数上一帧快照。
// 注意: runsCount (atomic.Int64) 严格置于 struct 字节偏移 0, 确保 32 位 ARM 对齐安全。
type dpVerifySnapshotStore struct {
	runsCount atomic.Int64 // offset 0: 32-bit GOARCH=arm 64-bit atomic alignment safe
	mu        sync.Mutex
	at        time.Time
	dpSamples
	previous *dpSamples
}

type dpSamples struct {
	snaps    map[string]dpCounterSnap
	devSnaps map[string]dpDevByteSnap
}

func newDPVerifySnapshotStore() *dpVerifySnapshotStore {
	return &dpVerifySnapshotStore{dpSamples: newDPSamples()}
}

func newDPSamples() dpSamples {
	return dpSamples{snaps: make(map[string]dpCounterSnap), devSnaps: make(map[string]dpDevByteSnap)}
}

func (st *dpVerifySnapshotStore) reset() {
	st.mu.Lock()
	st.dpSamples = newDPSamples()
	st.at = time.Time{}
	st.mu.Unlock()
}

// 每次核验只与上一份完整采样比较。读不到的队列和消失的客户端不会跨帧复活。
// 发布后两张表只读。迟到的响应（包括重置请求）不能覆盖较新的基线。
func (st *dpVerifySnapshotStore) startFrame(now time.Time, reset bool) *dpVerifySnapshotStore {
	f := newDPVerifySnapshotStore()
	f.at = now
	st.mu.Lock()
	if !reset && now.After(st.at) {
		prev := st.dpSamples
		f.previous = &prev
	}
	st.mu.Unlock()
	return f
}

func (st *dpVerifySnapshotStore) commitFrame(f *dpVerifySnapshotStore) {
	st.mu.Lock()
	if f.at.After(st.at) {
		st.at, st.dpSamples = f.at, f.dpSamples
	}
	st.mu.Unlock()
}

// observeAndDiff 记录当前帧并返回相对上一帧的 deltaBytes、deltaDrops 与观测速率 observedKbps。
func (st *dpVerifySnapshotStore) observeAndDiff(key string, now time.Time, sentBytes, drops uint64) (deltaBytes, deltaDrops uint64, observedKbps float64, ready bool) {
	st.mu.Lock()
	defer st.mu.Unlock()

	prev, exists := st.snaps[key]
	if !exists && st.previous != nil {
		prev, exists = st.previous.snaps[key]
	}
	if len(st.snaps) >= dpSampleMax {
		clear(st.snaps)
	}
	elapsed := now.Sub(prev.observedAt)
	if exists && elapsed <= 0 {
		return 0, 0, 0, false
	}
	if !exists || sentBytes < prev.sentBytes || elapsed > dpSampleLifetime {
		st.snaps[key] = dpCounterSnap{observedAt: now, sentBytes: sentBytes, drops: drops}
		return 0, 0, 0, false
	}
	if elapsed < 50*time.Millisecond {
		st.snaps[key] = prev
		return 0, 0, 0, false
	}
	st.snaps[key] = dpCounterSnap{observedAt: now, sentBytes: sentBytes, drops: drops}
	deltaBytes = sentBytes - prev.sentBytes
	if drops >= prev.drops {
		deltaDrops = drops - prev.drops
	}
	kbps := float64(deltaBytes) * 8 / (elapsed.Seconds() * 1000)
	return deltaBytes, deltaDrops, math.Round(kbps*100) / 100, true
}

// observeDeviceBytes 记录客户端收发总字节数并返回本窗口增量字节。
func (st *dpVerifySnapshotStore) observeDeviceBytes(iface, mac string, now time.Time, totalBytes uint64) (delta uint64, hadPrev bool) {
	nowNs := now.UnixNano()
	key := iface + "|dev|" + mac
	st.mu.Lock()
	defer st.mu.Unlock()

	prev, exists := st.devSnaps[key]
	if !exists && st.previous != nil {
		prev, exists = st.previous.devSnaps[key]
	}
	if len(st.devSnaps) >= dpSampleMax {
		clear(st.devSnaps)
	}
	elapsed := time.Duration(nowNs - prev.tsNano)
	if exists && elapsed < 50*time.Millisecond {
		st.devSnaps[key] = prev
		return 0, false
	}
	st.devSnaps[key] = dpDevByteSnap{tsNano: nowNs, totalBytes: totalBytes}
	if !exists || elapsed > dpSampleLifetime || totalBytes < prev.totalBytes {
		return 0, false
	}
	return totalBytes - prev.totalBytes, true
}

var globalDPVerifySnaps = newDPVerifySnapshotStore()

// ── 运行环境抽象(便于单元测试完整注入真机/异常模拟场景) ────────────────

type dpVerifyOptions struct {
	IfaceOverride      string
	CheckGoroutineLeak bool
	LeakTrigger        string
	ResetBaseline      bool
}

type dpVerifyEnv struct {
	HNCDir             string
	UplinkIface        string
	BPFMACMapPin       string
	BPFIPMapPin        string
	BPFTetherLimitPin  string
	Now                func() time.Time
	ReadFile           func(path string) ([]byte, error)
	ReadDeviceListing  func(path string, nowUnix int64) (map[string]any, bool, error)
	Exists             func(path string) bool
	Ifindex            func(iface string) int
	DumpHTBNetlink     func(ifindex int) (map[string]TCClassStats, error)
	DumpIngressNetlink func(ifindex int) string
	NativeFilters      func(dir, iface string, h *dpReadHealth) (string, bool)
	RunCmd             func(ctx context.Context, name string, args ...string) (string, error)
	Context            context.Context
	Snaps              *dpVerifySnapshotStore
}

// dpVerifyHTBDumpHook 桥接复用 dataplane_netlink.go 的 nlDumpHTBClassStats。
var dpVerifyHTBDumpHook = dpDumpHTBStatsViaNetlink

func realDPVerifyEnv(s *server) *dpVerifyEnv {
	hncDir := "/data/local/hnc"
	var cache *jsonFileCache
	if s != nil && s.hncDir != "" {
		hncDir = s.hncDir
		cache = s.jsonCache
	}
	return &dpVerifyEnv{
		HNCDir:            hncDir,
		UplinkIface:       dpDefaultUplinkIFB,
		BPFMACMapPin:      dpBPFMACMapPath,
		BPFIPMapPin:       dpBPFIPMapPath,
		BPFTetherLimitPin: dpBPFTetherLimitPath,
		Now:               time.Now,
		ReadDeviceListing: cache.readDeviceListing,
		ReadFile: func(path string) ([]byte, error) {
			switch filepath.Dir(path) {
			case filepath.Join(hncDir, "run"):
				name := filepath.Base(path)
				if strings.HasPrefix(name, "tc_") || name == "hnc_state" || name == "iface.cache" {
					return readStatusFile(path, 128)
				}
				return readStatusFile(path, statusJSONLimit(path))
			case filepath.Join(hncDir, "data"):
				return readStatusFile(path, statusJSONLimit(path))
			}
			return os.ReadFile(path)
		},
		Exists: func(path string) bool {
			_, err := os.Stat(path)
			return err == nil
		},
		Ifindex:        sysIfindex,
		DumpHTBNetlink: dpVerifyHTBDumpHook,
		NativeFilters:  dpNativeFilters,
		RunCmd: func(ctx context.Context, name string, args ...string) (string, error) {
			cmd := hardenCmd(exec.CommandContext(ctx, name, args...))
			cmd.Env = []string{
				"HNC_DIR=" + hncDir,
				"PATH=/system/bin:/system/xbin:/vendor/bin:/usr/sbin:/sbin:/usr/bin:/bin:" + filepath.Join(hncDir, "bin"),
			}
			out, err := cmd.CombinedOutput()
			return string(out), err
		},
		Snaps: globalDPVerifySnaps,
	}
}

// ── HTTP 接口与 /api/action 锁外/锁内动作入口 ──────────────────────────

// apiDataplaneVerify 处理 GET /api/dataplane_verify。
// 请在 server.go 的 handler() 中注册: mux.HandleFunc("/api/dataplane_verify", s.apiDataplaneVerify)
func (s *server) apiDataplaneVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	setNoStore(w)
	q := r.URL.Query()
	wantLeak := dpParamTruthy(q.Get("goroutineleak"))
	trigger := ""
	if wantLeak {
		trigger = "query_param"
	}
	opts := dpVerifyOptions{
		IfaceOverride:      dpSanitizeIface(q.Get("iface")),
		CheckGoroutineLeak: wantLeak,
		LeakTrigger:        trigger,
		ResetBaseline:      dpParamTruthy(q.Get("reset_baseline")),
	}
	if !s.dpVerifyMu.TryLock() {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "diagnostic busy"})
		return
	}
	defer s.dpVerifyMu.Unlock()
	env := realDPVerifyEnv(s)
	env.Context = r.Context()
	rep := runDataplaneVerify(env, opts)
	writeJSON(w, http.StatusOK, rep)
}

// dataplaneRequiredAPIMarkers 显式驻留关键路由与动作字面量于 .rodata,
// 防止 Go 1.27 arm64 walkCompareString 将等值比较折叠为 MOVZ/MOVK 移位立即数导致构建后二进制字节门禁漏检。
var dataplaneRequiredAPIMarkers = [...]string{
	"/api/dpi_state",
	"/api/dpi_probe",
	"dpi_rebind",
	"/api/dataplane_verify",
	"dataplane_verify_run",
	"/api/vector_sync",
	"/api/leakguard/events",
	"/api/v6/express",
	"/api/v6/blackbox",
	"/api/backup",
}

// dispatchDataplaneVerifyAction 供 action.go 在锁外(handleAction)或锁内(dispatchAction)分发。
// 支持 action: "dataplane_verify_run", 参数: check_goroutineleak="1", iface="<iface>", reset_baseline="1"。
func dispatchDataplaneVerifyAction(s *server, action string, p map[string]string) (actionResp, bool) {
	return dispatchDPVerifyContext(context.Background(), s, action, p)
}
func dispatchDPVerifyContext(ctx context.Context, s *server, action string, p map[string]string) (actionResp, bool) {
	runtime.KeepAlive(&dataplaneRequiredAPIMarkers)
	if action != dataplaneRequiredAPIMarkers[4] {
		return actionResp{}, false
	}
	if s != nil {
		if !s.dpVerifyMu.TryLock() {
			return actionResp{Error: "diagnostic busy", Detail: "数据面自检进行中，请稍后重试。"}, true
		}
		defer s.dpVerifyMu.Unlock()
	}
	// HNC-07: 恢复收尾的结论(verified / applied / pending_sync), 随响应一起返回。
	finalizeStatus := ""
	if wantsDPRepair(p) {
		if s == nil || s.hncDir == "" {
			return actionResp{Error: "restore unavailable", Detail: "no controller"}, true
		}
		out := repairCurrentDataplane(s, p["iface"])
		if !out.OK {
			return out, true
		}
		finalizeStatus = out.Status
	}
	wantLeak := dpParamTruthy(p["check_goroutineleak"]) || dpParamTruthy(p["goroutineleak"])
	trigger := ""
	if wantLeak {
		trigger = "action_param"
	}
	opts := dpVerifyOptions{
		IfaceOverride:      dpSanitizeIface(p["iface"]),
		CheckGoroutineLeak: wantLeak,
		LeakTrigger:        trigger,
		ResetBaseline:      dpParamTruthy(p["reset_baseline"]),
	}
	env := realDPVerifyEnv(s)
	env.Context = ctx
	rep := runDataplaneVerify(env, opts)
	jb, err := json.Marshal(rep)
	if err != nil {
		return actionResp{OK: false, Error: "marshal failed", Detail: err.Error()}, true
	}
	return actionResp{OK: true, Detail: string(jb), Status: finalizeStatus}, true
}

func dpParamTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on", "ok":
		return true
	}
	return false
}

func dpSanitizeIface(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 32 {
		return ""
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return ""
		}
	}
	if strings.Contains(s, "..") {
		return ""
	}
	return s
}

// ── 复用 dataplane_netlink.go 原生 RTNetlink HTB 类计数读取器桥接层 ──────────

// dpDumpHTBStatsViaNetlink 直接复用 dataplane_netlink.go (或非 Linux stub) 的 nlDumpHTBClassStats,
// 消除同包重复 Netlink 实现并保持跨平台统一类型契约。
func dpDumpHTBStatsViaNetlink(ifindex int) (map[string]TCClassStats, error) {
	raw, err := nlDumpHTBClassStats(ifindex)
	if err != nil {
		return nil, err
	}
	return dpConvertHTBClassStatsMap(raw), nil
}

func dpConvertHTBClassStatsMap(raw map[string]HTBClassStat) map[string]TCClassStats {
	out := make(map[string]TCClassStats, len(raw))
	for k, st := range raw {
		pkts := st.SentPkts64
		if pkts == 0 && st.SentPkts > 0 {
			pkts = uint64(st.SentPkts)
		}
		parent := st.Parent
		if parent == "none" || parent == "1:" {
			if st.ParentRaw == rtnlTcHRoot || st.HandleRaw == rtnlHtbRootCls {
				parent = "root"
			}
		}
		var queue *DPQueueStats
		if st.QueueStatsPresent {
			queue = &DPQueueStats{BacklogBytes: uint64(st.Backlog), QLen: uint64(st.QLen)}
		}
		out[k] = TCClassStats{
			Queue:            queue,
			BytesUnavailable: !st.ByteStatsPresent,
			CeilKbps:         st.CeilKbit,
			ClassID:          st.ClassID,
			ParentID:         parent,
			SentBytes:        st.SentBytes,
			SentPkts:         pkts,
			Drops:            uint64(st.Drops),
			Overlimits:       uint64(st.Overlimits),
			Requeues:         uint64(st.Requeues),
		}
	}
	return out
}

// ── Go 1.27 runtime/pprof goroutineleak 零闲置开销按需采样模块 ──────────

var (
	goroutineLeakSampleMu sync.Mutex
	// goroutineLeakDumpFn 供单元测试注入模拟的 pprof.Lookup("goroutineleak").WriteTo(&buf, 2) 输出
	goroutineLeakDumpFn = defaultGoroutineLeakDump
)

func defaultGoroutineLeakDump() (string, bool, error) {
	prof := pprof.Lookup("goroutineleak")
	if prof == nil {
		return "", false, nil
	}
	var buf bytes.Buffer
	if err := prof.WriteTo(&buf, 2); err != nil {
		return "", true, err
	}
	return buf.String(), true, nil
}

// sampleGoroutineLeakProfile Go 1.27 零闲置开销协程泄漏采样入口。
// 当 run == false 时立即返回 nil, 绝不触发任何 GC 可达性扫描或内存分配!
func sampleGoroutineLeakProfile(run bool) *GoroutineLeakSummary {
	if !run {
		return nil
	}
	goroutineLeakSampleMu.Lock()
	defer goroutineLeakSampleMu.Unlock()

	start := time.Now()
	totalG := runtime.NumGoroutine()
	raw, supported, err := goroutineLeakDumpFn()
	durMs := time.Since(start).Milliseconds()

	if !supported {
		return &GoroutineLeakSummary{
			Sampled:         true,
			Supported:       false,
			TotalGoroutines: totalG,
			LeakedCount:     0,
			DurationMs:      durMs,
			Status:          "unsupported",
			Message:         "当前 Go 运行时未提供 runtime/pprof goroutineleak 剖析器（需 Go 1.27+）",
		}
	}
	if err != nil {
		return &GoroutineLeakSummary{
			Sampled:         true,
			Supported:       true,
			TotalGoroutines: totalG,
			LeakedCount:     0,
			DurationMs:      durMs,
			Status:          "error",
			Message:         "goroutineleak 采样失败: " + err.Error(),
		}
	}

	leakedCount, previews := parseGoroutineLeakProfileText(raw)
	if leakedCount == 0 {
		return &GoroutineLeakSummary{
			Sampled:         true,
			Supported:       true,
			TotalGoroutines: totalG,
			LeakedCount:     0,
			DurationMs:      durMs,
			Status:          "clean",
			Message:         fmt.Sprintf("Go 1.27 goroutineleak GC 可达性核验通过：0 泄漏（总协程 %d，耗时 %d ms）", totalG, durMs),
		}
	}
	return &GoroutineLeakSummary{
		Sampled:         true,
		Supported:       true,
		TotalGoroutines: totalG,
		LeakedCount:     leakedCount,
		DurationMs:      durMs,
		Status:          "leak_detected",
		Message:         fmt.Sprintf("检测到 %d 个永久阻塞于不可达并发原语的泄漏协程（总协程 %d）", leakedCount, totalG),
		PreviewStacks:   previews,
	}
}

// parseGoroutineLeakProfileText 解析 Go 1.27 goroutineleak WriteTo(&buf, 2) (或 debug=1) 文本输出。
// 关键细节: Go 1.27 的 goroutineleak 在 debug=2 下输出全量协程栈, 并仅在真正泄漏的协程头标注 "(leaked)",
// 例如 `goroutine 42 [chan send (leaked)]:` 或 `goroutine 51 [sync.Mutex.Lock (leaked)]:`。
// 必须严格只计入首行括号状态带 `(leaked)` 的协程块, 严禁将普通 `[IO wait]`/`[running]` 存活协程误判为泄漏!
func parseGoroutineLeakProfileText(raw string) (int, []string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}

	// 兼容 debug=1 文本格式: 首行 `goroutineleak profile: total N`
	if strings.HasPrefix(trimmed, "goroutineleak profile: total ") {
		return parseGoroutineLeakDebug1(trimmed)
	}

	var leakedCount int
	var previews []string

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var block []string
	flushBlock := func() {
		if len(block) == 0 {
			return
		}
		hdr := block[0]
		if isLeakedGoroutineHeader(hdr) {
			leakedCount++
			if len(previews) < dpLeakMaxPreviewStacks {
				previews = append(previews, compactStackPreview(block))
			}
		}
		block = block[:0]
	}

	for _, ln := range lines {
		if strings.HasPrefix(ln, "goroutine ") && strings.HasSuffix(strings.TrimSpace(ln), ":") {
			flushBlock()
			block = append(block, strings.TrimRight(ln, " \t"))
			continue
		}
		if len(block) > 0 {
			if strings.TrimSpace(ln) == "" {
				flushBlock()
				continue
			}
			block = append(block, strings.TrimRight(ln, " \t"))
		}
	}
	flushBlock()
	return leakedCount, previews
}

func isLeakedGoroutineHeader(hdr string) bool {
	if !strings.HasPrefix(hdr, "goroutine ") {
		return false
	}
	openIdx := strings.IndexByte(hdr, '[')
	closeIdx := strings.LastIndexByte(hdr, ']')
	if openIdx < 0 || closeIdx <= openIdx {
		return false
	}
	state := hdr[openIdx+1 : closeIdx]
	return strings.Contains(state, "(leaked)")
}

func parseGoroutineLeakDebug1(trimmed string) (int, []string) {
	lines := strings.Split(trimmed, "\n")
	first := strings.TrimPrefix(lines[0], "goroutineleak profile: total ")
	total, err := strconv.Atoi(strings.TrimSpace(first))
	if err != nil || total <= 0 {
		return 0, nil
	}
	var previews []string
	var cur []string
	flush := func() {
		if len(cur) > 0 && len(previews) < dpLeakMaxPreviewStacks {
			previews = append(previews, compactStackPreview(cur))
		}
		cur = cur[:0]
	}
	for _, ln := range lines[1:] {
		t := strings.TrimSpace(ln)
		if t == "" {
			flush()
			continue
		}
		cur = append(cur, t)
	}
	flush()
	return total, previews
}

func compactStackPreview(lines []string) string {
	maxLines := len(lines)
	if maxLines > dpLeakMaxLinesPerStack {
		maxLines = dpLeakMaxLinesPerStack
	}
	joined := strings.Join(lines[:maxLines], "\n")
	if len(lines) > maxLines {
		joined += "\n\t..."
	}
	if len(joined) > dpLeakMaxCharsPerStack {
		joined = joined[:dpLeakMaxCharsPerStack] + "..."
	}
	return joined
}

// shouldRunGoroutineLeakDiag 判断是否应当执行 goroutineleak 采样(显式请求参数 或 诊断开关文件存在)。
func shouldRunGoroutineLeakDiag(env *dpVerifyEnv, opts dpVerifyOptions) (bool, string) {
	if opts.CheckGoroutineLeak {
		if opts.LeakTrigger != "" {
			return true, opts.LeakTrigger
		}
		return true, "explicit_param"
	}
	if env != nil && env.Exists != nil && env.HNCDir != "" {
		if env.Exists(filepath.Join(env.HNCDir, dpDiagLeakFlagRelPath)) {
			return true, "diag_flag_file"
		}
	}
	return false, ""
}

// scGoroutineLeakItem 供 selfcheck.go 的 scSectionProcess 在开启诊断开关时附加 `proc_goroutineleak` 检查项。
// 默认开关文件 run/diag_goroutineleak.enabled 不存在时返回 (scItem{}, false), 零额外 GC 开销。
func scGoroutineLeakItem(c *scCtx) (scItem, bool) {
	if c == nil || c.env == nil {
		return scItem{}, false
	}
	flagOn := false
	if c.env.Exists != nil && c.env.Exists(c.hnc("run", "diag_goroutineleak.enabled")) {
		flagOn = true
	} else if c.env.Getenv != nil && dpParamTruthy(c.env.Getenv("HNC_DIAG_GOROUTINELEAK")) {
		flagOn = true
	}
	if !flagOn {
		return scItem{}, false
	}

	sum := sampleGoroutineLeakProfile(true)
	it := scItem{
		ID:    "proc_goroutineleak",
		Label: "协程泄漏检测 (Go 1.27)",
	}
	if sum == nil || !sum.Supported {
		it.Status = scInfo
		it.Value = "当前运行时不支持 goroutineleak"
		return it, true
	}
	if sum.Status == "error" {
		it.Status = scWarn
		it.Value = "采样失败"
		it.Detail = sum.Message
		return it, true
	}
	if sum.LeakedCount > 0 {
		it.Status = scWarn
		it.Value = fmt.Sprintf("检测到 %d 个泄漏协程 (总协程 %d)", sum.LeakedCount, sum.TotalGoroutines)
		if len(sum.PreviewStacks) > 0 {
			it.Detail = scShort(strings.ReplaceAll(sum.PreviewStacks[0], "\n", " · "), 220)
		}
		it.Fix = "请导出诊断包定位阻塞 channel/mutex 调用栈，必要时在设置中重启服务回收协程"
		return it, true
	}
	it.Status = scOK
	it.Value = fmt.Sprintf("0 泄漏 · 当前协程 %d", sum.TotalGoroutines)
	it.Detail = fmt.Sprintf("Go 1.27 runtime/pprof goroutineleak GC 可达性核验耗时 %d ms", sum.DurationMs)
	return it, true
}

// ── 数据面全链路采集、快照差分与四态根因判定主引擎 ──────────────────────

type dpControlledSpec struct {
	downBytes, upBytes                     uint64
	delay                                  delayTarget
	egressOnly, pendingSync, pendingUplink bool
	mac                                    string
	name                                   string
	ip                                     string
	online                                 bool

	blacklisted  bool
	limitEnabled bool
	markID       int
	downMbps     float64
	upMbps       float64
	appQoS       bool
	sqmEnabled   bool
	delayEnabled bool
	appLimits    []dpIndexedAppLimit
}

const (
	dpAppPending = -1 // 已核对当前代，本应用还没有可用地址
	dpAppUnknown = -2 // 无法把当前应用与具体的活动槽关联
)

type dpIndexedAppLimit struct {
	globalIdx int // 仅使用已提交的活动槽顺序，跳过未获得地址的应用
	parentID  string
	item      AppLimitItem
}

// 活动槽会因设备下线、目标地址过期或共享 IP 而前移。采样前后各读一次
// 发布清单，只有同一接口代次、配置和父类均吻合才允许使用对应的计数器。
func dpAppSlots(env *dpVerifyEnv, specs []dpControlledSpec) ([]byte, error) {
	for _, sp := range specs {
		if len(sp.appLimits) > 0 && env.ReadFile != nil {
			if env.Exists != nil {
				for _, name := range []string{"app_limits.lock", "app_limit.dirty", "app_limit.dirty.processing", "app_limit.dirty.applying"} {
					if env.Exists(filepath.Join(env.HNCDir, "run", name)) {
						return nil, os.ErrInvalid
					}
				}
			}
			return env.ReadFile(filepath.Join(env.HNCDir, "run", appSlotFile))
		}
	}
	return nil, nil
}

func dpBindAppSlots(specs []dpControlledSpec, iface string, idx int, data []byte, legacy bool) {
	type binding struct {
		parent string
		slot   int
	}
	items := make(map[string]*dpIndexedAppLimit)
	for _, sp := range specs {
		for i := range sp.appLimits {
			a := &sp.appLimits[i]
			a.globalIdx, a.parentID = dpAppUnknown, dpClassIDForMark(sp.markID)
			items[appLimitOwnerKey(sp.mac, a.item.AppID)] = a
		}
	}
	if legacy && len(items) == 1 {
		// 兼容旧版仅有一条应用规则的情形，仍需现场父类、上限和计数器验证。
		for _, a := range items {
			if a.parentID != "" {
				a.globalIdx = 0
			}
		}
		return
	}
	if idx <= 0 || len(data) == 0 || len(data) > 1<<20 {
		return
	}
	bound := make(map[string]binding)
	parents := make(map[string]string)
	owners := make(map[string]string)
	seen := false
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != iface {
			continue
		}
		if len(f) < 2 || f[1] != strconv.Itoa(idx) {
			return
		}
		if len(f) == 2 {
			if seen {
				return
			}
			seen = true
			continue
		}
		if !seen || len(f) != 7 || !appSlotValid(f[2]) {
			return
		}
		parent, mac := "1:"+f[2], f[3]
		key := appLimitOwnerKey(mac, f[4])
		a := items[key]
		if a == nil || a.parentID != "" && a.parentID != parent || bound[key].slot != 0 ||
			parents[mac] != "" && parents[mac] != parent || owners[parent] != "" && owners[parent] != mac {
			return
		}
		want := max(1, int(math.Round(a.item.DownMbps*1000)))
		slot, err := strconv.Atoi(f[5])
		if err != nil || slot != len(bound)+1 || slot > v6AppLimitMaxSlots || f[6] != strconv.Itoa(want) {
			return
		}
		parents[mac], owners[parent] = parent, mac
		bound[key] = binding{parent, slot}
	}
	if !seen {
		return
	}
	for key, a := range items {
		if b, ok := bound[key]; ok {
			a.globalIdx, a.parentID = b.slot-1, b.parent
		} else {
			a.globalIdx = dpAppPending
		}
	}
}

type dpReadHealth struct {
	qos       tcQoSConfig
	downScale int
	dpInspection
	downHTBReadOK   bool
	upHTBUnreadable bool
	tcFilterReadOK  bool
	iptFilterV4OK   bool
	iptFilterV6OK   bool
	// HNC-02: v6 侧是否需要核验。协议栈确认未启用 / 热点口确认没有 IPv6 地址 → false(不适用);
	// 状态未知一律按 true 处理, 绝不能把「读取成功但只有默认链」当成双栈生效。
	iptFilterV6Applicable bool
	iptFilterV6SkipWhy    string
}

// dpEvidenceRuleReady: 黑名单命中的证据等级 —— 规则就绪, 未核验真实流量命中。
const dpEvidenceRuleReady = "rule_ready"

// dpEvidenceOf 只对黑名单命中标注证据等级, 其余裁决沿用原有语义(HTB 队列计数即流量证据)。
func dpEvidenceOf(sp dpControlledSpec, verdict string) string {
	if sp.blacklisted && verdict == "hit" {
		return dpEvidenceRuleReady
	}
	return ""
}

// dpIPv6Applicable 判断 v6 侧是否需要核验(HNC-02)。
func dpIPv6Applicable(iface string) (bool, string) {
	if ipv6StackStateFn() == fwStackDisabled {
		return false, "IPv6 协议栈未启用"
	}
	if iface != "" {
		if has, known := ifaceHasIPv6AddrFn(iface); known && !has {
			return false, "热点接口 " + iface + " 没有 IPv6 地址"
		}
	}
	return true, ""
}

// runDataplaneVerify 执行一次完整的数据面命中核验与根因判定。
func runDataplaneVerify(env *dpVerifyEnv, opts dpVerifyOptions) *DataplaneVerifyReport {
	// 独立查询有统一上限，不能让每个子命令的超时逐项累加。
	parent := env.Context
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	local := *env
	local.Context = ctx
	env = &local
	now := env.Now()
	snaps := env.Snaps
	if snaps == nil {
		snaps = globalDPVerifySnaps
	}
	snaps.runsCount.Add(1)

	iface, hotspotActive := dpResolveHotspotIface(env, opts.IfaceOverride)
	uplinkIface := env.UplinkIface
	if uplinkIface == "" {
		uplinkIface = dpDefaultUplinkIFB
	}

	// 1. 读取配置与在线设备元数据
	var readHealth dpReadHealth
	specs, _ := dpLoadSpecsWithHealth(env, &readHealth)
	if hotspotActive && env.Ifindex != nil {
		readHealth.downIndex = env.Ifindex(iface)
		readHealth.upIndex = env.Ifindex(uplinkIface)
		readHealth.downScale = readHealth.qos.downScale(env.HNCDir, iface, readHealth.downIndex, env.ReadFile)
	}

	slotBefore, slotErr := dpAppSlots(env, specs)
	// 2. 读取下行热点口与上行 ifb0 的 HTB 队列统计(优先 Go 原生 Netlink, 失败自动回退 tc -s 文本)
	downStats, downEngine, downHTBOK := dpCollectHTBStats(env, iface, hotspotActive)
	upStats, _, upHTBOK := dpCollectHTBStats(env, uplinkIface, hotspotActive)
	slotAfter, slotAfterErr := dpAppSlots(env, specs)
	legacy := os.IsNotExist(slotErr) && os.IsNotExist(slotAfterErr)
	if slotErr != nil || slotAfterErr != nil || !bytes.Equal(slotBefore, slotAfter) {
		slotAfter = nil
	}
	dpBindAppSlots(specs, iface, readHealth.downIndex, slotAfter, legacy)
	engineMode := downEngine
	if engineMode == "" {
		engineMode = dpEngineShellCompat
	}

	// 3. 读取 tc filter 规则、clsact/BPF Maps、CONNMARK 正交高位掩码及 offload_guard 状态
	tcEgressFilters := ""
	tcIngressFilters := ""
	tcIFBFilters := ""
	iptMangleV4 := ""
	iptMangleV6 := ""
	iptFilterV4 := ""
	iptFilterV6 := ""
	readHealth.downHTBReadOK = downHTBOK
	readHealth.upHTBUnreadable = !upHTBOK
	readHealth.tcFilterReadOK = true
	readHealth.iptFilterV4OK = true
	readHealth.iptFilterV6OK = true

	if hotspotActive && iface != "" {
		native := false
		if env.NativeFilters != nil && readHealth.downIndex > 0 {
			tcIngressFilters, native = env.NativeFilters(env.HNCDir, iface, &readHealth)
		}
		if !native {
			tcIngressFilters, readHealth.ingressUnreadable = dpCollectIngressStatus(env, iface)
		}
		readHealth.readLeaves(env, specs, iface, uplinkIface)
		if env.RunCmd != nil {
			var errTC, errV4, errV6 error
			tcEgressFilters, errTC = dpRunQuickErr(env, "tc", "filter", "show", "dev", iface)
			if errTC != nil {
				readHealth.tcFilterReadOK = false
			}
			tcIFBFilters, errTC = dpRunQuickErr(env, "tc", "filter", "show", "dev", uplinkIface)
			readHealth.upFilterUnreadable = errTC != nil
			iptMangleV4 = dpRunIptablesQuick(env, "iptables", "-t", "mangle", "-S")
			iptMangleV6 = dpRunIptablesQuick(env, "ip6tables", "-t", "mangle", "-S")
			iptFilterV4, errV4 = dpRunIptablesQuickErr(env, "iptables", "-t", "filter", "-S")
			if errV4 != nil {
				readHealth.iptFilterV4OK = false
			}
			iptFilterV6, errV6 = dpRunIptablesQuickErr(env, "ip6tables", "-t", "filter", "-S")
			if errV6 != nil {
				readHealth.iptFilterV6OK = false
			}
		} else {
			readHealth.tcFilterReadOK = false
			readHealth.upFilterUnreadable = true
			readHealth.iptFilterV4OK = false
			readHealth.iptFilterV6OK = false
		}
	}

	// HNC-02: v6 侧是否需要核验(确认未启用 / 热点口无 IPv6 → 不适用, 未知按需要)
	if hotspotActive {
		readHealth.iptFilterV6Applicable, readHealth.iptFilterV6SkipWhy = dpIPv6Applicable(iface)
	}

	markLayout, low16Protected := checkNetdLow16Protection(iptMangleV4, iptMangleV6, tcEgressFilters)
	offGuard, offloadRawState := dpGuardForWindow(env, iface, hotspotActive)
	bpfMaps := dpInspectBPFMaps(env, iface, hotspotActive, tcIngressFilters, offGuard)
	// 复用本次采样读回的配额，避免重复调用控制器。
	// 系统已恢复配额时，旧 IPC 成功回执随即失效。
	offGuard.SlowpathActive = offGuard.SlowpathActive && bpfMaps.TetherLimitReadable && bpfMaps.TetherLimitZeroed
	ipv6QUICControlled := hotspotActive && readHealth.downIndex > 0 && env.Ifindex != nil &&
		env.Ifindex(iface) == readHealth.downIndex && dpCheckIPv6QUICControlled(readHealth.iptFilterV6OK, iptFilterV6, iface)

	downEvidence := dpParseRootEvidence(tcEgressFilters, false)
	upEvidence := dpParseRootEvidence(tcIFBFilters, true)
	if env.Ifindex != nil && hotspotActive && (readHealth.downIndex != env.Ifindex(iface) || readHealth.upIndex != env.Ifindex(uplinkIface)) {
		readHealth.interfaceChanged = true
	}
	// 4. 逐台受控设备计算增量并输出根因判定
	frame := snaps.startFrame(now, opts.ResetBaseline)
	devicesOut := make([]DataplaneDeviceEntry, 0, len(specs))
	var hitCnt, idleCnt, unavailCnt, errCnt int

	for _, sp := range specs {
		h := readHealth
		downMatch, upMatch := downEvidence.matches(sp), upEvidence.matches(sp)
		if h.rootMatches != nil {
			if matched, known := h.rootMatches(sp, false); known {
				downMatch = matched
				h.tcFilterReadOK = true
			}
			if matched, known := h.rootMatches(sp, true); known {
				upMatch = matched
				h.upFilterUnreadable = false
			}
		}
		cid := dpClassIDForMark(sp.markID)
		police := sp.limitEnabled && sp.upMbps > 0 && h.policeMatches != nil && h.policeMatches(sp)
		entry := dpEvaluateDevice(
			env,
			frame,
			now,
			iface,
			uplinkIface,
			hotspotActive,
			sp, h, downStats, upStats,
			nil, map[string]bool{cid: downMatch}, map[string]bool{cid: upMatch}, police,
			iptFilterV4,
			iptFilterV6,
			bpfMaps,
			offGuard,
			offloadRawState,
		)
		switch entry.Verdict {
		case "hit":
			hitCnt++
		case "idle":
			idleCnt++
		case "unavailable":
			unavailCnt++
		default:
			errCnt++
		}
		devicesOut = append(devicesOut, entry)
	}

	if ctx.Err() != nil || readHealth.interfaceChanged || readHealth.devicesUnavailable || readHealth.rulesUnavailable {
		// 不完整的采集也会打断窗口，但结果不能成为下一帧的依据。
		frame.dpSamples = newDPSamples()
	}
	snaps.commitFrame(frame)
	summary := dpBuildSummary(hotspotActive, readHealth, devicesOut, hitCnt, idleCnt, unavailCnt, errCnt)
	if ctx.Err() != nil {
		summary = DataplaneSummary{OverallStatus: "unavailable", ReasonCode: "diagnostic_incomplete", Headline: "本次检验已取消或超时，请稍后再次检验。", ControlledDevices: len(devicesOut)}
	}

	// 5. Go 1.27 goroutineleak 按需零闲置开销采样
	var leakSum *GoroutineLeakSummary
	if doLeak, leakTrig := shouldRunGoroutineLeakDiag(env, opts); doLeak && ctx.Err() == nil {
		leakSum = sampleGoroutineLeakProfile(true)
		if leakSum != nil && leakSum.Trigger == "" {
			leakSum.Trigger = leakTrig
		}
	}

	return &DataplaneVerifyReport{
		OK:                 true,
		CheckedAt:          now.Unix(),
		Iface:              iface,
		HotspotActive:      hotspotActive,
		EngineMode:         engineMode,
		MarkLayout:         markLayout,
		NetdLow16Protected: low16Protected,
		IPv6QUICControlled: ipv6QUICControlled,
		ReasonCode:         summary.ReasonCode,
		Advice:             summary.Advice,
		BPFMaps:            bpfMaps,
		OffloadGuard:       offGuard,
		Summary:            summary,
		Devices:            devicesOut,
		GoroutineLeak:      leakSum,
	}
}

// 只在有下行目标且比例确实生效时返回诊断字段。单位是 kbit/s 和百分比。
func (h *dpReadHealth) calibration(mbps float64) (uint64, int) {
	if mbps <= 0 || h.downScale < 50 || h.downScale > 120 || h.downScale == 100 {
		return 0, 0
	}
	return scaledDownBps(uint64(math.Round(mbps*125000)), h.downScale) / 125, h.downScale
}

func dpResolveHotspotIface(env *dpVerifyEnv, override string) (string, bool) {
	if override != "" {
		return override, true
	}
	if b, err := env.ReadFile(filepath.Join(env.HNCDir, "run", "hnc_state")); err == nil {
		st := strings.TrimSpace(string(b))
		if strings.HasPrefix(st, "ACTIVE:") {
			ifc := dpSanitizeIface(strings.TrimPrefix(st, "ACTIVE:"))
			if ifc != "" {
				return ifc, true
			}
		}
	}
	if b, err := env.ReadFile(filepath.Join(env.HNCDir, "run", "iface.cache")); err == nil {
		lines := strings.Split(string(b), "\n")
		if len(lines) > 0 {
			if ifc := dpSanitizeIface(lines[0]); ifc != "" {
				return ifc, false
			}
		}
	}
	return "", false
}

func dpCollectHTBStats(env *dpVerifyEnv, dev string, hotspotActive bool) (map[string]TCClassStats, string, bool) {
	if !hotspotActive || dev == "" {
		return map[string]TCClassStats{}, dpEngineGoOrCompatDefault(env), true
	}
	if env.DumpHTBNetlink != nil && env.Ifindex != nil {
		if idx := env.Ifindex(dev); idx > 0 {
			if stats, err := env.DumpHTBNetlink(idx); err == nil && stats != nil {
				// 当接口尚未挂任何 HTB 类但存在 shell 输出时允许兜底校验; 有类直接走原生 Netlink
				if len(stats) > 0 {
					return stats, dpEngineNativeNetlink, true
				}
				if env.RunCmd == nil {
					return stats, dpEngineNativeNetlink, true
				}
				txt, sErr := dpRunQuickErr(env, "tc", "-s", "class", "show", "dev", dev)
				if sErr != nil {
					return stats, dpEngineNativeNetlink, true
				}
				parsed := tcstats.ParseClasses(txt)
				if len(parsed) == 0 {
					return stats, dpEngineNativeNetlink, true
				}
				return parsed, dpEngineShellCompat, true
			}
		}
	}
	if env.RunCmd != nil {
		txt, err := dpRunQuickErr(env, "tc", "-s", "class", "show", "dev", dev)
		if err != nil {
			return map[string]TCClassStats{}, dpEngineShellCompat, false
		}
		return tcstats.ParseClasses(txt), dpEngineShellCompat, true
	}
	return map[string]TCClassStats{}, dpEngineShellCompat, false
}

func dpEngineGoOrCompatDefault(env *dpVerifyEnv) string {
	if env != nil && env.DumpHTBNetlink != nil {
		return dpEngineNativeNetlink
	}
	return dpEngineShellCompat
}

func (env *dpVerifyEnv) commandContext() (context.Context, context.CancelFunc) {
	parent := env.Context
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, dpCmdTimeout)
}

func dpRunQuickErr(env *dpVerifyEnv, name string, args ...string) (string, error) {
	if env == nil || env.RunCmd == nil {
		return "", fmt.Errorf("%s: runner unavailable", name)
	}
	ctx, cancel := env.commandContext()
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return env.RunCmd(ctx, name, args...)
}

func dpRunQuick(env *dpVerifyEnv, name string, args ...string) string {
	out, _ := dpRunQuickErr(env, name, args...)
	return out
}

func dpRunIptablesQuickErr(env *dpVerifyEnv, bin string, args ...string) (string, error) {
	if env == nil || env.RunCmd == nil {
		return "", fmt.Errorf("%s: runner unavailable", bin)
	}
	tryArgs := func(a []string) (string, error) {
		ctx, cancel := env.commandContext()
		defer cancel()
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return env.RunCmd(ctx, bin, a...)
	}
	out1, err1 := tryArgs(append([]string{"-w", "2"}, args...))
	if err1 == nil {
		return out1, nil
	}
	if !isXtablesWaitFlagError(out1 + " " + err1.Error()) {
		return out1, err1
	}
	out2, err2 := tryArgs(append([]string{"-w"}, args...))
	if err2 == nil {
		return out2, nil
	}
	if isXtablesWaitFlagError(out2 + " " + err2.Error()) {
		return tryArgs(args)
	}
	return out2, err2
}

func dpRunIptablesQuick(env *dpVerifyEnv, bin string, args ...string) string {
	out, _ := dpRunIptablesQuickErr(env, bin, args...)
	return out
}

func hasValidIngressFilterLines(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == "" {
		return false
	}
	for _, kw := range []string{"pref ", "prio ", "police", "hnc_clsact", "direct-action", "mirred", "u32", "fw "} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// dpCollectIngressFilters 针对 ColorOS /system/bin/tc 对 `ingress` 关键字返回空串或报错的缺陷,
// 优先支持原生 RTNetlink RTM_GETTFILTER 查询, 并在 shell 路径依次回退 `ingress` -> `parent ffff:` -> `parent ffff:fff2`。
func dpCollectIngressFilters(env *dpVerifyEnv, iface string) string {
	out, _ := dpCollectIngressStatus(env, iface)
	return out
}
func dpCollectIngressStatus(env *dpVerifyEnv, iface string) (string, bool) {
	if env == nil || iface == "" {
		return "", true
	}
	if env.DumpIngressNetlink != nil && env.Ifindex != nil {
		if idx := env.Ifindex(iface); idx > 0 {
			if out := env.DumpIngressNetlink(idx); hasValidIngressFilterLines(out) {
				return out, false
			}
		}
	}
	if env.RunCmd == nil {
		return "", true
	}
	unreadable := true
	for _, tail := range [][]string{{"ingress"}, {"parent", "ffff:"}, {"parent", "ffff:fff2"}} {
		out, err := dpRunQuickErr(env, "tc", append([]string{"filter", "show", "dev", iface}, tail...)...)
		if err != nil {
			continue
		}
		unreadable = false
		if hasValidIngressFilterLines(out) {
			return out, false
		}
	}
	return "", unreadable
}

// dpLoadControlledSpecs 聚合 rules.json + app_limits.json + devices.json + device_names.json。
func dpLoadControlledSpecs(env *dpVerifyEnv) ([]dpControlledSpec, bool) {
	return dpLoadSpecsWithHealth(env, &dpReadHealth{})
}
func dpLoadSpecsWithHealth(env *dpVerifyEnv, h *dpReadHealth) ([]dpControlledSpec, bool) {
	rulesMap, devsMap, appLimits := dpReadRules(env, h)
	// 兼容尚未迁移 JSON 的旧配置。存在 JSON 时绝不复活过期伴生表。
	if !h.appsUnavailable && len(appLimits) == 0 && env.Exists != nil && env.Exists(filepath.Join(env.HNCDir, appLimitsFlatRelPath)) &&
		!env.Exists(filepath.Join(env.HNCDir, appLimitsJSONRelPath)) {
		flat, err := env.ReadFile(filepath.Join(env.HNCDir, appLimitsFlatRelPath))
		f, parseErr := parseAppLimitFlat(flat)
		if err != nil || parseErr != nil {
			h.appsUnavailable = true
		} else {
			appLimits = f.Items
		}
	}
	h.qos = resolveTCQoS(env.HNCDir, rulesMap, env.ReadFile)
	namesMap := dpReadJSONMap(env, filepath.Join(env.HNCDir, "data", "device_names.json"))

	quicBlock := dpJSONBool(rulesMap["quic_block"])

	blSet := make(map[string]bool)
	if blRaw, ok := rulesMap["blacklist"].([]interface{}); ok {
		for _, item := range blRaw {
			if s, ok := item.(string); ok {
				if cm := canonMAC(s); cm != "" {
					blSet[cm] = true
				}
			}
		}
	}

	appByMAC := make(map[string][]dpIndexedAppLimit)
	for _, it := range appLimits {
		cm := canonMAC(it.MAC)
		if cm == "" || it.DownMbps <= 0 || math.IsNaN(it.DownMbps) {
			continue
		}
		appByMAC[cm] = append(appByMAC[cm], dpIndexedAppLimit{
			globalIdx: dpAppUnknown,
			item: AppLimitItem{
				MAC:      cm,
				AppID:    it.AppID,
				DownMbps: it.DownMbps,
			},
		})
	}

	devRulesRaw, _ := rulesMap["devices"].(map[string]interface{})

	// 收集所有候选受控 MAC(排序保证输出稳定可测)
	macSet := make(map[string]bool)
	for rawMAC := range devRulesRaw {
		if cm := canonMAC(rawMAC); cm != "" {
			macSet[cm] = true
		}
	}
	for cm := range blSet {
		macSet[cm] = true
	}
	for cm := range appByMAC {
		macSet[cm] = true
	}

	macList := make([]string, 0, len(macSet))
	for cm := range macSet {
		macList = append(macList, cm)
	}
	sort.Strings(macList)

	nowUnix := env.Now().Unix()
	specs := make([]dpControlledSpec, 0, len(macList))
	for _, mac := range macList {
		ruleObj := dpLookupCaseInsensitiveObj(devRulesRaw, mac)
		devObj := dpLookupCaseInsensitiveObj(devsMap, mac)

		limitEnabled := dpJSONBool(ruleObj["limit_enabled"]) || legacyDeviceLimit(ruleObj)
		downMbps := dpJSONFloat(ruleObj["down_mbps"])
		upMbps := dpJSONFloat(ruleObj["up_mbps"])
		appQoS := dpJSONBool(ruleObj["app_qos"])
		sqmEnabled := dpJSONBool(ruleObj["sqm_enabled"])
		delay, err := savedDelayTarget(ruleObj)
		delayEnabled := delay.active()
		if err != nil {
			h.rulesUnavailable = true
		}
		partial := dpJSONFloat(ruleObj["limit_target_up_mbps"]) > 0 && limitEnabled
		pending := dpJSONBool(ruleObj["limit_pending_sync"]) || dpJSONBool(ruleObj["delay_pending_sync"])
		egressOnly := false
		if delayEnabled && env.NativeFilters != nil {
			mode, _ := delayDeviceStatus(env.HNCDir, mac, ruleObj)
			egressOnly = mode == "egress_only"
		}
		markID := int(dpJSONFloat(ruleObj["mark_id"]))
		blacklisted := blSet[mac]
		apps := appByMAC[mac]

		hasActiveRateLimit := limitEnabled && (downMbps > 0 || upMbps > 0)
		isControlled := pending || partial || hasActiveRateLimit || appQoS || blacklisted || len(apps) > 0 || sqmEnabled || delayEnabled
		if !isControlled {
			continue
		}

		ip := strings.TrimSpace(dpJSONString(devObj["ip"]))
		if ip == "" {
			ip = strings.TrimSpace(dpJSONString(ruleObj["ip"]))
		}
		online := dpInferDeviceOnline(devObj, nowUnix)
		name := dpLookupDeviceName(namesMap, devObj, mac)

		specs = append(specs, dpControlledSpec{
			mac: mac, downBytes: dpJSONUint64(devObj["rx_bytes"]), upBytes: dpJSONUint64(devObj["tx_bytes"]),
			delay: delay, egressOnly: egressOnly, pendingSync: pending, pendingUplink: partial,
			name:   name,
			ip:     ip,
			online: online,

			blacklisted:  blacklisted,
			limitEnabled: hasActiveRateLimit,
			markID:       markID,
			downMbps:     downMbps,
			upMbps:       upMbps,
			appQoS:       appQoS,
			sqmEnabled:   sqmEnabled,
			delayEnabled: delayEnabled,
			appLimits:    apps,
		})
	}
	return specs, quicBlock
}

func dpEvaluateDevice(
	env *dpVerifyEnv,
	snaps *dpVerifySnapshotStore,
	now time.Time,
	iface string,
	uplinkIface string,
	hotspotActive bool,
	sp dpControlledSpec,
	readHealth dpReadHealth,
	downStats map[string]TCClassStats,
	upStats map[string]TCClassStats,
	fwFlowMap map[string]uint32,
	u32ClassSet map[string]bool,
	upFilterClassSet map[string]bool,
	policeActive bool,
	iptFilterV4 string,
	iptFilterV6 string,
	bpfMaps DataplaneBPFMaps,
	offGuard DataplaneOffloadGuard,
	offloadRawState string,
) DataplaneDeviceEntry {
	classID := dpClassIDForMark(sp.markID)
	markVal := dpMarkForDevice(sp.markID, classID, fwFlowMap)
	markHex := ""
	if markVal != 0 {
		markHex = fmt.Sprintf("0x%08x", markVal)
	}

	downSt, downClassPresent := dpLookupDeviceHTBStats(downStats, classID, sp.markID, sp.appQoS)
	upSt, upClassPresent := dpLookupDeviceHTBStats(upStats, classID, sp.markID, false)

	// 同名热点复用和 mark 重新分配都是新样本，避免把上一位客户端的流量记给下一位。
	sensor := fmt.Sprintf("%s/%d/%d/%s/%d/%s/%s/%s/%g/%g/%v/%t/%t/%t/%t", iface, readHealth.downIndex, readHealth.downScale, uplinkIface, readHealth.upIndex, sp.mac, sp.ip, classID, sp.downMbps, sp.upMbps, sp.delay, sp.sqmEnabled, sp.appQoS, sp.online, sp.pendingSync)
	sensor += fmt.Sprintf("/%s/%d/%t/%s/%d/%t", downSt.ParentID, downSt.CeilKbps, downClassPresent && !downSt.BytesUnavailable, upSt.ParentID, upSt.CeilKbps, upClassPresent && !upSt.BytesUnavailable)
	var downDeltaBytes, downDeltaDrops uint64
	var downObsKbps float64
	var downObsReady bool
	if downClassPresent && !downSt.BytesUnavailable && iface != "" {
		downDeltaBytes, downDeltaDrops, downObsKbps, downObsReady = snaps.observeAndDiff(
			sensor+"|down", now, downSt.SentBytes, downSt.Drops,
		)
	}

	var upDeltaBytes, upDeltaDrops uint64
	var upObsKbps float64
	var upObsReady bool
	if upClassPresent && !upSt.BytesUnavailable && uplinkIface != "" {
		upDeltaBytes, upDeltaDrops, upObsKbps, upObsReady = snaps.observeAndDiff(
			sensor+"|up", now, upSt.SentBytes, upSt.Drops,
		)
	}

	// 单应用限速子类核验
	appEntries := make([]DataplaneAppClassEntry, 0, len(sp.appLimits))
	var anyAppMissing, anyAppHit bool
	appsReady := len(sp.appLimits) > 0
	var appSentSum, appDeltaSum, appDropsSum, appOverlimitsSum uint64

	activeApps := 0
	for _, al := range sp.appLimits {
		if al.globalIdx < 0 {
			verdict := "idle"
			if hotspotActive && (al.globalIdx == dpAppUnknown || !readHealth.downHTBReadOK) {
				readHealth.appUnavailable = true
				verdict = "unavailable"
			}
			appEntries = append(appEntries, DataplaneAppClassEntry{AppID: al.item.AppID, DownLimitMbps: al.item.DownMbps, Verdict: verdict})
			continue
		}
		activeApps++
		minor := dpAppClassMinBase + 1 + al.globalIdx
		appCID := fmt.Sprintf("1:%x", minor)
		ast, present := downStats[appCID]
		parentID := al.parentID
		if parentID == "" {
			parentID = classID
		}
		parent, haveParent := downStats[parentID]
		unavailable := readHealth.interfaceChanged || !readHealth.downHTBReadOK || ast.BytesUnavailable || ast.CeilKbps == 0 || parent.CeilKbps == 0
		mismatch := !haveParent || parentID == "" || parent.ParentID != "1:1" || ast.ParentID != parentID ||
			(classID != "" && classID != parentID)
		if !unavailable {
			want := min(parent.CeilKbps, max(uint64(1), uint64(math.Round(al.item.DownMbps*1000))))
			mismatch = mismatch || !limitRateMatch(ast.CeilKbps, want)
		}
		if mismatch || unavailable {
			// 保留现场父级供排查，不向错误设备或应用归入该队列的字节和丢包。
			ast = TCClassStats{ParentID: ast.ParentID, BytesUnavailable: true}
		}
		var aDeltaB, aDeltaD uint64
		var aKbps float64
		var aReady bool
		if present && !ast.BytesUnavailable && iface != "" {
			aDeltaB, aDeltaD, aKbps, aReady = snaps.observeAndDiff(
				fmt.Sprintf("%s|app|%s|%s|%g|%s|%d", sensor, appCID, al.item.AppID, al.item.DownMbps, ast.ParentID, ast.CeilKbps), now, ast.SentBytes, ast.Drops,
			)
		}
		appsReady = appsReady && aReady
		aVerdict := "idle"
		if !hotspotActive {
			aVerdict = "idle"
		} else if readHealth.interfaceChanged || !readHealth.downHTBReadOK {
			aVerdict = "unavailable"
		} else if !present {
			if sp.online {
				aVerdict = "missing_class"
				anyAppMissing = true
			}
		} else if mismatch {
			aVerdict = "missing_rule"
			readHealth.appMismatch = true
		} else if unavailable {
			aVerdict = "unavailable"
			readHealth.appUnavailable = true
		} else if aReady && aDeltaB > 0 {
			aVerdict = "hit"
			anyAppHit = true
		}
		appSentSum += ast.SentBytes
		appDeltaSum += aDeltaB
		appDropsSum += ast.Drops
		appOverlimitsSum += ast.Overlimits

		appEntries = append(appEntries, DataplaneAppClassEntry{
			AppID:             al.item.AppID,
			ClassID:           appCID,
			ParentClassID:     ast.ParentID,
			DownLimitMbps:     al.item.DownMbps,
			ClassPresent:      present && !mismatch,
			SentBytes:         ast.SentBytes,
			DeltaBytes:        aDeltaB,
			Drops:             ast.Drops,
			DeltaDrops:        aDeltaD,
			Overlimits:        ast.Overlimits,
			ObservedKbps:      aKbps,
			ObservedKbpsReady: aReady,
			Queue:             ast.Queue,
			Verdict:           aVerdict,
		})
	}

	// 若仅开启单应用限速而未开整机限速, 将单应用累计并入设备下行观测展示便于直观排障
	if !sp.limitEnabled && !sp.appQoS && len(appEntries) > 0 && !downClassPresent {
		downSt.SentBytes = appSentSum
		downDeltaBytes = appDeltaSum
		downSt.Drops = appDropsSum
		downSt.Overlimits = appOverlimitsSum
	}

	// 只比较启用的一侧。同窗口比较的前提是 TC 与设备计数器均有基线。
	if sp.appQoS {
		for tier := 1; tier <= 3; tier++ {
			id := fmt.Sprintf("1:%x", dpAppQosMinorBase+sp.markID*4+tier)
			if st, ok := downStats[id]; !ok || st.ParentID != classID {
				readHealth.qosMissing = true
			}
		}
	}
	wantDown := (sp.limitEnabled && sp.downMbps > 0) || sp.appQoS || sp.sqmEnabled || sp.delayEnabled
	wantUp := sp.limitEnabled && sp.upMbps > 0 && !policeActive
	measuredDown, measuredUp := uint64(0), uint64(0)
	devDeltaBytes := uint64(0)
	comparable := true
	if wantDown {
		measuredDown = downDeltaBytes
		d, ok := snaps.observeDeviceBytes(sensor, "rx", now, sp.downBytes)
		if downObsReady {
			devDeltaBytes += d
		}
		comparable = comparable && ok && downObsReady
	}
	if wantUp {
		measuredUp = upDeltaBytes
		u, ok := snaps.observeDeviceBytes(sensor, "tx", now, sp.upBytes)
		if upObsReady {
			devDeltaBytes += u
		}
		comparable = comparable && ok && upObsReady
	}
	if !wantDown && !wantUp {
		comparable = false
	}
	// 应用分类只覆盖目标流量。模拟丢包也会降低发送字节，两者都不能据此推断旁路。
	if sp.delayEnabled || sp.appQoS || len(sp.appLimits) > 0 {
		comparable = false
	}
	if !wantDown && !wantUp && activeApps == 0 && len(sp.appLimits) > 0 && !readHealth.appUnavailable {
		sp.pendingSync = true
	}
	readHealth.windowReady = (!wantDown || downObsReady) && (!wantUp || upObsReady) && (wantDown || wantUp || appsReady)
	readHealth.inWindow = true
	if readHealth.redirectMatches != nil {
		bpfMaps.IFBRedirectPrio2 = readHealth.redirectMatches(sp)
	}
	var captureRatio float64
	if comparable && devDeltaBytes > 0 {
		captureRatio = math.Round(min(1.0, float64(measuredDown+measuredUp)/float64(devDeltaBytes))*1000) / 1000
	}

	verdict, reasonCode, label, reason, advice, fix := dpComputeDeviceVerdictEx(
		hotspotActive,
		sp,
		readHealth,
		classID,
		downClassPresent,
		upClassPresent,
		downSt,
		upSt,
		measuredDown, measuredUp, devDeltaBytes, comparable, 0,
		anyAppMissing,
		anyAppHit,
		fwFlowMap,
		u32ClassSet,
		upFilterClassSet,
		policeActive,
		iptFilterV4,
		iptFilterV6,
		bpfMaps,
		offGuard,
		offloadRawState,
	)

	effDownMbps := 0.0
	effUpMbps := 0.0
	if sp.limitEnabled {
		effDownMbps = sp.downMbps
		effUpMbps = sp.upMbps
	}

	calibrated, percent := readHealth.calibration(effDownMbps)
	return DataplaneDeviceEntry{
		DownCalibratedKbps:    calibrated,
		DownScalePercent:      percent,
		DownQueue:             downSt.Queue,
		DownKernelCeilKbps:    downSt.CeilKbps,
		UpKernelCeilKbps:      upSt.CeilKbps,
		UpQueue:               upSt.Queue,
		DownObservedKbpsReady: downObsReady,
		UpObservedKbpsReady:   upObsReady,
		MAC:                   sp.mac,
		Name:                  sp.name,
		IP:                    sp.ip,
		Online:                sp.online,
		Blacklisted:           sp.blacklisted,
		MarkID:                sp.markID,
		MarkHex:               markHex,
		ClassID:               classID,
		DownLimitMbps:         effDownMbps,
		UpLimitMbps:           effUpMbps,
		AppQoS:                sp.appQoS,
		AppLimitsCount:        len(sp.appLimits),
		DevDeltaBytes:         devDeltaBytes,
		CaptureRatio:          captureRatio,
		DownSentBytes:         downSt.SentBytes,
		DownDeltaBytes:        downDeltaBytes,
		DownDrops:             downSt.Drops,
		DownDeltaDrops:        downDeltaDrops,
		DownOverlimits:        downSt.Overlimits,
		DownObservedKbps:      downObsKbps,
		UpSentBytes:           upSt.SentBytes,
		UpDeltaBytes:          upDeltaBytes,
		UpDrops:               upSt.Drops,
		UpDeltaDrops:          upDeltaDrops,
		UpOverlimits:          upSt.Overlimits,
		UpObservedKbps:        upObsKbps,
		Verdict:               verdict,
		Evidence:              dpEvidenceOf(sp, verdict),
		ReasonCode:            reasonCode,
		StatusLabel:           label,
		Reason:                reason,
		Advice:                advice,
		Fix:                   fix,
		AppClasses:            appEntries,
	}
}

func dpComputeDeviceVerdict(
	hotspotActive bool,
	sp dpControlledSpec,
	classID string,
	downClassPresent bool,
	upClassPresent bool,
	downSt TCClassStats,
	upSt TCClassStats,
	downDeltaBytes uint64,
	upDeltaBytes uint64,
	anyAppMissing bool,
	anyAppHit bool,
	clientHasTraffic bool,
	fwFlowMap map[string]uint32,
	u32ClassSet map[string]bool,
	upFilterClassSet map[string]bool,
	policeActive bool,
	iptFilterV4 string,
	iptFilterV6 string,
	bpfMaps DataplaneBPFMaps,
	offGuard DataplaneOffloadGuard,
	offloadRawState string,
) (verdict, label, reason, fix string) {
	var synthDevDelta uint64
	if clientHasTraffic {
		synthDevDelta = dpActiveTrafficBytes
	}
	v, _, lbl, rsn, _, fx := dpComputeDeviceVerdictEx(
		hotspotActive,
		sp,
		dpReadHealth{downHTBReadOK: true, tcFilterReadOK: true, iptFilterV4OK: true, iptFilterV6OK: true, iptFilterV6Applicable: true},
		classID,
		downClassPresent,
		upClassPresent,
		downSt,
		upSt,
		downDeltaBytes,
		upDeltaBytes,
		synthDevDelta,
		clientHasTraffic,
		0,
		anyAppMissing,
		anyAppHit,
		fwFlowMap,
		u32ClassSet,
		upFilterClassSet,
		policeActive,
		iptFilterV4,
		iptFilterV6,
		bpfMaps,
		offGuard,
		offloadRawState,
	)
	return v, lbl, rsn, fx
}

func dpComputeDeviceVerdictEx(
	hotspotActive bool,
	sp dpControlledSpec,
	readHealth dpReadHealth,
	classID string,
	downClassPresent bool,
	upClassPresent bool,
	downSt TCClassStats,
	upSt TCClassStats,
	downDeltaBytes uint64,
	upDeltaBytes uint64,
	devDeltaBytes uint64,
	hadPrevDevSnap bool,
	liveBps int64,
	anyAppMissing bool,
	anyAppHit bool,
	fwFlowMap map[string]uint32,
	u32ClassSet map[string]bool,
	upFilterClassSet map[string]bool,
	policeActive bool,
	iptFilterV4 string,
	iptFilterV6 string,
	bpfMaps DataplaneBPFMaps,
	offGuard DataplaneOffloadGuard,
	offloadRawState string,
) (verdict, reasonCode, label, reason, advice, fix string) {
	if !hotspotActive {
		return "idle", "", "热点未开启", "热点当前处于关闭状态，待热点激活后自动挂载内核 HTB 队列", "", ""
	}

	if readHealth.interfaceChanged {
		return "unavailable", "interface_changed", "接口已切换", "采样期间网络接口发生变化，请重新检验。", "", ""
	}
	if readHealth.rulesUnavailable {
		return "unavailable", "rules_unavailable", "配置不可读", "无法确认目标规则。", "", ""
	}
	// 黑名单阻断最高优先级裁决: 无论是否同时配置了 HTB 限速/QoS/单应用限速,
	// HNC_CTRL 在转发层直接丢弃/拒绝数据包(流量不会进入出口 HTB 队列), 优先核验双栈阻断规则!
	if sp.blacklisted {
		if !readHealth.iptFilterV4OK || (!readHealth.iptFilterV6OK && readHealth.iptFilterV6Applicable) {
			return "unavailable", "iptables_read_failed", "防火墙不可读",
				"无法读取内核 iptables/ip6tables 防火墙规则，暂无法核验黑名单阻断状态（严禁伪报空闲或生效）",
				"请确认后台服务具备完整 Root 权限并点击重新检验",
				"检查 Root 权限后重试数据面检验"
		}
		// HNC-02: 逐协议栈按规则行解析「链存在 + 已挂接 + 该 MAC 的全量阻断」。
		// 注释里的 MAC、其他链里的 MAC、只有 ACCEPT、只封一个协议、链未挂接都不算阻断;
		// 读取成功但只有默认链(没有 HNC_CTRL)同样不能算双栈生效。
		v4 := parseFWBlockVerdict(iptFilterV4, sp.mac)
		if !v4.Effective() {
			return "missing_rule", "blacklist_v4_missing", "阻断规则缺失",
				"设备处于黑名单，但 IPv4 侧未形成有效全量阻断：" + fwBlockWhy(v4) + "，点击立即重下发修复",
				"",
				"点击「重新下发规则」同步双栈黑名单防火墙链"
		}
		if readHealth.iptFilterV6Applicable {
			v6 := parseFWBlockVerdict(iptFilterV6, sp.mac)
			if !v6.Effective() {
				return "missing_rule", "blacklist_v6_missing", "IPv6 阻断缺失",
					"IPv4 黑名单已生效，但 IPv6 侧未形成有效全量阻断：" + fwBlockWhy(v6),
					"",
					"点击「重新下发规则」补齐 IPv6 黑名单规则"
			}
			// 保留旧 hit 值兼容 UI, 但用 reason_code / 文案明确证据等级: 只是规则就绪, 不是流量命中。
			return "hit", "blacklist_rules_ready", "黑名单阻断生效",
				"双栈防火墙 HNC_CTRL MAC 全量阻断规则已挂接就绪（iptables -S 只能证明规则就绪，真实流量命中需看规则计数器）",
				"", ""
		}
		why := readHealth.iptFilterV6SkipWhy
		if why == "" {
			why = "IPv6 侧不适用"
		}
		return "hit", "blacklist_v4_only", "黑名单阻断生效（仅 IPv4）",
			"IPv4 防火墙 HNC_CTRL MAC 全量阻断规则已挂接就绪；" + why + "，按单栈显示（规则就绪≠流量命中）",
			"", ""
	}

	if readHealth.devicesUnavailable {
		return "unavailable", "devices_unavailable", "设备表不可读", "暂时无法确认设备和地址归属。", "", ""
	}
	if sp.pendingSync || !sp.online {
		if sp.pendingSync {
			return "idle", "pending_sync", "等待同步", "规则已保存，等待客户端上线或队列恢复后同步。", "", ""
		}
		return "idle", "offline", "设备离线", "没有在线设备样本，重连后可重新核验。", "", ""
	}
	if sp.pendingUplink {
		return "unavailable", "uplink_pending", "上行待同步", "已保留原上行目标，当前只能核对下行。", "", ""
	}
	// 若内核 tc HTB 类或过滤器读取失败, 严禁假报 idle 或误报 missing!
	if !readHealth.downHTBReadOK || !readHealth.tcFilterReadOK {
		return "unavailable", "tc_read_failed", "流控队列不可读",
			"无法读取内核 tc 流控队列或过滤器状态，暂无法确认限速规则是否命中（严禁伪报空闲）",
			"请确认手机 Root 权限正常及内核支持 Netlink/tc 查询后重试",
			"检查系统权限后重新执行数据面检验"
	}

	needDownClass := (sp.limitEnabled && sp.downMbps > 0) || sp.appQoS || sp.sqmEnabled || sp.delayEnabled
	needUpClass := sp.limitEnabled && sp.upMbps > 0

	// 1. 检查 missing_class: 配置开启了限速但内核缺少对应 1:<cid> HTB 类
	if needDownClass && (classID == "" || !downClassPresent) {
		return "missing_class", "htb_down_class_missing", "内核队列缺失",
			"内核队列缺失（可能被系统 netd 重置），点击立即重下发修复",
			"",
			"点击「立即重下发修复」重建下行 HTB 队列与正交掩码分类器"
	}
	if needUpClass && !policeActive && (readHealth.upHTBUnreadable || readHealth.upFilterUnreadable || readHealth.ingressUnreadable) {
		return "unavailable", "tc_up_read_failed", "上行队列不可读",
			"无法读取内核上行流控队列，暂无法确认规则是否命中",
			"确认 IFB 接口和 tc 查询可用后再次检验", ""
	}
	if needUpClass && !upClassPresent && !policeActive {
		return "missing_class", "htb_up_class_missing", "上行队列缺失",
			"上行 ifb0 内核 HTB 队列及 ingress police 兜底均缺失（可能被系统重置），点击立即重下发修复",
			"",
			"点击「立即重下发修复」重建 ifb0 上行队列与 clsact prio 2 重定向"
	}
	if anyAppMissing {
		return "missing_class", "htb_app_class_missing", "应用子类缺失",
			"单应用限速配置已开启，但内核缺少对应 1:900x HTB 子类（可能被系统 netd 重置），点击立即重下发修复",
			"",
			"点击「立即重下发修复」重新同步单应用限速 HTB 子类与 IP 映射"
	}

	if readHealth.qosMissing {
		return "missing_class", "qos_child_missing", "优先级子类缺失", "已配置应用优先级，三档队列未完整关联到该设备。", "", "重新同步应用队列"
	}
	if readHealth.appMismatch {
		return "missing_rule", "htb_app_mismatch", "应用限速不一致", "应用子类的父队列或带宽上限与配置不符。", "", "重新同步应用限速"
	}
	if readHealth.appUnavailable {
		return "unavailable", "tc_app_unavailable", "应用限速不可核验", "未读到完整的应用队列计数与速率。", "", ""
	}
	hasFW := fwFlowMap[classID] != 0 && fwFlowMap[classID] == dpMarkForDevice(sp.markID, classID, nil)
	if needDownClass && !hasFW && !u32ClassSet[classID] {
		return "missing_rule", "tc_down_filter_missing", "下行过滤器缺失", "未找到当前设备到 " + classID + " 的有效下行分类规则。", "", "重新同步下行分类规则"
	}
	upFiltered := upFilterClassSet[classID]
	if needUpClass && !policeActive && !upFiltered {
		return "missing_rule", "tc_up_filter_missing", "上行过滤器缺失", "未找到当前设备的有效 IFB 分类规则。", "", "重新同步上行分类规则"
	}
	if needUpClass && !policeActive && !bpfMaps.IFBRedirectPrio2 {
		return "missing_rule", "tc_up_redirect_missing", "上行重定向缺失", "当前热点没有指向 ifb0 的有效重定向。", "", "请核验上行链路"
	}
	if code, unknown := dpLeafVerdict(sp, readHealth, classID, bpfMaps.IFBRedirectPrio2, upClassPresent, upFiltered); code != "" {
		if code == "netem_down_only" || code == "sqm_down_only" {
			return "unavailable", code, "仅确认下行", "下行队列可核验，上行暂不可确认。", "", ""
		}
		if unknown {
			return "unavailable", code, "叶子队列不可核验", "未读到核验弱网或低延迟参数所需的完整信息。", "", ""
		}
		return "missing_rule", code, "叶子队列与目标不符", "实际队列类型、方向或参数与所选弱网或低延迟配置不一致。", "", "重新同步设备队列"
	}
	if sp.limitEnabled {
		if sp.downMbps > 0 && downSt.CeilKbps == 0 || sp.upMbps > 0 && !policeActive && upSt.CeilKbps == 0 {
			return "unavailable", "tc_rate_unavailable", "速率不可读", "内核未返回完整的带宽上限，无法核验。", "", ""
		}
		if sp.downMbps > 0 {
			want := sp.downMbps
			calibrated, percent := readHealth.calibration(want)
			if percent != 0 {
				want = float64(calibrated) / 1000
			}
			if !dpClassRateMatches(downSt.CeilKbps, want) {
				msg := fmt.Sprintf("目标 %.3f Mbps，队列上限 %d kbit/s。", sp.downMbps, downSt.CeilKbps)
				if percent != 0 {
					msg = fmt.Sprintf("目标 %.3f Mbps，按 %d%% 校准为 %d kbit/s，队列上限 %d kbit/s。", sp.downMbps, percent, calibrated, downSt.CeilKbps)
				}
				return "missing_rule", "htb_down_rate_mismatch", "下行速率不符", msg, "", "重新下发限速规则"
			}
		}
		if sp.upMbps > 0 && !policeActive && !dpClassRateMatches(upSt.CeilKbps, sp.upMbps) {
			return "missing_rule", "htb_up_rate_mismatch", "上行速率不符", fmt.Sprintf("目标 %.3f Mbps，队列上限 %d kbit/s。", sp.upMbps, upSt.CeilKbps), "", "重新下发限速规则"
		}
	}
	if (needDownClass && downSt.BytesUnavailable) || (needUpClass && !policeActive && upSt.BytesUnavailable) {
		return "unavailable", "tc_counter_unavailable", "计数不可读", "当前队列没有提供字节计数，无法确认命中。", "", ""
	}
	if policeActive && needUpClass {
		return "unavailable", "police_counter_unavailable", "上行规则已核对", "已核对本设备的上行 police 地址和速率，无法从 HTB 获取上行命中计数。", "", ""
	}
	if readHealth.inWindow && !readHealth.windowReady {
		return "idle", "baseline", "正在采样", "当前只有累计值或计数刚重置，请保持传输并再次检验。", "", ""
	}
	delta := downDeltaBytes + upDeltaBytes
	if hadPrevDevSnap && devDeltaBytes >= dpBypassWindowMinBytes && float64(delta) < float64(devDeltaBytes)*dpBypassCaptureMinRatio {
		rc := "hw_offload_bypass"
		if bpfMaps.TetherBPFDetected {
			rc = "tether_bpf_bypass"
		}
		return "bypass", rc, "队列计数偏低", fmt.Sprintf("本窗口设备 %s，队列 %s（%.1f%%）。%s", formatDPBytesMB(devDeltaBytes), formatDPBytesMB(delta), float64(delta)*100/float64(devDeltaBytes), dpBypassDualPathAdvice), dpBypassDualPathAdvice, ""
	}
	if delta > 0 || anyAppHit {
		if anyAppHit && delta == 0 {
			return "hit", "", "应用队列命中", "本次采样窗口有应用队列计数增长。", "", ""
		}
		return "hit", "", "队列命中", fmt.Sprintf("本次采样窗口所核验方向的队列增长 %s。实际吞吐须实测。", formatDPBytesMB(delta)), "", ""
	}
	return "idle", "", "本窗口空闲", "当前窗口未观察到目标队列的发送字节增长。", "", ""
}

func dpBuildSummary(hotspotActive bool, readHealth dpReadHealth, devs []DataplaneDeviceEntry, hitCnt, idleCnt, unavailCnt, errCnt int) DataplaneSummary {
	total := len(devs)
	if readHealth.rulesUnavailable || readHealth.appsUnavailable || readHealth.interfaceChanged {
		code, msg := "rules_unavailable", "设备或应用规则无法读取，请核验配置。"
		if readHealth.interfaceChanged {
			code, msg = "interface_changed", "采样期间网络接口发生变化，请重新检验。"
		}
		return DataplaneSummary{OverallStatus: "unavailable", ReasonCode: code, Headline: msg, ControlledDevices: total}
	}
	readyCnt := 0
	for _, d := range devs {
		if d.Evidence == dpEvidenceRuleReady && d.Verdict == "hit" {
			readyCnt++
		}
	}
	hitCnt -= readyCnt
	if !hotspotActive {
		return DataplaneSummary{
			ControlledDevices: total,
			RuleReadyCount:    readyCnt, HittingCount: hitCnt,
			IdleCount:            idleCnt,
			UnavailableCount:     unavailCnt,
			BypassOrMissingCount: errCnt,
			OverallStatus:        "idle",
			Headline:             "热点当前未开启，开启热点后可实时核验内核 HTB 限速队列命中计数",
		}
	}
	if !readHealth.downHTBReadOK && total == 0 {
		return DataplaneSummary{
			ControlledDevices: 0,
			UnavailableCount:  1,
			OverallStatus:     "unavailable",
			ReasonCode:        "tc_read_failed",
			Headline:          "无法读取内核 tc 流控队列状态，请确认 Root 权限与内核 Netlink 支持",
		}
	}
	if total == 0 {
		return DataplaneSummary{
			ControlledDevices: 0,
			OverallStatus:     "ok",
			Headline:          "热点运行中，当前未配置受控限速、应用 QoS 或黑名单设备",
		}
	}
	if errCnt > 0 {
		bypassCode := ""
		for _, d := range devs {
			if d.Verdict == "bypass" || d.Verdict == "bypass_offload" {
				bypassCode = d.ReasonCode
				if bypassCode == "" {
					bypassCode = "hw_offload_bypass"
				}
				break
			}
		}
		if bypassCode != "" {
			return DataplaneSummary{
				ControlledDevices: total,
				RuleReadyCount:    readyCnt, HittingCount: hitCnt,
				IdleCount:            idleCnt,
				UnavailableCount:     unavailCnt,
				BypassOrMissingCount: errCnt,
				OverallStatus:        "fail",
				ReasonCode:           bypassCode,
				Headline:             dpBypassDualPathAdvice,
				Advice:               dpBypassDualPathAdvice,
			}
		}
		return DataplaneSummary{
			ControlledDevices: total,
			RuleReadyCount:    readyCnt, HittingCount: hitCnt,
			IdleCount:            idleCnt,
			UnavailableCount:     unavailCnt,
			BypassOrMissingCount: errCnt,
			OverallStatus:        "warn",
			ReasonCode:           "missing_rule_or_class",
			Headline:             fmt.Sprintf("%d 台受控设备的实际规则或队列参数与目标不一致，请查看明细", errCnt),
		}
	}
	if unavailCnt > 0 {
		rc := "dataplane_read_failed"
		for _, d := range devs {
			if d.Verdict == "unavailable" && d.ReasonCode != "" {
				rc = d.ReasonCode
				break
			}
		}
		return DataplaneSummary{
			ControlledDevices: total,
			RuleReadyCount:    readyCnt, HittingCount: hitCnt,
			IdleCount:            idleCnt,
			UnavailableCount:     unavailCnt,
			BypassOrMissingCount: 0,
			OverallStatus:        "unavailable",
			ReasonCode:           rc,
			Headline:             fmt.Sprintf("无法读取 %d 台受控设备的内核流控或防火墙状态，暂不能确认限速生效情况", unavailCnt),
		}
	}
	if hitCnt+readyCnt > 0 {
		return DataplaneSummary{
			ControlledDevices: total,
			RuleReadyCount:    readyCnt, HittingCount: hitCnt,
			IdleCount:            idleCnt,
			BypassOrMissingCount: 0,
			OverallStatus:        "ok",
			Headline:             fmt.Sprintf("%d 台队列计数增长，%d 台黑名单规则已就绪，%d 台处于空闲或等待状态", hitCnt, readyCnt, idleCnt),
		}
	}
	return DataplaneSummary{
		ControlledDevices: total,
		RuleReadyCount:    readyCnt, HittingCount: 0,
		IdleCount:            idleCnt,
		BypassOrMissingCount: 0,
		OverallStatus:        "idle",
		Headline:             fmt.Sprintf("%d 台受控设备处于空闲、离线或等待采样状态", total),
	}
}

// ── BPF Map、clsact/ifb0 优先级、CONNMARK 高位掩码与 Offload 解析器 ────

// dpDetectSystemTetherBPF 检测系统是否存在 /sys/fs/bpf/tether_* 或 /sys/fs/bpf/tethering/map_offload_tether_* 加速映射。
func dpDetectSystemTetherBPF(env *dpVerifyEnv) bool {
	if env == nil || env.Exists == nil {
		return false
	}
	cands := []string{
		env.BPFTetherLimitPin,
		"/sys/fs/bpf/tether_limit_map",
		"/sys/fs/bpf/tether_downstream6_map",
		"/sys/fs/bpf/tether_downstream4_map",
		"/sys/fs/bpf/tethering/map_offload_tether_limit_map",
		"/sys/fs/bpf/tethering/map_offload_tether_downstream6_map",
		"/sys/fs/bpf/tethering/map_offload_tether_downstream4_map",
		"/sys/fs/bpf/map_offload_tether_downstream6_map",
	}
	for _, p := range cands {
		if p != "" && env.Exists(p) {
			return true
		}
	}
	return false
}

// dpInspectBPFMaps 读取 hnc_clsact_ctl check、BPF 映射真实条目数与 prio 1/prio 2 分离状态。
// 铁律: 严禁拿规则配置文件条数冒充内核 BPF 条目数! 不可读时如实置 BpfMapReadable: false。
func dpInspectBPFMaps(
	env *dpVerifyEnv,
	iface string,
	hotspotActive bool,
	tcIngressFilters string,
	_ DataplaneOffloadGuard,
) DataplaneBPFMaps {
	out := DataplaneBPFMaps{TetherBPFDetected: dpDetectSystemTetherBPF(env), ClsactReason: "not_applicable"}
	if env.BPFTetherLimitPin != "" && env.Exists != nil && env.Exists(env.BPFTetherLimitPin) {
		out.TetherBPFDetected = true
		if b, err := env.ReadFile(env.BPFTetherLimitPin); err == nil {
			_, out.TetherLimitZeroed, out.TetherLimitReadable = parseTetherLimitMapZeroed(string(b))
		}
	}
	if !hotspotActive {
		return out
	}
	// 仅凭优先级为 1 的入站过滤器，无法确认出站挂钩或映射绑定。
	_, out.IFBRedirectPrio2 = parseIngressPrioLayout(tcIngressFilters)
	ctl, m := clsactProbe(env, iface, false)
	out.ClsactCheckAvailable = ctl.Available
	out.ClsactAttached = ctl.OK
	out.ClsactReason = ctl.Reason
	if m["tether_bpf_present"] == true {
		out.TetherBPFDetected = true
	}
	if n, ok := clsactCount(m["tether_flow_entries"], 1<<31-1); ok && m["tether_flow_visible"] == true {
		out.TetherFlowEntries = n
	}
	if zero, exists := m["tether_limit_zeroed"]; exists {
		entries, ok := clsactCount(m["tether_limit_entries"], 256)
		nonzero, nok := clsactCount(m["tether_limit_nonzero"], 256)
		valid := ok && nok && nonzero <= entries && zero == (entries > 0 && nonzero == 0)
		// 报告为空、内容矛盾或字段不全时，无法确认卸载受到抑制。
		out.TetherLimitZeroed = valid && zero == true && (!out.TetherLimitReadable || out.TetherLimitZeroed)
		out.TetherLimitReadable = valid
	}
	macCount, macOK := clsactCount(m["mac_entries"], 256)
	ipCount, ipOK := clsactCount(m["ip_entries"], 256)
	if m != nil {
		macOK = macOK && m["mac_map"] == true
		ipOK = ipOK && m["map"] == true
	} else {
		// 完整的文本转储只能证明映射可读，不能证明程序已挂载。
		macCount, macOK = dpCountPinnedMapEntries(env, env.BPFMACMapPin)
		ipCount, ipOK = dpCountPinnedMapEntries(env, env.BPFIPMapPin)
	}
	if macOK {
		out.MACMarkEntries = macCount
	}
	if ipOK {
		out.IPMarkEntries = ipCount
	}
	out.BpfMapReadable = macOK && ipOK && (m == nil || m["bpf_map_readable"] == true)
	if n, ok := clsactCount(m["app_policy_entries"], 1<<31-1); ok && m["app_policy_map"] == true {
		out.AppPolicyEntries = n
	} else if n, ok := dpCountPinnedMapEntries(env, dpBPFAppPolicyPath); ok {
		out.AppPolicyEntries = n
	}
	return out
}

func dpCountPinnedMapEntries(env *dpVerifyEnv, pinPath string) (int, bool) {
	if env == nil || pinPath == "" || env.Exists == nil || !env.Exists(pinPath) {
		return 0, false
	}
	if env.ReadFile != nil {
		if b, err := env.ReadFile(pinPath); err == nil {
			return countBPFMapTextEntries(string(b))
		}
	}
	return 0, false
}

func countBPFMapTextEntries(raw string) (int, bool) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") {
		var arr []map[string]any
		if json.Unmarshal([]byte(trimmed), &arr) != nil {
			return 0, false
		}
		for _, entry := range arr {
			if entry["key"] == nil || entry["value"] == nil {
				return 0, false
			}
		}
		return len(arr), true
	}
	count := 0
	for _, ln := range strings.Split(trimmed, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		pos := strings.LastIndexByte(ln, ':')
		if pos < 1 {
			return 0, false
		}
		if _, err := strconv.ParseUint(strings.TrimSpace(ln[pos+1:]), 0, 32); err != nil {
			return 0, false
		}
		count++
	}
	return count, count > 0
}

// parseTetherLimitMapZeroed 解析 /sys/fs/bpf/tethering/map_offload_tether_limit_map 文本转储。
// 兼容 AOSP BTF pretty-print (`20: 0`, `20: {0}`, `20: 18446744073709551615`) 及 bpftool JSON 数组。
func parseTetherLimitMapZeroed(raw string) (entries int, allZero, parsed bool) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return 0, false, false
	}
	seen := make(map[uint64]bool)
	allZero = true
	if strings.HasPrefix(text, "[") {
		var arr []map[string]any
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		if dec.Decode(&arr) != nil || len(arr) > 256 || strings.TrimSpace(text[dec.InputOffset():]) != "" {
			return 0, false, false
		}
		for _, elem := range arr {
			key, ok := dpUnsignedMapValue(elem["key"], 32)
			value, vok := dpUnsignedMapValue(elem["value"], 64)
			if !ok || !vok || seen[key] {
				return 0, false, false
			}
			seen[key] = true
			allZero = allZero && value == 0
		}
		return len(arr), len(arr) > 0 && allZero, true
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, found := strings.Cut(line, ":")
		key, err := strconv.ParseUint(strings.TrimSpace(k), 10, 32)
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") {
			v = strings.TrimSpace(v[1 : len(v)-1])
		}
		val, verr := strconv.ParseUint(v, 0, 64)
		if !found || err != nil || verr != nil || seen[key] || entries >= 256 {
			return 0, false, false
		}
		seen[key] = true
		entries++
		allZero = allZero && val == 0
	}
	return entries, entries > 0 && allZero, entries > 0
}

// bpftool 可输出标量或字节数组。本模块支持的两种 Android ABI
// 均按小端序存储整数，包括 64 位网络共享配额。
func dpUnsignedMapValue(v any, bits int) (uint64, bool) {
	switch x := v.(type) {
	case json.Number:
		n, err := strconv.ParseUint(x.String(), 10, bits)
		return n, err == nil
	case string:
		n, err := strconv.ParseUint(strings.TrimSpace(x), 0, bits)
		return n, err == nil
	case []any:
		if bits == 8 || len(x) != bits/8 {
			return 0, false
		}
		var word uint64
		for i, b := range x {
			n, ok := dpUnsignedMapValue(b, 8)
			if !ok {
				return 0, false
			}
			word |= n << (8 * i)
		}
		return word, true
	}
	return 0, false
}

// parseIngressPrioLayout 解析 `tc filter show dev <iface> ingress`, 验证:
//   - prio/pref 1 挂载了 bpf 打标程序
//   - prio/pref 2 挂载了 ifb0 mirred 重定向
func parseIngressPrioLayout(out string) (hasBPFPrio1 bool, hasIFBPrio2 bool) {
	for _, entry := range dpFilterStart.Split(strings.ToLower(out), -1) {
		normalized := " filter " + strings.Join(strings.Fields(entry), " ") + " "
		if strings.Contains(normalized, " chain ") && !strings.Contains(normalized, " chain 0 ") {
			continue
		}
		p := extractTCPrio(normalized)
		if p == 1 && strings.Contains(normalized, " bpf ") && strings.Contains(normalized, " hnc_clsact ") && strings.Contains(normalized, " direct-action ") {
			hasBPFPrio1 = true
		}
		if p == 2 && (strings.Contains(normalized, " protocol all ") || strings.Contains(normalized, " protocol ip ")) &&
			(strings.Contains(normalized, " matchall ") || strings.Contains(normalized, " u32 ")) &&
			(strings.Contains(normalized, " mirred (egress redirect to device ifb0)") || strings.Contains(normalized, " mirred egress redirect dev ifb0 ")) {
			hasIFBPrio2 = true
		}
	}
	return
}

func extractTCPrio(line string) int {
	fs := strings.Fields(line)
	for i := 0; i+1 < len(fs); i++ {
		if fs[i] == "pref" || fs[i] == "prio" {
			n, err := strconv.Atoi(fs[i+1])
			if err == nil {
				return n
			}
		}
	}
	return 0
}

var (
	iptXMarkRE  = regexp.MustCompile(`--set-x?mark\s+(0x[0-9a-fA-F]+|\d+)(?:/(0x[0-9a-fA-F]+|\d+))?`)
	iptNFMaskRE = regexp.MustCompile(`--(?:nfmask|ctmask)\s+(0x[0-9a-fA-F]+|\d+)`)
	tcFWLineRE  = regexp.MustCompile(`(?:\bfw\b[^\n]*?\bhandle\s+(0x[0-9a-fA-F]+|\d+)(?:/(0x[0-9a-fA-F]+|\d+))?\s+(?:fw\s+)?(?:classid|flowid)\s+(\d+:[0-9a-fA-F]+)|\bhandle\s+(0x[0-9a-fA-F]+|\d+)(?:/(0x[0-9a-fA-F]+|\d+))?\s+fw\s+(?:classid|flowid)\s+(\d+:[0-9a-fA-F]+))`)
	tcFlowIDRE  = regexp.MustCompile(`(?:classid|flowid)\s+(\d+:[0-9a-fA-F]+)`)
)

func extractTCFWMatch(m []string) (handleStr, maskStr, classID string) {
	if len(m) >= 4 && m[1] != "" {
		return m[1], m[2], m[3]
	}
	if len(m) >= 7 && m[4] != "" {
		return m[4], m[5], m[6]
	}
	return "", "", ""
}

// checkNetdLow16Protection 校验 HNC 的 CONNMARK/MARK 规则是否严格限制在高 16 位 0xffff0000,
// 确保未污染低 16 位 0x0000ffff (Android netd netId / VPN 路由标记)。
func checkNetdLow16Protection(iptMangleV4, iptMangleV6, tcEgressFilters string) (string, bool) {
	checkRules := func(text string) bool {
		for _, ln := range strings.Split(text, "\n") {
			if !strings.Contains(ln, "HNC_") {
				continue
			}
			if m := iptXMarkRE.FindStringSubmatch(ln); len(m) >= 2 {
				val64, err1 := strconv.ParseUint(m[1], 0, 32)
				if err1 != nil {
					continue
				}
				var mask32 uint32 = uint32(0xffffffff)
				if len(m) >= 3 && m[2] != "" {
					m64, err2 := strconv.ParseUint(m[2], 0, 32)
					if err2 == nil {
						mask32 = uint32(m64)
					}
				}
				val32 := uint32(val64)
				if (mask32&dpNetdLow16Mask32) != 0 || (val32&dpNetdLow16Mask32) != 0 {
					return false
				}
			}
			if strings.Contains(ln, "--restore-mark") || strings.Contains(ln, "--save-mark") {
				matches := iptNFMaskRE.FindAllStringSubmatch(ln, -1)
				if len(matches) == 0 {
					return false // 未指定 nfmask/ctmask 默认是 0xffffffff, 会覆盖低 16 位 netd netId!
				}
				for _, mm := range matches {
					m64, err := strconv.ParseUint(mm[1], 0, 32)
					if err == nil && (uint32(m64)&dpNetdLow16Mask32) != 0 {
						return false
					}
				}
			}
		}
		return true
	}

	if !checkRules(iptMangleV4) || !checkRules(iptMangleV6) {
		return dpMarkLayoutLegacy, false
	}
	// 同时检查 tc fw 过滤器 handle 掩码是否触碰低 16 位
	for _, m := range tcFWLineRE.FindAllStringSubmatch(tcEgressFilters, -1) {
		hStr, maskStr, _ := extractTCFWMatch(m)
		if hStr == "" {
			continue
		}
		h64, err := strconv.ParseUint(hStr, 0, 32)
		if err == nil && (uint32(h64)&dpNetdLow16Mask32) != 0 {
			return dpMarkLayoutLegacy, false
		}
		if maskStr != "" {
			mask64, err2 := strconv.ParseUint(maskStr, 0, 32)
			if err2 == nil && (uint32(mask64)&dpNetdLow16Mask32) != 0 {
				return dpMarkLayoutLegacy, false
			}
		}
	}
	return dpMarkLayoutV540, true
}

func parseTCFWFilterHandles(tcOut string) map[string]uint32 {
	out := make(map[string]uint32)
	for _, m := range tcFWLineRE.FindAllStringSubmatch(tcOut, -1) {
		hStr, _, cid := extractTCFWMatch(m)
		if hStr == "" || cid == "" {
			continue
		}
		h64, err := strconv.ParseUint(hStr, 0, 32)
		if err == nil {
			out[tcstats.NormalizeClassID(cid)] = uint32(h64)
		}
	}
	return out
}

func parseTCFilterFlowIDs(tcOut string) map[string]bool {
	out := make(map[string]bool)
	for _, m := range tcFlowIDRE.FindAllStringSubmatch(tcOut, -1) {
		if len(m) >= 2 {
			out[tcstats.NormalizeClassID(m[1])] = true
		}
	}
	return out
}

func dpSlowpathActiveFromGuardMap(m map[string]interface{}) bool {
	if len(m) == 0 {
		return false
	}
	if dpJSONBool(m["slowpath_active"]) {
		return true
	}
	if rawSP, exists := m["slowpath"]; exists && rawSP != nil {
		switch v := rawSP.(type) {
		case string:
			sp := strings.ToLower(strings.TrimSpace(v))
			switch sp {
			case "":
				// fall through to fallback_active
			case "unavailable", "error", "false", "0", "off", "n/a", "empty":
				return false
			default:
				return dpParamTruthy(sp)
			}
		default:
			return dpJSONBool(rawSP)
		}
	}
	return false
}

func dpInspectOffloadGuard(env *dpVerifyEnv) (DataplaneOffloadGuard, string) {
	return dpParseOffloadGuard(env, dpReadJSONMap(env, filepath.Join(env.HNCDir, "run", "offload_guard.json")))
}
func dpGuardForWindow(env *dpVerifyEnv, iface string, active bool) (DataplaneOffloadGuard, string) {
	m := readOffloadGuard(env.HNCDir)
	og, state := dpParseOffloadGuard(env, m)
	if !active || m["generation_current"] != true || !offloadFreshAt(m, iface, !active, offloadSampleTTL, env.Now()) {
		return DataplaneOffloadGuard{Mode: og.Mode, HWNAT: "unknown", Stale: true}, "UNKNOWN"
	}
	if state == "ACTIVE" && m["sample_available"] != true {
		state = "UNKNOWN"
	}
	if m["hwnat"] == nil {
		og.HWNAT = "unknown"
	}
	og.SlowpathActive = offloadIntervening(m) && m["slowpath"] == "ok"
	og.TetherOffloadDisabled = og.TetherOffloadDisabled && m["tether_setting_known"] == true
	return og, state
}
func dpParseOffloadGuard(env *dpVerifyEnv, m map[string]any) (DataplaneOffloadGuard, string) {
	mode := strings.ToLower(strings.TrimSpace(dpJSONString(m["mode"])))
	if mode == "" && env != nil && env.HNCDir != "" {
		if rm := dpReadJSONMap(env, filepath.Join(env.HNCDir, "data", "rules.json")); len(rm) > 0 {
			mode = clsactModeFromRules(rm)
		}
	}
	hwnat := strings.TrimSpace(dpJSONString(m["hwnat"]))
	if hwnat == "" {
		mtk := dpReadJSONMap(env, filepath.Join(env.HNCDir, "run", "mtk_hwnat.json"))
		hwnat = strings.TrimSpace(dpJSONString(mtk["action"]))
		if hwnat == "" {
			hwnat = strings.TrimSpace(dpJSONString(mtk["state"]))
		}
	}
	if hwnat == "" {
		hwnat = "none"
	}
	slowpath := dpSlowpathActiveFromGuardMap(m)
	tetherOff := dpJSONBool(m["tether_offload_disabled"])
	rawState := strings.ToUpper(strings.TrimSpace(dpJSONString(m["offload_state"])))
	return DataplaneOffloadGuard{
		Mode:                  mode,
		SlowpathActive:        slowpath,
		TetherOffloadDisabled: tetherOff,
		HWNAT:                 hwnat,
	}, rawState
}

// 核对 ./bin/quic_block_sync.sh 安装的全局链及其挂接规则。
// 配置开关和其他链中提到 443 端口的规则均不能替代这项检查。
// 检查结果不代表实际流量命中情况或硬件转发行为。
func dpCheckIPv6QUICControlled(readable bool, table, iface string) bool {
	if !readable || !isValidHotspotIfaceName(iface) {
		return false
	}
	defined, linked, rule := false, false, false
	for _, ln := range strings.Split(table, "\n") {
		fields := strings.Fields(ln)
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "-N" && fields[1] == "HNC_QUIC" && len(fields) == 2 {
			defined = true
			continue
		}
		if fields[0] != "-A" {
			continue
		}
		switch fields[1] {
		case "FORWARD":
			if linked {
				continue
			}
			f := fields[2:]
			if len(f) == 4 && f[0] == "-i" && f[1] == iface {
				f = f[2:]
			}
			if len(f) == 2 && f[0] == "-j" {
				switch f[1] {
				case "HNC_QUIC":
					linked = true
				case "ACCEPT", "RETURN", "DROP", "REJECT":
					return false
				}
			}
		case "HNC_QUIC":
			if rule {
				continue
			}
			if len(fields) < 10 || fields[2] != "-i" || fields[3] != iface || fields[4] != "-p" || fields[5] != "udp" {
				return false
			}
			f := fields[6:]
			if f[0] == "-m" && f[1] == "udp" {
				f = f[2:]
			}
			if len(f) < 4 || f[0] != "--dport" || f[1] != "443" || f[2] != "-j" {
				return false
			}
			switch strings.Join(f[3:], " ") {
			case "DROP", "REJECT", "REJECT --reject-with icmp6-port-unreachable":
				rule = true
			default:
				return false
			}
		}
	}
	return defined && linked && rule
}

// ── 辅助映射与格式化纯函数 ────────────────────────────────────────────

func dpClassIDForMark(mid int) string {
	minor, err := htbClassMinorForMid(mid)
	if err != nil || minor == 0 {
		return ""
	}
	return formatTCHandle(rtnlHtbRootMaj | uint32(minor))
}

func dpMarkForDevice(mid int, classID string, fwFlowMap map[string]uint32) uint32 {
	if classID != "" {
		if liveMark, ok := fwFlowMap[classID]; ok && liveMark != 0 {
			return liveMark
		}
	}
	if mid < 1 || mid > 99 {
		return 0
	}
	// v5.40.0 正交高位编码: 0x00800000 | (mid << 16), 掩码 0x00ff0000, 严禁触碰低 16 位 netd netId
	return (dpV540DevMarkBase | (uint32(mid) << DefaultDevMarkShift)) & DefaultDevMarkMask
}

func dpLookupDeviceHTBStats(stats map[string]TCClassStats, classID string, mid int, includeAppQoSChildren bool) (TCClassStats, bool) {
	if classID == "" || len(stats) == 0 {
		return TCClassStats{}, false
	}
	st, ok := stats[classID]
	if !ok {
		return TCClassStats{}, false
	}

	// 若设备开启了三档应用感知 QoS(1:a000 + mid*4 + 1..3), 聚合叶子子类丢包与超限计数防漏计
	if includeAppQoSChildren && mid > 0 {
		var childSent, childPkts, childDrops, childOverlimits uint64
		for tier := 1; tier <= 3; tier++ {
			cID := fmt.Sprintf("1:%x", dpAppQosMinorBase+mid*4+tier)
			if cst, cok := stats[cID]; cok && cst.ParentID == classID {
				childSent += cst.SentBytes
				childPkts += cst.SentPkts
				childDrops += cst.Drops
				childOverlimits += cst.Overlimits
			}
		}
		if st.SentBytes == 0 && childSent > 0 {
			st.SentBytes = childSent
			st.SentPkts = childPkts
		}
		if childDrops > st.Drops {
			st.Drops = childDrops
		}
		if childOverlimits > st.Overlimits {
			st.Overlimits = childOverlimits
		}
	}
	return st, true
}

func formatDPBytesMB(b uint64) string {
	const mb = 1024.0 * 1024.0
	if b == 0 {
		return "0.00 MB"
	}
	val := float64(b) / mb
	if val < 0.01 {
		return fmt.Sprintf("%.1f KB", float64(b)/1024.0)
	}
	return fmt.Sprintf("%.2f MB", val)
}

func dpReadJSONMap(env *dpVerifyEnv, path string) map[string]interface{} {
	if env == nil || env.ReadFile == nil {
		return map[string]interface{}{}
	}
	b, err := env.ReadFile(path)
	if err != nil || len(b) == 0 {
		return map[string]interface{}{}
	}
	var m map[string]interface{}
	if json.Unmarshal(b, &m) != nil || m == nil {
		return map[string]interface{}{}
	}
	return m
}

func dpLookupCaseInsensitiveObj(m map[string]interface{}, mac string) map[string]interface{} {
	if len(m) == 0 {
		return map[string]interface{}{}
	}
	if v, ok := m[mac].(map[string]interface{}); ok && v != nil {
		return v
	}
	upper := strings.ToUpper(mac)
	if v, ok := m[upper].(map[string]interface{}); ok && v != nil {
		return v
	}
	for k, raw := range m {
		if strings.EqualFold(k, mac) {
			if v, ok := raw.(map[string]interface{}); ok && v != nil {
				return v
			}
		}
	}
	return map[string]interface{}{}
}

func dpLookupDeviceName(namesMap, devObj map[string]interface{}, mac string) string {
	for _, key := range []string{mac, strings.ToUpper(mac)} {
		if nm := strings.TrimSpace(dpJSONString(namesMap[key])); nm != "" {
			return nm
		}
	}
	for k, v := range namesMap {
		if strings.EqualFold(k, mac) {
			if nm := strings.TrimSpace(dpJSONString(v)); nm != "" {
				return nm
			}
		}
	}
	for _, field := range []string{"name", "hostname", "vendor"} {
		nm := strings.TrimSpace(dpJSONString(devObj[field]))
		if nm != "" && !strings.EqualFold(nm, "null") && !strings.EqualFold(nm, "unknown") && nm != "*" {
			return nm
		}
	}
	return mac
}

func dpInferDeviceOnline(devObj map[string]interface{}, nowUnix int64) bool {
	ip := strings.TrimSpace(dpJSONString(devObj["ip"]))
	switch strings.ToUpper(strings.TrimSpace(dpJSONString(devObj["state"]))) {
	case "FAILED", "OFFLINE", "INCOMPLETE":
		return false
	}
	return isDeviceEntryOnline(devObj, ip, nowUnix, false)
}

func dpJSONBool(v interface{}) bool {
	switch tv := v.(type) {
	case bool:
		return tv
	case float64:
		return tv != 0
	case string:
		return dpParamTruthy(tv)
	}
	return false
}

func dpJSONFloat(v interface{}) float64 {
	switch tv := v.(type) {
	case json.Number:
		f, err := tv.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0
		}
		return f
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0
		}
		return tv
	case int:
		return float64(tv)
	case int64:
		return float64(tv)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(tv), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0
		}
		return f
	}
	return 0
}

func dpJSONUint64(v interface{}) uint64 {
	switch tv := v.(type) {
	case float64:
		if tv <= 0 || math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0
		}
		return uint64(tv)
	case uint64:
		return tv
	case int64:
		if tv <= 0 {
			return 0
		}
		return uint64(tv)
	case string:
		u, err := strconv.ParseUint(strings.TrimSpace(tv), 10, 64)
		if err != nil {
			return 0
		}
		return u
	}
	return 0
}

func dpJSONString(v interface{}) string {
	switch tv := v.(type) {
	case string:
		return tv
	case float64:
		return strconv.FormatFloat(tv, 'f', -1, 64)
	}
	return ""
}

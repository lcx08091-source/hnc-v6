// Package output - state.go: rc29 Writer + dpi_state.json schema.
//
// rc29 schema version = "2.0". Output is a strict superset of rc28.1.1's
// fields: every field rc28.1.1 wrote is still written by rc29 (sometimes
// as zero/empty values when the feature is not active yet), so WebUI built
// against rc28.1.1 keeps working without modification.

package output

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hnc.io/dpid/runfs"
)

// SchemaVersion is bumped to 2.0 because rc29 added several arrays
// (sub_categories, top_fingerprints) and several per-client byte counters.
const SchemaVersion = "2.0"

const (
	maxClients        = 128
	maxNamesPerClient = 64
	maxGlobalNames    = 256
	maxIPsPerClient   = 256 // bound RemoteIPs/ClientIPs per client (audit P2-3)
	maxFlowsPerClient = 64
	maxGlobalFlows    = 512
	topN              = 8
	// v5.13: 未识别域名 top-N(全局 / 每客户端)。内存上限沿用 bumpName 的
	// limit 机制: 全局 maxGlobalNames、每客户端 maxNamesPerClient。
	topUnknownGlobal = 20
	topUnknownClient = 5
)

// ─── shared types ──────────────────────────────────────────────────────

type Stats struct {
	Packets        uint64 `json:"packets"`
	KernelDrops    uint64 `json:"kernel_drops"`
	DNSEvents      uint64 `json:"dns_events"`
	TLSEvents      uint64 `json:"tls_events"`
	FlowEvents     uint64 `json:"flow_events"`
	IgnoredPackets uint64 `json:"ignored_packets"`
	ParseErrors    uint64 `json:"parse_errors"`
	IPAppMapSize   int    `json:"ip_app_map_size,omitempty"` // BUG-011
	// v5.18: HTTP 明文请求 Host 事件数(TCP/80 首包)。
	HTTPEvents uint64 `json:"http_events,omitempty"`
}

type Device struct {
	IPs       []string `json:"ips"`
	FirstSeen int64    `json:"first_seen"`
	LastSeen  int64    `json:"last_seen"`
	RxBps     uint64   `json:"rx_bps"`
	TxBps     uint64   `json:"tx_bps"`
}

type NameCount struct {
	Name     string `json:"name"`
	Count    uint64 `json:"count"`
	LastSeen int64  `json:"last_seen"`
}

type LabelCount struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category,omitempty"`
	Count    uint64 `json:"count"`
	LastSeen int64  `json:"last_seen"`
	Evidence string `json:"evidence,omitempty"`
	// Confidence is "high" / "medium" / "low" derived from whether the rule
	// is ground-truth verified and how many distinct evidence items hit it.
	Confidence string `json:"confidence,omitempty"`
	// SubCategory is set when a parent rule's behavioural detector fired
	// (e.g. wechat -> "voice_call").
	SubCategory string `json:"sub_category,omitempty"`
	// Bytes is total bytes attributed to this label (rc29 byte tracking).
	Bytes uint64 `json:"bytes,omitempty"`
}

// FingerprintCount is the JA4 / DFP top-N item (rc28.1.1 compatibility).
type FingerprintCount struct {
	JA4        string `json:"ja4"`
	Client     string `json:"client,omitempty"`
	Version    string `json:"version,omitempty"`
	Category   string `json:"category,omitempty"`
	Count      uint64 `json:"count"`
	LastSeen   int64  `json:"last_seen"`
	Confidence string `json:"confidence,omitempty"`
}

type ClientProfile struct {
	ClientIP  string `json:"client_ip"`
	ClientMAC string `json:"client_mac,omitempty"`
	// rc29.2: every IP we've ever seen this client (this MAC) use, e.g.
	// ["10.117.193.52", "2409:8963:e03:4493:a090:ebab:827e:9558"]. Lets the
	// WebUI display "Mi-10 · 2 IPs" rather than two separate phantom clients.
	ClientIPs     []string           `json:"client_ips,omitempty"`
	RemoteIPs     []string           `json:"remote_ips,omitempty"`
	FirstSeen     int64              `json:"first_seen"`
	LastSeen      int64              `json:"last_seen"`
	DNSEvents     uint64             `json:"dns_events"`
	TLSEvents     uint64             `json:"tls_events"`
	FlowEvents    uint64             `json:"flow_events,omitempty"`
	LastHostname  string             `json:"last_hostname,omitempty"`
	LastSNI       string             `json:"last_sni,omitempty"`
	TopHostnames  []NameCount        `json:"top_hostnames,omitempty"`
	TopSNI        []NameCount        `json:"top_sni,omitempty"`
	TopApps       []LabelCount       `json:"top_apps,omitempty"`
	TopCategories []LabelCount       `json:"top_categories,omitempty"`
	TopJA4        []FingerprintCount `json:"top_ja4,omitempty"`
	// v5.13: 该客户端 DNS/SNI 里 classifyHost 不命中的域名 top 5(已滤掉
	// .local/.arpa/纯 IP/连通性检查/NTP 等基础设施名)。
	TopUnknown []NameCount `json:"top_unknown,omitempty"`
	// Per-client byte counters. Tx = client -> remote, Rx = remote -> client.
	TxBytes uint64 `json:"tx_bytes,omitempty"`
	RxBytes uint64 `json:"rx_bytes,omitempty"`
	// BackgroundFlowsPct: 0..1, share of flows whose 30s persistence > 80%.
	// Set by flow.go's persistence detector.
	BackgroundFlowsPct float64 `json:"background_flows_pct,omitempty"`

	// v5.34: Dual-Stack IPv6 byte counters, OS Uplink DSCP classes, Push-Wake & Micro-Burst Causality
	V6TxBytes      uint64                    `json:"v6_tx_bytes,omitempty"`
	V6RxBytes      uint64                    `json:"v6_rx_bytes,omitempty"`
	LastPushWakeAt int64                     `json:"last_push_wake_at,omitempty"`
	FlowDSCPClass  map[string]uint8          `json:"flow_dscp_class,omitempty"`
	AppMicroBursts map[string]AppBurstExport `json:"app_micro_bursts,omitempty"`
}

// ─── v5.5: self-capture types ──────────────────────────────────────────
//
// v5.5 adds an optional "self-capture" mode where hnc_dpid attaches ALSO
// to non-AP interfaces (rmnet*, wlan0 STA, etc.) to identify what apps
// THIS phone is running, via /proc/net/* + `pm list packages -U`
// attribution. Off by default; flipped via /data/local/hnc/run/self_capture.enabled
// flag file (touch to enable, rm to disable).
//
// All v5.5 additions are additive — the `self` block is nil-pointer
// omitted when self-capture is disabled, so rc30.x WebUIs that don't
// know about it keep working.

// SelfIfaceState is per-self-interface capture state.
type SelfIfaceState struct {
	Name      string `json:"name"`
	StartedAt int64  `json:"started_at"`
	Restarts  int64  `json:"restarts"`
	LastError string `json:"last_error,omitempty"`
	RxBytes   uint64 `json:"rx_bytes,omitempty"`
	Packets   uint64 `json:"packets"`
	TLSEvents uint64 `json:"tls_events"`
	DNSEvents uint64 `json:"dns_events"`
}

// SelfApp is one app's aggregated state, keyed by uid in
// SelfState.AppsByUID.
type SelfApp struct {
	Pkg string `json:"pkg,omitempty"` // empty if pm couldn't resolve uid
	// v5.7.0-m2: human-readable display name resolved via appmeta.Resolver.
	// Curated map (top ~200 apps) + optional user override file at
	// /data/local/hnc/etc/app_labels.json. Falls back to a cleaned-up
	// package name if pkg is unknown to the resolver. Empty if Pkg is empty.
	DisplayName string `json:"display_name,omitempty"`
	// v5.7.0-rc9: true when pkg is a system package (pm list packages -s).
	// The flywheel skips system apps (their domains are OEM telemetry, useless
	// as shareable rules) and the WebUI collapses them in 我的应用.
	IsSystem bool `json:"is_system,omitempty"`
	// v5.7.0-rc35: true when this app is excluded from the auto-learn flywheel
	// because it's a VPN/proxy (on the built-in/user list) or a detected conduit
	// (associated with many distinct brand-new apexes). The WebUI badges these so
	// the user understands why such apps never get auto-learned rules.
	FlywheelExcluded bool     `json:"flywheel_excluded,omitempty"`
	UID              int      `json:"uid"`
	FirstSeen        int64    `json:"first_seen"`
	LastSeen         int64    `json:"last_seen"`
	ActiveConns      int      `json:"active_conns"`        // current /proc/net count
	TotalConns       uint64   `json:"total_conns"`         // cumulative
	TopSNIs          []string `json:"top_snis,omitempty"`  // up to 8 distinct SNIs
	TopRules         []string `json:"top_rules,omitempty"` // matched rule IDs (HNC L3 rules)
	// v5.6.0-rc5: per-rule hit counts, exposed for debugging the
	// auto-expansion threshold (autoExpandMinHits = 10). Without this it
	// was impossible to tell from outside whether the goroutine was
	// idle because no candidates qualified, or because hit counts were
	// stuck low. Same key set as TopRules.
	RuleHitCounts map[string]int `json:"rule_hit_counts,omitempty"`

	// v5.7.0-m1: per-uid byte counters from the kernel BPF map (or
	// dumpsys fallback). RxBytes/TxBytes are cumulative since boot;
	// RxBytesDelta/TxBytesDelta are bytes since the previous sample
	// (~5s window), useful for showing "current activity" rather than
	// lifetime totals. ByteSamplerUpdatedAt is the unix timestamp of
	// the last successful sample for this uid; if missing/zero, no
	// byte data is available (sampler returned no entry or was Source
	// "none").
	RxBytes              uint64 `json:"rx_bytes,omitempty"`
	TxBytes              uint64 `json:"tx_bytes,omitempty"`
	RxBytesDelta         uint64 `json:"rx_bytes_delta,omitempty"`
	TxBytesDelta         uint64 `json:"tx_bytes_delta,omitempty"`
	ByteSamplerUpdatedAt int64  `json:"byte_sampler_updated_at,omitempty"`
}

// SelfState is the top-level container written into State.Self.
type SelfState struct {
	Enabled        bool                `json:"enabled"`
	Reason         string              `json:"reason,omitempty"` // why disabled (e.g. "no eligible ifaces")
	Interfaces     []SelfIfaceState    `json:"interfaces,omitempty"`
	AppsByUID      map[string]*SelfApp `json:"apps_by_uid,omitempty"`
	UnknownConns   int                 `json:"unknown_conns,omitempty"` // conns w/ uid that pm couldn't resolve
	LastAttribTick int64               `json:"last_attrib_tick,omitempty"`
	PkgCacheSize   int                 `json:"pkg_cache_size,omitempty"`

	// v5.6.0-rc5: auto-expander queue visibility. Pending = current
	// unmatched-SNI queue size (not yet drained by expander tick).
	// Samples = up to 20 example unmatched SNIs so we can see WHAT's
	// going unmatched (helps decide if rule set needs more coverage,
	// or if blocklist needs more entries, etc).
	UnmatchedSNIsPending int      `json:"unmatched_snis_pending"`
	UnmatchedSNISamples  []string `json:"unmatched_sni_samples,omitempty"`

	// v5.7.0-m1: which per-uid byte sampler backend is active.
	// One of: "ebpf", "dumpsys", "none". Surfaced so the UI can show
	// users "your device's byte data is from <source>" — esp. useful
	// when source is "none" and bytes show zero, so user doesn't think
	// HNC is broken.
	ByteSamplerSource string `json:"byte_sampler_source,omitempty"`

	// app-label resolution diagnostics. AppLabelSource is "pm_live" when
	// DisplayName comes from the live PackageManager dex helper, or "none"
	// when it falls back to the curated map + prettyFallback (helper absent
	// or blocked). LiveLabelCount is how many packages the helper resolved.
	// Lets the UI confirm "real system names" are actually in use on-device.
	AppLabelSource string `json:"app_label_source,omitempty"`
	LiveLabelCount int    `json:"live_label_count,omitempty"`

	// v5.7: brand-new-apex auto-identification candidate accumulator (走法 2).
	// SHADOW by default — reports what WOULD be auto-promoted so thresholds can
	// be calibrated in-vivo. AutoPromoteOn reflects whether
	// /data/local/hnc/run/auto_promote.enabled is present (rules actually written).
	CandidatePending  int               `json:"candidate_pending,omitempty"`   // distinct brand-new apexes tracked
	CandidateHigh     int               `json:"candidate_high,omitempty"`      // apexes at HIGH tier (auto-promotable)
	CandidateShared   int               `json:"candidate_shared,omitempty"`    // apexes judged shared infra (never attributed)
	CandidatePromoted int               `json:"candidate_promoted,omitempty"`  // rules actually auto-promoted
	AutoExpandedCount int               `json:"auto_expanded_count,omitempty"` // confirmed _auto_expanded.json rules
	AutoPromotedCount int               `json:"auto_promoted_count,omitempty"` // confirmed _auto_promoted.json rules
	CandidateEntityDB int               `json:"entity_db_size,omitempty"`      // curated entity-lib entries loaded
	AutoPromoteOn     bool              `json:"auto_promote_on,omitempty"`
	CandidateSamples  []CandidateSample `json:"candidate_samples,omitempty"`
}

// CandidateSample is one brand-new-apex candidate surfaced for inspection.
type CandidateSample struct {
	Apex     string `json:"apex"`
	Tier     string `json:"tier"` // high | med | low | shared
	UID      int    `json:"uid,omitempty"`
	App      string `json:"app,omitempty"`
	Hits     int    `json:"hits"`
	Windows  int    `json:"windows"`
	Promoted bool   `json:"promoted,omitempty"`
}

type State struct {
	SchemaVersion string `json:"schema_version"`
	GeneratedAt   int64  `json:"generated_at"`
	Version       string `json:"version"`
	ModuleVersion string `json:"module_version,omitempty"`
	VersionCode   string `json:"version_code,omitempty"`
	Mode          string `json:"mode"`
	BlindReason   string `json:"blind_reason,omitempty"`
	Interface     string `json:"interface,omitempty"`
	TLSReassembly bool   `json:"tls_reassembly"`
	IPv6Capture   bool   `json:"ipv6_capture"`
	OffloadHint   bool   `json:"offload_hint"`
	UptimeS       int64  `json:"uptime_s"`
	Stats         Stats  `json:"stats"`

	// Devices is legacy / from arp+probe.
	Devices     map[string]Device        `json:"devices"`
	Clients     map[string]ClientProfile `json:"clients,omitempty"`
	ClientCount int                      `json:"client_count"`

	TopHostnames    []NameCount        `json:"top_hostnames,omitempty"`
	TopSNI          []NameCount        `json:"top_sni,omitempty"`
	TopApps         []LabelCount       `json:"top_apps,omitempty"`
	TopCategories   []LabelCount       `json:"top_categories,omitempty"`
	TopJA4          []FingerprintCount `json:"top_ja4,omitempty"`
	TopFingerprints []FingerprintCount `json:"top_fingerprints,omitempty"`
	// v5.13: 全局未识别域名 top 20, 供规则补全参考(过滤规则同 ClientProfile)。
	TopUnknown      []NameCount `json:"top_unknown,omitempty"`
	UniqueHostnames int         `json:"unique_hostnames"`
	UniqueSNI       int         `json:"unique_sni"`
	UniqueJA4       int         `json:"unique_ja4"`

	// rc28.1.x feature gates and version tags.
	L3Enabled      bool   `json:"l3_enabled"`
	L3RuleVersion  string `json:"l3_rule_version,omitempty"`
	DFPEnabled     bool   `json:"dfp_enabled"`
	DFPRuleVersion string `json:"dfp_rule_version,omitempty"`

	// v5.18: nDPI 外部分类器已删除(原 ndpi_available / ndpi_entries 字段
	// 无消费者, 一并移除)。IP→域名反查改由 dpid 自己的 dpi_ipname.json
	// 提供; IPNameEntries 是该表当前条目数(含尚未清理的过期条目)。
	IPNameEntries int `json:"ipname_entries,omitempty"`

	// v5.21: 加密 DNS 观测计数(encdns.go)。
	EncDNS *EncDNSState `json:"encdns,omitempty"`

	// Conntrack telemetry.
	ConntrackAvailable bool   `json:"conntrack_available"`
	ConntrackReadable  bool   `json:"conntrack_readable"`
	ConntrackPath      string `json:"conntrack_path,omitempty"`
	ConntrackFlows     int    `json:"conntrack_flows"`

	// Global byte counters (sum across clients).
	TotalTxBytes uint64 `json:"total_tx_bytes,omitempty"`
	TotalRxBytes uint64 `json:"total_rx_bytes,omitempty"`

	// v5.5: self-capture mode. nil pointer when disabled (omitted from JSON
	// via omitempty on the pointer). When non-nil, contains live state of
	// per-iface captures + per-uid app aggregation. See SelfState.
	Self *SelfState `json:"self,omitempty"`

	// v5.9.6 (回移自 5.9.91 分叉): 抓包接口重绑次数 (iface 改名/ifindex 变化/
	// 零包检测触发)。
	RebindCount int `json:"rebind_count"`

	// v5.9.6 BUG-003: 抓包健康自报。"ok" / "degraded"; StallSeconds 是距上次
	// 收到包的秒数, 有新包即清零。由 main.go 的 5s 看门狗 goroutine 维护,
	// WebUI/上层可据此判断 DPI 是否真的在抓包 (mode=ok 只代表 socket 开成功)。
	Health       string `json:"health,omitempty"`
	StallSeconds int64  `json:"stall_seconds,omitempty"`

	// v5.9.6: 未识别字节占比 —— 规则覆盖率指标。Flush 时从全局字节账本
	// 计算: 无 app 归因的字节 / 总字节。越高说明规则集覆盖越差。
	UnidentifiedRatio UnidentifiedRatio `json:"unidentified_ratio,omitempty"`

	// v5.9.7: 证据账本摘要(DPI 2.0 最小完成版)。每条证据带 log-odds 权重,
	// 累计值可作 confidenceFor 之外的二级置信度信号。
	EvidenceSummary EvidenceSummary `json:"evidence_summary,omitempty"`
}

// EvidenceSummary is a snapshot of the evidence ledger's state.
type EvidenceSummary struct {
	TotalEntries int            `json:"total"`
	BySource     map[string]int `json:"by_source"`
	TopApps      []string       `json:"top_apps,omitempty"`
}

// UnidentifiedRatio measures what fraction of observed traffic bytes
// lack app attribution. A high ratio means the rule set has low coverage.
type UnidentifiedRatio struct {
	TotalBytes      uint64  `json:"total_bytes"`
	IdentifiedBytes uint64  `json:"identified_bytes"`
	Ratio           float64 `json:"ratio"` // 0.0-1.0, higher = more unidentified
}

// ─── per-client aggregation ────────────────────────────────────────────

type nameStat struct {
	Count    uint64
	LastSeen int64
}

type labelStat struct {
	ID          string
	Name        string
	Category    string
	Count       uint64
	LastSeen    int64
	Evidence    string
	Verified    bool   // from rule.GroundTruth.Verified
	SubCategory string // set when behavioural detector fired
	Bytes       uint64 // total bytes attributed to this label
	// rc30.4: split byte counters per direction so the history sampler can
	// emit tx/rx deltas per (client, app). Bytes == TxBytes + RxBytes is an
	// invariant maintained by bumpLabelWithBytes.
	TxBytes uint64
	RxBytes uint64
}

type fpStat struct {
	JA4      string
	Client   string
	Version  string
	Category string
	Count    uint64
	LastSeen int64
	// Source = "library" if matched dpi_ja4_fingerprints.json, "observed" otherwise.
	Source string
}

type clientAgg struct {
	ClientIP  string
	ClientMAC string
	// rc29.2: a single MAC may show up under multiple IPs simultaneously
	// (IPv4 DHCP + IPv6 SLAAC, IPv6 Privacy Extensions rotating, etc.).
	// ClientIPs collects every IP we've ever seen this MAC use, with last-seen
	// time. ClientIP is kept as the "primary" (most recent) for display.
	ClientIPs    map[string]int64
	FirstSeen    int64
	LastSeen     int64
	DNSEvents    uint64
	TLSEvents    uint64
	FlowEvents   uint64
	LastHostname string
	LastSNI      string
	Hostnames    map[string]*nameStat
	SNI          map[string]*nameStat
	Apps         map[string]*labelStat
	Categories   map[string]*labelStat
	JA4          map[string]*fpStat
	RemoteIPs    map[string]int64
	// v5.13: 未识别域名计数(懒创建, 上限 maxNamesPerClient)。
	Unknown map[string]*nameStat

	// rc29 byte tracking (per-client).
	TxBytes uint64
	RxBytes uint64

	// rc29 flow persistence tracker.
	Flows *flowTracker

	// v5.34 side-channel & micro-burst trackers (bounded to 64 entries per client)
	V6TxBytes      uint64
	V6RxBytes      uint64
	LastPushWakeAt int64
	FlowDSCP       map[string]uint8
	MicroBursts    map[string]*MicroBurstTracker
}

// ─── Writer ────────────────────────────────────────────────────────────

type Writer struct {
	mu        sync.Mutex
	state     State
	startTime time.Time
	path      string

	clients map[string]*clientAgg
	// rc29.2 mac→client-key index. Lets us look up a client by MAC even when
	// the same device has multiple IPs (IPv4 + IPv6 SLAAC/Privacy Extensions).
	// Without this, IPv4 and IPv6 of the same phone produced 2 separate client
	// entries in the map, polluting the active-client list with phantom dups.
	macIndex         map[string]string
	globalDNS        map[string]*nameStat
	globalSNI        map[string]*nameStat
	globalApps       map[string]*labelStat
	globalCategories map[string]*labelStat
	globalJA4        map[string]*fpStat
	// v5.13: 全局未识别域名计数(上限 maxGlobalNames)。
	globalUnknown map[string]*nameStat

	// v5.13: 被动设备识别器。在释放 w.mu 之后才调用(它自带锁), 用
	// atomic.Pointer 以便启动后设置而不与 capture 回调竞争。
	devid atomic.Pointer[DeviceIdentifier]
	// v5.15: 未知应用自动发现器。同 devid: 在释放 w.mu 之后才投递事件。
	discover atomic.Pointer[Discoverer]
	// v5.18: dpid 自己的 IP→域名表(RecordFlow 的域名兜底 + 状态里的条目数)。
	ipNames atomic.Pointer[IPNameTable]
	dnsRing PendingDNSRing     // v5.34: O(1) 256-slot DNS->Connect causality & ECH recovery ring
	causal  *CausalBurstEngine // v5.38.0: 零样本 120ms 门控时间因果突发传播引擎

	// rc29 totals
	totalTx uint64
	totalRx uint64

	// rc30.6: ip→app reverse map for application-granularity rate limiting.
	// Updated on every classification hit; flushed to disk by main.go's
	// IPAppMap flusher goroutine every 30s.
	IPAppMap *IPAppMap

	// v5.9.7: 证据账本(DPI 2.0 最小完成版)。按 (clientMAC, appID) 记识别
	// 证据链, log-odds 自动计权。注意: self_attrib 侧的注入通道
	// (SetEvidenceLedger) 有意未接线 —— 分叉的 Writer 无 accessor 的结构
	// 缺口未解, 且两命名空间("mac:appid" vs ":pkg")合流语义未定义。
	evidence *EvidenceLedger

	// v5.9.7: 全局活跃流计数(O(1) 维护, 仅 w.mu 内读写)。取代分叉版
	// enforceGlobalFlowLimit 每包 O(客户端×流) 遍历的热路径回归。
	totalActiveFlows int

	// v5.21: 加密 DNS 观测计数(encdns.go, 仅 w.mu 内读写)。
	encdns encdnsStats
}

func NewWriter(path, version string) *Writer {
	return &Writer{
		path:      path,
		startTime: time.Now(),
		state: State{
			SchemaVersion:  SchemaVersion,
			Version:        version,
			IPv6Capture:    false, // BUG-013: 不再硬编码, 由 SetMode 从探测结果传入
			Devices:        map[string]Device{},
			L3Enabled:      true,
			L3RuleVersion:  currentL3RuleVersion(),
			DFPEnabled:     true,
			DFPRuleVersion: currentDFPRuleVersion(),
		},
		clients:          make(map[string]*clientAgg),
		macIndex:         make(map[string]string),
		globalDNS:        make(map[string]*nameStat),
		globalSNI:        make(map[string]*nameStat),
		globalApps:       make(map[string]*labelStat),
		globalCategories: make(map[string]*labelStat),
		globalJA4:        make(map[string]*fpStat),
		globalUnknown:    make(map[string]*nameStat),
		IPAppMap:         NewIPAppMap(),
		// 64/key × 上限 1024 条全局; Trim 由 Flush 低频驱动(maxAge 1h)
		evidence: NewEvidenceLedger(64, 1024),
		causal:   NewCausalBurstEngine(),
	}
}

func (w *Writer) SetModuleVersion(moduleVersion, versionCode string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.ModuleVersion = moduleVersion
	w.state.VersionCode = versionCode
}

func (w *Writer) SetMode(mode, reason, iface string, tlsReassembly, offloadHint, ipv6Capture bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.Mode = mode
	w.state.BlindReason = reason
	w.state.Interface = iface
	w.state.TLSReassembly = tlsReassembly
	w.state.OffloadHint = offloadHint
	w.state.IPv6Capture = ipv6Capture // BUG-013: 从探测结果透传,不再硬编码
}

func (w *Writer) UpdateStats(s Stats) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.Stats = s
}

// UpdateConntrack sets the conntrack telemetry block. Called from main.go
// on a slow ticker (every 15s) by reading /proc/net/nf_conntrack.
func (w *Writer) UpdateConntrack(available, readable bool, path string, flows int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.ConntrackAvailable = available
	w.state.ConntrackReadable = readable
	w.state.ConntrackPath = path
	w.state.ConntrackFlows = flows
}

// SetRebindCount 更新重绑计数。由 main.go 的 rebind-check goroutine 调用。
func (w *Writer) SetRebindCount(n int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.RebindCount = n
}

// SetHealth 更新抓包健康自报字段 (BUG-003)。
// 由 main.go 的 5s 看门狗 goroutine 调用。
func (w *Writer) SetHealth(health string, stallSeconds int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.Health = health
	w.state.StallSeconds = stallSeconds
}

// SetDeviceIdentifier 接入 v5.13 被动设备识别器。RecordDNS / RecordTLS 会
// 在释放 w.mu 之后把 (clientMAC, 域名 / JA4 客户端名) 喂给它。传 nil 断开。
func (w *Writer) SetDeviceIdentifier(d *DeviceIdentifier) {
	w.devid.Store(d)
}

// SetDiscoverer 接入 v5.15 未知应用自动发现器。RecordDNS / RecordTLS 会在
// 释放 w.mu 之后把 (clientMAC, 域名, JA4, 是否命中规则) 投递给它。传 nil 断开。
func (w *Writer) SetDiscoverer(d *Discoverer) {
	w.discover.Store(d)
}

// SetIPNameTable 接入 v5.18 IP→域名表(取代 nDPI 的 ip_to_host.json 兜底)。传 nil 断开。
func (w *Writer) SetIPNameTable(t *IPNameTable) {
	w.ipNames.Store(t)
}

// IPAppMapSize 返回 IP→app 反查表当前条目数。
func (w *Writer) IPAppMapSize() int {
	if w.IPAppMap == nil {
		return 0
	}
	return w.IPAppMap.Size()
}

// SetSelf publishes the v5.5 self-capture state block. Pass nil to clear
// it (e.g. when self-capture is toggled off). Called from main.go's
// self-attribution goroutine; safe to call concurrently with the rest of
// the Writer API. The passed pointer is owned by the caller until this
// call returns — Writer takes its own deep-ish copy of slices/maps so
// later mutation by the caller is safe.
func (w *Writer) SetSelf(s *SelfState) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s == nil {
		w.state.Self = nil
		return
	}
	// Deep-ish copy: clone slice + map so caller can mutate freely after
	// SetSelf returns (e.g. on next attribution tick).
	cp := *s
	if s.Interfaces != nil {
		cp.Interfaces = append([]SelfIfaceState(nil), s.Interfaces...)
	}
	if s.AppsByUID != nil {
		cp.AppsByUID = make(map[string]*SelfApp, len(s.AppsByUID))
		for k, v := range s.AppsByUID {
			vv := *v
			if v.TopSNIs != nil {
				vv.TopSNIs = append([]string(nil), v.TopSNIs...)
			}
			if v.TopRules != nil {
				vv.TopRules = append([]string(nil), v.TopRules...)
			}
			cp.AppsByUID[k] = &vv
		}
	}
	w.state.Self = &cp
}

// ─── ingest paths (DNS / TLS / Flow / JA4) ─────────────────────────────

// RecordDNS attributes a DNS qname to the hotspot client seen on the packet.
func (w *Writer) RecordDNS(clientMAC, clientIP, remoteIP, qname string, ts time.Time) {
	host := normalizeName(qname)
	if clientIP == "" && clientMAC == "" {
		return
	}
	now := ts.Unix()
	// v5.13: 设备识别器在 w.mu 释放后调用(defer 按 LIFO, 先注册的后执行)。
	if d := w.devid.Load(); d != nil && clientMAC != "" && host != "" {
		defer d.ObserveDomain(clientMAC, host, "dns", ts)
	}
	// v5.15: 发现器同样在 w.mu 释放后投递; 分类结果由锁内填好。
	var discRule l3Rule
	var discKnown bool
	if dc := w.discover.Load(); dc != nil && clientMAC != "" && host != "" {
		defer func() { dc.Observe(clientMAC, host, "", ts, discKnown, discRule.ID, discRule.Category) }()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	c := w.clientLocked(clientMAC, clientIP, now)
	c.DNSEvents++
	w.encdns.dnsSeen++ // v5.21
	c.LastSeen = now
	touchIP(c.RemoteIPs, remoteIP, now, maxIPsPerClient)
	if host != "" {
		c.LastHostname = host
		bumpName(c.Hostnames, host, now, maxNamesPerClient)
		bumpName(w.globalDNS, host, now, maxGlobalNames)
		r, ok := w.bumpLabelLocked(c, host, now, 0)
		if !ok {
			w.bumpUnknownLocked(c, host, now)
		}
		discRule, discKnown = r, ok
		// v5.9.7: 证据账本(DNS 源, log-odds=1.5)
		// v5.13: 复用 bumpLabelLocked 的分类结果, 不再重复 classifyHost。
		if w.evidence != nil && c.ClientMAC != "" {
			if ok && r.ID != "" {
				w.evidence.Add(c.ClientMAC, r.ID, EvidenceEntry{
					Ts: ts, Source: SrcDNS, RuleID: r.ID,
					ParentEventID: host, Detail: host,
				})
			}
		}
	}
}

// RecordTLS attributes a TLS ClientHello / QUIC Initial SNI (and optional JA4 / QTP / ALPN) to a client.
// Optional qtpOpt[0] carries the QUIC transport-parameter fingerprint (qtp1_...);
// optional qtpOpt[1] carries the primary ALPN protocol (e.g. "h2", "h3").
func (w *Writer) RecordTLS(clientMAC, clientIP, remoteIP, sni, ja4 string, ts time.Time, qtpOpt ...string) {
	host := normalizeName(sni)
	if clientIP == "" && clientMAC == "" {
		return
	}
	var qtp, alpn string
	if len(qtpOpt) > 0 {
		qtp = strings.TrimSpace(qtpOpt[0])
	}
	if len(qtpOpt) > 1 {
		alpn = strings.TrimSpace(qtpOpt[1])
	}
	var alpns []string
	if alpn != "" {
		alpns = []string{alpn}
	}
	// Pre-warm compiled FP bundle outside w.mu so any 2s Stat/ReadFile never stalls capture lock.
	if ja4 != "" || qtp != "" {
		defaultCompiledFP.ensureLoaded()
	}
	isQUIC := strings.HasPrefix(ja4, "q") || qtp != ""
	now := ts.Unix()
	// v5.13: 设备识别器在 w.mu 释放后调用(defer LIFO)。ja4Client 由
	// bumpJA4Locked 在锁内填好, 闭包执行时已是最终值。
	var ja4Client string
	if d := w.devid.Load(); d != nil && clientMAC != "" {
		defer func() {
			if host != "" {
				d.ObserveDomain(clientMAC, host, "sni", ts)
			}
			if ja4Client != "" {
				d.ObserveJA4Client(clientMAC, ja4Client, ts)
			}
		}()
	}
	// v5.15: 发现器(未识别域名聚类 + JA4 家族学习), 同样在 w.mu 释放后投递。
	var discRule l3Rule
	var discKnown bool
	if dc := w.discover.Load(); dc != nil && clientMAC != "" && host != "" {
		defer func() { dc.Observe(clientMAC, host, ja4, ts, discKnown, discRule.ID, discRule.Category) }()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	c := w.clientLocked(clientMAC, clientIP, now)
	c.TLSEvents++
	w.encdns.observeTLS(host, remoteIP, c.ClientMAC, now) // v5.21: DoH 疑似
	c.LastSeen = now
	touchIP(c.RemoteIPs, remoteIP, now, maxIPsPerClient)
	if host != "" || ja4 != "" || qtp != "" {
		var r l3Rule
		var ok bool
		var echBlindHit bool
		isBlindOrECH := IsECHBlindOrOuterSNI(host, IsECHOuterHost(host))
		if host != "" {
			c.LastSNI = host
			bumpName(c.SNI, host, now, maxNamesPerClient)
			bumpName(w.globalSNI, host, now, maxGlobalNames)
			if !isBlindOrECH {
				r, ok = w.bumpLabelLocked(c, host, now, 0)
			}
		}
		if (!ok || strings.HasPrefix(r.ID, "_")) && (ja4 != "" || qtp != "") {
			if cr, cok := MatchCompiledEncrypted(ja4, alpn, qtp, "", net.ParseIP(remoteIP), "", 0); cok {
				r = l3Rule{ID: cr.AppID, Name: cr.AppName, Category: cr.Category, Priority: PrioritySpecific, Verified: true}
				ok = true
				evid := "fp:" + ja4
				if ja4 == "" && qtp != "" {
					evid = "qtp:" + qtp
				}
				bumpLabelWithBytes(c.Apps, r.ID, r.Name, r.Category, evid, now, 0, true, "", false)
				bumpLabelWithBytes(w.globalApps, r.ID, r.Name, r.Category, evid, now, 0, true, "", false)
				if r.Category != "" {
					catName := categoryLabel(r.Category)
					bumpLabelWithBytes(c.Categories, r.Category, catName, "", evid, now, 0, true, "", false)
					bumpLabelWithBytes(w.globalCategories, r.Category, catName, "", evid, now, 0, true, "", false)
				}
			}
		}
		if (!ok || strings.HasPrefix(r.ID, "_")) && isBlindOrECH {
			if verd, vok := DefaultECHBlindEngine.Infer(ECHBlindQuery{
				ClientIP:  clientIP,
				RemoteIP:  remoteIP,
				DstPort:   443,
				IsUDP:     isQUIC,
				OuterSNI:  host,
				HasECHExt: IsECHOuterHost(host),
				ALPNs:     alpns,
				JA4:       ja4,
				IPNames:   w.ipNames.Load(),
				Now:       ts,
			}); vok && verd.AppID != "" {
				r = l3Rule{ID: verd.AppID, Name: verd.AppName, Category: verd.Category, Priority: PrioritySpecific, Verified: verd.Confidence >= 0.75}
				ok = true
				echBlindHit = true
				evid := "ech:" + verd.AppID
				if verd.RealHost != "" {
					evid = verd.RealHost
				}
				bumpLabelWithBytes(c.Apps, r.ID, r.Name, r.Category, evid, now, 0, r.Verified, "", false)
				bumpLabelWithBytes(w.globalApps, r.ID, r.Name, r.Category, evid, now, 0, r.Verified, "", false)
				if r.Category != "" {
					catName := categoryLabel(r.Category)
					bumpLabelWithBytes(c.Categories, r.Category, catName, "", evid, now, 0, r.Verified, "", false)
					bumpLabelWithBytes(w.globalCategories, r.Category, catName, "", evid, now, 0, r.Verified, "", false)
				}
			}
		}
		if ok && r.ID != "" && r.Verified && !isBlindOrECH && ja4 != "" {
			DefaultECHBlindEngine.ObserveVerifiedFlow(r.ID, r.Name, r.Category, ja4, isQUIC, 443, nil, ts)
		}
		if !ok && host != "" && !isBlindOrECH {
			w.bumpUnknownLocked(c, host, now)
		}
		discRule, discKnown = r, ok
		ck := c.ClientMAC
		if ck == "" {
			ck = clientIP
		}
		deterministicHit := ok && r.ID != "" && !strings.HasPrefix(r.ID, "_") && (!isBlindOrECH || (r.Verified && !echBlindHit))
		// BUG-011 + P1-19: 仅当 r.Verified && !isBlindOrECH 时写入全局 IPAppMap,
		// 严禁将 >=0.30 未验证 ECH 盲猜或公共 ECH Anycast 外层 IP 写入 IPAppMap 误限速共享 CDN。
		if deterministicHit && w.causal != nil {
			w.causal.RecordAnchor(ck, ts.UnixMilli(), r, remoteIP, ja4, qtp)
		}
		if ok && r.ID != "" && remoteIP != "" {
			if r.Verified && !isBlindOrECH && w.IPAppMap != nil {
				w.IPAppMap.Record(remoteIP, r.ID, r.Name, r.Category, now, "tls")
			}
			// v5.9.7: 证据账本(TLS 源, log-odds=2.0; 排除未验证 ECH 盲猜)
			if (r.Verified || !isBlindOrECH) && w.evidence != nil && c.ClientMAC != "" {
				evDetail := host
				if evDetail == "" {
					if ja4 != "" {
						evDetail = "fp:" + ja4
					} else {
						evDetail = "qtp:" + qtp
					}
				}
				w.evidence.Add(c.ClientMAC, r.ID, EvidenceEntry{
					Ts: ts, Source: SrcTLS, RuleID: r.ID,
					ParentEventID: evDetail, Detail: evDetail,
				})
			}
		}
		if !deterministicHit && w.causal != nil {
			// v6.1.0-rc.3: 盲态 QUIC Initial (UDP/17) 与 ECH TLS (TCP/6) 握手未命中确定性规则时,
			// 走 120ms 门控时间因果突发传播; 命中后与 RecordFlow 一致记入应用归属及 ip_app_map,
			// 且绝不将次级传播结果喂回 RecordAnchor 防止级联传染。
			dstPort := uint16(443)
			proto := protoTCP
			protoPrefix := "T"
			if isQUIC {
				proto = protoUDP
				protoPrefix = "U"
			}
			parsedRemoteIP := net.ParseIP(remoteIP)
			remoteIPStr := remoteIP
			if parsedRemoteIP != nil {
				remoteIPStr = parsedRemoteIP.String()
			}
			flowKey := protoPrefix + "|" + remoteIPStr + ":" + portStr(dstPort)
			if cr, cok := w.causal.LookupOrPropagate(ck, flowKey, ts.UnixMilli(), remoteIPStr, ja4, qtp, isQUIC, dstPort); cok {
				w.applyRuleHitLocked(c, cr, "causal_burst", parsedRemoteIP, remoteIPStr, proto, dstPort, 0, now, 0, true)
			}
		}
	}
	if ja4 != "" {
		ja4Client = w.bumpJA4Locked(c, ja4, now)
	}
}

// RecordFlow ingests a TCP/UDP flow first-packet (or follow-up sample).
// remoteIPRaw is the non-client side. isUDP distinguishes the L4 proto;
// port is the destination port (server-side).
// bytes is the size of this packet contribution; pass 0 to only register
// the flow's existence without attributing bytes.
//
// txFromClient is true when bytes went client->remote (uplink); false for
// the reverse direction.
//
// rc29 safety rule: RecordFlow NEVER creates a new client entry. The client
// must already exist (registered by an earlier DNS or TLS event). This is
// the "C" half of the rc29 fix: even if direction inference (assignClient)
// has a bad day and misidentifies a server IP as the "client", we won't
// pollute the clients map — a server IP simply never matches an existing
// known client and the event is dropped silently.
func (w *Writer) RecordFlow(clientMAC, clientIP, remoteIPRaw string, isUDP bool, port uint16, bytes uint64, txFromClient bool, ts time.Time) {
	if clientIP == "" && clientMAC == "" {
		return
	}
	remoteIP := net.ParseIP(remoteIPRaw)
	if remoteIP == nil {
		return
	}
	proto := protoTCP
	if isUDP {
		proto = protoUDP
	}
	now := ts.Unix()
	// v6 review fix: flowKey 与 IP 字符串在锁外构造 —— 这是每包级热路径,
	// 分配都发生在 w.mu 持有期间会直接放大 capture goroutine 的锁等待
	// (转化为 AF_PACKET kernel drops)。proto 参与 key: 同一远端 IP 的
	// TCP:443 (HTTPS) 与 UDP:443 (QUIC/HTTP3) 是两条流, 混流会污染
	// packets/bytes/pps EMA (voice_call 检测输入) 与后台流占比。
	protoByte := byte('T')
	if isUDP {
		protoByte = 'U'
	}
	flowKey := string(protoByte) + "|" + remoteIPRaw + ":" + portStr(port)
	remoteIPStr := remoteIP.String()
	w.mu.Lock()
	defer w.mu.Unlock()

	c, ok := w.clientLookupLocked(clientMAC, clientIP)
	if !ok {
		// rc29-C: refuse to create from EventFlow. Drop silently.
		return
	}
	c.FlowEvents++
	c.LastSeen = now
	touchIP(c.RemoteIPs, remoteIPRaw, now, maxIPsPerClient)

	// Byte attribution.
	if bytes > 0 {
		if txFromClient {
			c.TxBytes += bytes
			w.totalTx += bytes
		} else {
			c.RxBytes += bytes
			w.totalRx += bytes
		}
	}

	// Classify by IP/IPv6 matchers.
	var rule l3Rule
	if remoteIP.To4() != nil {
		rule, ok = classifyFlowIP(remoteIP, proto, port)
	} else {
		rule, ok = classifyFlowIPv6(remoteIP, proto, port)
	}
	// Update flow persistence regardless of classification.
	if c.Flows == nil {
		c.Flows = newFlowTracker()
	}
	pps, flowCreated, flowEvicted := c.Flows.observe(flowKey, now, bytes)
	if flowCreated {
		w.totalActiveFlows++
	}
	w.totalActiveFlows -= flowEvicted
	// 全局流上限: O(1) 计数判断, 超限才做驱逐(平时零遍历)。
	w.enforceGlobalFlowLimitLocked(now)

	// v5.9.7: 证据账本(flow 源, log-odds=0.5; ParentEventID 用 flowKey 指纹)
	if ok && w.evidence != nil && c.ClientMAC != "" && rule.ID != "" {
		w.evidence.Add(c.ClientMAC, rule.ID, EvidenceEntry{
			Ts: ts, Source: SrcFlow, RuleID: rule.ID,
			ParentEventID: flowKey, Detail: remoteIPRaw,
		})
	}

	var flowSPLTPrefix string
	var flowSPLTSig uint64
	if fe := c.Flows.flows[flowKey]; fe != nil && bytes > 0 {
		fe.splt.ObserveL4Packet(int(bytes), !txFromClient, ts.UnixNano())
		if fe.splt.Count >= 4 {
			flowSPLTPrefix = fe.splt.PrefixKey(isUDP, port)
			flowSPLTSig = fe.splt.PackSig64(isUDP, port)
		}
	}

	if ok {
		w.applyRuleHitLocked(c, rule, remoteIPRaw, remoteIP, remoteIPStr, proto, port, bytes, now, pps, txFromClient)
	} else {
		matchedFallback := false
		if t := w.ipNames.Load(); t != nil {
			if e, hostOK := t.Lookup(remoteIPStr, ts); hostOK {
				hostRule, hostRuleOK := classifyHost(e.Name)
				if !hostRuleOK && e.CNAME != "" {
					hostRule, hostRuleOK = classifyHost(e.CNAME)
				}
				if hostRuleOK && !IsECHOuterHost(e.Name) {
					w.applyRuleHitLocked(c, hostRule, "ipname:"+e.Name, remoteIP, remoteIPStr, proto, port, bytes, now, pps, txFromClient)
					matchedFallback = true
				}
			}
		}
		// v5.37.0: ECH 隐藏 SNI / 纯 IP 游戏 UDP 流 / 未命中域名流走编译态个人指纹 + SPLT 序列融合识别
		if !matchedFallback && (flowSPLTSig != 0 || flowSPLTPrefix != "") {
			if cr, cok := MatchCompiledEncrypted("", "", "", "", remoteIP, flowSPLTPrefix, flowSPLTSig); cok {
				spltRule := l3Rule{ID: cr.AppID, Name: cr.AppName, Category: cr.Category, Priority: PrioritySpecific, Verified: true}
				w.applyRuleHitLocked(c, spltRule, "splt:"+cr.PrefixKey, remoteIP, remoteIPStr, proto, port, bytes, now, pps, txFromClient)
				matchedFallback = true
			}
		}
		// v5.38.0: 零样本 120ms 门控时间因果突发传播兜底(并发 CDN/QUIC/ECH 盲流自动继承同突发锚点应用)
		if !matchedFallback && w.causal != nil {
			ck := c.ClientMAC
			if ck == "" {
				ck = clientIP
			}
			if cr, cok := w.causal.LookupOrPropagate(ck, flowKey, ts.UnixMilli(), remoteIPStr, "", "", isUDP, port); cok {
				w.applyRuleHitLocked(c, cr, "causal_burst", remoteIP, remoteIPStr, proto, port, bytes, now, pps, txFromClient)
			}
		}
	}
}

// enforceGlobalFlowLimitLocked keeps total flows across all clients under
// maxGlobalFlows. Caller must hold w.mu.
//
// v5.9.7 设计(对比分叉版): 分叉版每包全量遍历所有 client 的 flowCount
// 求和 —— 热路径 O(客户端×流) 回归, 与 v5.9.4 锁外构造的方向相悖。
// 本版: Writer 维护 totalActiveFlows 增量计数(observe 的 created 标志
// +1, 驱逐时按返回值 -N), 判断是 O(1); 只有真正超限才遍历"流最多"的
// client 逐个 globalEvict, 超限是偶发状态, 摊销成本可忽略。
func (w *Writer) enforceGlobalFlowLimitLocked(now int64) {
	if w.totalActiveFlows <= maxGlobalFlows {
		return
	}
	type clientFlowCount struct {
		key   string
		count int
	}
	counts := make([]clientFlowCount, 0, len(w.clients))
	actualTotal := 0
	for key, c := range w.clients {
		if c.Flows != nil && len(c.Flows.flows) > 0 {
			n := len(c.Flows.flows)
			actualTotal += n
			counts = append(counts, clientFlowCount{key, n})
		}
	}
	w.totalActiveFlows = actualTotal
	if w.totalActiveFlows <= maxGlobalFlows || len(counts) == 0 {
		return
	}
	sort.Slice(counts, func(i, j int) bool { return counts[i].count > counts[j].count })
	// 按 excess 与每户公平配额计算目标预算, 从流最多的 client 开始压低直到总量回限内。
	fairCap := maxGlobalFlows / len(counts)
	for _, cfc := range counts {
		if w.totalActiveFlows <= maxGlobalFlows {
			break
		}
		if c, ok := w.clients[cfc.key]; ok && c.Flows != nil {
			before := len(c.Flows.flows)
			excess := w.totalActiveFlows - maxGlobalFlows
			budget := before - excess
			if budget < fairCap {
				budget = fairCap
			}
			if budget < 0 {
				budget = 0
			}
			c.Flows.globalEvict(now, budget)
			w.totalActiveFlows -= before - len(c.Flows.flows)
		}
	}
}

// applyRuleHitLocked records a rule match against a client and updates the
// global app/category aggregates. Handles sub-category detection.
//
// rc30.4: txFromClient propagated so per-app byte counters track direction.
// rc30.6: feeds the IP→app reverse map used by application-granularity
// rate limiting (apply_app_limits.sh).
//
// v6 review fix: remoteIPStr 是调用方在锁外预算好的 remoteIP.String(),
// 避免在这把全局锁内再做一次 IP 格式化分配。
func (w *Writer) applyRuleHitLocked(c *clientAgg, r l3Rule, remoteEvidence string, remoteIP net.IP, remoteIPStr string, proto matchProto, port uint16, bytes uint64, now int64, pps float64, txFromClient bool) {
	subKey, subCat, subHit := classifySubCategory(r, remoteIP, proto, port, pps)

	bumpLabelWithBytes(c.Apps, r.ID, r.Name, r.Category, remoteEvidence, now, bytes, r.Verified, subKey, txFromClient)
	bumpLabelWithBytes(w.globalApps, r.ID, r.Name, r.Category, remoteEvidence, now, bytes, r.Verified, subKey, txFromClient)

	cat := r.Category
	if subHit && subCat != "" {
		cat = subCat
	}
	catName := categoryLabel(cat)
	bumpLabelWithBytes(c.Categories, cat, catName, "", remoteEvidence, now, bytes, r.Verified, "", txFromClient)
	bumpLabelWithBytes(w.globalCategories, cat, catName, "", remoteEvidence, now, bytes, r.Verified, "", txFromClient)

	// rc30.6: record IP→app for downstream limiter. Only record real public
	// remote IPs (not the client itself); we use remoteIP from EventFlow which
	// is already the non-client side.
	if remoteIP != nil && w.IPAppMap != nil && r.ID != "" {
		w.IPAppMap.Record(remoteIPStr, r.ID, r.Name, r.Category, now, "flow")
	}
}

// bumpLabelLocked is the DNS/SNI path (no bytes, no flow tuple).
// Direction doesn't apply (DNS query is technically tx but bytes=0 here so
// no actual attribution). Pass false; bumpLabelWithBytes drops the rx side
// when bytes==0 anyway.
//
// v5.13: 返回分类结果, 调用方据此决定是否计入未识别域名、复用给证据账本。
func (w *Writer) bumpLabelLocked(c *clientAgg, host string, now int64, bytes uint64) (l3Rule, bool) {
	r, ok := classifyHost(host)
	if !ok {
		return l3Rule{}, false
	}
	bumpLabelWithBytes(c.Apps, r.ID, r.Name, r.Category, host, now, bytes, r.Verified, "", false)
	bumpLabelWithBytes(w.globalApps, r.ID, r.Name, r.Category, host, now, bytes, r.Verified, "", false)
	catName := categoryLabel(r.Category)
	bumpLabelWithBytes(c.Categories, r.Category, catName, "", host, now, bytes, r.Verified, "", false)
	bumpLabelWithBytes(w.globalCategories, r.Category, catName, "", host, now, bytes, r.Verified, "", false)
	return r, true
}

// bumpUnknownLocked 记录一个规则未命中的域名(v5.13 top_unknown)。
func (w *Writer) bumpUnknownLocked(c *clientAgg, host string, now int64) {
	if !reportableUnknown(host) {
		return
	}
	if c.Unknown == nil {
		c.Unknown = make(map[string]*nameStat)
	}
	bumpName(c.Unknown, host, now, maxNamesPerClient)
	if w.globalUnknown == nil {
		w.globalUnknown = make(map[string]*nameStat)
	}
	bumpName(w.globalUnknown, host, now, maxGlobalNames)
}

// unknownInfraPrefixes: 明显的基础设施/探测域名, 不值得进"未识别"榜单。
var unknownInfraPrefixes = []string{"connectivitycheck.", "time.", "ntp.", "captive.", "wpad."}

// reportableUnknown 过滤空名、单标签、纯 IP、*.local / *.arpa、以及
// 连通性检查 / 时间同步等基础设施名。
func reportableUnknown(host string) bool {
	if host == "" || !strings.Contains(host, ".") {
		return false
	}
	if net.ParseIP(host) != nil {
		return false
	}
	if strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".arpa") {
		return false
	}
	for _, p := range unknownInfraPrefixes {
		if strings.HasPrefix(host, p) {
			return false
		}
	}
	if strings.HasSuffix(host, ".ntp.org") || strings.Contains(host, ".ntp.") {
		return false
	}
	return true
}

// bumpJA4Locked 计数 JA4; v5.13 起返回指纹库映射到的客户端名(未命中为空),
// 供设备识别器做弱信号。
func (w *Writer) bumpJA4Locked(c *clientAgg, ja4 string, now int64) string {
	if c.JA4 == nil {
		c.JA4 = make(map[string]*fpStat)
	}
	lib, libHit := lookupDFP(ja4)
	// v5.12: JA4 表加上限。hostname/SNI/IP 表早就按 LRU 封顶(maxNamesPerClient /
	// maxGlobalNames / maxIPsPerClient), 唯独 c.JA4 与 w.globalJA4 无上限: 任何
	// 热点客户端发随机化 ClientHello(扫描器、恶意/异常客户端)都能让它们随进程
	// 寿命无限增长, 且 Flush 每 5s 对全表排序, 内存与 CPU 一起涨。
	if c.JA4[ja4] == nil && len(c.JA4) >= maxNamesPerClient {
		evictOldestFP(c.JA4)
	}
	if w.globalJA4[ja4] == nil && len(w.globalJA4) >= maxGlobalNames {
		evictOldestFP(w.globalJA4)
	}
	if c.JA4[ja4] == nil {
		c.JA4[ja4] = &fpStat{JA4: ja4}
		if libHit {
			c.JA4[ja4].Client = lib.Client
			c.JA4[ja4].Version = lib.Version
			c.JA4[ja4].Category = lib.Category
			c.JA4[ja4].Source = "library"
		} else {
			c.JA4[ja4].Source = "observed"
		}
	}
	c.JA4[ja4].Count++
	c.JA4[ja4].LastSeen = now

	if w.globalJA4[ja4] == nil {
		w.globalJA4[ja4] = &fpStat{JA4: ja4}
		if libHit {
			w.globalJA4[ja4].Client = lib.Client
			w.globalJA4[ja4].Version = lib.Version
			w.globalJA4[ja4].Category = lib.Category
			w.globalJA4[ja4].Source = "library"
		} else {
			w.globalJA4[ja4].Source = "observed"
		}
	}
	w.globalJA4[ja4].Count++
	w.globalJA4[ja4].LastSeen = now
	if libHit {
		return lib.Client
	}
	return ""
}

// ─── per-client helpers ───────────────────────────────────────────────

// rc29.2: clientLocked treats MAC as the primary identity. A single MAC may
// show up under multiple IPs simultaneously (IPv4 + IPv6 SLAAC + Privacy
// Extensions), and we want them all to map to the same clientAgg so the
// active-device UI shows one device with multiple IPs, not 2-3 phantom
// duplicates of the same phone.
//
// Lookup order: macIndex[mac] → clients[ip] → clients[mac as key]. Creation
// uses MAC as the new client's map key when available, IP otherwise.
func (w *Writer) clientLocked(mac, ip string, now int64) *clientAgg {
	macKey := strings.ToLower(strings.TrimSpace(mac))
	ipKey := strings.TrimSpace(ip)

	// 1) prefer MAC index — same MAC, different IP → reuse existing client.
	if macKey != "" {
		if k, ok := w.macIndex[macKey]; ok {
			if c, ok2 := w.clients[k]; ok2 {
				return w.touchClientIPLocked(c, ip, now)
			}
			delete(w.macIndex, macKey) // stale index entry, fall through
		}
	}

	// 2) fall back to direct IP key (legacy behavior).
	if ipKey != "" {
		if c, ok := w.clients[ipKey]; ok {
			// Bind macIndex now if we have a MAC for the first time.
			if macKey != "" && c.ClientMAC == "" {
				c.ClientMAC = mac
				w.macIndex[macKey] = ipKey
			}
			return w.touchClientIPLocked(c, ip, now)
		}
	}

	// 3) create new. Map key preference: MAC > IP > "unknown".
	key := macKey
	if key == "" {
		key = ipKey
	}
	if key == "" {
		key = "unknown"
	}
	if len(w.clients) >= maxClients {
		if _, ok := w.clients[key]; !ok {
			w.evictOldestClientLocked()
		}
	}
	c := w.clients[key]
	if c == nil {
		c = &clientAgg{
			ClientIP:   ip,
			ClientMAC:  mac,
			ClientIPs:  make(map[string]int64),
			FirstSeen:  now,
			LastSeen:   now,
			Hostnames:  make(map[string]*nameStat),
			SNI:        make(map[string]*nameStat),
			Apps:       make(map[string]*labelStat),
			Categories: make(map[string]*labelStat),
			JA4:        make(map[string]*fpStat),
			RemoteIPs:  make(map[string]int64),
		}
		w.clients[key] = c
	}
	if c.ClientIPs == nil {
		c.ClientIPs = make(map[string]int64)
	}
	touchIP(c.ClientIPs, ipKey, now, maxIPsPerClient)
	if c.ClientIP == "" && ip != "" {
		c.ClientIP = ip
	}
	if c.ClientMAC == "" && mac != "" {
		c.ClientMAC = mac
	}
	if macKey != "" {
		w.macIndex[macKey] = key
	}
	return c
}

// touchClientIPLocked records that this client was just seen under ip and
// updates ClientIP to the most recent IP (so display shows a stable, current
// address rather than a stale Privacy-Extensions IP from yesterday).
func (w *Writer) touchClientIPLocked(c *clientAgg, ip string, now int64) *clientAgg {
	if c.ClientIPs == nil {
		c.ClientIPs = make(map[string]int64)
	}
	ipKey := strings.TrimSpace(ip)
	touchIP(c.ClientIPs, ipKey, now, maxIPsPerClient)
	if ipKey != "" {
		// Prefer IPv4 as the "primary" ClientIP for display when available;
		// otherwise the most recent IPv6.
		if c.ClientIP == "" {
			c.ClientIP = ip
		} else if !strings.Contains(c.ClientIP, ".") && strings.Contains(ip, ".") {
			// current primary is IPv6, new packet is IPv4 → prefer IPv4
			c.ClientIP = ip
		}
	}
	return c
}

// clientLookupLocked returns an existing client without creating one.
// rc29-C uses this from RecordFlow to refuse implicit creation by EventFlow.
// rc29.2 priority: MAC index → IP key → MAC scan. Returns (nil, false) if no match.
func (w *Writer) clientLookupLocked(mac, ip string) (*clientAgg, bool) {
	macKey := strings.ToLower(strings.TrimSpace(mac))
	if macKey != "" {
		if k, ok := w.macIndex[macKey]; ok {
			if c, ok2 := w.clients[k]; ok2 {
				return c, true
			}
		}
	}
	if ip != "" {
		if c, ok := w.clients[strings.TrimSpace(ip)]; ok {
			return c, true
		}
	}
	if mac != "" {
		// last-resort scan for a client whose MAC matches but isn't indexed.
		for _, c := range w.clients {
			if c.ClientMAC != "" && strings.EqualFold(c.ClientMAC, mac) {
				return c, true
			}
		}
	}
	return nil, false
}

func (w *Writer) evictOldestClientLocked() {
	var oldestKey string
	var oldest int64
	for k, c := range w.clients {
		if oldestKey == "" || c.LastSeen < oldest {
			oldestKey = k
			oldest = c.LastSeen
		}
	}
	if oldestKey != "" {
		// rc29.2: also drop any macIndex entries pointing at this key, otherwise
		// future lookups would hit a stale index and miss.
		if evicted, ok := w.clients[oldestKey]; ok {
			if evicted.ClientMAC != "" {
				delete(w.macIndex, strings.ToLower(evicted.ClientMAC))
			}
			// v5.9.91: 整个 client 被驱逐时, 它的流也全没了 —— 必须回扣全局
			// 流计数, 否则 totalActiveFlows 单向正漂移; 漂移到恒超
			// maxGlobalFlows 后每包都进超限驱逐(O(客户端×流)), 退化回分叉版
			// 的热路径问题。
			if evicted.Flows != nil {
				w.totalActiveFlows -= len(evicted.Flows.flows)
			}
		}
		delete(w.clients, oldestKey)
	}
}

// normalizeName: lowercase, strip trailing dot, validate hostname charset.
// Used for DNS qnames and SNI strings (both should be valid hostnames).
func normalizeName(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return ""
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_' || r == ':' {
			continue
		}
		return ""
	}
	return s
}

// touchIP records ip→now in a bounded IP-timestamp set, evicting the
// oldest entry (LRU by last-seen) when full. Mirrors bumpName's eviction.
//
// v5.8.2 (audit P2-3): RemoteIPs / ClientIPs previously grew without bound —
// a single client talking to many remote IPs (or churning/spoofing source
// IPs) leaked memory for the whole process lifetime, unlike globalDNS/SNI
// which were already capped.
func touchIP(m map[string]int64, ip string, now int64, limit int) {
	if ip == "" {
		return
	}
	if _, ok := m[ip]; !ok {
		if limit > 0 && len(m) >= limit {
			evictOldestIP(m)
		}
	}
	m[ip] = now
}

func evictOldestIP(m map[string]int64) {
	var oldestKey string
	var oldest int64
	first := true
	for k, ts := range m {
		if first || ts < oldest {
			oldestKey, oldest, first = k, ts, false
		}
	}
	if oldestKey != "" {
		delete(m, oldestKey)
	}
}

func bumpName(m map[string]*nameStat, name string, now int64, limit int) {
	if name == "" {
		return
	}
	st := m[name]
	if st == nil {
		if limit > 0 && len(m) >= limit {
			evictOldestName(m)
		}
		st = &nameStat{}
		m[name] = st
	}
	st.Count++
	st.LastSeen = now
}

func evictOldestName(m map[string]*nameStat) {
	var oldestKey string
	var oldest int64
	for k, v := range m {
		if oldestKey == "" || v.LastSeen < oldest {
			oldestKey = k
			oldest = v.LastSeen
		}
	}
	if oldestKey != "" {
		delete(m, oldestKey)
	}
}

// evictOldestFP v5.12: 删除 LastSeen 最旧的 JA4 条目(与 evictOldestName 同款)。
func evictOldestFP(m map[string]*fpStat) {
	var oldestKey string
	var oldest int64
	first := true
	for k, v := range m {
		if first || v.LastSeen < oldest {
			oldestKey, oldest, first = k, v.LastSeen, false
		}
	}
	if !first {
		delete(m, oldestKey)
	}
}

// bumpLabelWithBytes records: verified (from ground_truth), sub-category key,
// byte attribution.
func bumpLabelWithBytes(m map[string]*labelStat, id, name, category, evidence string, now int64, bytes uint64, verified bool, subKey string, txFromClient bool) {
	if id == "" {
		return
	}
	st := m[id]
	if st == nil {
		st = &labelStat{ID: id, Name: name, Category: category, Verified: verified}
		m[id] = st
	}
	st.Count++
	st.LastSeen = now
	if evidence != "" {
		st.Evidence = evidence
	}
	if verified {
		st.Verified = true
	}
	if subKey != "" {
		st.SubCategory = subKey
	}
	st.Bytes += bytes
	// rc30.4: split attribution per direction. DNS/SNI events pass bytes=0
	// so direction is irrelevant for them; only EventFlow contributes here.
	if txFromClient {
		st.TxBytes += bytes
	} else {
		st.RxBytes += bytes
	}
}

// topNames sorts a name map by Count desc, then LastSeen desc, then Name asc.
func topNames(m map[string]*nameStat, n int) []NameCount {
	out := make([]NameCount, 0, len(m))
	for name, st := range m {
		out = append(out, NameCount{Name: name, Count: st.Count, LastSeen: st.LastSeen})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].Name < out[j].Name
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// topLabels emits LabelCount items including rc29 fields.
func topLabels(m map[string]*labelStat, n int) []LabelCount {
	out := make([]LabelCount, 0, len(m))
	for _, st := range m {
		conf := confidenceFor(st)
		out = append(out, LabelCount{
			ID:          st.ID,
			Name:        st.Name,
			Category:    st.Category,
			Count:       st.Count,
			LastSeen:    st.LastSeen,
			Evidence:    st.Evidence,
			Confidence:  conf,
			SubCategory: st.SubCategory,
			Bytes:       st.Bytes,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].Name < out[j].Name
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

func topFingerprints(m map[string]*fpStat, n int) []FingerprintCount {
	out := make([]FingerprintCount, 0, len(m))
	for _, st := range m {
		conf := ""
		switch st.Source {
		case "library":
			conf = "high"
		case "observed":
			conf = "low"
		}
		out = append(out, FingerprintCount{
			JA4:        st.JA4,
			Client:     st.Client,
			Version:    st.Version,
			Category:   st.Category,
			Count:      st.Count,
			LastSeen:   st.LastSeen,
			Confidence: conf,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].LastSeen > out[j].LastSeen
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// confidenceFor returns "high"/"medium"/"low" per label, based on ground-truth
// + observed evidence count. This is read by WebUI for badge rendering.
func confidenceFor(st *labelStat) string {
	if st.Verified && st.Count >= 5 {
		return "high"
	}
	if st.Verified || st.Count >= 20 {
		return "medium"
	}
	return "low"
}

func categoryLabel(id string) string {
	switch id {
	case "video":
		return "视频"
	case "social":
		return "社交"
	case "social_voip":
		return "社交·通话"
	case "download":
		return "下载"
	case "system":
		return "系统服务"
	case "ads":
		return "广告/统计"
	case "game":
		return "游戏"
	case "cloud":
		return "云/CDN"
	case "music":
		return "音乐"
	case "education":
		return "教育"
	case "shopping":
		return "购物"
	case "dns":
		return "DNS"
	default:
		return id
	}
}

func recentRemoteIPs(m map[string]int64, n int) []string {
	type kv struct {
		ip   string
		last int64
	}
	arr := make([]kv, 0, len(m))
	for ip, last := range m {
		arr = append(arr, kv{ip, last})
	}
	sort.Slice(arr, func(i, j int) bool { return arr[i].last > arr[j].last })
	if n > 0 && len(arr) > n {
		arr = arr[:n]
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		out = append(out, x.ip)
	}
	return out
}

// buildEvidenceSummary constructs an EvidenceSummary from the ledger.
// Caller must hold w.mu.
func (w *Writer) buildEvidenceSummary() EvidenceSummary {
	if w.evidence == nil {
		return EvidenceSummary{}
	}
	snap := w.evidence.Snapshot()
	summary := EvidenceSummary{
		BySource: make(map[string]int),
	}
	appCounts := make(map[string]int)
	for key, entries := range snap {
		summary.TotalEntries += len(entries)
		for _, e := range entries {
			summary.BySource[string(e.Source)]++
		}
		// Extract appID from key (format: "mac:appid").
		if idx := strings.LastIndex(key, ":"); idx >= 0 && idx < len(key)-1 {
			appCounts[key[idx+1:]] += len(entries)
		}
	}
	type appCountEntry struct {
		id    string
		count int
	}
	apps := make([]appCountEntry, 0, len(appCounts))
	for id, count := range appCounts {
		apps = append(apps, appCountEntry{id, count})
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].count > apps[j].count })
	if len(apps) > 8 {
		apps = apps[:8]
	}
	for _, ac := range apps {
		summary.TopApps = append(summary.TopApps, ac.id)
	}
	return summary
}

func portStr(p uint16) string {
	// Inline base-10 itoa.
	if p == 0 {
		return "0"
	}
	var buf [6]byte
	i := len(buf)
	for p > 0 {
		i--
		buf[i] = byte('0' + p%10)
		p /= 10
	}
	return string(buf[i:])
}

// ─── Flush: build State snapshot and atomically write JSON ─────────────

func (w *Writer) Flush() error {
	// 死定律四: 可能触发磁盘目录扫描与文件读取的规则版本查询移出 w.mu 互斥锁。
	l3Ver := currentL3RuleVersion()
	dfpVer := currentDFPRuleVersion()

	w.mu.Lock()
	snap := w.state
	snap.SchemaVersion = SchemaVersion
	snap.GeneratedAt = time.Now().Unix()
	snap.UptimeS = int64(time.Since(w.startTime).Seconds())
	if len(w.state.Devices) > 0 {
		snap.Devices = make(map[string]Device, len(w.state.Devices))
		for k, v := range w.state.Devices {
			snap.Devices[k] = v
		}
	} else {
		snap.Devices = map[string]Device{}
	}
	snap.Clients = make(map[string]ClientProfile, len(w.clients))
	for key, c := range w.clients {
		bgPct := 0.0
		if c.Flows != nil {
			bgPct = c.Flows.backgroundShare(snap.GeneratedAt)
		}
		cp := ClientProfile{
			ClientIP:           c.ClientIP,
			ClientMAC:          c.ClientMAC,
			ClientIPs:          recentRemoteIPs(c.ClientIPs, 4), // rc29.2
			RemoteIPs:          recentRemoteIPs(c.RemoteIPs, 6),
			FirstSeen:          c.FirstSeen,
			LastSeen:           c.LastSeen,
			DNSEvents:          c.DNSEvents,
			TLSEvents:          c.TLSEvents,
			FlowEvents:         c.FlowEvents,
			LastHostname:       c.LastHostname,
			LastSNI:            c.LastSNI,
			TopHostnames:       topNames(c.Hostnames, topN),
			TopSNI:             topNames(c.SNI, topN),
			TopApps:            topLabels(c.Apps, topN),
			TopCategories:      topLabels(c.Categories, topN),
			TopJA4:             topFingerprints(c.JA4, topN),
			TopUnknown:         topNames(c.Unknown, topUnknownClient),
			TxBytes:            c.TxBytes,
			RxBytes:            c.RxBytes,
			BackgroundFlowsPct: bgPct,
			V6TxBytes:          c.V6TxBytes,
			V6RxBytes:          c.V6RxBytes,
			LastPushWakeAt:     c.LastPushWakeAt,
			FlowDSCPClass:      cloneFlowDSCP(c.FlowDSCP),
			AppMicroBursts:     snapshotMicroBursts(c.MicroBursts, snap.GeneratedAt*1000),
		}
		snap.Clients[key] = cp
	}
	snap.ClientCount = len(w.clients)
	snap.TopHostnames = topNames(w.globalDNS, topN)
	snap.TopSNI = topNames(w.globalSNI, topN)
	snap.TopApps = topLabels(w.globalApps, topN)
	snap.TopCategories = topLabels(w.globalCategories, topN)
	snap.TopJA4 = topFingerprints(w.globalJA4, topN)
	snap.TopFingerprints = snap.TopJA4 // alias for rc28.1.1 compatibility
	snap.TopUnknown = topNames(w.globalUnknown, topUnknownGlobal)
	snap.UniqueHostnames = len(w.globalDNS)
	snap.UniqueSNI = len(w.globalSNI)
	snap.UniqueJA4 = len(w.globalJA4)
	snap.L3Enabled = true
	snap.L3RuleVersion = l3Ver
	snap.DFPEnabled = true
	snap.DFPRuleVersion = dfpVer
	// v5.18: IP→域名表条目数。IPNameTable 自带锁, 与 w.mu 无嵌套关系
	// (IPNameTable 从不回调 Writer), 在 w.mu 内调用安全。
	if t := w.ipNames.Load(); t != nil {
		snap.IPNameEntries = t.Len()
	}
	snap.TotalTxBytes = w.totalTx
	snap.TotalRxBytes = w.totalRx
	snap.EncDNS = w.encdns.snapshot(w.startTime.Unix()) // v5.21

	// v5.9.6: 未识别字节占比 (回移自 5.9.91 分叉, 独立于其未完成的 M1 体系):
	// 总字节 = tx+rx, 已识别 = globalApps 归因字节。占比高 = 规则覆盖差。
	{
		totalBytes := w.totalTx + w.totalRx
		var identifiedBytes uint64
		for _, st := range w.globalApps {
			identifiedBytes += st.Bytes
		}
		if totalBytes > 0 {
			snap.UnidentifiedRatio = UnidentifiedRatio{
				TotalBytes:      totalBytes,
				IdentifiedBytes: identifiedBytes,
			}
			if identifiedBytes <= totalBytes {
				snap.UnidentifiedRatio.Ratio = 1.0 - float64(identifiedBytes)/float64(totalBytes)
			}
			// identified > total (方向重叠/四舍五入) 时 clamp 到 0。
		}
	}

	// v5.9.7: 证据账本 —— 低频 Trim(1h, 分叉的 Trim 是死代码, 这里接线)
	// + 摘要导出。Trim 放锁内: Snapshot 已在 buildEvidenceSummary 里拷贝,
	// Trim 只动旧条目, 顺序无影响。
	if w.evidence != nil {
		w.evidence.Trim(time.Hour)
		snap.EvidenceSummary = w.buildEvidenceSummary()
	}
	w.mu.Unlock()

	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(w.path, b, 0o644)
}

// atomicWriteSeq v5.12: 临时文件名序号, 见 atomicWrite。
var atomicWriteSeq atomic.Uint64

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	if err := runfs.CheckWrite(path, len(data)); err != nil {
		return err
	}
	// v5.12: 临时文件名带 pid + 进程内序号。旧的固定 path+".tmp" 有两类并发
	// 写者: (1) 进程内 —— 5s 状态 goroutine、rebind 循环、runCapture 的
	// SetMode 后都会 Flush; (2) 跨进程 —— 当年 dpid_supervisor 的
	// writeWaitingState 与 dpid -write-blind-state 写同一个
	// dpi_state.json.tmp(两者 v5.33 已删, 序号命名照留)。两个写者 O_TRUNC 打开同一 inode 各自从 offset 0
	// 写, 长度不同时得到"新内容 + 旧内容尾巴"的坏 JSON, 再被 rename 成
	// dpi_state.json → WebUI/守护脚本读到解析失败的状态文件。
	tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), atomicWriteSeq.Add(1))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ─── v5.34 Side-Channel, ECH Recovery & Micro-Burst Ingestion Helpers ──

func (c *clientAgg) getOrCreateBurst(appID string) *MicroBurstTracker {
	if appID == "" {
		return nil
	}
	if c.MicroBursts == nil {
		c.MicroBursts = make(map[string]*MicroBurstTracker, 8)
	}
	if mb, ok := c.MicroBursts[appID]; ok {
		return mb
	}
	if len(c.MicroBursts) >= 64 {
		var oldestID string
		var oldestMs int64
		for k, v := range c.MicroBursts {
			if oldestID == "" || v.LastPktMonoMs < oldestMs {
				oldestID = k
				oldestMs = v.LastPktMonoMs
			}
		}
		if oldestID != "" {
			delete(c.MicroBursts, oldestID)
		}
	}
	mb := &MicroBurstTracker{}
	c.MicroBursts[appID] = mb
	return mb
}

func cloneFlowDSCP(m map[string]uint8) map[string]uint8 {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]uint8, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func snapshotMicroBursts(m map[string]*MicroBurstTracker, nowMs int64) map[string]AppBurstExport {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]AppBurstExport, len(m))
	for k, v := range m {
		ex := v.Snapshot(nowMs)
		if ex.CausalTurns > 0 || ex.D2CVerified > 0 || ex.CloseEvents > 0 || ex.D2CImpulse > 0 {
			out[k] = ex
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// RecordDNSAnswersMeta feeds resolved A/AAAA/HTTPS IPs into the 256-slot D2C & ECH pre-binding ring.
func (w *Writer) RecordDNSAnswersMeta(clientMAC, qname string, records []DNSAnswer, ts time.Time) {
	if clientMAC == "" || qname == "" || len(records) == 0 {
		return
	}
	host := normalizeName(qname)
	if host == "" {
		return
	}
	nowMs := ts.UnixMilli()
	w.mu.Lock()
	for _, rr := range records {
		if rr.Type == 1 || rr.Type == 28 || rr.Type == 64 || rr.Type == 65 {
			if rr.Value != "" {
				w.dnsRing.RecordResponse(clientMAC, rr.Value, host, nowMs)
			}
		}
	}
	w.mu.Unlock()
}

// ObserveHandshakeSideChannel records DNS->Connect (<150ms) causality, ECH outer-SNI QNAME recovery,
// and uplink DSCP on TLS/QUIC ClientHello. Returns recovered QNAME when ECH masked the real SNI.
func (w *Writer) ObserveHandshakeSideChannel(clientMAC, clientIP, remoteIP, sni string, isQUIC bool, dscp uint8, port uint16, ts time.Time) string {
	nowMs := ts.UnixMilli()
	w.mu.Lock()
	defer w.mu.Unlock()

	dtMs, dnsQName, firstConsume := w.dnsRing.MatchHandshake(clientMAC, remoteIP, nowMs)
	effHost := normalizeName(sni)
	recovered := ""
	if (effHost == "" || IsECHPublicName(effHost)) && dnsQName != "" {
		effHost = dnsQName
		recovered = dnsQName
	}

	c, ok := w.clientLookupLocked(clientMAC, clientIP)
	if !ok {
		return recovered
	}
	if cls := ClassifyUplinkDSCP(dscp); cls != DSCPNone && remoteIP != "" {
		if c.FlowDSCP == nil {
			c.FlowDSCP = make(map[string]uint8, 16)
		}
		if len(c.FlowDSCP) < 64 {
			protoCh := "T"
			if isQUIC {
				protoCh = "U"
			}
			c.FlowDSCP[protoCh+"|"+remoteIP+":"+portStr(port)] = cls
		}
	}
	if effHost != "" {
		if r, hit := classifyHost(effHost); hit && r.ID != "" {
			if mb := c.getOrCreateBurst(r.ID); mb != nil {
				mb.OnHandshake(nowMs, dtMs, firstConsume, isQUIC)
			}
			if recovered != "" && remoteIP != "" && w.IPAppMap != nil {
				w.IPAppMap.Record(remoteIP, r.ID, r.Name, r.Category, ts.Unix(), "ech_dns")
			}
		}
	}
	return recovered
}

// ObserveFlowSideChannel updates V6 byte counters, uplink DSCP map, Push-Wake timestamp,
// RFC 9443 pure-UDP protocol attribution, and per-(MAC, AppID) MicroBurstTracker.
func (w *Writer) ObserveFlowSideChannel(clientMAC, clientIP, remoteIP string, isUDP, isIPv6 bool, sport, dport uint16, bytes uint64, txFromClient bool, dscp, tcpFlags uint8, udpSig string, ts time.Time) {
	port := dport
	if !txFromClient {
		port = sport
	}
	now := ts.Unix()
	nowMs := ts.UnixMilli()

	w.mu.Lock()
	defer w.mu.Unlock()

	c, ok := w.clientLookupLocked(clientMAC, clientIP)
	if !ok {
		return
	}
	if isIPv6 && bytes > 0 {
		if txFromClient {
			c.V6TxBytes += bytes
		} else {
			c.V6RxBytes += bytes
		}
	}
	if !txFromClient && !isUDP && IsPushChannelPort(port) && bytes > 120 {
		c.LastPushWakeAt = now
	}
	protoCh := "T"
	if isUDP {
		protoCh = "U"
	}
	fkey := protoCh + "|" + remoteIP + ":" + portStr(port)
	if txFromClient {
		if cls := ClassifyUplinkDSCP(dscp); cls != DSCPNone {
			if c.FlowDSCP == nil {
				c.FlowDSCP = make(map[string]uint8, 16)
			}
			if _, exists := c.FlowDSCP[fkey]; exists || len(c.FlowDSCP) < 64 {
				c.FlowDSCP[fkey] = cls
			}
		}
	}

	// RFC 9443 pure-UDP real-time VoIP / KCP game / WireGuard attribution into IPAppMap
	var appID string
	if udpSig != "" && w.IPAppMap != nil && remoteIP != "" {
		switch udpSig {
		case "stun", "dtls_srtp":
			appID = "webrtc_rtc"
			w.IPAppMap.Record(remoteIP, appID, "实时音视频通话", "voip", now, "udp_sig")
		case "kcp_game":
			appID = "realtime_game_udp"
			w.IPAppMap.Record(remoteIP, appID, "实时竞技手游", "game", now, "udp_sig")
		case "wireguard":
			appID = "_tunnel"
			w.IPAppMap.Record(remoteIP, appID, "WireGuard 隧道", "vpn", now, "udp_sig")
		}
	}
	if appID == "" && w.IPAppMap != nil && remoteIP != "" {
		w.IPAppMap.mu.Lock()
		if e := w.IPAppMap.entries[remoteIP]; e != nil {
			appID = e.AppID
		}
		w.IPAppMap.mu.Unlock()
	}
	if appID != "" {
		if mb := c.getOrCreateBurst(appID); mb != nil {
			mb.OnPacket(nowMs, txFromClient, uint32(bytes), tcpFlags)
		}
	}
}

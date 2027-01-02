// v6_blackbox_backup.go — HNC v6.0.0 · Vector 实战新武器 & T6 统一挂载入口:
//  1. 卡顿黑匣子 JitterBlackbox (/api/v6/blackbox):
//     200ms 粒度纯内存零落盘环形飞行记录仪 (300 帧 = 60 秒连续回放窗口), 捕捉延迟突刺或带宽瞬时打满瞬间,
//     定格当时占网元凶设备 MAC、IP、设备备注、流量峰值、占比与活跃应用!
//  2. 整机配置一键备份与恢复 (/api/backup & /api/restore):
//     GET /api/backup 一键打包导出 rules.json、device_names.json、templates.json、conn_blocks.json、
//     app_limits.json 及全部 v6_*.json 配置并附带确定性 SHA256 校验摘要(自动剔除鉴权会话密钥防泄露);
//     POST /api/backup 严格校验 SHA256 完整性、白名单键名与 JSON 结构合法性(严禁默认限速/拉黑陌生随机 MAC)后,
//     通过两阶段全量 .tmp 预写 + fsync + os.Rename 原子恢复整机配置!
//  3. 统一无耦合挂载入口:
//     func (s *server) registerV6ScreenshotPackRoutes(mux *http.ServeMux)
//     func (s *server) v6ScreenshotPackSummary() map[string]any

package main

import (
	"hnc.io/dpid/alert"
	"hnc.io/dpid/notify"

	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hnc_httpd/internal/tcstats"
)

const (
	// 200ms 卡顿黑匣子参数
	v6BlackboxIntervalMs       = 200
	v6BlackboxRingCapacity     = 300 // 300 * 200ms = 60s 飞行记录窗口
	v6BlackboxMaxIncidents     = 32  // 最近 32 次突刺定格事件
	v6BlackboxSpikeDeltaRTTMs  = 30.0
	v6BlackboxSpikeJitterMs    = 22.0
	v6BlackboxSaturateUtilPct  = 88.0
	v6BlackboxUpSaturatePct    = 85.0
	v6BlackboxBurstFloorBps    = int64(2_500_000) // >= 20 Mbps 绝对突发门槛(无总上限配置时兜底判定)
	v6BlackboxMinHogBps        = int64(500_000)   // >= 500 KB/s (4 Mbps) 才可能判定为抢网大户, 绝不冤枉 30KB/s 游戏流
	v6BlackboxIncidentCooldown = int64(1000)      // 同一波突刺 1000ms 内合并去重

	// 卡顿成因标准枚举 (复合优先级: thermal_throttle > uplink_saturated > device_hog > cell_jitter/wifi_jitter/upstream_jitter)
	BlackboxDimThermalThrottle = "thermal_throttle"
	BlackboxDimUplinkSaturated = "uplink_saturated"
	BlackboxDimDeviceHog       = "device_hog"
	BlackboxDimCellJitter      = "cell_jitter"
	BlackboxDimWifiJitter      = "wifi_jitter"
	BlackboxDimUpstreamJitter  = "upstream_jitter"

	// /api/backup 整机备份参数
	v6BackupSchemaVersion  = "hnc.backup.v6"
	v6BackupMaxBodyBytes   = int64(4 << 20) // 普通配置和清单的总预算
	v6BackupMaxSingleFile  = 512 << 10      // 普通配置默认上限
	v6BackupMaxBundleBytes = v6BackupMaxBodyBytes + startupFileMaxBytes + protoStoreMaxBytes
)

// ── 1. 200ms 纯内存环形卡顿黑匣子 JitterBlackbox ───────────────────────────

// BlackboxDeviceSample 表示单个 200ms 采样切片内单台客户端的实时流量与活跃应用快照。
type BlackboxDeviceSample struct {
	MAC           string `json:"mac"`
	IP            string `json:"ip,omitempty"`
	Name          string `json:"name,omitempty"`
	RxBps         int64  `json:"rx_bps"`
	TxBps         int64  `json:"tx_bps"`
	ActiveAppID   string `json:"active_app_id,omitempty"`
	ActiveAppName string `json:"active_app_name,omitempty"`
}

// BlackboxFrame 表示 200ms 环形飞行记录仪中的单帧遥测记录。
type BlackboxFrame struct {
	Seq              uint64   `json:"seq"`
	TsUnixMs         int64    `json:"ts_unix_ms"`
	RTTProbeActive   bool     `json:"rtt_probe_active"`
	RTTMs            float64  `json:"rtt_ms"`
	BaseRTTMs        float64  `json:"base_rtt_ms"`
	DeltaRTTMs       float64  `json:"delta_rtt_ms"`
	JitterMs         float64  `json:"jitter_ms"`
	JitterSampleOK   bool     `json:"jitter_sample_ok"`
	JitterSampledAt  int64    `json:"jitter_sampled_at"`
	TotalRxBps       int64    `json:"total_rx_bps"`
	TotalTxBps       int64    `json:"total_tx_bps"`
	ActualDownBps    int64    `json:"actual_down_bps,omitempty"`
	ActualUpBps      int64    `json:"actual_up_bps,omitempty"`
	CapacityBps      int64    `json:"capacity_bps,omitempty"`
	UpCapacityBps    int64    `json:"up_capacity_bps,omitempty"`
	BandwidthUtilPct float64  `json:"bandwidth_util_pct"`
	DownUtilPct      float64  `json:"down_util_pct"`
	UpUtilPct        float64  `json:"up_util_pct"`
	SpikeReason      string   `json:"spike_reason,omitempty"` // "" | "rtt_spike" | "bw_saturated" | "rtt_and_bw_spike"
	CauseDim         string   `json:"cause_dim,omitempty"`
	CauseLabelZh     string   `json:"cause_label_zh,omitempty"`
	SecondaryDims    []string `json:"secondary_dims,omitempty"`
	VerdictZh        string   `json:"verdict_zh,omitempty"`
	RootCauseZh      string   `json:"root_cause_zh,omitempty"`
	CulpritIsHog     bool     `json:"culprit_is_hog"`
	CulpritMAC       string   `json:"culprit_mac,omitempty"`
	CulpritIP        string   `json:"culprit_ip,omitempty"`
	CulpritName      string   `json:"culprit_name,omitempty"`
	CulpritRxBps     int64    `json:"culprit_rx_bps,omitempty"`
	CulpritTxBps     int64    `json:"culprit_tx_bps,omitempty"`
	CulpritPeakBps   int64    `json:"culprit_peak_bps,omitempty"`
	CulpritSharePct  float64  `json:"culprit_share_pct,omitempty"`
	ActiveAppID      string   `json:"active_app_id,omitempty"`
	ActiveAppName    string   `json:"active_app_name,omitempty"`
}

// BlackboxIncident 表示捕获到延迟突刺或带宽瞬时打满时的定格事件及四维大白话归因。
type BlackboxIncident struct {
	IncidentID       uint64   `json:"incident_id"`
	TsUnixMs         int64    `json:"ts_unix_ms"`
	Reason           string   `json:"reason"`
	CauseDim         string   `json:"cause_dim"`
	CauseLabelZh     string   `json:"cause_label_zh"`
	SecondaryDims    []string `json:"secondary_dims,omitempty"`
	VerdictZh        string   `json:"verdict_zh"`
	RootCauseZh      string   `json:"root_cause_zh"`
	PeakRTTMs        float64  `json:"peak_rtt_ms"`
	DeltaRTTMs       float64  `json:"delta_rtt_ms"`
	JitterMs         float64  `json:"jitter_ms"`
	BandwidthUtilPct float64  `json:"bandwidth_util_pct"`
	DownUtilPct      float64  `json:"down_util_pct"`
	UpUtilPct        float64  `json:"up_util_pct"`
	TotalBps         int64    `json:"total_bps"`
	CulpritIsHog     bool     `json:"culprit_is_hog"`
	CulpritMAC       string   `json:"culprit_mac"`
	CulpritIP        string   `json:"culprit_ip,omitempty"`
	CulpritName      string   `json:"culprit_name,omitempty"`
	CulpritPeakBps   int64    `json:"culprit_peak_bps"`
	CulpritSharePct  float64  `json:"culprit_share_pct"`
	ActiveAppID      string   `json:"active_app_id,omitempty"`
	ActiveAppName    string   `json:"active_app_name,omitempty"`
	TempC            float64  `json:"temp_c,omitempty"`
	ThermalStage     int      `json:"thermal_stage,omitempty"`
	RSRPdBm          int      `json:"rsrp_dbm,omitempty"`
	SINRdB           int      `json:"sinr_db,omitempty"`
}

// BlackboxTickInput 封装一次 200ms 采样的原始输入。
type BlackboxTickInput struct {
	appEvidence     *blackboxAppSnapshot
	rateSamples     map[string]rateSample
	rttSampledAtMs  int64
	Now             time.Time
	RTTProbeActive  bool
	RTTMs           float64
	BaseRTTMs       float64
	CapacityBps     int64 // 当前总下行可用带宽上限 (Bytes/sec, <=0 时按活跃峰值估计)
	UpCapacityBps   int64 // 当前总上行可用带宽上限 (Bytes/sec)
	ActualDownBps   int64 // 整口实测下行吞吐 (Bytes/sec, 可选补充)
	ActualUpBps     int64 // 整口实测上行吞吐 (Bytes/sec, 可选补充)
	ThermalStage    int   // ThermoCruise 温控阶数 (0/1/2)
	ThermalShaperOn bool  // ThermoCruise 二阶高温降速整形是否激活
	TempC           float64
	SignalAvailable bool
	SignalMode      string
	SignalQuality   string
	SignalRSRPdBm   int
	SignalSINRdB    int
	SignalRSRQdB    int
	Devices         []BlackboxDeviceSample
}

// JitterBlackbox 200ms 粒度纯内存零分配环形飞行记录仪。
// 严格遵守 32 位 ARM 对齐铁律: 所有 64 位原子字段固定置于结构体顶部 offset 0。
type JitterBlackbox struct {
	totalTicks       atomic.Uint64
	totalIncidents   atomic.Uint64
	lastTickUnixMs   atomic.Int64
	lastSpikeUnixMs  atomic.Int64
	latestJitterBits atomic.Uint64
	latestJitterAtMs atomic.Int64
	jitterGeneration atomic.Uint64
	appSnapshot      atomic.Pointer[blackboxAppSnapshot]

	mu             sync.RWMutex
	ring           []BlackboxFrame
	head           int
	count          int
	incidents      []BlackboxIncident
	incHead        int
	incCount       int
	prevRTTMs      float64
	prevRTTAtMs    int64
	hasPrevRTT     bool
	ewmaJitterMs   float64
	lastIncidentMs int64
}

var globalJitterBlackbox = NewJitterBlackbox(v6BlackboxRingCapacity, v6BlackboxMaxIncidents)

// NewJitterBlackbox 创建固定容量的纯内存卡顿黑匣子实例(启动即一次性预分配数组, 采样期零堆扩容)。
func NewJitterBlackbox(ringCap, maxIncidents int) *JitterBlackbox {
	if ringCap <= 0 {
		ringCap = v6BlackboxRingCapacity
	}
	if maxIncidents <= 0 {
		maxIncidents = v6BlackboxMaxIncidents
	}
	return &JitterBlackbox{
		ring:      make([]BlackboxFrame, ringCap),
		incidents: make([]BlackboxIncident, maxIncidents),
	}
}

// LatestJitterMs 供动态 QoS 使用。只有连续两个有效 RTT 样本才能计算抖动。
func (jb *JitterBlackbox) LatestJitterMs() float64 {
	jitter, _ := jb.latestJitter(time.Now())
	return jitter
}

// 清空或时钟回拨后毫秒时间戳可复用，不能单独作为发布代次。
// 读者遇到写入或代次变化时跳过本次采样，不阻塞调度。
func (jb *JitterBlackbox) latestJitter(now time.Time) (value float64, atMs int64) {
	generation := jb.jitterGeneration.Load()
	if generation%2 != 0 {
		return 0, 0
	}
	atMs = jb.latestJitterAtMs.Load()
	if atMs <= 0 || now.UnixMilli() < atMs || now.UnixMilli()-atMs > v6BlackboxAutorateMaxAgeSec*1000 {
		return 0, 0
	}
	value = math.Float64frombits(jb.latestJitterBits.Load())
	if generation != jb.jitterGeneration.Load() {
		return 0, 0
	}
	return value, atMs
}

// 写者由 mu 串行化。奇数表示正在写入，清空时也递增代次。
func (jb *JitterBlackbox) publishJitterLocked(jitter float64, sampledAtMs int64) {
	jb.jitterGeneration.Add(1)
	jb.latestJitterBits.Store(math.Float64bits(jitter))
	jb.latestJitterAtMs.Store(sampledAtMs)
	jb.jitterGeneration.Add(1)
}

func (jb *JitterBlackbox) resetJitterLocked() {
	jb.publishJitterLocked(0, 0)
	jb.prevRTTAtMs = 0
	jb.prevRTTMs = 0
	jb.hasPrevRTT = false
	jb.ewmaJitterMs = 0
}

// 黑匣子的轮询快于 RTT 探测。重复读取同一个样本既不能使 EWMA 衰减，也不能重复触发事件。
func (jb *JitterBlackbox) updateJitterLocked(in BlackboxTickInput, tsMs int64) (jitter float64, sampledAtMs int64, fresh bool) {
	at := in.rttSampledAtMs
	if at == 0 {
		at = tsMs
	}
	if in.RTTMs <= 0 || at <= 0 || at > tsMs || tsMs-at > v6BlackboxAutorateMaxAgeSec*1000 {
		jb.resetJitterLocked()
		return 0, 0, false
	}
	if in.rttSampledAtMs != 0 && at == jb.prevRTTAtMs {
		return jb.ewmaJitterMs, jb.latestJitterAtMs.Load(), false
	}
	if jb.hasPrevRTT && at >= jb.prevRTTAtMs && at-jb.prevRTTAtMs <= v6BlackboxAutorateMaxAgeSec*1000 {
		diff := math.Abs(in.RTTMs - jb.prevRTTMs)
		// RFC 3550 风格抖动估计和快速突刺包络捕获。
		jitter = math.Max(jb.ewmaJitterMs+(diff-jb.ewmaJitterMs)/4, diff*0.75)
		sampledAtMs = at
	}
	jb.prevRTTMs, jb.prevRTTAtMs = in.RTTMs, at
	jb.hasPrevRTT, jb.ewmaJitterMs = true, jitter
	jb.publishJitterLocked(jitter, sampledAtMs)
	return jitter, sampledAtMs, true
}

func blackboxDimLabelZh(dim string) string {
	switch dim {
	case BlackboxDimThermalThrottle:
		return "发热降速"
	case BlackboxDimUplinkSaturated:
		return "上行占满"
	case BlackboxDimDeviceHog:
		return "设备抢网"
	case BlackboxDimCellJitter:
		return "基站抖动"
	case BlackboxDimWifiJitter:
		return "上游Wi-Fi抖动"
	case BlackboxDimUpstreamJitter:
		return "上游链路抖动"
	default:
		return ""
	}
}

func clampPct100(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100.0 {
		return 100.0
	}
	return v
}

type blackboxAttribution struct {
	causeDim      string
	causeLabelZh  string
	secondaryDims []string
	verdictZh     string
	rootCauseZh   string
	culpritIsHog  bool
}

func blackboxSharePct(rate, total int64) float64 {
	if rate <= 0 || total <= 0 {
		return 0
	}
	return 100 * float64(rate) / float64(total)
}

func attributeBlackboxSpike(
	in BlackboxTickInput,
	rttSpike, hitUplink, bwSpike bool,
	effDownBps, effUpBps int64,
	downUtilPct, upUtilPct float64,
	culprit *BlackboxDeviceSample,
) blackboxAttribution {
	hitThermal := in.ThermalShaperOn || in.ThermalStage >= 2

	// 设备上下行速率不可相互补足。整口存在未归属流量时，不能只用已知设备作分母。
	downShare := blackboxSharePct(culprit.RxBps, effDownBps)
	hitHog := culprit.RxBps >= v6BlackboxMinHogBps && downShare >= 45 &&
		((in.CapacityBps > 0 && (downUtilPct >= 75 || float64(culprit.RxBps) >= float64(in.CapacityBps)/2)) ||
			(in.CapacityBps <= 0 && culprit.RxBps >= v6BlackboxBurstFloorBps))

	// 严格区分蜂窝上游、Wi-Fi STA 中继上游与无信号遥测上游，绝不在 wifi_sta 或 !SignalAvailable 时误判为 5G/蜂窝基站抖动
	sigMode := strings.ToLower(strings.TrimSpace(in.SignalMode))
	isCellular := in.SignalAvailable && sigMode == "cellular"
	isWifiSta := sigMode == "wifi_sta"

	rfDegraded := isCellular && (in.SignalQuality == "weak" ||
		in.SignalQuality == "critical" ||
		(validRSRQ(in.SignalRSRQdB) && in.SignalRSRQdB <= -17))
	hitCell := isCellular && rttSpike && (rfDegraded || (!hitThermal && !hitUplink && !hitHog))

	wifiWeak := isWifiSta && in.SignalAvailable && (in.SignalQuality == "weak" || in.SignalQuality == "critical")
	hitWifi := isWifiSta && rttSpike && (wifiWeak || (!hitThermal && !hitUplink && !hitHog))
	hitUpstream := !isCellular && !isWifiSta && rttSpike && !hitThermal && !hitUplink && !hitHog

	// 复合故障严格优先级: 发热降速 > 上行占满 > 设备抢网 > 上游无线/外网抖动
	var dims []string
	if hitThermal {
		dims = append(dims, BlackboxDimThermalThrottle)
	}
	if hitUplink {
		dims = append(dims, BlackboxDimUplinkSaturated)
	}
	if hitHog {
		dims = append(dims, BlackboxDimDeviceHog)
	}
	if hitCell {
		dims = append(dims, BlackboxDimCellJitter)
	} else if hitWifi {
		dims = append(dims, BlackboxDimWifiJitter)
	} else if hitUpstream {
		dims = append(dims, BlackboxDimUpstreamJitter)
	}
	if len(dims) == 0 {
		if bwSpike {
			if upUtilPct > downUtilPct && upUtilPct >= 80.0 {
				dims = append(dims, BlackboxDimUplinkSaturated)
			} else {
				dims = append(dims, BlackboxDimDeviceHog)
			}
		} else if isCellular {
			dims = append(dims, BlackboxDimCellJitter)
		} else if isWifiSta {
			dims = append(dims, BlackboxDimWifiJitter)
		} else {
			dims = append(dims, BlackboxDimUpstreamJitter)
		}
	}

	causeDim := dims[0]
	var secondary []string
	if len(dims) > 1 {
		secondary = append([]string(nil), dims[1:]...)
	}

	// 同时触发发热和带宽事件时，保留发热主因，设备和应用仍按带宽方向判断。
	culpritIsHog := hitHog
	direction := BlackboxDimDeviceHog
	if hitUplink {
		direction = BlackboxDimUplinkSaturated
		culpritIsHog = culprit.TxBps >= v6BlackboxMinHogBps && blackboxSharePct(culprit.TxBps, effUpBps) >= 45
	}
	switch {
	case bwSpike && !culpritIsHog:
		culprit.ActiveAppID, culprit.ActiveAppName = "", ""
	case bwSpike:
		in.selectBlackboxApp(culprit, direction)
	default:
		in.selectBlackboxApp(culprit, causeDim)
	}
	devLabel := strings.TrimSpace(culprit.Name)
	if devLabel == "" {
		devLabel = strings.TrimSpace(culprit.IP)
	}
	if devLabel == "" {
		devLabel = strings.TrimSpace(culprit.MAC)
	}
	appPart := ""
	if appNm := strings.TrimSpace(culprit.ActiveAppName); appNm != "" {
		appPart = "（" + appNm + "）"
	}

	var verdict, rootCause string
	switch causeDim {
	case BlackboxDimThermalThrottle:
		if in.TempC > 0 {
			verdict = fmt.Sprintf("手机发热（%.1f°C）触发温控保护降速，引起延迟波动", in.TempC)
		} else {
			verdict = "手机机身高温触发二阶温控降速保护，引起延迟波动"
		}
		if culpritIsHog && devLabel != "" {
			rootCause = fmt.Sprintf("手机高温触发散热限速，同时 %s%s 正在大流量占网，建议给手机降温或限制后台下载", devLabel, appPart)
		} else {
			rootCause = "本次波动源于手机机身高温触发散热降速保护，热点下挂设备流量平稳，并非设备抢网"
		}
	case BlackboxDimUplinkSaturated:
		if culpritIsHog && devLabel != "" {
			verdict = fmt.Sprintf("%s%s 正在大量上传数据，占满上行通道引起跳 Ping", devLabel, appPart)
			rootCause = fmt.Sprintf("%s%s 突发大流量上传挤满上行带宽，导致其他设备确认包排队延迟飙升", devLabel, appPart)
		} else if upUtilPct > 0 {
			verdict = fmt.Sprintf("热点上行通道接近跑满（%.0f%%），确认包排队引起跳 Ping", upUtilPct)
			rootCause = "上行发送通道瞬时跑满引起排队延迟抬升，建议暂停云盘备份或后台视频上传"
		} else {
			verdict = "热点上行上传流量突增占满通道，确认包排队引起跳 Ping"
			rootCause = "上行发送通道瞬时突发满载引起排队延迟抬升，建议检查后台同步上传任务"
		}
	case BlackboxDimDeviceHog:
		if culpritIsHog && devLabel != "" {
			verdict = fmt.Sprintf("%s%s 突发大流量下载，挤占热点带宽引起卡顿", devLabel, appPart)
			rootCause = fmt.Sprintf("%s%s 瞬时占用了 %.0f%% 的热点下行流量，跑满带宽池触发队列排队膨胀", devLabel, appPart, downShare)
		} else {
			verdict = "热点带宽接近上限，暂时无法定位到具体设备"
			rootCause = "现有设备的下载速率和下行占比不足以判断哪台设备造成了拥塞"
		}
	case BlackboxDimWifiJitter:
		if wifiWeak {
			verdict = "热点手机连接的上游 Wi-Fi 信号偏弱，无线重传引起跳 Ping"
		} else {
			verdict = "上游 Wi-Fi 中继链路瞬时抖动，并非热点内设备抢网"
		}
		rootCause = "热点下挂设备流量正常平稳（无抢网行为），本次跳 Ping 来自上游 Wi-Fi 路由器或上级宽带波动"
	case BlackboxDimUpstreamJitter:
		verdict = "上游外网链路出现瞬时延迟抖动，并非热点内设备抢网"
		rootCause = "热点下挂设备流量正常平稳（无抢网行为），本次跳 Ping 来自上级路由或外网传输波动"
	default: // BlackboxDimCellJitter (仅 isCellular 时进入)
		if in.SignalQuality == "weak" || in.SignalQuality == "critical" {
			verdict = "热点手机当前蜂窝信号偏弱，空口重传引起延迟跳变"
		} else if validRSRQ(in.SignalRSRQdB) && in.SignalRSRQdB <= -17 {
			verdict = "手机信号格数尚可但周边基站繁忙拥塞，空口排队引起跳 Ping"
		} else {
			verdict = "上游移动网络基站空口瞬时抖动，并非热点内设备抢网"
		}
		rootCause = "热点下挂设备流量正常平稳（无抢网行为），本次跳 Ping 来自上游蜂窝基站信号或空口调度波动"
	}

	return blackboxAttribution{
		causeDim:      causeDim,
		causeLabelZh:  blackboxDimLabelZh(causeDim),
		secondaryDims: secondary,
		verdictZh:     verdict,
		rootCauseZh:   rootCause,
		culpritIsHog:  culpritIsHog,
	}
}

// RecordSample 写入一帧 200ms 采样切片, 自动计算 RFC 3550 平滑抖动、上下行带宽占用率并执行四维大白话归因。
func (jb *JitterBlackbox) RecordSample(in BlackboxTickInput) (BlackboxFrame, *BlackboxIncident) {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	tsMs := now.UnixMilli()
	seq := jb.totalTicks.Add(1)
	jb.lastTickUnixMs.Store(tsMs)

	var totalRx, totalTx int64
	var culprit BlackboxDeviceSample
	var culpritTotal int64
	var topUploader, topDownloader BlackboxDeviceSample
	for _, d := range in.Devices {
		rx := d.RxBps
		tx := d.TxBps
		if rx < 0 {
			rx = 0
		}
		if tx < 0 {
			tx = 0
		}
		totalRx += rx
		totalTx += tx
		d.RxBps, d.TxBps = rx, tx
		sum := rx + tx
		if sum > culpritTotal || (sum == culpritTotal && sum > 0 && d.MAC < culprit.MAC) {
			culprit, culpritTotal = d, sum
		}
		if tx > topUploader.TxBps || (tx == topUploader.TxBps && tx > 0 && d.MAC < topUploader.MAC) {
			topUploader = d
		}
		if rx > topDownloader.RxBps || (rx == topDownloader.RxBps && rx > 0 && d.MAC < topDownloader.MAC) {
			topDownloader = d
		}
	}
	totalBps := totalRx + totalTx

	effDownBps := totalRx
	if in.ActualDownBps > effDownBps {
		effDownBps = in.ActualDownBps
	}
	effUpBps := totalTx
	if in.ActualUpBps > effUpBps {
		effUpBps = in.ActualUpBps
	}

	deltaRTT := 0.0
	if in.RTTMs > 0 && in.BaseRTTMs > 0 && in.RTTMs > in.BaseRTTMs {
		deltaRTT = in.RTTMs - in.BaseRTTMs
	}

	downUtilPct := 0.0
	if in.CapacityBps > 0 {
		downUtilPct = clampPct100((float64(effDownBps) / float64(in.CapacityBps)) * 100.0)
	}
	upUtilPct := 0.0
	if in.UpCapacityBps > 0 {
		upUtilPct = clampPct100((float64(effUpBps) / float64(in.UpCapacityBps)) * 100.0)
	}

	utilPct := downUtilPct
	if in.CapacityBps > 0 && in.UpCapacityBps <= 0 {
		if legacyTotalUtil := clampPct100((float64(totalBps) / float64(in.CapacityBps)) * 100.0); legacyTotalUtil > utilPct {
			utilPct = legacyTotalUtil
		}
	}
	if upUtilPct > utilPct {
		utilPct = upUtilPct
	}

	jb.mu.Lock()
	defer jb.mu.Unlock()

	jitter, jitterAt, freshRTT := jb.updateJitterLocked(in, tsMs)
	rttSpike := freshRTT && (deltaRTT >= v6BlackboxSpikeDeltaRTTMs || jitter >= v6BlackboxSpikeJitterMs)
	downBwSpike := (in.CapacityBps > 0 && downUtilPct >= v6BlackboxSaturateUtilPct) ||
		(in.CapacityBps > 0 && in.UpCapacityBps <= 0 && utilPct >= v6BlackboxSaturateUtilPct) ||
		(in.CapacityBps <= 0 && (effDownBps+effUpBps) >= v6BlackboxBurstFloorBps*4)
	upBwSpike := (in.UpCapacityBps > 0 && upUtilPct >= v6BlackboxUpSaturatePct) ||
		(in.UpCapacityBps <= 0 && effUpBps >= v6BlackboxBurstFloorBps*2)
	bwSpike := downBwSpike || upBwSpike

	// 未饱和时保留双向合计。饱和时，峰值、占比和应用必须来自同一方向。
	// 双向都满时沿用上行优先；整口有流量但没有同向设备样本则不指认设备。
	hitUplink := upBwSpike || (in.UpCapacityBps <= 0 && rttSpike && effUpBps >= v6BlackboxBurstFloorBps/2 && effUpBps > effDownBps)
	shareBase := totalBps
	switch {
	case bwSpike && hitUplink:
		culprit, culpritTotal, shareBase = topUploader, topUploader.TxBps, effUpBps
	case downBwSpike:
		culprit, culpritTotal, shareBase = topDownloader, topDownloader.RxBps, effDownBps
	}
	sharePct := blackboxSharePct(culpritTotal, shareBase)

	reason := ""
	switch {
	case rttSpike && bwSpike:
		reason = "rtt_and_bw_spike"
	case rttSpike:
		reason = "rtt_spike"
	case bwSpike:
		reason = "bw_saturated"
	}

	var attr blackboxAttribution
	if reason != "" {
		attr = attributeBlackboxSpike(in, rttSpike, hitUplink, bwSpike, effDownBps, effUpBps, downUtilPct, upUtilPct, &culprit)
	} else {
		in.selectBlackboxApp(&culprit, "")
	}

	frame := BlackboxFrame{
		Seq:              seq,
		TsUnixMs:         tsMs,
		RTTProbeActive:   in.RTTProbeActive || in.RTTMs > 0,
		RTTMs:            math.Round(in.RTTMs*100) / 100,
		BaseRTTMs:        math.Round(in.BaseRTTMs*100) / 100,
		DeltaRTTMs:       math.Round(deltaRTT*100) / 100,
		JitterMs:         math.Round(jitter*100) / 100,
		JitterSampleOK:   jitterAt > 0,
		JitterSampledAt:  jitterAt / 1000,
		TotalRxBps:       totalRx,
		TotalTxBps:       totalTx,
		ActualDownBps:    in.ActualDownBps,
		ActualUpBps:      in.ActualUpBps,
		CapacityBps:      in.CapacityBps,
		UpCapacityBps:    in.UpCapacityBps,
		BandwidthUtilPct: math.Round(utilPct*10) / 10,
		DownUtilPct:      math.Round(downUtilPct*10) / 10,
		UpUtilPct:        math.Round(upUtilPct*10) / 10,
		SpikeReason:      reason,
		CauseDim:         attr.causeDim,
		CauseLabelZh:     attr.causeLabelZh,
		SecondaryDims:    attr.secondaryDims,
		VerdictZh:        attr.verdictZh,
		RootCauseZh:      attr.rootCauseZh,
		CulpritIsHog:     attr.culpritIsHog,
	}
	if culpritTotal > 0 {
		frame.CulpritMAC = culprit.MAC
		frame.CulpritIP = culprit.IP
		frame.CulpritName = culprit.Name
		frame.CulpritRxBps = culprit.RxBps
		frame.CulpritTxBps = culprit.TxBps
		frame.CulpritPeakBps = culpritTotal
		frame.CulpritSharePct = math.Round(sharePct*10) / 10
		frame.ActiveAppID = culprit.ActiveAppID
		frame.ActiveAppName = culprit.ActiveAppName
	}

	jb.ring[jb.head] = frame
	jb.head = (jb.head + 1) % len(jb.ring)
	if jb.count < len(jb.ring) {
		jb.count++
	}

	var pinned *BlackboxIncident
	if reason != "" && (jb.lastIncidentMs == 0 || tsMs-jb.lastIncidentMs >= v6BlackboxIncidentCooldown) {
		incID := jb.totalIncidents.Add(1)
		jb.lastSpikeUnixMs.Store(tsMs)
		jb.lastIncidentMs = tsMs
		reportedTotalBps := totalBps
		if effTotal := effDownBps + effUpBps; effTotal > reportedTotalBps {
			reportedTotalBps = effTotal
		}
		var rsrp, sinr int
		if in.SignalAvailable && strings.EqualFold(strings.TrimSpace(in.SignalMode), "cellular") {
			if in.SignalRSRPdBm != sigUnavailable {
				rsrp = in.SignalRSRPdBm
			}
			if in.SignalSINRdB != sigUnavailable {
				sinr = in.SignalSINRdB
			}
		}
		inc := BlackboxIncident{
			IncidentID:       incID,
			TsUnixMs:         tsMs,
			Reason:           reason,
			CauseDim:         frame.CauseDim,
			CauseLabelZh:     frame.CauseLabelZh,
			SecondaryDims:    append([]string(nil), frame.SecondaryDims...),
			VerdictZh:        frame.VerdictZh,
			RootCauseZh:      frame.RootCauseZh,
			PeakRTTMs:        frame.RTTMs,
			DeltaRTTMs:       frame.DeltaRTTMs,
			JitterMs:         frame.JitterMs,
			BandwidthUtilPct: frame.BandwidthUtilPct,
			DownUtilPct:      frame.DownUtilPct,
			UpUtilPct:        frame.UpUtilPct,
			TotalBps:         reportedTotalBps,
			CulpritIsHog:     frame.CulpritIsHog,
			CulpritMAC:       frame.CulpritMAC,
			CulpritIP:        frame.CulpritIP,
			CulpritName:      frame.CulpritName,
			CulpritPeakBps:   frame.CulpritPeakBps,
			CulpritSharePct:  frame.CulpritSharePct,
			ActiveAppID:      frame.ActiveAppID,
			ActiveAppName:    frame.ActiveAppName,
			TempC:            math.Round(in.TempC*10) / 10,
			ThermalStage:     in.ThermalStage,
			RSRPdBm:          rsrp,
			SINRdB:           sinr,
		}
		jb.incidents[jb.incHead] = inc
		jb.incHead = (jb.incHead + 1) % len(jb.incidents)
		if jb.incCount < len(jb.incidents) {
			jb.incCount++
		}
		cp := inc
		pinned = &cp
	}

	return frame, pinned
}

// Clear 清空内存环形帧与事件记录。
func (jb *JitterBlackbox) Clear() {
	jb.mu.Lock()
	jb.head = 0
	jb.count = 0
	jb.incHead = 0
	jb.incCount = 0
	jb.resetJitterLocked()
	jb.lastIncidentMs = 0
	jb.appSnapshot.Store(nil)
	jb.mu.Unlock()
}

// LatestFrameAndIncident 只读读取最近一帧飞行记录与最近一次定格事件，绝不推入空帧或冲刷环形现场(Law 7)。
func (jb *JitterBlackbox) LatestFrameAndIncident() (BlackboxFrame, *BlackboxIncident) {
	jb.mu.RLock()
	defer jb.mu.RUnlock()
	var fr BlackboxFrame
	if jb.count > 0 {
		lastIdx := (jb.head - 1 + len(jb.ring)) % len(jb.ring)
		fr = jb.ring[lastIdx]
	}
	var inc *BlackboxIncident
	if jb.incCount > 0 {
		lastIncIdx := (jb.incHead - 1 + len(jb.incidents)) % len(jb.incidents)
		cp := jb.incidents[lastIncIdx]
		inc = &cp
	}
	return fr, inc
}

// Snapshot 按时间正序导出最近 limit 帧飞行记录与按时间倒序排列的定格事件列表。
func (jb *JitterBlackbox) Snapshot(limit int, incidentsOnly bool) (frames []BlackboxFrame, incidents []BlackboxIncident) {
	jb.mu.RLock()
	defer jb.mu.RUnlock()

	incidents = make([]BlackboxIncident, 0, jb.incCount)
	for i := 0; i < jb.incCount; i++ {
		idx := (jb.incHead - 1 - i + len(jb.incidents)) % len(jb.incidents)
		incidents = append(incidents, jb.incidents[idx])
	}

	if incidentsOnly {
		return nil, incidents
	}
	if limit <= 0 || limit > jb.count {
		limit = jb.count
	}
	frames = make([]BlackboxFrame, 0, limit)
	startOffset := jb.count - limit
	oldestIdx := (jb.head - jb.count + len(jb.ring)) % len(jb.ring)
	for i := startOffset; i < jb.count; i++ {
		idx := (oldestIdx + i) % len(jb.ring)
		frames = append(frames, jb.ring[idx])
	}
	return frames, incidents
}

const (
	v6BlackboxActiveHoldDur = 10 * time.Second
	v6BlackboxPatrolDur     = 5 * time.Second
)

type blackboxLoopMode int32

const (
	blackboxModeSleeping blackboxLoopMode = 0 // G0_AP_OFF / G1_NO_CLIENTS: 停表零唤醒
	blackboxModePatrol   blackboxLoopMode = 1 // G2_IDLE_PATROL: 5s 低速巡检
	blackboxModeActive   blackboxLoopMode = 2 // G3_ACTIVE_FLIGHT: 200ms 飞行记录采样
)

type blackboxAutorateReading struct {
	rttSampledAtMs int64
	RTTMs          float64
	BaseRTTMs      float64
	CapacityBps    int64
	UpCapacityBps  int64
	ActualDownBps  int64
	ActualUpBps    int64
}

func (s *server) ensureBlackboxWakeCh() chan struct{} {
	if s == nil {
		return nil
	}
	s.blackboxWakeOnce.Do(func() {
		if s.blackboxWakeCh == nil {
			s.blackboxWakeCh = make(chan struct{}, 1)
		}
	})
	return s.blackboxWakeCh
}

func (s *server) wakeBlackboxLoop() {
	ch := s.ensureBlackboxWakeCh()
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *server) BlackboxLoopMode() blackboxLoopMode {
	if s == nil {
		return blackboxModeSleeping
	}
	return blackboxLoopMode(s.blackboxLoopMode.Load())
}

func (s *server) effectiveBlackboxActiveDur() time.Duration {
	if s != nil && s.blackboxActiveDur > 0 {
		return s.blackboxActiveDur
	}
	return v6BlackboxIntervalMs * time.Millisecond
}

func (s *server) effectiveBlackboxPatrolDur() time.Duration {
	if s != nil && s.blackboxPatrolDur > 0 {
		return s.blackboxPatrolDur
	}
	return v6BlackboxPatrolDur
}

func (s *server) effectiveBlackboxHoldDur() time.Duration {
	if s != nil && s.blackboxHoldDur > 0 {
		return s.blackboxHoldDur
	}
	return v6BlackboxActiveHoldDur
}

func (s *server) markBlackboxActive(now time.Time) {
	if s == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.blackboxLastActiveMs.Store(now.UnixMilli())
}

func (s *server) hasRecentBlackboxActivity(now time.Time) bool {
	if s == nil {
		return false
	}
	last := s.blackboxLastActiveMs.Load()
	if last <= 0 {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	holdMs := s.effectiveBlackboxHoldDur().Milliseconds()
	if holdMs <= 0 {
		holdMs = 1
	}
	delta := now.UnixMilli() - last
	if delta < -holdMs {
		s.blackboxLastActiveMs.CompareAndSwap(last, 0)
		return false
	}
	return delta < holdMs
}

func (s *server) setBlackboxCaptureUntil(untilUnix int64) {
	if s == nil {
		return
	}
	if untilUnix <= 0 {
		s.blackboxCaptureUntilUnix.Store(0)
	} else {
		s.blackboxCaptureUntilUnix.Store(untilUnix)
	}
	s.wakeBlackboxLoop()
}

func (s *server) markBlackboxCaptureMinutes(minutes int) {
	if s == nil {
		return
	}
	if minutes <= 0 {
		minutes = 1
	}
	until := time.Now().Add(time.Duration(minutes) * time.Minute).Unix()
	s.setBlackboxCaptureUntil(until)
}

func (s *server) clearBlackboxCapture() {
	if s == nil {
		return
	}
	s.blackboxCaptureUntilUnix.Store(0)
	if s.BlackboxLoopMode() == blackboxModeActive {
		s.wakeBlackboxLoop()
	}
}

func (s *server) isBlackboxCaptureActive(now time.Time) bool {
	if s == nil {
		return false
	}
	until := s.blackboxCaptureUntilUnix.Load()
	if until <= 0 {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	if now.Unix() >= until {
		s.blackboxCaptureUntilUnix.CompareAndSwap(until, 0)
		return false
	}
	return true
}

func (s *server) notifyBlackboxTraffic() {
	if s == nil {
		return
	}
	s.markBlackboxActive(time.Now())
	if s.BlackboxLoopMode() != blackboxModeActive {
		s.wakeBlackboxLoop()
	}
}

func (s *server) notifyBlackboxIfActiveRates() {
	if s == nil {
		return
	}
	hasTraffic := false
	s.rateMu.Lock()
	for _, v := range s.rates {
		if v.rxBps > 0 || v.txBps > 0 {
			hasTraffic = true
			break
		}
	}
	s.rateMu.Unlock()
	if hasTraffic {
		s.notifyBlackboxTraffic()
	}
}

func (s *server) currentBlackboxActivity() (<-chan struct{}, Activity) {
	if s != nil && s.blackboxActivityHook != nil {
		return s.blackboxActivityHook()
	}
	ch := activityChanged()
	act := activityNow()
	return ch, act
}

const v6BlackboxAutorateMaxAgeSec = 15

func extractStaticShaperFromRulesMap(m map[string]any) (downBps, upBps int64) {
	if m == nil || !boolField(m, "global_shaper_enabled") {
		return 0, 0
	}
	downBps = tcstats.ParseRateBytesPerSecond(asString(m["global_shaper_down"]))
	upBps = tcstats.ParseRateBytesPerSecond(asString(m["global_shaper_up"]))
	return downBps, upBps
}

// peekCachedStaticGlobalShaperBps 纯内存零 Stat 读取 jsonCache 中已缓存的静态全局整形容量。
func (s *server) peekCachedStaticGlobalShaperBps() (downBps, upBps int64) {
	if s == nil || s.hncDir == "" || s.jsonCache == nil {
		return 0, 0
	}
	rulesPath := filepath.Join(s.hncDir, "data", "rules.json")
	s.jsonCache.mu.Lock()
	ent, ok := s.jsonCache.entries[rulesPath]
	s.jsonCache.mu.Unlock()
	if !ok {
		return 0, 0
	}
	m, _ := ent.val.(map[string]any)
	return extractStaticShaperFromRulesMap(m)
}

// readStaticGlobalShaperBps 通过 jsonCache 读取 rules.json 中的静态 global_shaper_* 带宽上限(Bytes/sec)。
func (s *server) readStaticGlobalShaperBps() (downBps, upBps int64) {
	if s == nil || s.hncDir == "" {
		return 0, 0
	}
	rulesPath := filepath.Join(s.hncDir, "data", "rules.json")
	raw, err := s.jsonCache.read(rulesPath)
	if err != nil {
		return 0, 0
	}
	m, _ := raw.(map[string]any)
	return extractStaticShaperFromRulesMap(m)
}

func (s *server) readBlackboxAutorate() (blackboxAutorateReading, bool) {
	if s == nil {
		return blackboxAutorateReading{}, false
	}
	if s.blackboxAutorateHook != nil {
		return s.blackboxAutorateHook()
	}
	if s.autorate == nil {
		return blackboxAutorateReading{}, false
	}
	ar := s.autorate.Snapshot()
	if !ar.Enabled || (ar.State != "active" && ar.State != "backoff") {
		return blackboxAutorateReading{}, false
	}
	if ar.UpdatedAt <= 0 {
		return blackboxAutorateReading{}, false
	}
	ageSec := time.Now().Unix() - ar.UpdatedAt
	if ageSec < -5 || ageSec > v6BlackboxAutorateMaxAgeSec {
		return blackboxAutorateReading{}, false
	}
	var out blackboxAutorateReading
	out.RTTMs = ar.RTTMs
	out.rttSampledAtMs = ar.rttSampledAtMs
	out.BaseRTTMs = ar.BaseRTTMs
	if ar.CurDownMbps > 0 {
		out.CapacityBps = int64((ar.CurDownMbps * 1_000_000.0) / 8.0)
	}
	if ar.CurUpMbps > 0 {
		out.UpCapacityBps = int64((ar.CurUpMbps * 1_000_000.0) / 8.0)
	}
	if ar.ActualDownMbps > 0 {
		out.ActualDownBps = int64((ar.ActualDownMbps * 1_000_000.0) / 8.0)
	}
	if ar.ActualUpMbps > 0 {
		out.ActualUpBps = int64((ar.ActualUpMbps * 1_000_000.0) / 8.0)
	}
	return out, true
}

func isBlackboxIdleActivity(act Activity) bool {
	lvl := act.Level
	if lvl == "" {
		lvl = act.computeLevel()
	}
	return lvl == lvlHotspotOff || lvl == lvlNoClients
}

func (s *server) isBlackboxRTTProbeActive() bool {
	if s == nil {
		return false
	}
	ar, ok := s.readBlackboxAutorate()
	return ok && ar.RTTMs > 0
}

// SampleBlackboxOnce 从 server 的内存速率表、连接表和同代握手快照与 Autorate 实时指标采集一帧写入黑匣子。
// v6.1.0-beta.1: 零流量且无 RTT 突刺时提前短路(即使处于抓包录制窗口也不写空帧冲刷 300 帧卡顿现场),
// 空载突刺路径零 jsonCache Stat、零 ratesCopy 堆分配。
func (s *server) SampleBlackboxOnce(now time.Time) (BlackboxFrame, *BlackboxIncident) {
	return s.sampleBlackbox(now, false)
}

func (s *server) sampleBlackbox(now time.Time, force bool) (BlackboxFrame, *BlackboxIncident) {
	return s.sampleBlackboxWithNotify(now, force, notify.Emit)
}

func (s *server) sampleBlackboxWithNotify(now time.Time, force bool, emit func(string, string)) (BlackboxFrame, *BlackboxIncident) {
	var in BlackboxTickInput
	in.Now = now
	if s == nil {
		return globalJitterBlackbox.RecordSample(in)
	}

	// Law 7: 处于 lvlHotspotOff 或 lvlNoClients 空闲态时(含手动 sample_now 强制刷新)，绝不推入空帧冲刷 300 帧卡顿现场
	if _, act := s.currentBlackboxActivity(); isBlackboxIdleActivity(act) {
		s.blackboxShortCircuits.Add(1)
		return globalJitterBlackbox.LatestFrameAndIncident()
	}

	checkNow := now
	if checkNow.IsZero() {
		checkNow = time.Now()
	}

	hasSpike := false
	if ar, ok := s.readBlackboxAutorate(); ok {
		in.RTTProbeActive = ar.RTTMs > 0
		in.RTTMs = ar.RTTMs
		in.rttSampledAtMs = ar.rttSampledAtMs
		in.BaseRTTMs = ar.BaseRTTMs
		in.CapacityBps = ar.CapacityBps
		in.UpCapacityBps = ar.UpCapacityBps
		in.ActualDownBps = ar.ActualDownBps
		in.ActualUpBps = ar.ActualUpBps
		if in.RTTMs > 0 && in.BaseRTTMs > 0 && (in.RTTMs-in.BaseRTTMs) >= v6BlackboxSpikeDeltaRTTMs {
			hasSpike = true
		}
		if in.UpCapacityBps > 0 && in.ActualUpBps > 0 && (float64(in.ActualUpBps)/float64(in.UpCapacityBps))*100.0 >= v6BlackboxUpSaturatePct {
			hasSpike = true
		}
		if in.CapacityBps > 0 && in.ActualDownBps > 0 && (float64(in.ActualDownBps)/float64(in.CapacityBps))*100.0 >= v6BlackboxSaturateUtilPct {
			hasSpike = true
		}
	}

	var (
		ratesCopy  map[string]rateOut
		hasTraffic bool
	)
	s.rateMu.Lock()
	for _, v := range s.rates {
		if v.rxBps > 0 || v.txBps > 0 {
			hasTraffic = true
			break
		}
	}
	if hasTraffic {
		// RateLoop 每轮整体替换基线，保存和本次速率同代的只读引用。
		in.rateSamples = s.lastSamples
		ratesCopy = make(map[string]rateOut, len(s.rates))
		for k, v := range s.rates {
			ratesCopy[k] = v
		}
	}
	s.rateMu.Unlock()

	if !force && !hasTraffic && !hasSpike {
		if in.RTTMs <= 0 {
			// 不推入空帧，但后续不能跨过断样计算波动。
			globalJitterBlackbox.mu.Lock()
			globalJitterBlackbox.resetJitterLocked()
			globalJitterBlackbox.mu.Unlock()
		}
		s.blackboxShortCircuits.Add(1)
		return BlackboxFrame{}, nil
	}

	if hasTraffic || hasSpike {
		s.markBlackboxActive(checkNow)
	}
	s.blackboxRecordedTicks.Add(1)

	// 纯内存零 IO 补充温控与蜂窝信号快照, 不触发任何 sysfs 或 dumpsys 调用
	th := s.peekThermoQuickState()
	in.ThermalStage = th.EffectiveStage
	if th.RawThermalStage > in.ThermalStage && !th.Stage2Exempt {
		in.ThermalStage = th.RawThermalStage
	}
	in.ThermalShaperOn = th.Stage2ShaperActive
	in.TempC = th.TempC
	if s.signalCtl != nil {
		sig := s.signalCtl.PeekCached(s)
		in.SignalAvailable = sig.Available
		in.SignalMode = sig.Mode
		in.SignalQuality = sig.Quality
		in.SignalRSRPdBm = sig.RSRPdBm
		in.SignalSINRdB = sig.SINRdB
		in.SignalRSRQdB = sig.RSRQdB
	}

	if s.blackboxSampleOverride != nil {
		return s.blackboxSampleOverride(in, ratesCopy)
	}

	// 静态 global_shaper_* 兜底: 空载突刺路径仅走纯内存缓存零 Stat, 活跃流量路径走 jsonCache.read
	if in.CapacityBps <= 0 || in.UpCapacityBps <= 0 {
		var sDown, sUp int64
		if hasTraffic || force || in.ActualDownBps > 0 || in.ActualUpBps > 0 {
			sDown, sUp = s.readStaticGlobalShaperBps()
		} else {
			sDown, sUp = s.peekCachedStaticGlobalShaperBps()
		}
		if in.CapacityBps <= 0 && sDown > 0 {
			in.CapacityBps = sDown
		}
		if in.UpCapacityBps <= 0 && sUp > 0 {
			in.UpCapacityBps = sUp
		}
	}

	if hasTraffic {
		namesMap := map[string]any{}
		if s.jsonCache != nil {
			if raw, err := s.jsonCache.read(filepath.Join(s.hncDir, "data", "device_names.json")); err == nil {
				if m, ok := raw.(map[string]any); ok {
					namesMap = m
				}
			}
		}
		var devsMap map[string]any
		in.Now = checkNow
		if s.jsonCache != nil {
			if raw, file, err := s.jsonCache.readSnapshot(filepath.Join(s.hncDir, "data", "devices.json"), false); err == nil {
				devsMap, _ = raw.(map[string]any)
				in.appEvidence = s.blackboxCurrentApps(checkNow, file, devsMap)
			}
		}

		samples := make([]BlackboxDeviceSample, 0, len(ratesCopy))
		for mac, ro := range ratesCopy {
			if ro.rxBps <= 0 && ro.txBps <= 0 {
				continue
			}
			var ipStr, devName string
			if dm, ok := devsMap[mac].(map[string]any); ok {
				ipStr = asString(dm["ip"])
				devName = asString(dm["hostname"])
			}
			if custom := strings.TrimSpace(asString(namesMap[mac])); custom != "" {
				devName = custom
			}
			samples = append(samples, BlackboxDeviceSample{
				MAC:   mac,
				IP:    ipStr,
				Name:  devName,
				RxBps: ro.rxBps,
				TxBps: ro.txBps,
			})
		}
		in.Devices = samples
	}
	// 仅处理本轮新定格的事件。手动抓帧和上面的空闲回放不能触发通知，
	// 也不能把设备名、应用或诊断文本发到锁屏。
	frame, incident := globalJitterBlackbox.RecordSample(in)
	if !force && incident != nil && in.canNotifySpike(incident.Reason) {
		emit(s.hncDir, "network")
	}
	return frame, incident
}

func (in BlackboxTickInput) canNotifySpike(reason string) bool {
	// RecordSample 已对实测延迟做时效及去重检查。
	if reason == "rtt_spike" || reason == "rtt_and_bw_spike" {
		return in.rttSampledAtMs > 0
	}
	// 设备表读失败时 RateLoop 会保留上次速率。若带宽事件混入过时
	// 或模拟的设备读数，仍保留黑匣子现场，但不作为系统提醒依据。
	for _, d := range in.Devices {
		age := in.Now.Sub(in.rateSamples[d.MAC].ts)
		if age < 0 || age >= rateIdleZeroSec*time.Second || isSimMAC(d.MAC) {
			return false
		}
	}
	return reason == "bw_saturated"
}

// StartBlackboxFlightLoop 启动事件驱动四档休眠飞行记录仪协程:
//   - G0_AP_OFF / G1_NO_CLIENTS: 彻底释放 Ticker, 0 次/小时唤醒;
//   - G2_IDLE_PATROL: 热点有设备但无活跃转发流量满 10s, 降频至 5s 巡检;
//   - G3_ACTIVE_FLIGHT: 检出转发流量或抓包开启时恢复 200ms 采样。
func (s *server) StartBlackboxFlightLoop(stop <-chan struct{}) {
	if s == nil {
		<-stop
		return
	}
	wakeCh := s.ensureBlackboxWakeCh()

	var (
		ticker    *time.Ticker
		tickerCh  <-chan time.Time
		curPeriod time.Duration
	)
	stopTicker := func() {
		if ticker != nil {
			ticker.Stop()
			ticker = nil
			tickerCh = nil
			curPeriod = 0
		}
	}
	setPeriod := func(d time.Duration, mode blackboxLoopMode) {
		if d <= 0 {
			stopTicker()
			s.blackboxLoopMode.Store(int32(mode))
			return
		}
		if ticker != nil && curPeriod == d {
			s.blackboxLoopMode.Store(int32(mode))
			return
		}
		if ticker == nil {
			ticker = time.NewTicker(d)
			tickerCh = ticker.C
		} else {
			select {
			case <-ticker.C:
			default:
			}
			ticker.Reset(d)
		}
		curPeriod = d
		s.blackboxLoopMode.Store(int32(mode))
	}
	defer func() {
		stopTicker()
		s.blackboxLoopMode.Store(int32(blackboxModeSleeping))
	}()

	for {
		actCh, act := s.currentBlackboxActivity()
		now := time.Now()

		var (
			target time.Duration
			mode   blackboxLoopMode
		)
		switch {
		case isBlackboxIdleActivity(act):
			// 录制器独立等来源或记录本机握手，黑匣子等客户加入再恢复。
			target = 0
			mode = blackboxModeSleeping
		case s.isBlackboxCaptureActive(now) || s.hasRecentBlackboxActivity(now):
			target = s.effectiveBlackboxActiveDur()
			mode = blackboxModeActive
		default:
			target = s.effectiveBlackboxPatrolDur()
			mode = blackboxModePatrol
		}

		if mode == blackboxModePatrol && s.hasRecentBlackboxActivity(time.Now()) {
			target = s.effectiveBlackboxActiveDur()
			mode = blackboxModeActive
		}
		prevMode := s.BlackboxLoopMode()
		setPeriod(target, mode)
		if prevMode == blackboxModeActive && mode == blackboxModePatrol && s.hasRecentBlackboxActivity(time.Now()) {
			s.wakeBlackboxLoop()
		}

		select {
		case <-stop:
			return
		case <-actCh:
		case <-wakeCh:
			if mode != blackboxModeActive {
				wakeNow := time.Now()
				_, wakeAct := s.currentBlackboxActivity()
				if !isBlackboxIdleActivity(wakeAct) && (s.hasRecentBlackboxActivity(wakeNow) || s.isBlackboxCaptureActive(wakeNow)) {
					s.sampleBlackbox(wakeNow, false)
				}
			}
		case tickNow := <-tickerCh:
			s.sampleBlackbox(tickNow, false)
		}
	}
}

func (s *server) blackboxJitterSnapshot() (probeActive bool, jitter float64, sampledAtMs int64) {
	if !s.isBlackboxRTTProbeActive() {
		return false, 0, 0
	}
	jitter, sampledAtMs = globalJitterBlackbox.latestJitter(time.Now())
	return true, jitter, sampledAtMs
}

func (s *server) apiV6BlackboxGet(w http.ResponseWriter, r *http.Request) {
	limit := 60
	if q := strings.TrimSpace(r.URL.Query().Get("limit")); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= v6BlackboxRingCapacity {
			limit = n
		}
	}
	incOnly := r.URL.Query().Get("incidents_only") == "1"
	frames, incidents := globalJitterBlackbox.Snapshot(limit, incOnly)
	probeActive, jitter, jitterAt := s.blackboxJitterSnapshot()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"rtt_probe_active":  probeActive,
		"granularity_ms":    v6BlackboxIntervalMs,
		"ring_capacity":     v6BlackboxRingCapacity,
		"total_ticks":       globalJitterBlackbox.totalTicks.Load(),
		"incident_count":    globalJitterBlackbox.totalIncidents.Load(),
		"last_tick_unix_ms": globalJitterBlackbox.lastTickUnixMs.Load(),
		"last_spike_ms":     globalJitterBlackbox.lastSpikeUnixMs.Load(),
		"latest_jitter_ms":  math.Round(jitter*100) / 100,
		"jitter_sample_ok":  jitterAt > 0,
		"jitter_sampled_at": jitterAt / 1000,
		"incidents":         incidents,
		"frames":            frames,
	})
}

func (s *server) apiV6BlackboxPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	switch strings.TrimSpace(req.Action) {
	case "clear":
		globalJitterBlackbox.Clear()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":               true,
			"rtt_probe_active": s.isBlackboxRTTProbeActive(),
			"detail":           "blackbox cleared",
		})
	case "sample_now", "trigger_snapshot":
		probeActive := s.isBlackboxRTTProbeActive()
		if s != nil {
			if _, act := s.currentBlackboxActivity(); isBlackboxIdleActivity(act) {
				fr, inc := globalJitterBlackbox.LatestFrameAndIncident()
				if fr.Seq == 0 {
					fr.RTTProbeActive = probeActive
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":               true,
					"idle_skipped":     true,
					"rtt_probe_active": probeActive,
					"frame":            fr,
					"incident":         inc,
				})
				return
			}
		}
		fr, inc := s.sampleBlackbox(time.Now(), true)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":               true,
			"rtt_probe_active": probeActive || fr.RTTProbeActive,
			"frame":            fr,
			"incident":         inc,
		})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unknown action"})
	}
}

// ── 2. 整机配置一键备份与恢复 (/api/backup & /api/restore) ──────────────────

var (
	// 核心固定备份白名单 (位于 <hncDir>/data/ 下; 严禁纳入 remote_tokens.json 等会话凭据与 alerts.jsonl)
	v6BackupStaticAllowList = []string{
		"rules.json",
		"device_names.json",
		"templates.json",
		"conn_blocks.json",
		"app_limits.json",
		"limit_policies.json",
		"autorate.json",
		"alerts_config.json",
		"notifications.json",
		"app_controls.json",
		"dns_takeover.json",
		"encdns.json",
		"mac_aliases.json",
		"dpi_user_rules.json",
		"phone_usage_config.json",
		"dpi_experiment.json",
		"leakguard_config.json",
		"device_ident_override.json",
		"startup_fp.json",
		"dpi_fp_prototypes.json",
		"self_policy.json",
		"rmac_policy.json",
		"webui_access.json",
		"vector_express.json",
		"update_leash.json",
		"thermo_cruise.json",
		"self_firewall.json",
	}
	// v6BackupLegacyKeyMap 兼容导入旧版备份包中误写的键名, 恢复落盘时自动映射至真实配置文件名。
	v6BackupLegacyKeyMap = map[string]string{
		"fp_prototypes.json":    "dpi_fp_prototypes.json",
		"dpi_self_config.json":  "self_policy.json",
		"v6_self_firewall.json": "self_firewall.json",
	}
	v6DynamicConfigNameRE = regexp.MustCompile(`^v6_[a-z0-9_.-]{1,48}\.json$`)
)

// V6BackupBundle 整机配置导出与导入的标准 JSON 载荷。
type V6BackupBundle struct {
	ManualPolicyRules bool                       `json:"manual_policy_rules,omitempty"`
	SchemaVersion     string                     `json:"schema_version"`
	ModuleVersion     string                     `json:"module_version"`
	ModuleVersionCode string                     `json:"module_version_code"`
	ExportedAt        int64                      `json:"exported_at"`
	FileCount         int                        `json:"file_count"`
	Files             map[string]json.RawMessage `json:"files"`
	FileSHA256        map[string]string          `json:"file_sha256"`
	SHA256            string                     `json:"sha256"`
}

func isSupportedBackupSchemaVersion(v string) bool {
	switch strings.TrimSpace(v) {
	case v6BackupSchemaVersion, "hnc.backup.v6.0", "hnc.backup.v6.1", "6.0", "6.1":
		return true
	default:
		return false
	}
}

func isAllowedBackupConfigName(name string) bool {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return false
	}
	if name == "remote_tokens.json" || name == "devices.json" || strings.HasSuffix(name, ".jsonl") {
		return false
	}
	if _, ok := v6BackupLegacyKeyMap[name]; ok {
		return true
	}
	for _, allowed := range v6BackupStaticAllowList {
		if name == allowed {
			return true
		}
	}
	return v6DynamicConfigNameRE.MatchString(name)
}

func isBackupSensitiveKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	if lk == "" {
		return false
	}
	if sensitiveKeys[lk] || lk == "hotspot_pass" || lk == "psk" {
		return true
	}
	if strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") {
		return true
	}
	if strings.HasSuffix(lk, "_pass") || strings.HasSuffix(lk, "_pin") || strings.HasSuffix(lk, "_psk") {
		return true
	}
	return false
}

func stripBackupSensitiveKeys(v any) {
	switch m := v.(type) {
	case map[string]any:
		for k, child := range m {
			if isBackupSensitiveKey(k) {
				delete(m, k)
				continue
			}
			stripBackupSensitiveKeys(child)
		}
	case []any:
		for _, child := range m {
			stripBackupSensitiveKeys(child)
		}
	}
}

// sanitizeBackupRulesJSON 在导出 rules.json 前剥离热点密码等敏感键, 既防止凭据外泄又不破坏往返 SHA256 一致性。
func sanitizeBackupRulesJSON(canon []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil || root == nil {
		return canon, nil
	}
	normalizeLegacyAppQoS(root)
	stripBackupSensitiveKeys(root)
	reEncoded, err := json.Marshal(root)
	if err != nil {
		return nil, err
	}
	return canonicalCompactJSON(reEncoded)
}

// 导出、校验、恢复及离线回滚使用同一份按文件类型划分的容量表。
// 两个学习模型可各自占满引擎的 4 MiB，不扩大其他配置及其读者的预算。
func backupFileLimit(name string) int64 {
	if current, ok := v6BackupLegacyKeyMap[name]; ok {
		name = current
	}
	switch name {
	case "self_policy.json":
		return studioPolicyLimit
	case "dpi_experiment.json":
		return fgExperimentLimit
	case "startup_fp.json":
		return startupFileMaxBytes
	case "dpi_fp_prototypes.json":
		return protoStoreMaxBytes
	case "app_limits.json":
		return appLimitConfigMaxBytes
	case "webui_access.json":
		return webuiACLMaxBytes
	case "vector_express.json":
		return expressConfigLimit
	case "update_leash.json":
		return leashConfigLimit
	case backupLocalCtlState:
		return v6BackupMaxBodyBytes
	default:
		return v6BackupMaxSingleFile
	}
}

// 旧版与新版模型键同时出现时，只为实际恢复的那份预留额外空间。
func backupBundleFits(files map[string]json.RawMessage, total int64) bool {
	proto := files["dpi_fp_prototypes.json"]
	if proto == nil {
		proto = files["fp_prototypes.json"]
	}
	return total <= v6BackupMaxBundleBytes && total-int64(len(files["startup_fp.json"]))-int64(len(proto)) <= v6BackupMaxBodyBytes
}

func canonicalCompactJSON(raw []byte) ([]byte, error) {
	return canonicalBackupFile("", raw)
}

// 排序键、去空白，保留数字拼法。转义可能使规范化后的输出比原件更大。
func canonicalBackupFile(name string, raw []byte) ([]byte, error) {
	limit := backupFileLimit(name)
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty json content")
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("json file exceeds %d bytes cap", limit)
	}
	if !jsontext.Value(trimmed).IsValid() {
		return nil, errors.New("invalid json or duplicate field in backup")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing garbage after json value")
	}
	canon, err := json.Marshal(val)
	if err == nil && int64(len(canon)) > limit {
		return nil, fmt.Errorf("canonical json exceeds %d bytes cap", limit)
	}
	return canon, err
}

func computeBackupManifestSHA256(canonFiles map[string][]byte) (string, map[string]string) {
	keys := make([]string, 0, len(canonFiles))
	for k := range canonFiles {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	perFile := make(map[string]string, len(keys))
	h := sha256.New()
	for _, k := range keys {
		sum := sha256.Sum256(canonFiles[k])
		hexSum := hex.EncodeToString(sum[:])
		perFile[k] = hexSum
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write(canonFiles[k])
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil)), perFile
}

var v6BackupSysNetRoot = "/sys/class/net"

// 备份读校验与恢复提交分开。没有热点、未发布状态或内核不提供
// address 延续原兼容策略；明确损坏、换代时不可据此写入自动限制。
func backupHotspotMAC(hncDir string) (string, error) {
	if strings.TrimSpace(hncDir) == "" || v6BackupSysNetRoot == "" {
		return "", nil
	}
	state := readLiveHotspotState(hncDir)
	if state.invalid {
		return "", errors.New("invalid hotspot state")
	}
	if state.iface == "" {
		return "", nil
	}
	path := filepath.Join(v6BackupSysNetRoot, state.iface, "address")
	var raw []byte
	var err error
	if v6BackupSysNetRoot == "/sys/class/net" {
		// 内核 /sys/class/net/<iface> 是设备目录的链接。只允许末级普通文件。
		raw, _, err = readBackupRegular(path, 64<<10)
	} else {
		raw, err = readStatusFile(path, 64<<10)
	}
	if readLiveHotspotState(hncDir) != state {
		return "", errors.New("hotspot changed during validation")
	}
	if os.IsNotExist(err) || os.IsPermission(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	mac := strings.ToLower(strings.TrimSpace(string(raw)))
	if !macRE.MatchString(mac) {
		return "", errors.New("invalid hotspot address")
	}
	return mac, nil
}

func isBackupProtectedHostMAC(hncDir, normMAC string) bool {
	if protectedSpecialMACs[normMAC] {
		return true
	}
	mac, _ := backupHotspotMAC(hncDir)
	return mac != "" && strings.EqualFold(mac, normMAC)
}

// 在取得写锁之后重新检查宿主身份，防止等待期间热点已切换。
// 与 validateBackupDevice 保持一致，仅拦截会启用限制的目标。
func checkRestoreHostEvidence(hncDir string, files map[string][]byte) error {
	if files["rules.json"] == nil && files["app_limits.json"] == nil && files["limit_policies.json"] == nil {
		return nil
	}
	state := readLiveHotspotState(hncDir)
	host, issue := backupHotspotMAC(hncDir)
	if issue == nil && state.iface != "" {
		d, ok := readRouteHints(hncDir, time.Now(), 5*time.Minute)
		if ok && d.Authoritative && d.Iface != "" && d.Iface != state.iface {
			issue = errors.New("conflicting hotspot interfaces")
		}
	}
	if state != readLiveHotspotState(hncDir) {
		issue = errors.New("hotspot changed during validation")
	}
	if host == "" && issue == nil {
		return nil
	}
	check := func(mac string) error {
		if issue != nil {
			return fmt.Errorf("cannot validate hotspot restrictions: %w", issue)
		}
		if strings.EqualFold(strings.TrimSpace(mac), host) {
			return errors.New("protected hotspot address")
		}
		return nil
	}
	if raw := files["rules.json"]; raw != nil {
		var doc struct {
			Devices   map[string]map[string]any `json:"devices"`
			Blacklist []string                  `json:"blacklist"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		for _, mac := range doc.Blacklist {
			if err := check(mac); err != nil {
				return err
			}
		}
		for mac, d := range doc.Devices {
			t, err := savedDelayTarget(d)
			if err != nil {
				return err
			}
			if anyToRuleBool(d["limit_enabled"]) || legacyDeviceLimit(d) || t.active() || anyToRuleBool(d["sqm_enabled"]) || anyToRuleBool(d["app_qos"]) {
				if err := check(mac); err != nil {
					return err
				}
			}
		}
	}
	if raw := files["app_limits.json"]; raw != nil {
		af, err := decodeAppLimits(raw)
		if err != nil {
			return err
		}
		for _, item := range af.Items {
			if item.DownMbps > 0 {
				if err := check(item.MAC); err != nil {
					return err
				}
			}
		}
	}
	if raw := files["limit_policies.json"]; raw != nil {
		policies, err := decodePolicyFile(raw)
		if err != nil {
			return err
		}
		for mac, policy := range policies {
			if policy.Quota != nil || len(policy.Schedule) > 0 {
				if err := check(mac); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// validateBackupFileSemantics 对各关键配置文件执行深层结构与业务红线校验。
func validateBackupFileSemantics(name string, canon []byte) error {
	return validateBackupFileSemanticsWithDir("", name, canon)
}

// JSON 规范化会重排键。结构体解码忽略字段名大小写，冲突时不能让排序决定策略。
func checkBackupPolicyFields(root map[string]any, fields []string) error {
	for _, field := range fields {
		var prior any
		seen := false
		for key, v := range root {
			if !strings.EqualFold(key, field) {
				continue
			}
			if v == nil {
				return fmt.Errorf("%s 字段不能为空值", field)
			}
			if seen && !reflect.DeepEqual(prior, v) {
				return fmt.Errorf("%s 字段的大小写变体冲突", field)
			}
			prior, seen = v, true
		}
	}
	return nil
}

func validateBackupFileSemanticsWithDir(hncDir, name string, canon []byte) error {
	if mapped, ok := v6BackupLegacyKeyMap[name]; ok {
		name = mapped
	}
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.UseNumber()
	var rootObj map[string]any
	if err := dec.Decode(&rootObj); err != nil || rootObj == nil {
		return fmt.Errorf("%s: root must be a JSON object", name)
	}

	var decodeErr error
	switch name {
	case "rules.json":
		return validateBackupRules(hncDir, rootObj)
	case "leakguard_config.json":
		return validateBackupLeakGuard(canon, rootObj)
	case "self_firewall.json":
		return validateBackupSelfFirewall(hncDir, canon)
	case "limit_policies.json":
		policies, err := decodePolicyFile(canon)
		if err != nil {
			return fmt.Errorf("limit_policies.json: %w", err)
		}
		for mac := range policies {
			if isBackupProtectedHostMAC(hncDir, mac) {
				return fmt.Errorf("limit_policies.json: protected host mac %q", mac)
			}
		}
	case "device_names.json":
		// 运行时会将 MAC 统一成小写。原始键不同的两条备注也可能指向同一设备。
		names, err := decodeDeviceNames(canon)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for mac := range rootObj {
			if !macRE.MatchString(strings.ToLower(strings.TrimSpace(mac))) {
				return fmt.Errorf("device_names.json: invalid mac key %q", mac)
			}
			if len([]rune(names[normalizeMAC(mac)])) > 64 {
				return fmt.Errorf("device_names.json: invalid alias for %q", mac)
			}
		}
	case "app_limits.json":
		af, err := decodeAppLimits(canon)
		if err != nil {
			return fmt.Errorf("app_limits.json: %w", err)
		}
		if err := checkAppLimitCapacity(af); err != nil {
			return fmt.Errorf("app_limits.json: %w", err)
		}
		for _, it := range af.Items {
			if it.MAC != strings.TrimSpace(it.MAC) || it.DownMbps > 0 && isBackupProtectedHostMAC(hncDir, canonMAC(it.MAC)) {
				return fmt.Errorf("app_limits.json: invalid item (%s, %s, %v)", it.MAC, it.AppID, it.DownMbps)
			}
		}

	// 以下四种配置沿用解码器原始错误。
	case "autorate.json":
		_, err := decodeBackupAutorate(canon)
		return err
	case "alerts_config.json":
		_, _, err := alert.DecodeConfig(canon)
		return err
	case "mac_aliases.json":
		_, _, err := decodeBackupAliases(hncDir, canon, time.Now().Unix())
		return err
	case "dpi_user_rules.json":
		_, err := decodeDPIUserRules(canon)
		return err

	// 其余解码错误统一附带映射后的配置名。
	case billingPhone:
		_, _, decodeErr = decodePhoneConfig(canon)
	case "notifications.json":
		_, decodeErr = notify.DecodeConfig(canon)
	case "thermo_cruise.json":
		_, decodeErr = decodeThermoConfig(canon, defaultThermoCruiseConfig(), true)
	case "update_leash.json":
		if len(canon) > leashConfigLimit {
			return errors.New("update_leash.json 超过更新限速配置上限")
		}
		_, decodeErr = parseLeashPatch(canon, true)
	case "vector_express.json":
		if len(canon) > expressConfigLimit {
			return errors.New("vector_express.json 超过护航配置上限")
		}
		_, decodeErr = parseExpressPatch(canon, true)
	case "conn_blocks.json":
		_, decodeErr = decodeConnBlocks(canon)
	case "app_controls.json":
		_, decodeErr = decodeAppControls(canon)
	case "dns_takeover.json":
		_, _, decodeErr = decodeDNSTKConf(canon)
		if decodeErr == nil {
			decodeErr = checkBackupPolicyFields(rootObj, dnsTKFields)
		}
	case "rmac_policy.json":
		_, decodeErr = decodeRMACPolicy(canon)
		if decodeErr == nil {
			decodeErr = checkBackupPolicyFields(rootObj, rmacPolicyFields)
		}
	case "encdns.json":
		_, decodeErr = decodeEncdns(canon)
	case "webui_access.json":
		_, decodeErr = decodeWebUIACL(canon)
	case "device_ident_override.json":
		_, decodeErr = decodeIdentOverrides(canon)
	case "self_policy.json":
		decodeErr = validateStudioPolicy(canon)
	}
	if decodeErr != nil {
		return fmt.Errorf("%s: %w", name, decodeErr)
	}
	return nil
}

func validateBackupRules(hncDir string, root map[string]any) error {
	if !validRuleContainers(root) {
		return errors.New("rules.json: invalid devices or access lists")
	}
	for _, key := range []string{"quic_block", "whitelist_mode"} {
		v, has := root[key]
		if _, ok := v.(bool); has && !ok {
			return fmt.Errorf("rules.json: invalid %s", key)
		}
	}
	if root["whitelist_mode"] == true && len(whitelistMembers(root)) == 0 {
		return errEmptyWhitelist
	}
	if day, ok := root["billing_day"]; !validBillingDayKey(root) || ok && checkedBillingDay(day, 31) == 0 {
		return errors.New("rules.json: invalid billing_day")
	}

	// validRuleContainers 已检查设备表、各设备对象和两份名单。旧版可缺少这些字段。
	devices, _ := root["devices"].(map[string]any)
	for mac, entry := range devices {
		normMAC := strings.ToLower(strings.TrimSpace(mac))
		if !macRE.MatchString(normMAC) {
			return fmt.Errorf("rules.json: invalid device mac %q", mac)
		}
		d, _ := entry.(map[string]any)
		if err := validateBackupDevice(hncDir, normMAC, d); err != nil {
			return fmt.Errorf("rules.json: %s: %w", normMAC, err)
		}
	}
	for _, listKey := range []string{"blacklist", "whitelist"} {
		arr, _ := root[listKey].([]any)
		for _, item := range arr {
			s, ok := item.(string)
			normMAC := strings.ToLower(strings.TrimSpace(s))
			if !ok || !macRE.MatchString(normMAC) {
				return fmt.Errorf("rules.json: invalid mac in %s", listKey)
			}
			if protectedSpecialMACs[normMAC] {
				return fmt.Errorf("rules.json: protected special mac %q forbidden in %s", s, listKey)
			}
			if listKey == "blacklist" && isBackupProtectedHostMAC(hncDir, normMAC) {
				return fmt.Errorf("rules.json: protected host mac %q forbidden in blacklist", s)
			}
		}
	}
	return nil
}

func validateBackupLeakGuard(canon []byte, root map[string]any) error {
	if err := validateLeakGuardState(canon, root); err != nil {
		return fmt.Errorf("leakguard_config.json: %w", err)
	}
	// 兼容旧版嵌套配置，先检查根对象，再检查 config 中的同名集合。
	cfg, _ := root["config"].(map[string]any)
	for _, scope := range []map[string]any{root, cfg} {
		var n int
		switch rules := scope["ignore_rules"].(type) {
		case nil:
		case []any:
			n = len(rules)
		case map[string]any:
			n = len(rules)
		default:
			return errors.New("leakguard_config.json: ignore_rules must be an array or object")
		}
		if n > 256 {
			return fmt.Errorf("leakguard_config.json: ignore_rules exceeds 256 limit (got %d)", n)
		}
		if raw := scope["undo_stack"]; raw != nil {
			arr, ok := raw.([]any)
			if !ok {
				return errors.New("leakguard_config.json: undo_stack must be an array")
			}
			if len(arr) > 10 {
				return fmt.Errorf("leakguard_config.json: undo_stack exceeds 10 limit (got %d)", len(arr))
			}
		}
	}
	return nil
}

// 解码器已检查 UID 上限和模式。恢复时还要确认目标机的系统应用保护和归属。
func validateBackupSelfFirewall(hncDir string, canon []byte) error {
	sfDoc, err := decodeSelfFirewallConfig(canon)
	if err != nil {
		return fmt.Errorf("self_firewall.json: %w", err)
	}
	var pkgs *appPackageCatalog
	if len(sfDoc.UIDRules) > 0 {
		pkgs, err = readSelfFirewallPackages("", hncDir)
		if err != nil {
			return fmt.Errorf("self_firewall.json: %w", err)
		}
	}
	for _, r := range sfDoc.UIDRules {
		if isProtectedSelfFirewallSystemUID(r.UID) {
			return fmt.Errorf("self_firewall.json: forbidden or protected system uid %d (must be non-system app uid >= %d)", r.UID, selfFirewallMinAppUID)
		}
		pkg := strings.TrimSpace(r.Pkg)
		if pkg != "" && !isValidAndroidPkgName(pkg) {
			return fmt.Errorf("self_firewall.json: invalid package name %q", r.Pkg)
		}
		if _, _, err := pkgs.firewallOwner(r.UID, pkg, r.Packages, true); err != nil {
			return fmt.Errorf("self_firewall.json: %w", err)
		}
		if _, err := normalizeSelfBlockTargetsList(r.BlockTargets); err != nil {
			return fmt.Errorf("self_firewall.json: invalid block_targets for uid %d: %w", r.UID, err)
		}
	}
	for _, rawDom := range sfDoc.BlockedDomains {
		nd, _ := normalizeSelfDNSBlockDomain(rawDom)
		if dec := evaluateLeakBlockDomainGuard("", nd); dec.Level == leakGuardLevelHardBlock {
			return fmt.Errorf("self_firewall.json: core public domain %q cannot be blocked (%s)", nd, dec.Vendor)
		}
	}
	return nil
}

// ExportBackupBundle 扫描 <hncDir>/data/ 打包导出全部受管配置并生成 SHA256 完整性签名。
func ExportBackupBundle(hncDir string) (V6BackupBundle, error) {
	if strings.TrimSpace(hncDir) == "" {
		return V6BackupBundle{}, errors.New("empty hncDir")
	}
	dataDir := filepath.Join(hncDir, "data")
	if err := backupDirCheck(dataDir, false); err != nil && !os.IsNotExist(err) {
		return V6BackupBundle{}, err
	}
	if _, err := os.Lstat(filepath.Join(dataDir, backupTxnDir)); !os.IsNotExist(err) {
		return V6BackupBundle{}, errors.New("restore is incomplete; refusing mixed backup")
	}
	candidates := make([]string, 0, len(v6BackupStaticAllowList)+8)
	seen := make(map[string]bool, len(v6BackupStaticAllowList)+8)
	for _, name := range v6BackupStaticAllowList {
		seen[name] = true
		candidates = append(candidates, name)
	}
	if dynMatches, err := filepath.Glob(filepath.Join(dataDir, "v6_*.json")); err == nil {
		for _, full := range dynMatches {
			base := filepath.Base(full)
			if isAllowedBackupConfigName(base) && !seen[base] {
				seen[base] = true
				candidates = append(candidates, base)
			}
		}
	}
	sort.Strings(candidates)

	canonMap := make(map[string][]byte)
	rawFiles := make(map[string]json.RawMessage)
	for _, name := range candidates {
		b, _, err := readBackupRegular(filepath.Join(dataDir, name), backupFileLimit(name))
		if name == "app_limits.json" && os.IsNotExist(err) {
			var legacy AppLimitFile
			legacy, err = readLegacyAppLimits(hncDir)
			if err == nil {
				b, err = json.Marshal(legacy)
			}
		}
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return V6BackupBundle{}, fmt.Errorf("read %s: %w", name, err)
		}
		canon, err := canonicalBackupFile(name, b)
		if err != nil {
			return V6BackupBundle{}, fmt.Errorf("%s: %w", name, err)
		}
		if name == "rules.json" {
			canon, err = sanitizeBackupRulesJSON(canon)
			if err != nil {
				return V6BackupBundle{}, fmt.Errorf("cannot sanitize rules: %w", err)
			}
		}
		canonMap[name] = canon
		rawFiles[name] = json.RawMessage(canon)
	}

	// 若全新环境尚无 rules.json, 导出最小合法默认快照确保备份包非空且可往返校验
	if len(canonMap) == 0 {
		defBytes, _ := json.Marshal(defaultRulesRoot())
		canon, _ := canonicalCompactJSON(defBytes)
		if sanitized, sErr := sanitizeBackupRulesJSON(canon); sErr == nil {
			canon = sanitized
		}
		canonMap["rules.json"] = canon
		rawFiles["rules.json"] = json.RawMessage(canon)
	}

	projected, manual, err := projectBackupRules(hncDir, canonMap["rules.json"], canonMap["limit_policies.json"])
	if err != nil {
		return V6BackupBundle{}, err
	}
	if projected != nil {
		canonMap["rules.json"] = projected
		rawFiles["rules.json"] = projected
	}
	// 只对实际将要交付的配置执行恢复端同一套校验，避免成功下载不可恢复的备份。
	for name, canon := range canonMap {
		if err := validateBackupFileSemanticsWithDir(hncDir, name, canon); err != nil {
			return V6BackupBundle{}, err
		}
	}
	// 两份配置都在包中时，不能把目标机无论如何都无法恢复的队列组合交付给用户。
	if canonMap["rules.json"] != nil && canonMap["app_limits.json"] != nil {
		if err := validateRestoredQueues(dataDir, canonMap); err != nil {
			return V6BackupBundle{}, fmt.Errorf("rules.json / app_limits.json: %w", err)
		}
	}
	manifestSHA, fileSHAs := computeBackupManifestSHA256(canonMap)
	bundle := V6BackupBundle{
		ManualPolicyRules: manual && canonMap["limit_policies.json"] != nil,
		SchemaVersion:     v6BackupSchemaVersion,
		ModuleVersion:     version,
		ModuleVersionCode: versionCode,
		ExportedAt:        time.Now().Unix(),
		FileCount:         len(rawFiles),
		Files:             rawFiles,
		FileSHA256:        fileSHAs,
		SHA256:            manifestSHA,
	}
	encoded, err := json.Marshal(bundle)
	if err != nil {
		return V6BackupBundle{}, err
	}
	if len(rawFiles) > 64 || !backupBundleFits(rawFiles, int64(len(encoded))+1) || len(projected) > v6BackupMaxSingleFile {
		return V6BackupBundle{}, errors.New("backup exceeds restore limits")
	}
	return bundle, nil
}

// validateBackupBundle 纯内存执行整机备份载荷的白名单、语法、业务语义及常量时间 SHA256 校验。
func validateBackupBundle(bundle V6BackupBundle) (map[string][]byte, error) {
	return validateBackupBundleWithDir("", bundle)
}

func validateBackupBundleWithDir(hncDir string, bundle V6BackupBundle) (map[string][]byte, error) {
	if !isSupportedBackupSchemaVersion(bundle.SchemaVersion) {
		return nil, fmt.Errorf("unsupported schema_version %q (want %q or 6.0/6.1)", bundle.SchemaVersion, v6BackupSchemaVersion)
	}
	if len(bundle.Files) == 0 {
		return nil, errors.New("backup bundle contains zero files")
	}
	if bundle.FileCount != 0 && bundle.FileCount != len(bundle.Files) {
		return nil, errors.New("backup file_count mismatch")
	}
	if len(bundle.Files) > 64 {
		return nil, errors.New("backup bundle exceeds maximum file count (64)")
	}

	canonMap := make(map[string][]byte, len(bundle.Files))
	var total int64
	for name, raw := range bundle.Files {
		total += int64(len(raw))
		if !isAllowedBackupConfigName(name) {
			return nil, fmt.Errorf("forbidden or invalid config filename %q", name)
		}
		canon, err := canonicalBackupFile(name, raw)
		if err != nil {
			return nil, fmt.Errorf("invalid json in %s: %w", name, err)
		}
		if err := validateBackupFileSemanticsWithDir(hncDir, name, canon); err != nil {
			return nil, err
		}
		canonMap[name] = canon
	}

	if !backupBundleFits(bundle.Files, total) {
		return nil, errors.New("backup payload too large")
	}
	wantManifest, wantPerFile := computeBackupManifestSHA256(canonMap)
	gotManifest := strings.ToLower(strings.TrimSpace(bundle.SHA256))
	if subtle.ConstantTimeCompare([]byte(gotManifest), []byte(wantManifest)) != 1 {
		return nil, errors.New("sha256_mismatch: backup bundle digest verification failed")
	}
	for name, wantHex := range wantPerFile {
		if provided, ok := bundle.FileSHA256[name]; ok {
			if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(provided))), []byte(wantHex)) != 1 {
				return nil, fmt.Errorf("sha256_mismatch: file %s digest verification failed", name)
			}
		}
	}
	return canonMap, nil
}

func (s *server) reloadAfterBackupRestore(replaceRules bool, restoredAuto *autorateConfig) error {
	s.invalidateServerJSONCaches()
	if s == nil {
		return nil
	}
	if s.hncDir != "" {
		rulesStore.Invalidate(s.hncDir)
	}
	if s.limitCtl != nil {
		s.limitCtl.ReloadPoliciesFromDisk(replaceRules)
	}
	if s.hncDir != "" {
		s.refreshDNSTKBlocklist(time.Now())
		s.dnsTK().wake()
	}
	iface := globalShaperIface(s.hncDir)
	if restoredAuto != nil {
		s.restoreAutorateInput(*restoredAuto, iface)
	}
	if v, ok := v6Registry.Load(s); ok {
		if st, ok := v.(*v6ServerState); ok && st != nil {
			st.reloadAllFromDisk()
		}
	}
	return s.replayBackupRoot(iface, restoredAuto)
}

func reloadRuntimeCachesAndV6Engines(hncDir string, replaceRules bool, restoredAuto *autorateConfig, optSrv ...*server) (*server, error) {
	var primary *server
	var rootErr error
	cleanDir := filepath.Clean(strings.TrimSpace(hncDir))
	if cleanDir != "" {
		rulesStore.Invalidate(cleanDir)
	}
	seen := make(map[*server]bool)
	for _, s := range optSrv {
		if s != nil && !seen[s] && filepath.Clean(s.hncDir) == cleanDir {
			if primary == nil {
				primary = s
			}
			seen[s] = true
			rootErr = errors.Join(rootErr, s.reloadAfterBackupRestore(replaceRules, restoredAuto))
		}
	}
	v6Registry.Range(func(key, _ any) bool {
		srv, ok := key.(*server)
		if !ok || srv == nil || seen[srv] {
			return true
		}
		if cleanDir != "" && filepath.Clean(strings.TrimSpace(srv.hncDir)) == cleanDir {
			if primary == nil {
				primary = srv
			}
			seen[srv] = true
			rootErr = errors.Join(rootErr, srv.reloadAfterBackupRestore(replaceRules, restoredAuto))
		}
		return true
	})
	if len(seen) == 0 {
		((*server)(nil)).invalidateServerJSONCaches()
	}
	return primary, rootErr
}

// 该错误只在事务提交后返回。调用方仍应展示已恢复的文件和后续同步警告。
var errBackupWatchdog = errors.New("配置已恢复，应用限速看门狗通知失败")

// restoreValidatedBackupBundle 将已校验通过的规范化配置集合通过两阶段 .tmp + fsync + os.Rename 原子落盘。
// 严格遵守全局锁序: rulesStore.mu -> flock(run/.json_fd) -> mkdir(run/json.lock) -> jsonCache.mu。
func restoreValidatedBackupBundle(hncDir string, canonMap map[string][]byte, optSrv ...*server) ([]string, error) {
	return restoreBackupFiles(hncDir, canonMap, true, optSrv...)
}

// 开机回滚与 WebUI 导入共用事务。离线恢复只改文件，不触发网络操作或后台任务。
func restoreBackupFiles(hncDir string, canonMap map[string][]byte, reload bool, optSrv ...*server) ([]string, error) {
	if strings.TrimSpace(hncDir) == "" {
		return nil, errors.New("empty hncDir")
	}
	dataDir := filepath.Join(hncDir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir data: %w", err)
	}

	if err := backupDirCheck(dataDir, false); err != nil {
		return nil, err
	}
	// 将旧版误写键名归一化至真实配置文件名(若新旧同时出现则优先保留新键名)
	effectiveMap := make(map[string][]byte, len(canonMap))
	for k, v := range canonMap {
		if !isAllowedBackupConfigName(k) {
			return nil, fmt.Errorf("invalid backup key %q", k)
		}
		if mapped, isLegacy := v6BackupLegacyKeyMap[k]; isLegacy {
			if _, hasNew := canonMap[mapped]; !hasNew {
				effectiveMap[mapped] = v
			}
			continue
		}
		effectiveMap[k] = v
	}

	restoredAuto, err := decodeBackupAutorate(effectiveMap["autorate.json"])
	if err != nil {
		return nil, err
	}
	_, replaceRules := effectiveMap["rules.json"]
	aliases := effectiveMap["mac_aliases.json"]
	var handoffs map[string]usageHandoff
	meterConfig := len(optSrv) > 0 && (effectiveMap["alerts_config.json"] != nil || effectiveMap["limit_policies.json"] != nil)
	if replaceRules || aliases != nil || meterConfig {
		state, pending, err := backupPolicyState(hncDir, optSrv)
		if err != nil {
			return nil, err
		}
		handoffs = state.Handoffs
		// 导入规则代表新的手动配置，事务同步清除旧覆盖基线。
		reset := replaceRules && forgetPolicyOverrides(&state)
		// 恢复配置可能立即开启设备或全局配额。将本机未落盘的计量起点
		// 纳入同一事务，避免下轮采样前重启漏计。备份仍不能传入账本。
		if reset || meterConfig && pending {
			effectiveMap[backupLocalCtlState], err = json.Marshal(state)
			if err != nil {
				return nil, err
			}
		}
	}

	// 按全局锁序获取 rulesStore.mu 与跨进程排他锁, 锁失败立即报错拒绝裸 Rename!
	rulesStore.mu.Lock()
	releaseCrossLock, lockErr := acquireCrossProcJSONLock(hncDir)
	if lockErr != nil {
		rulesStore.mu.Unlock()
		return nil, fmt.Errorf("acquire json lock: %w", lockErr)
	}
	locksHeld := true
	releaseAllLocks := func() {
		if locksHeld {
			locksHeld = false
			releaseCrossLock()
			rulesStore.mu.Unlock()
		}
	}
	defer releaseAllLocks()

	// 若上次中断已留下第三版配置，先完成撤销并刷新在线读者，
	// 本次导入明确提示核对，不在同一请求中覆盖这批外部修改。
	restoreFailure := func(err error) ([]string, error) {
		var notice backupConflictNotice
		if reload && errors.As(err, &notice) {
			releaseAllLocks()
			_, reloadErr := reloadRuntimeCachesAndV6Engines(hncDir, false, nil, optSrv...)
			err = errors.Join(err, reloadErr)
			invalidateMACAliasCache()
		}
		return nil, err
	}
	if err := rollbackBackupLocked(dataDir); err != nil {
		return restoreFailure(err)
	}
	if err := backupDirCheck(filepath.Join(dataDir, ".json_backups"), false); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if aliases != nil {
		if err := validateRestoredAliases(hncDir, aliases, handoffs); err != nil {
			return nil, err
		}
	}
	if err := validateRestoredQueues(dataDir, effectiveMap); err != nil {
		return nil, err
	}
	formatted := make(map[string][]byte, len(effectiveMap)+1)
	restored := make([]string, 0, len(effectiveMap))
	for name, raw := range effectiveMap {
		if name == "rules.json" {
			rulesPath := filepath.Join(dataDir, name)
			if _, _, err := readBackupRegular(rulesPath, v6BackupMaxBodyBytes); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			// 先按备份原文校验清单，通过后再将旧开关写成布尔值。
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			var root map[string]any
			if err := dec.Decode(&root); err != nil {
				return nil, err
			}
			normalizeLegacyAppQoS(root)
			normalized, err := json.Marshal(root)
			if err != nil {
				return nil, err
			}
			raw = mergePreservedSensitiveRulesJSON(normalized, rulesPath)
		}
		if name == "app_limits.json" {
			af, err := decodeAppLimits(raw)
			if err != nil {
				return nil, err
			}
			formatted[backupTxnFlat] = appLimitFlatBytes(af)
		}
		// 先检查敏感字段回填后的实际长度。模型沿用学习引擎的紧凑格式，
		// 其他文件只有在缩进和末尾换行仍能完整读回时才写入排版版本。
		limit := backupFileLimit(name)
		if int64(len(raw)) > limit {
			return nil, fmt.Errorf("%s 超过 %d 字节上限", name, limit)
		}
		formatted[name] = raw
		if name != "startup_fp.json" && name != "dpi_fp_prototypes.json" && name != "webui_access.json" {
			var buf bytes.Buffer
			if err := json.Indent(&buf, raw, "", "  "); err != nil {
				return nil, fmt.Errorf("format %s: %w", name, err)
			}
			buf.WriteByte('\n')
			if int64(buf.Len()) <= limit {
				formatted[name] = buf.Bytes()
			}
		}
		if name != backupLocalCtlState {
			restored = append(restored, name)
		}
	}
	sort.Strings(restored)
	filters := planFilterRestore(hncDir, formatted)
	if err := checkRestoreHostEvidence(hncDir, formatted); err != nil {
		return nil, err
	}
	items, err := stageBackupTransaction(dataDir, formatted)
	if err != nil {
		return nil, fmt.Errorf("stage restore: %w", err)
	}
	if err = commitBackupLocked(dataDir, items); err != nil {
		return restoreFailure(err)
	}
	for name, b := range formatted {
		path := filepath.Join(dataDir, name)
		invalidateJSONCaches(path)
		if name == "rules.json" {
			rulesStore.cachedSnapshot = nil
			rulesStore.cachedPath = ""
			rulesStore.cachedModNano = 0
			rulesStore.cachedSize = 0
			rulesStore.writeGoodBackupLocked(hncDir, path, b)
		}
	}
	var syncWarnings filterRestoreWarnings
	if replaceRules {
		if err := syncRestoredQoS(hncDir, formatted["rules.json"]); err != nil {
			log.Printf("backup restore: QoS cache: %v", err)
			syncWarnings = append(syncWarnings, "设备下行校准已恢复，兼容缓存未同步，请核对校准设置")
		}
	}
	releaseAllLocks()
	if !reload {
		if len(syncWarnings) > 0 {
			return restored, syncWarnings
		}
		return restored, nil
	}
	notifyErr := triggerAppLimitApply(hncDir)

	// 清空服务端 JSON 缓存并触发全部活跃 v6 引擎从磁盘热重载最新配置
	primary, rootErr := reloadRuntimeCachesAndV6Engines(hncDir, replaceRules, restoredAuto, optSrv...)
	if rootErr != nil {
		log.Printf("backup restore: root shaper: %v", rootErr)
		syncWarnings = append(syncWarnings, "全局整形配置已恢复，根队列待同步，请核对热点状态后重试")
	}
	if formatted["dpi_user_rules.json"] != nil {
		dpiUserRulesRefresh(hncDir)
		if note := refreshCompiledFPIfPresent(hncDir); note != "" {
			syncWarnings = append(syncWarnings, note)
		}
	}
	// 严守叶子锁序: 在全部外层锁释放后的末尾独立短持 macAliasMu 清空 macAliasCache(防同秒同字节恢复命中旧缓存)
	invalidateMACAliasCache()
	if notifyErr != nil {
		notifyErr = fmt.Errorf("%w: %w", errBackupWatchdog, notifyErr)
	}
	filterErr := filters.apply(primary)
	if effectiveMap["self_firewall.json"] != nil && primary != nil {
		if v, ok := v6Registry.Load(primary); ok {
			if st, ok := v.(*v6ServerState); ok && st != nil && st.selfFirewall.IsSyncDirty() {
				var prior filterRestoreWarnings
				if filterErr == nil || errors.As(filterErr, &prior) {
					filterErr = append(prior, "本机防火墙配置已恢复，重载或执行失败，请核对同步状态")
				}
			}
		}
	}
	if warnings := append(syncWarnings, primary.restoredEngineWarnings(formatted)...); len(warnings) > 0 {
		var prior filterRestoreWarnings
		if filterErr == nil || errors.As(filterErr, &prior) {
			filterErr = append(prior, warnings...)
		} else {
			filterErr = errors.Join(filterErr, warnings)
		}
	}
	return restored, errors.Join(notifyErr, filterErr)
}

// 文件提交与活动引擎重载分开进行。若在交接时读到损坏或已换代的配置，
// 回执需标明对应文件，同时保留已恢复的文件列表。
func (s *server) restoredEngineWarnings(files map[string][]byte) (warnings filterRestoreWarnings) {
	if s == nil {
		return nil
	}
	v, _ := v6Registry.Load(s)
	st, _ := v.(*v6ServerState)
	if st == nil {
		return nil
	}
	check := func(name string, unavailable bool) {
		digest, err := backupCurrent(filepath.Join(s.hncDir, "data", name))
		if unavailable || err != nil || digest != backupDigest(files[name]) {
			warnings = append(warnings, name+" 已提交，重载时配置不可用或已变更，请重新读取核对")
		}
	}
	if e := st.leakGuard; e != nil && files["leakguard_config.json"] != nil {
		e.mu.Lock()
		failed, digest := e.reloadErr != nil, e.diskDigest
		e.mu.Unlock()
		if failed {
			warnings = append(warnings, "leakguard_config.json 已提交，防泄露运行状态或告警记录同步失败，请重试")
		} else {
			check("leakguard_config.json", digest != backupDigest(files["leakguard_config.json"]))
		}
	}
	if e := st.leash; e != nil && files["update_leash.json"] != nil {
		e.mu.Lock()
		failed := e.configError != ""
		e.mu.Unlock()
		check("update_leash.json", failed)
	}
	if e := st.express; e != nil && files["vector_express.json"] != nil {
		e.mu.Lock()
		failed := e.configError != ""
		e.mu.Unlock()
		check("vector_express.json", failed)
	}
	if e := st.thermo; e != nil && files["thermo_cruise.json"] != nil {
		e.mu.Lock()
		failed := e.configErr != nil
		e.mu.Unlock()
		check("thermo_cruise.json", failed)
	}
	return warnings
}

func isEmptyBackupSensitiveValue(v any) bool {
	if v == nil {
		return true
	}
	switch x := v.(type) {
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	default:
		return false
	}
}

func mergeMissingBackupSensitiveMap(dst, src map[string]any) bool {
	if dst == nil || src == nil {
		return false
	}
	changed := false
	for k, srcVal := range src {
		if isBackupSensitiveKey(k) {
			if isEmptyBackupSensitiveValue(srcVal) {
				continue
			}
			if dstVal, exists := dst[k]; !exists || isEmptyBackupSensitiveValue(dstVal) {
				dst[k] = srcVal
				changed = true
			}
			continue
		}
		srcSub, okSrc := srcVal.(map[string]any)
		if !okSrc || srcSub == nil {
			continue
		}
		if dstSub, okDst := dst[k].(map[string]any); okDst && dstSub != nil {
			if mergeMissingBackupSensitiveMap(dstSub, srcSub) {
				changed = true
			}
		}
	}
	return changed
}

// mergePreservedSensitiveRulesJSON 在恢复 rules.json 落盘前合并原盘非空敏感键(如 hotspot_pass / psk):
// 仅当待恢复配置中该敏感键缺失或为空时回填原盘值; 再次 ExportBackupBundle 时会被 sanitizeBackupRulesJSON
// 完整剥离, 100% 保持往返 SHA256 一致性。调用方需已持有 rulesStore.mu。
func mergePreservedSensitiveRulesJSON(incomingCanon []byte, existingRulesPath string) []byte {
	var oldRoot map[string]any
	if existingRaw, _, err := readBackupRegular(existingRulesPath, v6BackupMaxBodyBytes); err == nil && len(bytes.TrimSpace(existingRaw)) > 0 {
		decOld := json.NewDecoder(bytes.NewReader(existingRaw))
		decOld.UseNumber()
		_ = decOld.Decode(&oldRoot)
	}
	if oldRoot == nil && rulesStore.cachedSnapshot != nil && filepath.Clean(rulesStore.cachedPath) == filepath.Clean(existingRulesPath) {
		oldRoot = rulesStore.cachedSnapshot
	}
	if len(oldRoot) == 0 {
		return incomingCanon
	}

	decNew := json.NewDecoder(bytes.NewReader(incomingCanon))
	decNew.UseNumber()
	var newRoot map[string]any
	if err := decNew.Decode(&newRoot); err != nil || newRoot == nil {
		return incomingCanon
	}
	if !mergeMissingBackupSensitiveMap(newRoot, oldRoot) {
		return incomingCanon
	}
	merged, err := json.Marshal(newRoot)
	if err != nil {
		return incomingCanon
	}
	return merged
}

func runBackupRestoreSyncScript(hncDir, script string, timeout time.Duration, args ...string) error {
	if strings.TrimSpace(hncDir) == "" || script != "webui_guard.sh" && script != "encdns_sync.sh" {
		return errors.New("invalid backup sync target")
	}
	scriptPath := filepath.Join(hncDir, "bin", script)
	st, err := os.Lstat(scriptPath)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("invalid backup sync script")
	}
	var acl webuiAccessCfg
	var missing bool
	if script == "webui_guard.sh" {
		acl, err = readWebUIACL(hncDir, false)
		if os.IsNotExist(err) {
			missing = true
			acl = webuiAccessCfg{Mode: webuiModeAll}
		} else if err != nil {
			return err
		}
	}
	parent, done := httpCommands.acquire()
	defer done()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	rc, out := runBinContext(ctx, hncDir, script, args...)
	if rc != 0 {
		return fmt.Errorf("%s rc=%d", script, rc)
	}
	if script == "webui_guard.sh" {
		if !webuiGuardConfirmed(acl, lastLine(out)) {
			return errors.New("WebUI 防护回执与配置不一致")
		}
		if missing {
			if _, err := os.Lstat(webuiAccessPath(hncDir)); os.IsNotExist(err) {
				return nil
			}
			return errors.New("防护同步时访问配置发生变化")
		}
		return verifyWebUIACL(hncDir, acl)
	}
	return nil
}

// RestoreBackupBundle 严格校验整机备份载荷(白名单文件名 + 单文件/总表 SHA256 + 业务语义校验),
// 通过两阶段同目录 `.tmp` 预写 + fsync + `os.Rename` 原子恢复全部配置, 异常按本地事务日志恢复。
func RestoreBackupBundle(hncDir string, bundle V6BackupBundle) ([]string, error) {
	if strings.TrimSpace(hncDir) == "" {
		return nil, errors.New("empty hncDir")
	}
	canonMap, err := validateBackupBundleWithDir(hncDir, bundle)
	if err != nil {
		return nil, err
	}
	return restoreValidatedBackupBundle(hncDir, canonMap)
}

// 恢复仅允许本机。测试也必须显式构造回环请求，生产代码不接受特殊测试地址。
func isBackupLoopbackAllowed(r *http.Request) bool {
	return r != nil && isLoopbackRequest(r)
}

func (s *server) apiBackupGet(w http.ResponseWriter, r *http.Request) {
	// 规则和控制器状态取自同一轮动作之后，网络回写不占动作锁。
	if !s.lockActionForHTTP(w, r) {
		return
	}
	bundle, err := ExportBackupBundle(s.hncDir)
	s.actionMu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if r.URL.Query().Get("download") == "1" {
		// 管理器直接把响应体写入下载目录，只从同一次响应的头部读取摘要及文件数。
		w.Header().Set("X-HNC-Backup-SHA256", bundle.SHA256)
		w.Header().Set("X-HNC-Backup-Count", strconv.Itoa(bundle.FileCount))
		w.Header().Set("Content-Disposition", `attachment; filename="hnc-v6-backup.json"`)
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *server) apiBackupPost(w http.ResponseWriter, r *http.Request) {
	if !isBackupLoopbackAllowed(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "backup restore is restricted to loopback"})
		return
	}

	// 网络读取、JSON 解析与 SHA256 语义校验全部在 s.actionMu 之外完成, 防止慢速大载荷长期阻塞全局操作锁
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, v6BackupMaxBundleBytes))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "backup payload too large or read error"})
		return
	}
	var bundle V6BackupBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid backup json: " + err.Error()})
		return
	}
	if !backupBundleFits(bundle.Files, int64(len(body))) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "backup payload too large"})
		return
	}
	hncDir := ""
	if s != nil {
		hncDir = s.hncDir
	}
	canonMap, err := validateBackupBundleWithDir(hncDir, bundle)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	if !s.lockActionForHTTP(w, r) {
		return
	}
	// 连接封锁、WebUI 及加密 DNS 可能依次重放，另含原生策略和写后回读。
	if !setActionWriteBudget(w, 420*time.Second) {
		s.actionMu.Unlock()
		return
	}
	restored, rErr := restoreValidatedBackupBundle(s.hncDir, canonMap, s)
	if rErr != nil && !restoreCommitted(rErr) {
		s.actionMu.Unlock()
		status := http.StatusBadRequest
		if errors.Is(rErr, errBackupAliasConflict) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": rErr.Error()})
		return
	}
	InvalidateDataplaneReconcileNative(s.hncDir, "")

	// 若运行在真实原生数据面环境, 顺带触发一次原生全量恢复使新配置即时下发内核
	var dpRestored bool
	warnings := []string{}
	if rErr != nil {
		log.Printf("backup restore: %v", rErr)
		if errors.Is(rErr, errBackupWatchdog) {
			warnings = append(warnings, errBackupWatchdog.Error())
		}
		var extra filterRestoreWarnings
		if errors.As(rErr, &extra) {
			warnings = append(warnings, extra...)
		}
	}
	if useNativeDataplane(s.hncDir) {
		rep, nErr := s.NativeFullRestoreV6()
		switch {
		case nErr == errNativeIPv6Partial || nErr == errNativeAppQueueConflict:
			warnings = append(warnings, "配置已保存，"+nErr.Error())
		case nErr != nil:
			log.Printf("backup restore: NativeFullRestoreV6 failed: %v", nErr)
			warnings = append(warnings, "配置已保存，网络规则重载失败，请核对设备控制状态")
		case len(rep.Warnings) > 0:
			warnings = append(warnings, fmt.Sprintf("网络规则重载报告 %d 项警告，请核对实际执行状态", len(rep.Warnings)))
		default:
			dpRestored = true
		}
	}
	syncScript := func(name string, timeout time.Duration, args ...string) {
		if err := runBackupRestoreSyncScript(s.hncDir, name, timeout, args...); err != nil {
			log.Printf("backup restore: %s failed: %v", name, err)
			warnings = append(warnings, name+" 同步失败，请检查运行日志")
		}
	}
	syncScript("webui_guard.sh", 20*time.Second, "apply")
	s.actionMu.Unlock()

	status, detail := actionStatusApplied, "配置已恢复"
	if len(warnings) > 0 {
		status, detail = actionStatusPartial, "配置已恢复，部分网络或安全设置未同步，请检查运行日志"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"status":             status,
		"detail":             detail,
		"warnings":           warnings,
		"policy_warning":     backupPolicyWarning(bundle),
		"restored_count":     len(restored),
		"restored_files":     restored,
		"dataplane_reloaded": dpRestored,
		"sha256":             bundle.SHA256,
	})
}

// ── 3. T6 统一无耦合导出挂载入口 (供总装阶段在 server.go 一行接入) ───────────

// registerV6ScreenshotPackRoutes 在 mux 上挂载 T6 全套新增 API 路由:
//   - GET/POST /api/v6/blackbox        (200ms 纯内存卡顿黑匣子查询与清空/手动采样)
//   - GET/POST /api/backup             (整机配置一键导出与 SHA256 原子恢复)
//   - POST     /api/restore            (/api/backup 恢复动作语义化别名)
//   - GET      /api/v6/multi_iface     (Wi-Fi 7 MLO / 双频热点 + USB 多口并管 + tun0 守卫 + 1:fffe 直通状态)
//   - GET/POST /api/v6/native_subtrees (M8 二级子树 1:9001+/1:a0XX 动态 QoS 状态与全量原生恢复)
func (s *server) registerV6ScreenshotPackRoutes(mux *http.ServeMux) {
	if s == nil || mux == nil {
		return
	}

	postBlackbox := s.requireMutation(s.apiV6BlackboxPost)
	mux.HandleFunc("/api/v6/blackbox", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			s.apiV6BlackboxGet(w, r)
		case http.MethodPost:
			postBlackbox(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST only"})
		}
	})

	postBackup := s.requireMutationN(s.apiBackupPost, v6BackupMaxBundleBytes)
	mux.HandleFunc("/api/backup", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			s.apiBackupGet(w, r)
		case http.MethodPost:
			postBackup(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST only"})
		}
	})
	mux.HandleFunc("/api/restore", postBackup)

	mux.HandleFunc("/api/v6/multi_iface", s.apiV6MultiIface)

	postSubtrees := s.requireMutation(s.apiV6NativeSubtreesPost)
	mux.HandleFunc("/api/v6/native_subtrees", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			s.apiV6NativeSubtreesGet(w, r)
		case http.MethodPost:
			postSubtrees(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST only"})
		}
	})
}

// v6ScreenshotPackSummary 返回 T6 全特性实时运行态聚合摘要, 供 /api/live、驾驶舱或自检面板无耦合挂载。
func (s *server) v6ScreenshotPackSummary() map[string]any {
	globalV6MultiIface.mu.RLock()
	miSnap := globalV6MultiIface.lastSnap
	globalV6MultiIface.mu.RUnlock()
	if miSnap.UpdatedAt == 0 && s != nil {
		miSnap = AnalyzeMultiInterfaces(CollectLiveIfaceProbeInputs(s.hncDir), s.currentHotspotIface(), nil)
	}

	var ratios QoSDynamicRatios
	if s != nil {
		ratios = s.CurrentDynamicQoSRatios()
	} else {
		globalV6Subtrees.mu.RLock()
		ratios = globalV6Subtrees.lastRatios
		globalV6Subtrees.mu.RUnlock()
	}
	_, incidents := globalJitterBlackbox.Snapshot(0, true)
	probeActive, jitter, jitterAt := s.blackboxJitterSnapshot()
	var latestIncident any
	if len(incidents) > 0 {
		latestIncident = incidents[0]
	}
	recentIncidents := incidents
	if len(recentIncidents) > 5 {
		recentIncidents = recentIncidents[:5]
	}
	if recentIncidents == nil {
		recentIncidents = []BlackboxIncident{}
	}

	return map[string]any{
		"multi_iface": map[string]any{
			"primary_downstream": miSnap.PrimaryDownstream,
			"shape_targets":      miSnap.ShapeTargets,
			"dual_band_or_mlo":   miSnap.DualBandOrMLO,
			"usb_tether_active":  miSnap.USBTetherActive,
			"lan_fastlane_class": "1:fffe",
			"lan_fastlane_gbps":  2.5,
			"tun0_vpn_active":    miSnap.Tun0Guard.VPNActive,
			"tun0_loop_risk":     miSnap.Tun0Guard.LoopRiskDetected,
			"low16_mark_safe":    miSnap.Tun0Guard.Low16MarkSafe,
			"tun0_guard": map[string]any{
				"vpn_active":         miSnap.Tun0Guard.VPNActive,
				"loop_risk_detected": miSnap.Tun0Guard.LoopRiskDetected,
				"low16_mark_safe":    miSnap.Tun0Guard.Low16MarkSafe,
			},
		},
		"native_subtrees": map[string]any{
			"app_limit_range": "1:9001..1:9998",
			"app_qos_prefix":  "1:a0XX",
			"dynamic_qos":     ratios,
			"full_restores":   globalV6Subtrees.fullRestores.Load(),
			"v6_neigh_syncs":  globalV6Subtrees.v6NeighSyncs.Load(),
		},
		"blackbox": map[string]any{
			"rtt_probe_active":  probeActive,
			"granularity_ms":    v6BlackboxIntervalMs,
			"ring_capacity":     v6BlackboxRingCapacity,
			"total_ticks":       globalJitterBlackbox.totalTicks.Load(),
			"incident_count":    globalJitterBlackbox.totalIncidents.Load(),
			"latest_jitter_ms":  math.Round(jitter*100) / 100,
			"jitter_sample_ok":  jitterAt > 0,
			"jitter_sampled_at": jitterAt / 1000,
			"latest_incident":   latestIncident,
			"incidents":         recentIncidents,
		},
		"backup": map[string]any{
			"schema_version": v6BackupSchemaVersion,
			"endpoints":      []string{"/api/backup", "/api/restore"},
		},
	}
}

// autorate.go — HNC v5.37.0: 上游 5G 信号波动自适应总带宽控制器 (CAKE/HTB Autorate)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	autorateDefaultDownMinMbps = 24.0
	autorateDefaultDownMaxMbps = 320.0
	autorateDefaultUpMinMbps   = 8.0
	autorateDefaultUpMaxMbps   = 80.0
	autorateDefaultDeltaMS     = 25.0

	autorateActiveTick        = 2 * time.Second
	autorateIdleTraffic       = 0.15
	autorateHighLoad          = 0.75
	autorateActiveBloat       = 0.25
	autorateRefractory        = 1500 * time.Millisecond
	autorateTuneDeadband      = 0.03
	autorateCalmMidMinTicks   = 4
	autorateCalmMidDeltaRatio = 0.50
	autorateCalmMidStepFactor = 1.04
)

var defaultAutorateReflectors = []string{
	"223.5.5.5:443",
	"119.29.29.29:443",
	"1.1.1.1:443",
	"8.8.8.8:53",
}

type autorateConfig struct {
	Enabled     bool     `json:"enabled"`
	DownMinMbps float64  `json:"down_min_mbps"`
	DownMaxMbps float64  `json:"down_max_mbps"`
	UpMinMbps   float64  `json:"up_min_mbps"`
	UpMaxMbps   float64  `json:"up_max_mbps"`
	RTTDeltaMs  float64  `json:"rtt_delta_ms"`
	Reflectors  []string `json:"reflectors,omitempty"`
}

type autorateStatus struct {
	ApplyError      string   `json:"apply_error,omitempty"`
	Enabled         bool     `json:"enabled"`
	DownMinMbps     float64  `json:"down_min_mbps"`
	DownMaxMbps     float64  `json:"down_max_mbps"`
	UpMinMbps       float64  `json:"up_min_mbps"`
	UpMaxMbps       float64  `json:"up_max_mbps"`
	RTTDeltaMs      float64  `json:"rtt_delta_ms"`
	State           string   `json:"state"`
	SleepReason     string   `json:"sleep_reason,omitempty"`
	HotspotIface    string   `json:"hotspot_iface,omitempty"`
	UpstreamIface   string   `json:"upstream_iface,omitempty"`
	CurDownMbps     float64  `json:"cur_down_mbps"`
	CurUpMbps       float64  `json:"cur_up_mbps"`
	ActualDownMbps  float64  `json:"actual_down_mbps"`
	ActualUpMbps    float64  `json:"actual_up_mbps"`
	LoadDown        float64  `json:"load_down"`
	LoadUp          float64  `json:"load_up"`
	BaseRTTMs       float64  `json:"base_rtt_ms"`
	RTTMs           float64  `json:"rtt_ms"`
	RTTSampledAt    int64    `json:"rtt_sampled_at"`
	rttSampledAtMs  int64    // 黑匣子按实际探测时刻去重，不能将同一秒的多次唤醒视为同一次采样。
	RTTSampleOK     bool     `json:"rtt_sample_ok"`
	LastRTTMs       float64  `json:"last_rtt_ms,omitempty"`
	DeltaRTTMs      float64  `json:"delta_rtt_ms"`
	ScaleEventsUp   uint64   `json:"scale_events_up"`
	ScaleEventsDn   uint64   `json:"scale_events_down"`
	UpdatedAt       int64    `json:"updated_at"`
	SignalRAT       string   `json:"signal_rat,omitempty"`
	SignalDbm       int      `json:"signal_dbm,omitempty"`
	SignalQuality   string   `json:"signal_quality,omitempty"`
	RFCeilingFactor float64  `json:"rf_ceiling_factor,omitempty"`
	DiagnosisCode   string   `json:"diagnosis_code,omitempty"`
	Reflectors      []string `json:"reflectors,omitempty"`
}

type autorateCtl struct {
	hncDir       string
	srv          *server
	mu           sync.RWMutex
	cfg          autorateConfig
	revision     uint64
	st           autorateStatus
	wakeCh       chan struct{}
	prevDev      map[string][2]uint64
	prevSampleAt time.Time
	autorateTuning
}

// 接管失败要保留退避滤波和最后下发的基准。字节计数样本始终重新建立。
type autorateTuning struct {
	fastRTT           float64
	lastBackoffAt     time.Time
	appliedIface      string
	appliedDown       float64
	appliedUp         float64
	refCursor         int
	calmMidTicks      int
	lastSignalRAT     string
	lastUpstreamIface string
}

func (c *autorateCtl) bindServer(s *server) {
	if c == nil || s == nil {
		return
	}
	c.mu.Lock()
	if c.srv == nil {
		c.srv = s
	}
	c.mu.Unlock()
}

func defaultAutorateConfig() autorateConfig {
	return autorateConfig{
		Enabled:     false,
		DownMinMbps: autorateDefaultDownMinMbps,
		DownMaxMbps: autorateDefaultDownMaxMbps,
		UpMinMbps:   autorateDefaultUpMinMbps,
		UpMaxMbps:   autorateDefaultUpMaxMbps,
		RTTDeltaMs:  autorateDefaultDeltaMS,
		Reflectors:  append([]string(nil), defaultAutorateReflectors...),
	}
}

func invalidFiniteFloat(v float64) bool {
	return math.IsNaN(v) || math.IsInf(v, 0)
}

func normalizeAutorateConfig(c autorateConfig) autorateConfig {
	if invalidFiniteFloat(c.DownMinMbps) || c.DownMinMbps < 1 || c.DownMinMbps > 10000 {
		c.DownMinMbps = autorateDefaultDownMinMbps
	}
	if invalidFiniteFloat(c.DownMaxMbps) || c.DownMaxMbps < c.DownMinMbps || c.DownMaxMbps > 10000 {
		c.DownMaxMbps = math.Min(10000, math.Max(c.DownMinMbps*2, autorateDefaultDownMaxMbps))
	}
	if invalidFiniteFloat(c.UpMinMbps) || c.UpMinMbps < 1 || c.UpMinMbps > 10000 {
		c.UpMinMbps = autorateDefaultUpMinMbps
	}
	if invalidFiniteFloat(c.UpMaxMbps) || c.UpMaxMbps < c.UpMinMbps || c.UpMaxMbps > 10000 {
		c.UpMaxMbps = math.Min(10000, math.Max(c.UpMinMbps*2, autorateDefaultUpMaxMbps))
	}
	if invalidFiniteFloat(c.RTTDeltaMs) || c.RTTDeltaMs < 5 || c.RTTDeltaMs > 250 {
		c.RTTDeltaMs = autorateDefaultDeltaMS
	}
	if len(c.Reflectors) == 0 {
		c.Reflectors = append([]string(nil), defaultAutorateReflectors...)
	}
	return c
}

// 目标还会用来重放队列，须保留设置页和仲裁器的 1 kbit/s 精度。
// 舍入后再裁剪，防止越过保底、峰值或当前的信号上限。
func autorateTargetMbps(value, low, high, floor float64) float64 {
	return math.Max(floor, math.Max(low, math.Min(high, round3(value))))
}

func (cfg autorateConfig) initialTargets(factor float64) (float64, float64) {
	down := autorateTargetMbps((cfg.DownMinMbps+cfg.DownMaxMbps)*factor, cfg.DownMinMbps, cfg.DownMaxMbps, ArbiterAutoFloorDownMbps)
	up := autorateTargetMbps((cfg.UpMinMbps+cfg.UpMaxMbps)*factor, cfg.UpMinMbps, cfg.UpMaxMbps, ArbiterAutoFloorUpMbps)
	return down, up
}

func newAutorateCtl(hncDir string) *autorateCtl {
	c := &autorateCtl{
		hncDir: hncDir,
		wakeCh: make(chan struct{}, 1),
	}
	cfg := c.loadConfigFromDisk()
	c.cfg = cfg
	c.syncStatusConfigLocked(cfg)
	c.st.CurDownMbps, c.st.CurUpMbps = cfg.initialTargets(0.5)
	if cfg.Enabled {
		c.st.State = "sleeping"
	} else {
		c.st.State = "disabled"
	}
	c.st.UpdatedAt = time.Now().Unix()
	return c
}

func (c *autorateCtl) syncStatusConfigLocked(cfg autorateConfig) {
	c.st.Enabled = cfg.Enabled
	c.st.DownMinMbps = cfg.DownMinMbps
	c.st.DownMaxMbps = cfg.DownMaxMbps
	c.st.UpMinMbps = cfg.UpMinMbps
	c.st.UpMaxMbps = cfg.UpMaxMbps
	c.st.RTTDeltaMs = cfg.RTTDeltaMs
	c.st.Reflectors = append([]string(nil), cfg.Reflectors...)
}

func (c *autorateCtl) configPath() string {
	return filepath.Join(c.hncDir, "data", "autorate.json")
}

func (c *autorateCtl) loadConfigFromDisk() autorateConfig {
	def := defaultAutorateConfig()
	b, err := os.ReadFile(c.configPath())
	if err != nil {
		return def
	}
	var parsed autorateConfig
	if json.Unmarshal(b, &parsed) != nil {
		return def
	}
	return normalizeAutorateConfig(parsed)
}

func (c *autorateCtl) saveConfigToDisk(cfg autorateConfig) error {
	cfg = normalizeAutorateConfig(cfg)
	if err := os.MkdirAll(filepath.Dir(c.configPath()), 0755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	release, err := acquireConfigWriteLock(c.hncDir)
	if err != nil {
		return err
	}
	defer release()
	return discoverWriteAtomic(c.configPath(), append(b, '\n'))
}

func (c *autorateCtl) Poke() {
	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
}

func (c *autorateCtl) Snapshot() autorateStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.st
	cp.Reflectors = append([]string(nil), c.st.Reflectors...)
	// 控制器保留最近一帧供滤波使用。API、黑匣子和健康诊断只能消费新鲜样本。
	// UpdatedAt 也会在调速失败或探测失败时更新，不能替代 RTT 自己的采样时间。
	age := time.Now().Unix() - cp.RTTSampledAt
	if !cp.Enabled || (cp.State != "active" && cp.State != "backoff") || !cp.RTTSampleOK ||
		cp.RTTSampledAt <= 0 || cp.RTTMs <= 0 || age < 0 || age > v6BlackboxAutorateMaxAgeSec {
		if cp.RTTMs > 0 && cp.RTTSampledAt > 0 {
			cp.LastRTTMs = cp.RTTMs
		} else {
			cp.RTTSampledAt = 0
		}
		cp.RTTSampleOK = false
		cp.rttSampledAtMs = 0
		cp.RTTMs, cp.DeltaRTTMs = 0, 0
	}
	return cp
}

func (c *autorateCtl) Config() autorateConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.cfg
	cp.Reflectors = append([]string(nil), c.cfg.Reflectors...)
	return cp
}

func (c *autorateCtl) resetDisabledStateLocked(sleepReason string) {
	c.autorateTuning = autorateTuning{}
	c.st.State = "disabled"
	c.st.SleepReason = sleepReason
	c.st.ActualDownMbps = 0
	c.st.ActualUpMbps = 0
	c.st.LoadDown = 0
	c.st.LoadUp = 0
	c.st.BaseRTTMs = 0
	c.st.RTTSampledAt, c.st.RTTSampleOK = 0, false
	c.st.RTTMs = 0
	c.st.DeltaRTTMs = 0
	c.st.DiagnosisCode = ""
	c.st.rttSampledAtMs, c.st.LastRTTMs = 0, 0
	c.st.SignalRAT, c.st.SignalQuality = "", ""
	c.st.SignalDbm, c.st.RFCeilingFactor = 0, 0
	c.prevSampleAt = time.Time{}
	c.prevDev = nil
}

type autorateCheckpoint struct {
	cfg    autorateConfig
	st     autorateStatus
	tuning autorateTuning
}

func (c *autorateCtl) checkpoint() autorateCheckpoint {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return autorateCheckpoint{cfg: c.cfg, st: c.st, tuning: c.autorateTuning}
}

// 只还原原有动态状态，不按启用流程重算初值。首次下发失败也要拒绝交错的旧探测。
func (c *autorateCtl) restoreAutorateConfig(prior autorateCheckpoint) error {
	var err error
	if c.Config().Enabled != prior.cfg.Enabled {
		err = c.saveConfigToDisk(prior.cfg)
	}
	c.mu.Lock()
	c.revision++
	c.cfg, c.st, c.autorateTuning = prior.cfg, prior.st, prior.tuning
	c.prevSampleAt, c.prevDev = time.Time{}, nil
	c.mu.Unlock()
	if err != nil {
		return fmt.Errorf("恢复自适应配置文件失败: %w", err)
	}
	return nil
}

func (c *autorateCtl) DisableFromStaticShaper() error {
	cfg := c.Config()
	if !cfg.Enabled {
		return nil
	}
	cfg.Enabled = false
	if err := c.saveConfigToDisk(cfg); err != nil {
		return err
	}
	c.mu.Lock()
	srv := c.srv
	c.revision++
	c.cfg = cfg
	c.syncStatusConfigLocked(cfg)
	c.resetDisabledStateLocked("")
	c.st.UpdatedAt = time.Now().Unix()
	c.mu.Unlock()
	if srv != nil {
		if iface := globalShaperIface(srv.hncDir); iface != "" {
			arb := srv.shaperArbiter()
			_, err := arb.UpdateAutorate(time.Now(), iface, false, 0, 0, true)
			if err != nil {
				// 由外层静态事务一并回滚，不能在失败和补偿之间唤醒采样。
				return err
			}
		}
	}
	c.Poke()
	return nil
}

func mbpsToTcRate(mbps float64) string {
	if mbps <= 0 {
		return "0"
	}
	kbit := int(math.Round(mbps * 1000))
	if kbit < minRateKbit {
		kbit = minRateKbit
	}
	if kbit%1000 == 0 {
		return fmt.Sprintf("%dmbit", kbit/1000)
	}
	return fmt.Sprintf("%dkbit", kbit)
}

func parseBoolStr(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "on", "yes":
		return true, true
	case "false", "0", "off", "no":
		return false, true
	default:
		return false, false
	}
}

// ApplyConfig 经动作写队列调用。先提交并核实网络，再原子发布配置。
// 失败时控制器仍持有原配置，补偿以变更之前的动态速率为准，避免重置为初值。
func (c *autorateCtl) ApplyConfig(next autorateConfig, hotspotIface string) actionResp {
	next = normalizeAutorateConfig(next)
	if next.Enabled {
		if supported, known := tcHTBSupported(c.hncDir); known && !supported {
			return actionResp{Status: actionStatusUnsupported, Error: "unsupported", Detail: "tc_htb=false; 5G 自适应整形依赖内核 HTB"}
		}
	}
	c.mu.RLock()
	srv, prior := c.srv, c.st
	c.mu.RUnlock()
	if srv == nil {
		return actionResp{Status: actionStatusFailed, Error: "controller unavailable", Detail: "整形控制器未绑定服务"}
	}
	initDown, initUp := next.initialTargets(0.6)
	if hotspotIface != "" && globalShaperIface(srv.hncDir) != hotspotIface {
		return actionResp{Status: actionStatusFailed, Error: "hotspot changed", Detail: "热点接口已变化，请刷新"}
	}
	arb := srv.shaperArbiter()
	var result actionResp
	if hotspotIface != "" {
		if _, err := arb.UpdateAutorate(time.Now(), hotspotIface, next.Enabled, initDown, initUp, true); err != nil {
			return arb.undoAutorate(hotspotIface, prior, "shaper apply failed", err)
		}
		var err error
		result, err = arb.inspectApplied(hotspotIface)
		if err != nil {
			return arb.undoAutorate(hotspotIface, prior, "shaper verify failed", err)
		}
		if result.Status != actionStatusPartial {
			if next.Enabled {
				result.Detail = "自适应整形已启用。" + result.Detail
			} else {
				result.Detail = "自适应整形已关闭。" + result.Detail
			}
		}
	} else {
		result = actionResp{OK: true, Status: actionStatusPendingSync, Detail: "已保存自适应设置，等待热点可用后同步", Steps: map[string]string{"down": actionStepPending, "up": actionStepPending}}
	}
	if err := c.saveConfigToDisk(next); err != nil {
		if hotspotIface != "" {
			return arb.undoAutorate(hotspotIface, prior, "autorate write failed", err)
		}
		return actionResp{Status: actionStatusFailed, Error: "autorate write failed", Detail: err.Error()}
	}

	c.publishConfig(next, hotspotIface, initDown, initUp, true)
	if hotspotIface == "" {
		arb.ResetForHotspotOff(time.Now())
	}
	c.Poke()
	return result
}

// 动作与整机恢复都在同一动作队列内发布新一代配置，不能沿用旧计数或 RTT。
func (c *autorateCtl) publishConfig(next autorateConfig, hotspotIface string, initDown, initUp float64, applied bool) {
	c.mu.Lock()
	c.revision++
	c.cfg = next
	c.syncStatusConfigLocked(next)
	c.resetDisabledStateLocked("")
	c.st.CurDownMbps, c.st.CurUpMbps = initDown, initUp
	c.st.HotspotIface, c.st.UpstreamIface = hotspotIface, ""
	c.st.ApplyError = ""
	if next.Enabled {
		c.st.State = "sleeping"
		if hotspotIface != "" && applied {
			c.appliedIface = hotspotIface
			c.appliedDown, c.appliedUp = initDown, initUp
		} else if hotspotIface == "" {
			c.st.SleepReason = "hotspot_off"
		}
	}
	c.st.UpdatedAt = time.Now().Unix()
	c.mu.Unlock()
}

func (a *RootShaperArbiter) restoreAutorateIntent(iface string, prior autorateStatus) {
	release := a.beginUpdate()
	defer release()
	a.mu.Lock()
	a.setAutorateInputLocked(time.Now(), iface, prior.Enabled, prior.CurDownMbps, prior.CurUpMbps)
	a.mu.Unlock()
}

func (a *RootShaperArbiter) undoAutorate(iface string, prior autorateStatus, kind string, cause error) actionResp {
	r := actionResp{Error: kind, Status: actionStatusPartial, Detail: cause.Error(), Steps: map[string]string{"rollback": actionStepFailed}}
	if errors.Is(cause, errHTBIncompleteRollback) {
		a.restoreAutorateIntent(iface, prior)
		r.Detail += "。已保留原自适应设置，原队列状态未能确认"
		return r
	}
	if globalShaperIface(a.srv.hncDir) != iface {
		a.ResetForHotspotOff(time.Now())
		r.Detail += "。原接口已不可用，配置保持不变"
		return r
	}
	InvalidateDataplaneReconcileNative(a.srv.hncDir, iface)
	if _, err := a.UpdateAutorate(time.Now(), iface, prior.Enabled, prior.CurDownMbps, prior.CurUpMbps, true); err != nil {
		r.Detail += "。恢复原整形失败，" + err.Error()
		return r
	}
	v, err := a.inspectApplied(iface)
	if err != nil {
		r.Detail += "。恢复读回失败，" + err.Error()
		return r
	}
	if v.Status != actionStatusVerified {
		r.Steps["rollback"] = actionStepUnknown
		r.Detail += "。尚未核实原整形是否已完整恢复"
		return r
	}
	r.Status = actionStatusFailed
	r.Steps["rollback"] = actionStepVerified
	r.Detail += "。已恢复并核对原整形"
	return r
}

func (s *server) apiAutorate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.autorate.Snapshot())
}

func actionAutorateSet(s *server, p map[string]string) actionResp {
	s.autorate.bindServer(s)
	cur := s.autorate.Config()
	if raw, ok := p["autorate_enabled"]; ok && strings.TrimSpace(raw) != "" {
		en, valid := parseBoolStr(raw)
		if !valid {
			return actionResp{OK: false, Error: "bad params", Detail: "autorate_enabled must be true/false"}
		}
		cur.Enabled = en
	} else if en, ok := parseEnabledParam(p); ok && strings.TrimSpace(p["enabled"]) != "" {
		cur.Enabled = en
	} else {
		return actionResp{Error: "bad params", Detail: "enabled must be true/false"}
	}
	if raw := strings.TrimSpace(p["min_percent"]); raw != "" {
		pct, err := strconv.Atoi(raw)
		if err != nil || pct < 15 || pct > 90 {
			return actionResp{Error: "bad params", Detail: "min_percent must be 15..90"}
		}
	}

	badFloatKey := ""
	parseF := func(key string) (float64, bool) {
		v := strings.TrimSpace(p[key])
		if v == "" {
			return 0, false
		}
		f, err := strconv.ParseFloat(v, 64)
		lo, hi := 1.0, 10000.0
		if key == "rtt_delta_ms" || key == "max_delta_rtt_ms" {
			lo, hi = 5, 250
		}
		if err != nil || invalidFiniteFloat(f) || f < lo || f > hi {
			if badFloatKey == "" {
				badFloatKey = key
			}
			return 0, false
		}
		return f, true
	}

	if f, ok := parseF("down_min_mbps"); ok {
		cur.DownMinMbps = f
	}
	if f, ok := parseF("down_max_mbps"); ok {
		cur.DownMaxMbps = f
	} else if f, ok := parseF("base_down_mbps"); ok {
		cur.DownMaxMbps = f * 1.8
		if mPct, err := strconv.Atoi(strings.TrimSpace(p["min_percent"])); err == nil && mPct >= 15 && mPct <= 90 {
			cur.DownMinMbps = math.Max(2, f*float64(mPct)/100.0)
		}
	}
	if f, ok := parseF("up_min_mbps"); ok {
		cur.UpMinMbps = f
	}
	if f, ok := parseF("up_max_mbps"); ok {
		cur.UpMaxMbps = f
	} else if f, ok := parseF("base_up_mbps"); ok {
		cur.UpMaxMbps = f * 1.8
		if mPct, err := strconv.Atoi(strings.TrimSpace(p["min_percent"])); err == nil && mPct >= 15 && mPct <= 90 {
			cur.UpMinMbps = math.Max(1, f*float64(mPct)/100.0)
		}
	}
	if f, ok := parseF("rtt_delta_ms"); ok {
		cur.RTTDeltaMs = f
	} else if f, ok := parseF("max_delta_rtt_ms"); ok {
		cur.RTTDeltaMs = f
	}
	if badFloatKey != "" {
		return actionResp{OK: false, Error: "bad params", Detail: badFloatKey + " 超出有效范围，带宽 1..10000 Mbps，RTT 5..250 ms"}
	}
	if cur.DownMinMbps > cur.DownMaxMbps || cur.UpMinMbps > cur.UpMaxMbps {
		return actionResp{OK: false, Error: "bad params", Detail: "min bandwidth cannot exceed max bandwidth"}
	}

	if cur.Enabled && (cur.DownMaxMbps < ArbiterAutoFloorDownMbps || cur.UpMaxMbps < ArbiterAutoFloorUpMbps || cur.DownMaxMbps > 10000 || cur.UpMaxMbps > 10000) {
		return actionResp{Error: "bad params", Detail: "动态整形下行上限须为 5..10000，上行上限须为 2..10000 Mbps"}
	}
	return s.autorate.ApplyConfig(cur, globalShaperIface(s.hncDir))
}

type autorateIfaceState struct {
	Exists  bool
	FlagUp  bool
	HasIPv4 bool
}

var (
	autorateInspectIfaceFn = defaultInspectAutorateIface
	autorateProbeRTTFn     = probeReflectorRTT
	autorateReadNetDevFn   = func() ([]byte, error) { return os.ReadFile("/proc/net/dev") }
	autorateNowFn          = time.Now
)

func defaultInspectAutorateIface(name string) autorateIfaceState {
	name = strings.TrimSpace(name)
	if name == "" {
		return autorateIfaceState{}
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil || ifi == nil {
		return autorateIfaceState{}
	}
	st := autorateIfaceState{
		Exists: true,
		FlagUp: (ifi.Flags & net.FlagUp) != 0,
	}
	if addrs, aErr := ifi.Addrs(); aErr == nil {
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			default:
				if parsed, _, pErr := net.ParseCIDR(a.String()); pErr == nil {
					ip = parsed
				} else {
					ip = net.ParseIP(a.String())
				}
			}
			if v4 := ip.To4(); v4 != nil && !v4.IsUnspecified() && !v4.IsLoopback() {
				st.HasIPv4 = true
				break
			}
		}
	}
	return st
}

func is464XLATCellIface(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || strings.HasPrefix(name, "v4-") {
		return false
	}
	if isCellIface(name) {
		return true
	}
	return strings.HasPrefix(name, "rmnet_data") ||
		strings.HasPrefix(name, "ccmni") ||
		strings.HasPrefix(name, "sipa_eth") ||
		(strings.HasPrefix(name, "rmnet") &&
			!strings.HasPrefix(name, "rmnet_ipa") &&
			!strings.HasPrefix(name, "rmnet_mhi") &&
			!strings.HasPrefix(name, "rmnet_usb"))
}

// resolveProbeBindIface 针对 5G SA 纯 IPv6 + 464XLAT 场景解析 tcp4 探测实际绑定的网卡:
// 当物理蜂窝口无可用 IPv4 地址而 "v4-" + physIface 存在且处于 FlagUp 时,
// 将 SO_BINDTODEVICE 目标切向 clat 口, 同时保持上层状态 UpstreamIface = physIface 不变。
func resolveProbeBindIface(physIface string) string {
	physIface = strings.TrimSpace(physIface)
	if physIface == "" || !is464XLATCellIface(physIface) {
		return physIface
	}
	st := autorateInspectIfaceFn(physIface)
	if st.HasIPv4 {
		return physIface
	}
	clatIface := "v4-" + physIface
	clatSt := autorateInspectIfaceFn(clatIface)
	if clatSt.Exists && clatSt.FlagUp {
		return clatIface
	}
	return physIface
}

func autorateUpstreamIfaceUp(iface string) bool {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return false
	}
	st := autorateInspectIfaceFn(iface)
	if st.Exists && st.FlagUp {
		return true
	}
	if !strings.HasPrefix(iface, "v4-") {
		clatSt := autorateInspectIfaceFn("v4-" + iface)
		if clatSt.Exists && clatSt.FlagUp {
			return true
		}
	}
	return false
}

func (s *server) resolvePhysicalUpstream(devMap map[string][2]uint64) string {
	det := readIfaceDetect(s.hncDir)
	for _, cand := range []string{det.TetherUpstream, det.Upstream} {
		if cand != "" && !isVPNIface(cand) && ifaceNameOK(cand) && autorateUpstreamIfaceUp(cand) {
			return cand
		}
	}
	var bestUpIface string
	var bestUpBytes uint64
	var bestFallbackIface string
	var bestFallbackBytes uint64
	for ifc, cnt := range devMap {
		if !isCellIface(ifc) {
			continue
		}
		sum := cnt[0] + cnt[1]
		if autorateUpstreamIfaceUp(ifc) {
			if sum > bestUpBytes {
				bestUpBytes = sum
				bestUpIface = ifc
			}
			continue
		}
		st := autorateInspectIfaceFn(ifc)
		clatSt := autorateInspectIfaceFn("v4-" + ifc)
		if !st.Exists && !clatSt.Exists && sum > bestFallbackBytes {
			bestFallbackBytes = sum
			bestFallbackIface = ifc
		}
	}
	if bestUpIface != "" {
		return bestUpIface
	}
	return bestFallbackIface
}

func probeReflectorRTT(upstreamIface string, reflectors []string, cursor *int) (float64, bool) {
	if len(reflectors) == 0 {
		reflectors = defaultAutorateReflectors
	}
	n := len(reflectors)
	targets := make([]string, 0, 2)
	for i := 0; i < 2 && i < n; i++ {
		targets = append(targets, reflectors[(*cursor+i)%n])
	}
	*cursor = (*cursor + len(targets)) % n

	type res struct {
		ms float64
		ok bool
	}
	ch := make(chan res, len(targets))
	for _, target := range targets {
		go func(addr string) {
			d := net.Dialer{
				Timeout: 900 * time.Millisecond,
				Control: func(network, address string, c syscall.RawConn) error {
					if upstreamIface == "" {
						return nil
					}
					var bindErr error
					if err := c.Control(func(fd uintptr) {
						bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, upstreamIface)
					}); err != nil {
						return err
					}
					return bindErr
				},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
			defer cancel()
			t0 := time.Now()
			conn, err := d.DialContext(ctx, "tcp4", addr)
			rtt := float64(time.Since(t0).Microseconds()) / 1000.0
			if err != nil {
				ch <- res{0, false}
				return
			}
			_ = conn.Close()
			if rtt <= 0.2 || rtt > 2000 {
				ch <- res{0, false}
				return
			}
			ch <- res{rtt, true}
		}(target)
	}

	best := math.MaxFloat64
	got := false
	for range targets {
		r := <-ch
		if r.ok && r.ms < best {
			best = r.ms
			got = true
		}
	}
	if !got {
		return 0, false
	}
	return best, true
}

func (c *autorateCtl) configMatchesLocked(cfg autorateConfig) bool {
	return cfg.Enabled == c.cfg.Enabled && cfg.DownMinMbps == c.cfg.DownMinMbps && cfg.DownMaxMbps == c.cfg.DownMaxMbps &&
		cfg.UpMinMbps == c.cfg.UpMinMbps && cfg.UpMaxMbps == c.cfg.UpMaxMbps && cfg.RTTDeltaMs == c.cfg.RTTDeltaMs &&
		slices.Equal(cfg.Reflectors, c.cfg.Reflectors)
}

func (s *server) AutorateLoop(stopCh <-chan struct{}) {
	ctl := s.autorate
	ctl.bindServer(s)
	for {
		cfg := ctl.Config()
		if !cfg.Enabled {
			// 仅动作和恢复入口撤销整形，休眠循环不在启动时重复更改队列。
			ctl.mu.Lock()
			if ctl.cfg.Enabled {
				ctl.mu.Unlock()
				continue
			}
			ctl.resetDisabledStateLocked("autorate_disabled")
			ctl.mu.Unlock()
			select {
			case <-stopCh:
				return
			case <-ctl.wakeCh:
				continue
			}
		}

		actCh := activityChanged()
		act := activityNow()
		simOn := s.simActive()
		if !simOn && (!act.HotspotActive || act.ClientsOnline <= 0) {
			reason := "no_active_clients"
			if !act.HotspotActive {
				reason = "hotspot_off"
			}
			invalidateDP := false
			idleMidDown, idleMidUp := cfg.initialTargets(0.5)
			var resetIface string
			var resetDown, resetUp float64
			needIdleResetTune := false
			s.actionMu.Lock()
			ctl.mu.Lock()
			if !ctl.configMatchesLocked(cfg) {
				ctl.mu.Unlock()
				s.actionMu.Unlock()
				continue
			}
			ctl.calmMidTicks = 0
			if ctl.st.CurDownMbps > 0 && ctl.st.CurDownMbps < idleMidDown {
				ctl.st.CurDownMbps = idleMidDown
				needIdleResetTune = true
			}
			if ctl.st.CurUpMbps > 0 && ctl.st.CurUpMbps < idleMidUp {
				ctl.st.CurUpMbps = idleMidUp
				needIdleResetTune = true
			}
			if reason == "hotspot_off" && (ctl.st.SleepReason != "hotspot_off" || ctl.appliedIface != "") {
				ctl.appliedIface = ""
				ctl.appliedDown = 0
				ctl.appliedUp = 0
				invalidateDP = true
				needIdleResetTune = false
			} else if reason == "no_active_clients" && needIdleResetTune && ctl.appliedIface != "" {
				resetIface = ctl.appliedIface
				resetDown = ctl.st.CurDownMbps
				resetUp = ctl.st.CurUpMbps
			} else {
				needIdleResetTune = false
			}
			ctl.st.State = "sleeping"
			ctl.st.SleepReason = reason
			ctl.st.LoadDown = 0
			ctl.st.LoadUp = 0
			ctl.st.ActualDownMbps = 0
			ctl.st.ActualUpMbps = 0
			ctl.st.RTTSampledAt, ctl.st.RTTSampleOK = 0, false
			ctl.st.RTTMs = 0
			ctl.st.DeltaRTTMs = 0
			ctl.prevSampleAt = time.Time{}
			ctl.mu.Unlock()
			if reason == "hotspot_off" {
				s.shaperArbiter().ResetForHotspotOff(time.Now())
			} else if needIdleResetTune && resetIface != "" && !cleanupRulesSuppressed(s.hncDir) {
				if _, aErr := s.shaperArbiter().UpdateAutorate(time.Now(), resetIface, true, resetDown, resetUp, false); aErr == nil {
					ctl.mu.Lock()
					if ctl.cfg.Enabled && ctl.appliedIface == resetIface {
						ctl.appliedDown = resetDown
						ctl.appliedUp = resetUp
					}
					ctl.mu.Unlock()
				}
			}
			s.actionMu.Unlock()
			if invalidateDP {
				hncDir := ctl.hncDir
				if hncDir == "" {
					hncDir = s.hncDir
				}
				InvalidateDataplaneReconcileNative(hncDir, "")
			}

			select {
			case <-stopCh:
				return
			case <-ctl.wakeCh:
				continue
			case <-actCh:
				continue
			}
		}

		s.autorateStep(cfg)
		waitDur, reason := powerInterval("autorate", act, loopFlags{ThermoStage1: s.isThermoStage1Relaxed()})
		if waitDur <= 0 || ((!act.HotspotActive || act.ClientsOnline <= 0) && simOn) {
			waitDur = autorateActiveTick
			if s.isThermoStage1Relaxed() {
				waitDur = 2 * autorateActiveTick
			}
		}
		powerRecord("autorate", waitDur, reason, time.Now())

		timer := time.NewTimer(waitDur)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-ctl.wakeCh:
			timer.Stop()
		case <-timer.C:
		}
	}
}

type autorateTraffic struct {
	downBytes, upBytes uint64
	downKbps, upKbps   int
}

// 流量和上限必须来自同一批接口。下行逐口分配，上行共用一个 IFB。
func (a ArbiterSnapshot) autorateTraffic(primary string, prev, cur map[string][2]uint64) (t autorateTraffic, ok bool) {
	add := func(name string, kbps int, down, up bool) {
		before, seen := prev[name]
		after, present := cur[name]
		if !seen || !present {
			return
		}
		if down && after[1] >= before[1] {
			t.downBytes += after[1] - before[1]
			t.downKbps += kbps
		}
		if up && after[0] >= before[0] {
			t.upBytes += after[0] - before[0]
		}
		ok = true
	}
	scope := a.rootScope
	if a.HotspotIface == primary && len(scope.ports) > 1 {
		for _, p := range scope.ports {
			if idx, err := resolveIfaceIndexForRestore(p.name); err == nil && idx == p.idx {
				add(p.name, p.kbps, p.down.idx > 0, !p.missingUp)
			}
		}
	} else if a.HotspotIface == primary && scope.down.current(primary) {
		add(primary, a.EffectiveDownKbps, true, true)
	} else {
		// 尚无当前接口的回执时保留单口测量，由控制器使用内部目标。
		add(primary, 0, true, true)
		return t, ok
	}
	if a.EffectiveUpKbps > 0 && !a.upDeferred && scope.up.current("ifb0") {
		t.upKbps = a.EffectiveUpKbps
	}
	return t, ok
}

func (s *server) autorateStep(cfg autorateConfig) {
	ctl := s.autorate
	ctl.bindServer(s)
	hotspotIface := s.currentHotspotIface()
	if hotspotIface == "" {
		return
	}
	rawDev, err := autorateReadNetDevFn()
	if err != nil {
		return
	}
	curDev := puParseNetDev(rawDev)
	now := autorateNowFn()
	upstreamIface := s.resolvePhysicalUpstream(curDev)
	probeBindIface := resolveProbeBindIface(upstreamIface)

	ctl.mu.Lock()
	if !ctl.configMatchesLocked(cfg) || !ctl.cfg.Enabled {
		ctl.mu.Unlock()
		return
	}
	revision := ctl.revision
	if ctl.prevSampleAt.IsZero() || now.Sub(ctl.prevSampleAt) <= 100*time.Millisecond {
		ctl.prevDev = curDev
		ctl.prevSampleAt = now
		ctl.mu.Unlock()
		return
	}
	dt := now.Sub(ctl.prevSampleAt).Seconds()
	prevDev := ctl.prevDev
	ctl.prevDev = curDev
	ctl.prevSampleAt = now
	fastRTT, lastBackoffAt, refCursor := ctl.fastRTT, ctl.lastBackoffAt, ctl.refCursor
	curDown := ctl.st.CurDownMbps
	curUp := ctl.st.CurUpMbps
	baseRTT := ctl.st.BaseRTTMs
	calmTicks := ctl.calmMidTicks
	prevRAT := ctl.lastSignalRAT
	prevUpstream := ctl.lastUpstreamIface
	ctl.mu.Unlock()

	traffic, ok := s.shaperArbiter().appliedSnapshot().autorateTraffic(hotspotIface, prevDev, curDev)
	if !ok {
		return
	}
	actualDownMbps := float64(traffic.downBytes) * 8 / (dt * 1e6)
	actualUpMbps := float64(traffic.upBytes) * 8 / (dt * 1e6)
	limitDown, limitUp := math.Max(1, curDown), math.Max(1, curUp)
	if traffic.downKbps > 0 {
		limitDown = float64(traffic.downKbps) / 1000
	}
	if traffic.upKbps > 0 {
		limitUp = float64(traffic.upKbps) / 1000
	}
	loadDown := actualDownMbps / limitDown
	loadUp := actualUpMbps / limitUp
	maxLoad := math.Max(loadDown, loadUp)

	var sig hostSignalStatus
	if s.signalCtl != nil {
		if maxLoad < autorateIdleTraffic {
			sig = s.signalCtl.PeekCached(s)
		} else {
			sig = s.signalCtl.Snapshot(s)
		}
	}
	effDownMax := cfg.DownMaxMbps
	effUpMax := cfg.UpMaxMbps
	physUpstream := strings.TrimPrefix(strings.TrimSpace(upstreamIface), "v4-")
	cellUpstream := isCellIface(physUpstream) && sig.Mode != "wifi_sta"
	effRFFactor := 1.0
	if cellUpstream && sig.Available && sig.RFCeilingFactor > 0 && sig.RFCeilingFactor < 1.0 {
		effRFFactor = sig.RFCeilingFactor
		effDownMax = math.Max(cfg.DownMinMbps, cfg.DownMaxMbps*sig.RFCeilingFactor)
		effUpMax = math.Max(cfg.UpMinMbps, cfg.UpMaxMbps*sig.RFCeilingFactor)
	}

	upstreamChanged := upstreamIface != "" && prevUpstream != "" && upstreamIface != prevUpstream
	ratChanged := sig.Available && sig.RAT != "" && prevRAT != "" && ratGeneration(sig.RAT) != ratGeneration(prevRAT)

	midDown := (cfg.DownMinMbps + effDownMax) * 0.55
	midUp := (cfg.UpMinMbps + effUpMax) * 0.55
	nextDown, nextUp := curDown, curUp
	newState := "active"
	var sampleRTT, deltaRTT float64
	var scaleUpInc, scaleDnInc uint64

	if maxLoad < autorateIdleTraffic {
		calmTicks = 0
		newState = "idle_traffic"
		nextDown = curDown + (midDown-curDown)*0.05
		nextUp = curUp + (midUp-curUp)*0.05
	} else if rtt, ok := autorateProbeRTTFn(probeBindIface, cfg.Reflectors, &refCursor); ok {
		sampleRTT = rtt
		reanchorBase := baseRTT <= 0 ||
			((upstreamChanged || ratChanged) && rtt < baseRTT) ||
			((upstreamChanged || ratChanged) && maxLoad < autorateActiveBloat && rtt <= baseRTT+cfg.RTTDeltaMs)
		if reanchorBase {
			baseRTT = rtt
			fastRTT = rtt
		} else if upstreamChanged || ratChanged {
			// 跨代际制式或物理上游切换瞬间处于拥塞/高膨胀状态: 仅更新 fastRTT 触发退避, 严禁将拥塞 RTT 写入 baseRTT!
			fastRTT = rtt
		} else {
			if rtt < baseRTT {
				baseRTT = 0.92*baseRTT + 0.08*rtt
			} else if maxLoad < 0.50 {
				baseRTT = 0.998*baseRTT + 0.002*rtt
			}
			fastRTT = 0.50*fastRTT + 0.50*rtt
		}
		deltaRTT = math.Max(0, fastRTT-baseRTT)

		if deltaRTT > cfg.RTTDeltaMs {
			calmTicks = 0
			newState = "backoff"
			if now.Sub(lastBackoffAt) >= autorateRefractory {
				excess := math.Min(1.0, (deltaRTT-cfg.RTTDeltaMs)/cfg.RTTDeltaMs)
				beta := 0.85 - 0.15*excess
				downBusy := loadDown >= autorateActiveBloat
				upBusy := loadUp >= autorateActiveBloat
				if downBusy || !upBusy {
					nextDown = math.Max(cfg.DownMinMbps, curDown*beta)
				}
				if upBusy || !downBusy {
					nextUp = math.Max(cfg.UpMinMbps, curUp*beta)
				}
				lastBackoffAt = now
				scaleDnInc = 1
			}
		} else {
			if deltaRTT <= 0.60*cfg.RTTDeltaMs {
				if loadDown >= autorateHighLoad {
					nextDown = math.Min(effDownMax, curDown*1.08+1.0)
					scaleUpInc = 1
				}
				if loadUp >= autorateHighLoad {
					nextUp = math.Min(effUpMax, curUp*1.08+0.5)
					scaleUpInc = 1
				}
			}
			// 轻载死区慢回弹: maxLoad 处于 [0.15, 0.75) 且连续 >=4 轮无拥塞时向中位基线每轮温和回升 +4%
			if maxLoad < autorateHighLoad && deltaRTT <= autorateCalmMidDeltaRatio*cfg.RTTDeltaMs {
				calmTicks++
				if calmTicks >= autorateCalmMidMinTicks {
					if curDown < midDown {
						candDown := math.Min(midDown, curDown*autorateCalmMidStepFactor)
						if candDown > curDown {
							nextDown = candDown
							scaleUpInc = 1
						}
					}
					if curUp < midUp {
						candUp := math.Min(midUp, curUp*autorateCalmMidStepFactor)
						if candUp > curUp {
							nextUp = candUp
							scaleUpInc = 1
						}
					}
				}
			} else {
				calmTicks = 0
			}
		}
	} else {
		calmTicks = 0
	}

	nextDown = autorateTargetMbps(nextDown, cfg.DownMinMbps, effDownMax, ArbiterAutoFloorDownMbps)
	nextUp = autorateTargetMbps(nextUp, cfg.UpMinMbps, effUpMax, ArbiterAutoFloorUpMbps)

	// 探测可能比一次用户操作更慢。等待动作期间发生过修改的样本一律丢弃，
	// 包括参数先改再改回的情形。完成网络等待后才进入写队列。
	if !s.actionMu.TryLock() {
		return
	}
	defer s.actionMu.Unlock()
	ctl.mu.RLock()
	current := ctl.cfg.Enabled && ctl.revision == revision
	prevIface, prevDown, prevUp := ctl.appliedIface, ctl.appliedDown, ctl.appliedUp
	ctl.mu.RUnlock()
	if !current || globalShaperIface(s.hncDir) != hotspotIface || cleanupRulesSuppressed(s.hncDir) {
		return
	}
	needTune := prevIface != hotspotIface ||
		math.Abs(nextDown-prevDown) >= math.Max(0.5, prevDown*autorateTuneDeadband) ||
		math.Abs(nextUp-prevUp) >= math.Max(0.3, prevUp*autorateTuneDeadband)
	_, aErr := s.shaperArbiter().UpdateAutorate(now, hotspotIface, true, nextDown, nextUp, false)
	ctl.mu.Lock()
	if !ctl.cfg.Enabled || ctl.revision != revision {
		ctl.mu.Unlock()
		return
	}
	ctl.refCursor = refCursor
	if aErr != nil {
		ctl.st.ApplyError = aErr.Error()
		ctl.st.State = "apply_failed"
		ctl.st.UpdatedAt = now.Unix()
		ctl.mu.Unlock()
		return
	}
	ctl.st.ApplyError = ""
	if needTune {
		ctl.appliedIface, ctl.appliedDown, ctl.appliedUp = hotspotIface, nextDown, nextUp
	}
	ctl.fastRTT, ctl.lastBackoffAt = fastRTT, lastBackoffAt
	ctl.calmMidTicks = calmTicks
	ctl.st.State = newState
	ctl.st.SleepReason = ""
	ctl.st.HotspotIface = hotspotIface
	ctl.st.UpstreamIface = upstreamIface
	ctl.st.CurDownMbps, ctl.st.CurUpMbps = nextDown, nextUp
	ctl.st.ActualDownMbps = round2(actualDownMbps)
	ctl.st.ActualUpMbps = round2(actualUpMbps)
	ctl.st.LoadDown = round2(loadDown)
	ctl.st.LoadUp = round2(loadUp)
	ctl.st.BaseRTTMs = round2(baseRTT)
	// 同一秒可被唤醒多次，需单独记下本轮是否成功。
	ctl.st.RTTSampleOK = sampleRTT > 0
	if sampleRTT > 0 {
		ctl.st.RTTSampledAt = now.Unix()
		ctl.st.rttSampledAtMs = now.UnixMilli()
		ctl.st.RTTMs = round2(sampleRTT)
		ctl.st.DeltaRTTMs = round2(deltaRTT)
	} else if newState == "idle_traffic" {
		ctl.st.RTTSampledAt = 0
		ctl.st.RTTMs = 0
		ctl.st.DeltaRTTMs = 0
	}
	ctl.st.ScaleEventsUp += scaleUpInc
	ctl.st.ScaleEventsDn += scaleDnInc
	if upstreamIface != "" && (ctl.lastUpstreamIface == "" || sampleRTT > 0) {
		ctl.lastUpstreamIface = upstreamIface
	}
	if sig.Available {
		if sig.RAT != "" && (ctl.lastSignalRAT == "" || sampleRTT > 0) {
			ctl.lastSignalRAT = sig.RAT
		}
		ctl.st.SignalRAT = sig.RAT
		if sig.Mode == "wifi_sta" {
			ctl.st.SignalDbm = sig.WifiRSSIdBm
		} else {
			ctl.st.SignalDbm = sig.RSRPdBm
		}
		ctl.st.SignalQuality = sig.Quality
		if cellUpstream && sig.RFCeilingFactor > 0 {
			ctl.st.RFCeilingFactor = sig.RFCeilingFactor
		} else {
			ctl.st.RFCeilingFactor = effRFFactor
		}
		ctl.st.DiagnosisCode = sig.Diagnosis
	}
	ctl.st.UpdatedAt = now.Unix()
	ctl.mu.Unlock()
}

func ratGeneration(rat string) string {
	u := strings.ToUpper(strings.TrimSpace(rat))
	switch {
	case strings.HasPrefix(u, "5G"):
		return "5G"
	case strings.HasPrefix(u, "4G") || strings.Contains(u, "LTE"):
		return "4G"
	case strings.Contains(u, "WI-FI") || strings.Contains(u, "WIFI"):
		return "WIFI"
	default:
		return u
	}
}

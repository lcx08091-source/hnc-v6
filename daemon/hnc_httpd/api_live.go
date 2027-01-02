package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// rc30.12.30 (P2.11): merged from hotfix16_8_live_api.go.
// 按功能命名 (轻量级 live/capabilities/metrics API), 跟 api_v5.go / api_dpi_v53.go
// 等文件风格对齐.
//
// WebUI (hotfix15+) polls these lightweight endpoints. /api/live 是 devices 的
// 浓缩摘要 (用于状态条 / 流量条); /api/capabilities 暴露内核能力检测结果;
// /api/metrics 诚实上报 instrumented:false (本构建实时读状态文件, 无快照缓存,
// 没有可报告的 cache/fallback 计数), 不再伪造恒为 0 的计数让前端误当真实指标.

func (s *server) apiCapabilities(w http.ResponseWriter, r *http.Request) {
	capRaw, err := readRuntimeCapabilities(s.hncDir)
	// v5.20: 低延迟 qdisc 兜底链(bin/qdisc_caps.sh → run/qdisc_caps.json), 缺失时为 null
	qdiscCaps := s.readQdiscCaps()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"available":  false,
			"reason":     capabilityUnavailableReason(err),
			"error":      err.Error(),
			"qdisc_caps": qdiscCaps,
		})
		return
	}
	if phase := asString(capRaw["qdisc_probe"]); (phase != "" && phase != "done") || !matchesProbeQueue(capRaw, qdiscCaps) {
		qdiscCaps = nil
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"available":    true,
		"capabilities": capRaw,
		"qdisc_caps":   qdiscCaps,
	})
}

func (s *server) apiMetrics(w http.ResponseWriter, r *http.Request) {
	// This build has no snapshot cache: every request reads the state files live,
	// so there are genuinely no cache/fallback/offload counters to report. Report
	// instrumented:false honestly instead of emitting fake all-zero counters that
	// the WebUI would render as if they were measured.
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"instrumented":    false,
		"mode":            "live-read",
		"backend_version": s.serverVersion(),
		"compat":          "hotfix16.8-live-api",
	})
}

func (s *server) apiLive(w http.ResponseWriter, r *http.Request) {
	started := monoNowNs()
	status, payload, owners := s.buildDevicesWithOwners()
	if status != http.StatusOK {
		writeJSON(w, status, payload)
		return
	}

	devices, _ := payload["devices"].([]map[string]interface{})
	total := len(devices)
	online := 0
	var rxBps, txBps int64
	for _, d := range devices {
		if d["online"] != true {
			// RateLoop 的上次采样可能早于离线事件。累计字节仍按原样保留。
			d["rx_bps"], d["tx_bps"] = int64(0), int64(0)
			continue
		}
		online++
		if v, ok := toInt64(d["rx_bps"]); ok {
			rxBps += v
		}
		if v, ok := toInt64(d["tx_bps"]); ok {
			txBps += v
		}
	}

	// 名册已同时读取接口地址、代次和看门狗状态，避免在同一帧跨过一次热点重建。
	iface := asString(payload["hotspot_iface"])
	ip := asString(payload["hotspot_ip"])
	active, _ := payload["hotspot_active"].(bool)
	known, _ := payload["hotspot_state_available"].(bool)
	simLive := s.simActive()
	if !active && !simLive {
		online = 0
		rxBps = 0
		txBps = 0
		for _, d := range devices {
			d["online"] = false
			d["rx_bps"] = int64(0)
			d["tx_bps"] = int64(0)
		}
	}

	directory := liveFlowDirectory{active: active, online: online, iface: iface, ip: ip, owners: owners}
	hsFlows, hostFlows := s.liveFlowCountsWithSim(directory)
	if !active || online == 0 {
		hsFlows = 0
	}

	resp := map[string]interface{}{
		"core_instance":           coreInstance,
		"generated_mono_ns":       started,
		"hotspot_active":          active,
		"hotspot_state_available": known,
		"hotspot_ifindex":         payload["hotspot_ifindex"],
		"devices_available":       payload["devices_available"],
		"rules_available":         payload["rules_available"],
		"iface":                   iface,
		"hotspot_iface":           iface,
		"hotspot_ip":              ip,
		"online":                  online,
		"total":                   total,
		"active_flows":            int(hsFlows),
		"hotspot_flows":           int(hsFlows),
		"host_flows":              int(hostFlows),
		"rx_bps":                  rxBps,
		"tx_bps":                  txBps,
		"devices_sig":             liveDevicesSig(devices, active, iface),
		"backend_version":         s.serverVersion(),
		"backend_version_code":    s.serverVersionCode(),
	}
	d := readLiveIfaceDetect(s.hncDir, iface, ip, time.Now())
	if d.Method != "" {
		resp["iface_method"] = d.Method
	}
	if len(d.USBTether) > 0 {
		resp["usb_tether"] = d.USBTether
	}
	if len(d.BTTether) > 0 {
		resp["bt_tether"] = d.BTTether
	}
	if len(d.EthTether) > 0 {
		resp["eth_tether"] = d.EthTether
	}
	// v5.12: ?devices=1 顺带返回设备列表(与上面汇总同一份快照)。本机 KSU 页
	// 每次请求都要拉起一个 curl 进程, 合并后每轮轮询从 2 次降到 1 次。
	if simLive {
		resp["sim"] = true
	}
	if s.autorate != nil {
		ar := s.autorate.Snapshot()
		if ar.Enabled {
			resp["autorate"] = ar
		}
	}
	if s.signalCtl != nil {
		resp["signal"] = s.signalCtl.Snapshot(s)
	}
	if !active && known && !simLive {
		resp["throttle_sources"] = []string{}
		resp["active_limiter_reason"] = ""
	} else {
		arbSnap := s.shaperArbiter().liveSnapshot()
		sources := arbSnap.ThrottleSources
		if sources == nil {
			sources = []string{}
		}
		if arbSnap.ShaperStatus != "" {
			resp["shaper_status"] = arbSnap.ShaperStatus
		}
		resp["effective_down_kbps"], resp["effective_up_kbps"] = arbSnap.EffectiveDownKbps, arbSnap.EffectiveUpKbps
		resp["winning_source"] = arbSnap.WinningSource
		resp["throttle_sources"] = sources
		resp["active_limiter_reason"] = arbSnap.ActiveLimiterReason
	}
	// 旧签名只决定是否附带完整名册，每一轮的速率、接口和执行状态仍即时读取。
	query := r.URL.Query()
	prior := query.Get("devices_if_changed")
	if query.Get("devices") == "1" || prior != "" && prior != resp["devices_sig"] {
		// 同时带上清理版本、应用管控可用性等列表级字段。
		for key, value := range payload {
			resp[key] = value
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// 看门狗发布 PENDING 或 ACTIVE:<iface>，兼容旧版明确的停用状态。
// 文件尚未生成或旧版空文件时仍可向下探测；损坏、不可读时不复活历史接口。
type liveHotspotState struct {
	iface   string
	off     string
	invalid bool
}

func (state liveHotspotState) available() bool {
	return state.iface != "" || state.off != ""
}

func readLiveHotspotState(hncDir string) liveHotspotState {
	if hncDir == "" {
		return liveHotspotState{}
	}
	b, err := readStatusFile(filepath.Join(hncDir, "run", "hnc_state"), 128)
	if err != nil {
		return liveHotspotState{invalid: !os.IsNotExist(err)}
	}
	line := strings.TrimSpace(string(b))
	switch line {
	case "":
		return liveHotspotState{}
	case "INACTIVE", "OFF", "DOWN", "PENDING", "IDLE", "PASSIVE":
		return liveHotspotState{off: line}
	}
	if name, ok := strings.CutPrefix(line, "ACTIVE:"); ok && isValidHotspotIfaceName(name) {
		return liveHotspotState{iface: name}
	}
	return liveHotspotState{invalid: true}
}

func hotspotExplicitlyInactive(hncDir string) bool {
	return readLiveHotspotState(hncDir).off != ""
}

// currentHotspotIface 与 buildDevicesPayload 共享 rules.json 缓存。
func (s *server) currentHotspotIface() string {
	return s.hotspotIfaceFrom(readLiveHotspotState(s.hncDir))
}

// settled 为真也可能返回空口，表示明确未开启或当前证据不可信。
// 此时不能由旧缓存、上次连接的客户端或额外的探测脚本覆盖判断。
func hotspotRuntimeHint(hncDir string, state liveHotspotState) (name string, settled bool) {
	if state.invalid || state.off != "" || state.iface != "" {
		return state.iface, true
	}
	d := readIfaceDetect(hncDir)
	if !d.fresh() {
		return "", false
	}
	if d.Method == "none" || d.Iface == "wlan0" && !d.Authoritative && !d.Wlan0AP {
		return "", true
	}
	return d.Iface, d.Iface != ""
}

func usableHotspotHint(name string) bool {
	return name != "wlan0" && name != "auto" && name != "none" && name != "lo" && name != "ifb0" && isValidHotspotIfaceName(name) && !hncCellIfaceRE.MatchString(name) && !hncVPNIfaceRE.MatchString(name)
}

func hotspotFileHint(dir, file string) string {
	b, err := readStatusFile(filepath.Join(dir, "run", file), 128)
	if v := strings.TrimSpace(string(b)); err == nil && usableHotspotHint(v) {
		return v
	}
	return ""
}

func (s *server) hotspotIfaceFrom(state liveHotspotState) string {
	if name, settled := hotspotRuntimeHint(s.hncDir, state); settled {
		return name
	}
	return s.savedHotspotIface()
}

func (s *server) savedHotspotIface() string {
	hncDir := s.hncDir
	if v := hotspotFileHint(hncDir, "iface.cache"); v != "" {
		return v
	}
	if raw, err := s.jsonCache.read(filepath.Join(hncDir, "data", "rules.json")); err == nil {
		if m, ok := raw.(map[string]interface{}); ok {
			if v, ok := m["hotspot_iface"].(string); ok {
				if v = strings.TrimSpace(v); usableHotspotHint(v) {
					return v
				}
			}
		}
	}
	return ""
}

// ifaceDetect 是 run/iface_detect.json(bin/hnc_iface.sh 写)里 httpd 关心的字段
type ifaceDetect struct {
	Override      string   `json:"override"`
	OverrideState string   `json:"override_state"`
	Iface         string   `json:"iface"`
	Method        string   `json:"method"`
	Authoritative bool     `json:"authoritative"`
	Wlan0AP       bool     `json:"wlan0_ap"`
	IPv4          string   `json:"ipv4"`
	USBTether     []string `json:"usb_tether"`
	BTTether      []string `json:"bt_tether"`
	EthTether     []string `json:"eth_tether"`
	LocalOnly     []string `json:"local_only"`
	Tethered      []string `json:"tethered"`
	Upstream      string   `json:"upstream"`
	UpstreamClass string   `json:"upstream_class"`
	// v5.20.1: 热点上游(tethering)与本机出口(可能是 VPN)分开
	Ts                 int64  `json:"ts"`
	UpstreamSource     string `json:"upstream_source"`
	TetherUpstream     string `json:"tether_upstream"`
	LocalUpstream      string `json:"local_upstream"`
	LocalUpstreamClass string `json:"local_upstream_class"`
	VPNActive          bool   `json:"vpn_active"`
}

func (d ifaceDetect) fresh() bool {
	age := time.Since(time.Unix(d.Ts, 0))
	return age >= -5*time.Minute && age <= 5*time.Minute
}

func readIfaceDetect(hncDir string) ifaceDetect {
	var d ifaceDetect
	b, err := readStatusFile(filepath.Join(hncDir, "run", "iface_detect.json"), 256<<10)
	if err != nil {
		return d
	}
	if json.Unmarshal(b, &d) != nil || d.Iface != "" && !isValidHotspotIfaceName(d.Iface) {
		return ifaceDetect{}
	}
	return d
}

// 与 hnc_iface.sh 的 HNC_ETH_IFACE_ERE 一致。此处只生成展示用摘要，不扩展受管接口。
var liveEthernetRE = regexp.MustCompile(`^eth[0-9]+$`)

func readLiveIfaceDetect(dir, iface, ip string, now time.Time) ifaceDetect {
	d := readIfaceDetect(dir)
	// 看门狗每五分钟刷新一次。时间回拨、过期和无时间戳的记录不能冒充当前共享。
	if d.Ts <= 0 || d.Ts > now.Unix()+5 || now.Unix()-d.Ts > 300 {
		return ifaceDetect{}
	}
	keep := func(names []string, pattern *regexp.Regexp) []string {
		return slices.DeleteFunc(names, func(name string) bool {
			return !isValidHotspotIfaceName(name) || !pattern.MatchString(name) ||
				name == d.Upstream || name == d.LocalUpstream || name == d.TetherUpstream
		})
	}
	d.USBTether = keep(d.USBTether, hncUSBTetherRE)
	d.BTTether = keep(d.BTTether, hncBTTetherRE)
	d.EthTether = keep(d.EthTether, liveEthernetRE)
	// 有线和蓝牙共享可独立存在。热点换口、换址后不沿用旧的 Wi-Fi 探测方式和上游。
	if iface == "" || d.Iface != iface || d.Method == "none" || ip != "" && d.IPv4 != "" && d.IPv4 != ip ||
		iface == "wlan0" && !d.Authoritative && !d.Wlan0AP {
		return ifaceDetect{USBTether: d.USBTether, BTTether: d.BTTether, EthTether: d.EthTether}
	}
	return d
}

// ifaceNameOK 与 shell 侧校验同一字符集(空串视为合法 = 未探到)
func ifaceNameOK(s string) bool {
	if len(s) > 32 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

func ifaceIPv4(iface string) string {
	ip, _ := ifaceIPv4AndIndex(iface)
	return ip
}

// 同名、同地址的热点也可能换代。与地址共用一次接口查询，索引未知时返回 0。
func ifaceIPv4AndIndex(iface string) (string, int) {
	if iface == "" {
		return "", 0
	}
	ifc, err := net.InterfaceByName(iface)
	if err != nil || ifc == nil {
		return "", 0
	}
	if ifc.Flags&net.FlagUp == 0 {
		return "", ifc.Index
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return "", ifc.Index
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			ip4 := ipn.IP.To4()
			if isHotspotPrivateIPv4(ip4) {
				return ip4.String(), ifc.Index
			}
		}
	}
	return "", ifc.Index
}

func hotspotActiveFromState(hncDir, iface, ip string, online int) bool {
	return readLiveHotspotState(hncDir).active(iface, ip, online)
}

func (state liveHotspotState) active(iface, ip string, online int) bool {
	if state.off != "" {
		return false
	}
	if state.iface != "" || iface != "" && ip != "" {
		return true
	}
	return !state.invalid && online > 0
}

func liveDevicesSig(devices []map[string]interface{}, active bool, iface string) string {
	parts := make([]string, 0, len(devices)+1)
	parts = append(parts, fmt.Sprintf("active=%t iface=%s", active, iface))
	for _, d := range devices {
		mac := strings.ToLower(asString(d["mac"]))
		if mac == "" {
			continue
		}
		// v5.13: +主机名/低延迟/白名单/识别结果 —— 这些变了设备卡也要重画
		idSig := ""
		if id, ok := d["ident"].(map[string]interface{}); ok {
			idSig = fmt.Sprintf("%v/%v/%v/%v/%v", id["os"], id["os_ver"], id["brand"], id["type"], id["confidence"])
		}
		parts = append(parts, fmt.Sprintf("%s|hn=%s|sqm=%v|aq=%v|wl=%v|id=%s|ip=%s|on=%v|st=%s|lim=%v|del=%v|down=%v|up=%v|dms=%v|j=%v|loss=%v|gap=%s",
			mac, asString(d["hostname"]), d["sqm_enabled"], d["app_qos"], d["whitelist"], idSig,
			asString(d["ip"]),
			d["online"],
			asString(d["status"]),
			d["limit_enabled"],
			d["delay_enabled"],
			d["down_mbps"],
			d["up_mbps"],
			d["delay_ms"],
			d["jitter_ms"],
			d["loss_pct"],
			asString(d["counter_gap"]),
		))
	}
	sort.Strings(parts[1:])
	h := sha1.Sum([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(h[:])
}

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
	path := filepath.Join(s.hncDir, "run", "capabilities.json")
	capRaw, err := s.jsonCache.read(path)
	// v5.20: 低延迟 qdisc 兜底链(bin/qdisc_caps.sh → run/qdisc_caps.json), 缺失时为 null
	qdiscCaps := s.readQdiscCaps()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"available":  false,
			"error":      err.Error(),
			"qdisc_caps": qdiscCaps,
		})
		return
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
	status, payload := s.buildDevicesPayload()
	if status != http.StatusOK {
		writeJSON(w, status, payload)
		return
	}

	devices, _ := payload["devices"].([]map[string]interface{})
	total := len(devices)
	online := 0
	var rxBps, txBps int64
	for _, d := range devices {
		if b, _ := d["online"].(bool); b {
			online++
		}
		if v, ok := toInt64(d["rx_bps"]); ok {
			rxBps += v
		}
		if v, ok := toInt64(d["tx_bps"]); ok {
			txBps += v
		}
	}

	iface := s.currentHotspotIface()
	ip := ifaceIPv4(iface)
	active := hotspotActiveFromState(s.hncDir, iface, ip, online)
	// 模拟环境开启且有模拟设备: 视为热点在线(否则前端把所有设备画成离线)
	simLive := s.simActive()
	if simLive {
		active = true
	}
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

	hsFlows, hostFlows := s.liveFlowCountsWithSim(active, online)
	if !active || online == 0 {
		hsFlows = 0
	}

	resp := map[string]interface{}{
		"hotspot_active":       active,
		"iface":                iface,
		"hotspot_iface":        iface,
		"hotspot_ip":           ip,
		"online":               online,
		"total":                total,
		"active_flows":         int(hsFlows),
		"hotspot_flows":        int(hsFlows),
		"host_flows":           int(hostFlows),
		"rx_bps":               rxBps,
		"tx_bps":               txBps,
		"devices_sig":          liveDevicesSig(devices, active, iface),
		"backend_version":      s.serverVersion(),
		"backend_version_code": s.serverVersionCode(),
	}
	// v5.20: 探测来源 + USB/蓝牙共享(只上报, 不管控), 供 WebUI/自检展示
	if d := readIfaceDetect(s.hncDir); d.Method != "" {
		resp["iface_method"] = d.Method
		if len(d.USBTether) > 0 {
			resp["usb_tether"] = d.USBTether
		}
		if len(d.BTTether) > 0 {
			resp["bt_tether"] = d.BTTether
		}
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
	if !active && hotspotExplicitlyInactive(s.hncDir) && !simLive {
		resp["throttle_sources"] = []string{}
		resp["active_limiter_reason"] = ""
	} else {
		arbSnap := s.shaperArbiter().Snapshot()
		sources := arbSnap.ThrottleSources
		if sources == nil {
			sources = []string{}
		}
		resp["throttle_sources"] = sources
		resp["active_limiter_reason"] = arbSnap.ActiveLimiterReason
	}
	if r.URL.Query().Get("devices") == "1" {
		resp["devices"] = devices
		resp["devices_available"] = payload["devices_available"]
		resp["rules_available"] = payload["rules_available"]
	}
	writeJSON(w, http.StatusOK, resp)
}

func isExplicitlyInactiveStateLine(line string) bool {
	return strings.HasPrefix(line, "INACTIVE") ||
		strings.HasPrefix(line, "OFF") ||
		strings.HasPrefix(line, "DOWN") ||
		strings.HasPrefix(line, "PENDING") ||
		strings.HasPrefix(line, "IDLE")
}

func hotspotExplicitlyInactive(hncDir string) bool {
	if hncDir == "" {
		return false
	}
	b, err := os.ReadFile(filepath.Join(hncDir, "run", "hnc_state"))
	if err != nil {
		return false
	}
	line := strings.TrimSpace(string(b))
	return isExplicitlyInactiveStateLine(line)
}

// currentHotspotIface 走 s.jsonCache 读 rules.json 兜底 —— /api/live 每次轮询
// 都会调到这里, 与 buildDevicesPayload 共享同一份缓存, 消除重复读盘。
func (s *server) currentHotspotIface() string {
	hncDir := s.hncDir
	// 明确停用时不把上一次的热点口当成当前设备。旧 ROM 可能已把它切回 STA。
	if b, err := os.ReadFile(filepath.Join(hncDir, "run", "hnc_state")); err == nil {
		line := strings.TrimSpace(string(b))
		if isExplicitlyInactiveStateLine(line) {
			return ""
		}
		if strings.HasPrefix(line, "ACTIVE:") {
			if v := strings.TrimSpace(strings.TrimPrefix(line, "ACTIVE:")); v != "" && ifaceNameOK(v) {
				return v
			}
		}
	}
	// 与看门狗采用相同的五分钟窗口。空结果也有意义，不回退到旧缓存或配置。
	d := readIfaceDetect(hncDir)
	if d.fresh() {
		if d.Iface == "wlan0" && !d.Authoritative && !d.Wlan0AP {
			return ""
		}
		if d.Iface != "" || d.Method == "none" {
			return d.Iface
		}
	}
	if b, err := os.ReadFile(filepath.Join(hncDir, "run", "iface.cache")); err == nil {
		if v := strings.TrimSpace(string(b)); v != "" && v != "wlan0" && ifaceNameOK(v) {
			return v
		}
	}
	if raw, err := s.jsonCache.read(filepath.Join(hncDir, "data", "rules.json")); err == nil {
		if m, ok := raw.(map[string]interface{}); ok {
			if v, ok := m["hotspot_iface"].(string); ok {
				if v = strings.TrimSpace(v); v != "wlan0" && ifaceNameOK(v) {
					return v
				}
			}
		}
	}
	return ""
}

// ifaceDetect 是 run/iface_detect.json(bin/hnc_iface.sh 写)里 httpd 关心的字段
type ifaceDetect struct {
	Iface         string   `json:"iface"`
	Method        string   `json:"method"`
	Authoritative bool     `json:"authoritative"`
	Wlan0AP       bool     `json:"wlan0_ap"`
	IPv4          string   `json:"ipv4"`
	USBTether     []string `json:"usb_tether"`
	BTTether      []string `json:"bt_tether"`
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
	b, err := os.ReadFile(filepath.Join(hncDir, "run", "iface_detect.json"))
	if err != nil {
		return d
	}
	if json.Unmarshal(b, &d) != nil || !ifaceNameOK(d.Iface) {
		return ifaceDetect{}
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
	if iface == "" {
		return ""
	}
	ifc, err := net.InterfaceByName(iface)
	if err != nil || ifc == nil || ifc.Flags&net.FlagUp == 0 {
		return ""
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			ip4 := ipn.IP.To4()
			if isHotspotPrivateIPv4(ip4) {
				return ip4.String()
			}
		}
	}
	return ""
}

func hotspotActiveFromState(hncDir, iface, ip string, online int) bool {
	if b, err := os.ReadFile(filepath.Join(hncDir, "run", "hnc_state")); err == nil {
		line := strings.TrimSpace(string(b))
		if isExplicitlyInactiveStateLine(line) {
			return false
		}
		if strings.HasPrefix(line, "ACTIVE") {
			return true
		}
	}
	if iface != "" && ip != "" {
		return true
	}
	return online > 0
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
		parts = append(parts, fmt.Sprintf("%s|hn=%s|sqm=%v|aq=%v|wl=%v|id=%s|ip=%s|on=%v|st=%s|lim=%v|del=%v|down=%v|up=%v|dms=%v|j=%v|loss=%v",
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
		))
	}
	sort.Strings(parts[1:])
	h := sha1.Sum([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(h[:])
}

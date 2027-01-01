// api_v5.go — v5.0 新增 GET 接口, 给前端读取聚合数据
//   /api/config        → 配置项 (auth_required, whitelist_mode, hotspot_*)
//   /api/tokens        → 授权设备列表 (tokens.json 聚合)
//   /api/iface_info    → 热点接口信息 (iface/ip/gateway/ssid) · 修 Bug A
//   /api/logs?file=xxx → 读日志 (白名单校验) · 修 Bug C
//
// 前端用 fetch() 获取, 不再通过 kexec cat 文件.

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ── /api/config ────────────────────────────────────────────────

type configResp struct {
	AuthRequired       bool `json:"auth_required"`
	RemoteAuthRequired bool `json:"remote_auth_required"`
	WhitelistMode      bool `json:"whitelist_mode"`
	RemoteEnabled      bool `json:"remote_enabled"`
	// v5.1 P2-1: 字段对齐 shell (rules.json 里实际用 hotspot_auto/_pass/_delay)
	// 前端/JSON 输出保持向前兼容的 hotspot_autostart/hotspot_delay_sec 名字
	HotspotAutostart bool   `json:"hotspot_autostart"`
	HotspotSSID      string `json:"hotspot_ssid,omitempty"`
	HotspotDelaySec  int    `json:"hotspot_delay_sec"`
	// rc32: 全局带宽整形器 (opt-in, 默认关)。down/up 为 tc 速率字符串 "<n>mbit"/"<n>kbit"。
	GlobalShaperEnabled bool            `json:"global_shaper_enabled"`
	GlobalShaperDown    string          `json:"global_shaper_down,omitempty"`
	GlobalShaperUp      string          `json:"global_shaper_up,omitempty"`
	Autorate            *autorateStatus `json:"autorate,omitempty"`
	RMACPolicy          *rmacPolicy     `json:"rmac_policy,omitempty"`
	RMACAvailable       bool            `json:"rmac_policy_available"`
	ClientIsolation     bool            `json:"client_isolation_enabled"`
	IsolationAvailable  bool            `json:"client_isolation_available"`
	IsolationStatus     string          `json:"client_isolation_status"`
	// rc35: 用户维护的飞轮排除名单(VPN/代理),不含内置清单。供设置页展示/增删。
	FlywheelExcludeUser []string `json:"flywheel_exclude_user,omitempty"`
	// v5.18: offload 旁路兜底模式 auto(默认)| on | off, 见 bin/hnc_offload_guard.sh。
	// v5.33: 删只读兼容字段 clsact_bpf_enabled(旧键开机迁移后删除)。
	ClsactBpfMode string `json:"clsact_bpf_mode"`
	// v5.20: 设备默认叶子队列 auto(默认)| on | off, 见 action_qdisc.go / tc_manager.sh
	TcLeafAqm         string `json:"tc_leaf_aqm"`
	TcLeafAqmOverride string `json:"tc_leaf_aqm_override,omitempty"`
	// v5.18: run/offload_guard.json 原样透出(守护进程每 60s 写一次); 没有则 null。
	OffloadGuard map[string]interface{} `json:"offload_guard"`
	// v5.18: 按设备域名封锁的 DNS 层(xt_string)能力: "available" | "unavailable" | "unknown"
	// (unknown = 还没探测过, connblock_sync.sh 首次有域名封锁时探测)。
	ConnBlockDNSLayer string `json:"conn_block_dns_layer"`
	// 模拟环境(sim.go)是否开启
	SimEnabled bool `json:"sim_enabled"`
	// v5.11: 旧前端一直在读但后端从没返回的字段(刷新后总显示 auto / 默认值)。
	HotspotIface        string `json:"hotspot_iface"`
	HotspotIfaceInvalid bool   `json:"hotspot_iface_invalid,omitempty"`
	// v5.22: WebUI 访问白名单 {mode, macs, port, firewall}(webui_access.go)
	WebUIAccess        webuiAccessView `json:"webui_access"`
	TcQosMode          string          `json:"tc_qos_mode"`
	TcQosScale         int             `json:"tc_qos_scale"`
	TcQosScaleExplicit bool            `json:"tc_qos_scale_explicit"`
	QosFallback        bool            `json:"qos_fallback"`
	// v5.12: 定时 / 充电热点 与 过期规则清理天数
	HotspotTimeEnable   bool   `json:"hotspot_time_enable"`
	HotspotTimeStart    string `json:"hotspot_time_start"`
	HotspotTimeEnd      string `json:"hotspot_time_end"`
	HotspotChargingOnly bool   `json:"hotspot_charging_only"`
	StaleRuleTTLDays    int    `json:"stale_rule_ttl_days"`
	QUICBlock           bool   `json:"quic_block"`          // v5.14
	DiscoverCertProbe   bool   `json:"discover_cert_probe"` // v5.15, 缺省 true
	// rc3.1.13.1 删 OffloadWarn (review §3 P0): 历史上后端读 rules.json
	// 但从无写路径, 前端 toggle 只写 localStorage 自管, 字段始终死值 false.
	// rc3.1.12 config.json 兜底分支删除后, 死状况暴露 — 不如直接清掉
	// 让前端 toggle 完全 client-side, 后端不假装关心这字段.
}

func (s *server) apiConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	m, rp, policyErr, err := s.readRMACConfig()
	if os.IsNotExist(err) {
		m = defaultRulesRoot()
	} else if err != nil {
		configReadUnavailable(w, "设备控制配置")
		return
	}
	resp := configResp{ClsactBpfMode: "auto"}
	resp.OffloadGuard = readOffloadGuard(s.hncDir)
	if resp.OffloadGuard != nil {
		iface, down := offloadBinding(s.hncDir)
		resp.OffloadGuard["stale"] = !offloadFresh(resp.OffloadGuard, iface, down, offloadSampleTTL)
	}
	resp.ConnBlockDNSLayer = connBlockDNSLayer(s.hncDir)
	// rules.json 一次读全部字段 (v5.1: rules.json 同时存 top-level hotspot_* 和 remote_enabled/auth_required)
	// 兼容两套命名: shell 写 hotspot_auto/_pass/_delay, 旧版 Go 写 hotspot_autostart/_delay_sec
	// 访问中间件在老配置未声明 auth_required 时保持严格鉴权。
	auth, known := m["auth_required"].(bool)
	resp.AuthRequired = !known || auth
	resp.RemoteAuthRequired = resp.AuthRequired
	resp.WhitelistMode = boolField(m, "whitelist_mode")
	resp.RemoteEnabled = boolField(m, "remote_enabled")
	resp.ClsactBpfMode = clsactModeFromRules(m)
	resp.TcLeafAqm = configuredTCLeafAQM(m)
	resp.TcLeafAqmOverride = tcLeafAQMOverride(s.hncDir)
	auto, delay, valid := hotspotStartupOptions(m)
	if !valid {
		configReadUnavailable(w, "热点启动配置")
		return
	}
	resp.HotspotAutostart, resp.HotspotDelaySec = auto, delay
	resp.HotspotSSID, _ = m["hotspot_ssid"].(string)
	resp.HotspotTimeEnable = boolField(m, "hotspot_time_enable")
	resp.HotspotChargingOnly = boolField(m, "hotspot_charging_only")
	resp.QUICBlock = boolField(m, "quic_block")
	resp.DiscoverCertProbe = true
	if v, ok := m["discover_cert_probe"].(bool); ok {
		resp.DiscoverCertProbe = v
	}
	resp.HotspotTimeStart, _ = m["hotspot_time_start"].(string)
	resp.HotspotTimeEnd, _ = m["hotspot_time_end"].(string)
	resp.StaleRuleTTLDays = 30 // 与 cleanup_stale_rules.sh 缺省一致
	if v, ok := m["stale_rule_ttl_days"].(json.Number); ok {
		resp.StaleRuleTTLDays = anyToRuleInt(v)
	}
	if v, ok := m["hotspot_iface"].(string); ok {
		resp.HotspotIface = v
		resp.HotspotIfaceInvalid = hotspotPreferenceInvalid(s.hncDir, v)
	}
	qos := resolveTCQoS(s.hncDir, m, nil)
	resp.TcQosMode, resp.TcQosScale, resp.TcQosScaleExplicit = qos.mode, qos.scale, qos.explicit
	if name := readHotspotIfaceName(s.hncDir); name != "" {
		if idx, err := resolveIfaceIndexForRestore(name); err == nil {
			resp.QosFallback = tcFallbackActive(s.hncDir, name, idx, nil)
		}
	}
	// rc32: 全局带宽整形器状态
	resp.GlobalShaperEnabled = boolField(m, "global_shaper_enabled")
	resp.GlobalShaperDown = anyToRuleString(m["global_shaper_down"])
	resp.GlobalShaperUp = anyToRuleString(m["global_shaper_up"])
	// rc35: 用户维护的飞轮排除名单(VPN/代理),从 etc/flywheel_exclude.json 读。
	resp.FlywheelExcludeUser = loadFlywheelExcludeUser(s.hncDir)
	resp.SimEnabled = s.simOn()
	resp.WebUIAccess = webuiAccessForConfig(s.hncDir)
	if s.autorate != nil {
		ar := s.autorate.Snapshot()
		resp.Autorate = &ar
	}
	resp.ClientIsolation, resp.IsolationAvailable = isolationFlag(m)
	resp.RMACAvailable = policyErr == nil && resp.IsolationAvailable
	if resp.RMACAvailable {
		rp.ClientIsolation = resp.ClientIsolation
		resp.RMACPolicy = &rp
	}
	resp.IsolationStatus = clientIsolationStatus(s.hncDir, resp.ClientIsolation, resp.IsolationAvailable)
	// rc3.1.13: 删除 config.json 覆盖分支. config.json 已弃用, 由 post-fs-data.sh
	// 启动时单向迁移 auth_required 到 rules.json 后删除. 字段单源化让 toggle / 后端
	// 视角永远一致, 杜绝 rc3.1.9~12 那种"前端 ON 但 middleware 不认"的 skew.
	writeJSON(w, http.StatusOK, resp)
}

// 和 service.sh、hotspot_autostart.sh 保持一致。仅缺少新键时才读取旧键。
// 0 表示立即启动，未配置延迟才用 60 秒。
func hotspotStartupOptions(m map[string]any) (auto bool, delay int, valid bool) {
	delay = 60
	a, ok := m["hotspot_auto"]
	if !ok {
		a, ok = m["hotspot_autostart"]
	}
	if ok {
		switch a {
		case true, "true":
			auto = true
		case false, "false":
		default:
			return false, 0, false
		}
	}
	v, ok := m["hotspot_delay"]
	if !ok {
		v, ok = m["hotspot_delay_sec"]
	}
	if ok {
		var raw string
		switch x := v.(type) {
		case json.Number:
			raw = x.String()
		case string:
			raw = x
		default:
			return false, 0, false
		}
		delay, ok = atoiClamp(raw, 0, 3600)
		if !ok {
			return false, 0, false
		}
	}
	return auto, delay, true
}

func boolField(m map[string]interface{}, key string) bool {
	v, ok := m[key]
	if !ok {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x == "true"
	}
	return false
}

// ── /api/tokens ────────────────────────────────────────────────

type tokenInfo struct {
	TokenID  string `json:"token_id"`
	Label    string `json:"label,omitempty"`
	IPHint   string `json:"ip_hint,omitempty"`
	Created  int64  `json:"created,omitempty"`
	LastSeen int64  `json:"last_seen,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
}

type tokensResp struct {
	Version int         `json:"version"`
	Tokens  []tokenInfo `json:"tokens"`
}

func (s *server) apiTokens(w http.ResponseWriter, r *http.Request) {
	// rc3.1.14 修 P2 (review §一致性): 改用 TokensStore.Snapshot, 不再读磁盘.
	// 原实现 ReadFile remote_tokens.json + 手动 unmarshal, last_seen 字段会
	// 落后内存最多 30s (saveLoop 周期). 现在直接拿内存最新值, UI 实时.
	resp := tokensResp{Version: 1, Tokens: []tokenInfo{}}
	snap := s.tokens.Snapshot()
	for tid, t := range snap {
		if t.Revoked {
			continue
		}
		resp.Tokens = append(resp.Tokens, tokenInfo{
			TokenID:  tid,
			Label:    t.Label,
			IPHint:   t.IPHint,
			Created:  t.Created,
			LastSeen: t.LastSeen,
			Revoked:  t.Revoked,
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

// ── /api/iface_info ────────────────────────────────────────────

type ifaceInfoResp struct {
	Iface   string `json:"iface,omitempty"`
	IP      string `json:"ip,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Network string `json:"network,omitempty"`
}

// 检测脚本无结论时只接受本轮明确在线、指向同一可识别下游的客户端。
// 多热点、历史地址、STA 等均不能用 map 遍历顺序推断管理地址。
func recentClientHotspotIface(dir string, now time.Time) string {
	data, err := limitLiveFile(filepath.Join(dir, "data", "devices.json"), now)
	if err != nil {
		return ""
	}
	var clients map[string]map[string]any
	if json.Unmarshal(data, &clients) != nil {
		return ""
	}
	name := ""
	for key, d := range clients {
		mac := strings.ToLower(key)
		if !macRE.MatchString(mac) || d == nil || !anyToRuleBool(d["online"]) || d["sim"] == true || isSimMAC(mac) {
			continue
		}
		if id := asString(d["mac"]); id != "" && !strings.EqualFold(mac, id) {
			return ""
		}
		if ts, ok := d["last_seen"]; ok {
			seen, valid := toInt64(ts)
			if !valid || seen > now.Unix()+5 || seen < now.Unix()-activityOnlineWindow {
				continue
			}
		}
		current := asString(d["iface"])
		if !appDownstreamName(current) || !usableHotspotHint(current) || name != "" && name != current {
			return ""
		}
		name = current
	}
	return name
}

// apiIfaceInfo 直接读取热点接口的本机 IPv4，禁止从客户端地址推断网关。
func (s *server) apiIfaceInfo(w http.ResponseWriter, r *http.Request) {
	state := readLiveHotspotState(s.hncDir)
	iface, settled := hotspotRuntimeHint(s.hncDir, state)
	if !settled {
		iface = s.savedHotspotIface()
		if iface == "" {
			if rc, out := runBin(s.hncDir, "device_detect.sh", "iface"); rc == 0 {
				if name := strings.TrimSpace(out); usableHotspotHint(name) {
					iface = name
				}
			}
			if iface == "" {
				iface = recentClientHotspotIface(s.hncDir, time.Now())
			}
			// 脚本执行期间热点可关停或切换接口，明确的新状态覆盖在途结果。
			if next, ok := hotspotRuntimeHint(s.hncDir, readLiveHotspotState(s.hncDir)); ok {
				iface = next
			}
		}
	}
	resp := ifaceInfoResp{Iface: iface}
	// 3. 拿 iface IP
	if resp.Iface != "" {
		ifaces, _ := net.InterfaceByName(resp.Iface)
		if ifaces != nil {
			addrs, _ := ifaces.Addrs()
			for _, addr := range addrs {
				if ipnet, ok := addr.(*net.IPNet); ok {
					ip4 := ipnet.IP.To4()
					// 覆盖 RFC 1918 (10/8, 172.16/12, 192.168/16) 与部分 ROM 热点使用的 RFC 6598 (100.64.0.0/10)
					if isHotspotPrivateIPv4(ip4) {
						resp.IP = ip4.String()
						resp.Network = ipnet.String()
						break
					}
				}
			}
		}
	}
	// 4. rc3.1.7 修: AP 模式下主机 wlan IP 即 gateway, 不要推 .1
	// 背景: ColorOS tether 给主机随机 IP (.67/.252/.188 每次不同), 非 .1
	// 从客户端视角, gateway = 主机 wlan 接口 IP, 直接回显即可
	// 之前硬推 "x.y.z.1" 导致 WebUI 显示的 URL 打不开 (ERR_ADDRESS_UNREACHABLE),
	// rc3.1.6 改 httpd 绑 0.0.0.0 只修了监听侧, 这里修显示侧. 配套修复.
	if resp.IP != "" {
		resp.Gateway = resp.IP
	}
	// 无可靠地址时省略 IP 字段，交由界面提示等待热点就绪。
	writeJSON(w, http.StatusOK, resp)
}

// isHotspotPrivateIPv4 识别热点接口私网 IPv4 地址: RFC 1918 及 RFC 6598 CGNAT (100.64.0.0/10)
func isHotspotPrivateIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4.IsPrivate() {
		return true
	}
	return ip4[0] == 100 && (ip4[1]&0xc0) == 64
}

// ── /api/offload_status ────────────────────────────────────────
// v5.1 P2-6: 取代前端直接 kexec check_offload.sh
// 返回 { active: bool, detail: "IDLE"/"bpf_on"/... }
//
// rc3.1.26 · 改用内存 cache (OffloadLoop goroutine 每 30s 刷一次).
// 原因 · check_offload.sh 含 sleep 5 (BPF stats_map 两次采样 5s 间隔),
// 前端 init 每次都调会同步阻塞 ksu.exec bridge 5 秒 · 占着 bridge 锁
// 导致其他 API 排队等, 是 Ling 真机"加载 5 秒"的根因.

func mtkNoKnobHint(settingVerified bool) string {
	if settingVerified {
		return "检测到联发科 HWNAT/MDDP 节点，缺少可用的运行期开关。已读回 tether_offload_disabled=1，可重开热点后实测限速和统计。"
	}
	return "检测到联发科 HWNAT/MDDP 节点，缺少可用的运行期开关。系统共享加速设置尚未核实，请检查权限并实测限速和统计。"
}

type offloadResp struct {
	Active          bool           `json:"active"`
	Detail          string         `json:"detail"`
	HWNAT           string         `json:"hwnat,omitempty"`
	Hint            string         `json:"hint,omitempty"`
	Guard           map[string]any `json:"offload_guard"`
	SampleAvailable bool           `json:"sample_available"`
	SampleReason    string         `json:"sample_reason"`
	iface           string
	ifindex         int
	binding         os.FileInfo
	checkedAt       time.Time
}

func offloadFromGuard(g map[string]any) offloadResp {
	state := asString(g["offload_state"])
	ts, _ := toInt64(g["last_check"])
	idx, _ := toInt64(g["ifindex"])
	available, ok := g["sample_available"].(bool)
	if !ok {
		available = state == "ACTIVE" || state == "IDLE"
	}
	reason := asString(g["sample_reason"])
	if reason == "" {
		reason = "legacy_sample"
	}
	return offloadResp{Detail: state, Active: state == "ACTIVE" && available, SampleAvailable: available,
		SampleReason: reason, checkedAt: time.Unix(ts, 0), iface: asString(g["iface"]), ifindex: int(idx)}
}

// 硬件节点与开关状态不证明有流量。提示仅来自当前热点的最新守护快照，绝不写入流量缓存。
func applyMtkNoKnobHint(resp *offloadResp, guard map[string]any) {
	if guard == nil || guard["mode"] == "off" || resp.Detail == "NOHOTSPOT" || resp.Detail == "SKIPPED" {
		return
	}
	if guard["hwnat"] == "detected_no_knob" {
		resp.HWNAT = "detected_no_knob"
		resp.Hint = mtkNoKnobHint(guard["tether_offload_disabled"] == true)
	}
}

func (s *server) runOffloadCheck() {
	iface, down, binding := offloadBindingSnapshot(s.hncDir)
	g := readOffloadGuardForState(s.hncDir, binding)
	idx := offloadIfindex(iface)
	cached := offloadResp{Detail: "UNKNOWN", SampleReason: "probe_failed", iface: iface}
	switch {
	case down:
		cached.Detail = "NOHOTSPOT"
		cached.SampleReason = "no_hotspot"
	case offloadFreshAtIndex(g, iface, down, offloadSampleTTL, time.Now(), func(string) int { return idx }):
		cached = offloadFromGuard(g)
	default:
		// 独立采样需要数秒，热点同名重建后不能把上一个接口的读数交给新接口。
		rc, out := runBin(s.hncDir, "check_offload.sh", "--json")
		var sample struct {
			State     string `json:"state"`
			Available bool   `json:"available"`
			Reason    string `json:"reason_code"`
		}
		if current, stopped, after := offloadBindingSnapshot(s.hncDir); stopped || current != iface ||
			!sameStatusFile(binding, after) || offloadIfindex(current) != idx {
			cached = offloadResp{Detail: "PENDING", SampleReason: "not_sampled", iface: current}
		} else if rc == 0 && json.Unmarshal([]byte(out), &sample) == nil {
			switch sample.State {
			case "ACTIVE", "IDLE", "CAPABLE", "NOMAP", "UNKNOWN":
				cached.Detail = sample.State
				cached.SampleAvailable = sample.Available
				cached.SampleReason = sample.Reason
				cached.Active = sample.State == "ACTIVE" && sample.Available
			}
		}
	}
	if cached.checkedAt.IsZero() {
		cached.checkedAt = time.Now()
	}
	cached.binding = binding
	cached.ifindex = idx
	s.offloadMu.Lock()
	s.offloadCache = cached
	s.offloadReady = true
	s.offloadMu.Unlock()
}

// OffloadLoop · 后台 goroutine, 每 30s 刷一次 offload 状态到 cache.
// 启动时先跑一次 (不阻塞 main, 但 30s 内 apiOffloadStatus 会返回 PENDING).
// 30s 这个周期覆盖 BPF 采样 5s + 缓冲 · offload 状态变化不频繁 · 误差可接受.
func (s *server) OffloadLoop(stop <-chan struct{}) {
	// 启动时立刻跑一次 (异步, 不阻塞 OffloadLoop 外的 main)
	// v5.22: 基准 30s; 无界面 120s、热点未开 300s(power_sched.go offload_status)。
	// 这里只是横幅缓存, 真正的兜底由 hnc_offload_guard.sh 执行, 不受影响。
	for last := time.Now(); ; last = time.Now() {
		s.runOffloadCheck()
		if !powerWait(stop, "offload_status", last, nil) {
			return
		}
	}
}

func (s *server) apiOffloadStatus(w http.ResponseWriter, r *http.Request) {
	s.offloadMu.RLock()
	ready := s.offloadReady
	resp := s.offloadCache
	s.offloadMu.RUnlock()
	iface, down, binding := offloadBindingSnapshot(s.hncDir)
	g := readOffloadGuardForState(s.hncDir, binding)
	now := time.Now()
	age := now.Sub(resp.checkedAt)
	// 缓存和守护样本共用同一次接口查询，sysfs 受限时仍可通过 RTNL 核对。
	idx := 0
	if resp.ifindex > 0 || g["ifindex"] != nil {
		idx = offloadIfindex(iface)
	}
	changed := !sameStatusFile(resp.binding, binding) || (resp.ifindex > 0 && idx != resp.ifindex)
	if !ready || changed || age > offloadSampleTTL || age < -5*time.Second || iface != resp.iface {
		resp = offloadResp{Detail: "PENDING", SampleReason: "not_sampled"}
	}
	if down {
		resp = offloadResp{Detail: "NOHOTSPOT", SampleReason: "no_hotspot"}
	}
	if offloadFreshAtIndex(g, iface, down, offloadSampleTTL, now, func(string) int { return idx }) {
		latest := offloadFromGuard(g)
		if !down && (resp.checkedAt.IsZero() || latest.checkedAt.Unix() >= resp.checkedAt.Unix()) {
			resp = latest
		}
		resp.Guard = g
		applyMtkNoKnobHint(&resp, g)
	}
	writeJSON(w, http.StatusOK, resp)
}

// ── /api/logs?file=xxx ─────────────────────────────────────────

// allowedLogs · 白名单校验, 修 Bug C · 防路径遍历
// rc29: dpid + dpid_guard 加入(让用户从 WebUI 直接看 DPI 守护日志, 不必 su)
var allowedLogs = map[string]bool{
	"service.log":    true,
	"watchdog.log":   true,
	"detect.log":     true,
	"iptables.log":   true,
	"tc.log":         true,
	"apply.log":      true,
	"audit.log":      true,
	"httpd.log":      true,
	"hotspot.log":    true,
	"stats.log":      true,
	"hotspotd.log":   true,
	"dpid.log":       true,
	"dpid_guard.log": true,
}

type logResp struct {
	File    string `json:"file"`
	Content string `json:"content"`
	Tail    int    `json:"tail"`
}

func (s *server) apiLogs(w http.ResponseWriter, r *http.Request) {
	file := r.URL.Query().Get("file")
	tailN := r.URL.Query().Get("tail")
	n := 300
	if tailN != "" {
		if v, ok := atoiClamp(tailN, 10, 2000); ok {
			n = v
		}
	}
	// 特殊: combined = 多个 log 合并
	if file == "combined" {
		combined := combinedLog(s.hncDir, n)
		writeJSON(w, http.StatusOK, logResp{File: "combined", Content: combined, Tail: n})
		return
	}
	if !allowedLogs[file] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "log file not in whitelist"})
		return
	}
	// 绝对路径 + 再 Clean 一次兜底 · 防 ../
	abs := filepath.Join(s.hncDir, "logs", file)
	if !strings.HasPrefix(abs, s.hncDir+"/logs/") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path escape detected"})
		return
	}
	content := tailFile(abs, n)
	writeJSON(w, http.StatusOK, logResp{File: file, Content: content, Tail: n})
}

const (
	tailChunkSize    = 64 * 1024
	tailMaxReadBytes = 4 << 20 // 单次最大读取 4MB 保护, 防超长无换行文件 OOM
)

// tailFile 纯 Go 读文件末尾 N 行(尾部 Seek 64KB 分块倒序扫换行符, 零 fork 子进程)
func tailFile(path string, n int) string {
	return tailFileWithCap(path, n, tailChunkSize, tailMaxReadBytes)
}

func tailFileWithCap(path string, n int, chunkSize, maxBytes int64) string {
	if n <= 0 || chunkSize <= 0 || maxBytes <= 0 {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	endPos, err := f.Seek(0, io.SeekEnd)
	if err != nil || endPos <= 0 {
		return ""
	}

	var chunks [][]byte
	var totalRead int64
	offset := endPos
	needNewlines := n
	checkedTrailingNL := false

	for offset > 0 && totalRead < maxBytes {
		toRead := chunkSize
		if toRead > offset {
			toRead = offset
		}
		if rem := maxBytes - totalRead; toRead > rem {
			toRead = rem
		}
		offset -= toRead
		buf := make([]byte, int(toRead))
		nr, rerr := f.ReadAt(buf, offset)
		if nr <= 0 {
			if rerr != nil {
				break
			}
			break
		}
		buf = buf[:nr]
		totalRead += int64(nr)

		scanEnd := len(buf)
		if !checkedTrailingNL {
			checkedTrailingNL = true
			if buf[len(buf)-1] == '\n' {
				scanEnd--
			}
		}

		cutInBuf := -1
		sub := buf[:scanEnd]
		for len(sub) > 0 {
			idx := bytes.LastIndexByte(sub, '\n')
			if idx < 0 {
				break
			}
			needNewlines--
			if needNewlines == 0 {
				cutInBuf = idx + 1
				break
			}
			sub = sub[:idx]
		}

		if cutInBuf >= 0 {
			buf = buf[cutInBuf:]
			if len(chunks) == 0 {
				return string(buf)
			}
			chunks = append(chunks, buf)
			break
		}
		chunks = append(chunks, buf)
	}

	if len(chunks) == 0 {
		return ""
	}
	if len(chunks) == 1 {
		return string(chunks[0])
	}
	totalLen := 0
	for _, c := range chunks {
		totalLen += len(c)
	}
	var sb strings.Builder
	sb.Grow(totalLen)
	for i := len(chunks) - 1; i >= 0; i-- {
		sb.Write(chunks[i])
	}
	return sb.String()
}

// combinedLog · 纯 Go 合并多个日志文件尾部, 零 tail 子进程 fork
func combinedLog(hncDir string, n int) string {
	files := []string{"service.log", "watchdog.log", "detect.log"}
	per := n / 3
	var buf strings.Builder
	for _, f := range files {
		out := tailFile(filepath.Join(hncDir, "logs", f), per)
		buf.WriteString("─── " + f + " ───\n")
		buf.WriteString(out)
		if !strings.HasSuffix(out, "\n") {
			buf.WriteString("\n")
		}
	}
	return buf.String()
}

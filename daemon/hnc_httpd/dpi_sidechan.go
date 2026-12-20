// dpi_sidechan.go — v5.34: 桥接 dpid 亚秒级侧信道特征 + 热点外部客户端无真值一致性自检与 IPv6 限速逃逸检测
package main

import (
	jsonv2 "encoding/json/v2"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/runfs"
)

// fgMicroFeat 单个 (MAC, AppID) 在本采样周期 dt 内的亚秒级触控因果与挥手特征
type fgMicroFeat struct {
	CausalTurns int     // 本轮新增因果请求-响应微突发回合
	LightTurns  int     // 本轮新增轻量 IM 回合 (解决纯文字聊天漏判)
	D2CVerified int     // 本轮新增载荷确认的 <=150ms DNS->握手紧耦合次数
	CloseEvents int     // 本轮新增 TCP FIN/RST 主动挥手次数
	D2CImpulse  float64 // 指数衰减紧耦合脉冲强度
	IBTCV       float64 // 在线到达间隔变异系数 CV = σ/μ
	IBTEntropy  float64 // 8 档对数倍频程归一化香农熵 ∈ [0, 1]
	Periodicity float64 // 一阶/二阶等间隔周期定时器锁定度 ∈ [0, 1]
}

// fgDevSideHint 单台设备的无线/推送与双栈辅助状态
type fgDevSideHint struct {
	LastPushWakeAt int64
	V6RxBytes      uint64
	V6TxBytes      uint64
	AppLimitsMbps  map[string]float64 // app_id -> configured down_mbps (for IPv6 escape detection)
}

type dpiBurstRaw struct {
	CausalTurns uint32  `json:"causal_turns"`
	LightTurns  uint32  `json:"light_turns"`
	D2CVerified uint32  `json:"d2c_verified"`
	CloseEvents uint32  `json:"close_events"`
	D2CImpulse  float64 `json:"d2c_impulse"`
	IBTCV       float64 `json:"ibt_cv"`
	IBTEntropy  float64 `json:"ibt_entropy"`
	Periodicity float64 `json:"periodicity"`
}

type dpiClientSideRaw struct {
	ClientMAC      string                 `json:"client_mac"`
	ClientIPs      []string               `json:"client_ips"`
	TxBytes        uint64                 `json:"tx_bytes"`
	RxBytes        uint64                 `json:"rx_bytes"`
	V6TxBytes      uint64                 `json:"v6_tx_bytes"`
	V6RxBytes      uint64                 `json:"v6_rx_bytes"`
	LastPushWakeAt int64                  `json:"last_push_wake_at"`
	FlowDSCPClass  map[string]uint8       `json:"flow_dscp_class"`
	AppMicroBursts map[string]dpiBurstRaw `json:"app_micro_bursts"`
}

type dpiSideState struct {
	mu            sync.Mutex
	path, session string
	file          os.FileInfo
	generated     int64
	byMAC         map[string]dpiClientSideRaw
	prevMB        map[string]dpiBurstRaw // key: mac + "|" + appID
}

var globalSideSt = &dpiSideState{}

func (s *dpiSideState) clear() {
	s.path, s.session, s.generated = "", "", 0
	s.file, s.byMAC, s.prevMB = nil, nil, nil
}

// 文件身份、目录和热点代次都相同才能复用解码结果。失效时连同计数基线一起丢弃。
func (s *dpiSideState) refresh(path, session string, now int64) bool {
	fi, err := statusFileInfo(path, 8<<20)
	if err != nil || !runfs.ValidRegular(fi) || fi.Size() == 0 || session == "" {
		return false
	}
	sameSession := s.path == path && s.session == session
	if !sameSession || !sameStatusFile(fi, s.file) || fi.Mode() != s.file.Mode() {
		raw, err := runfs.ReadRegularTail(path, fi, fi.Size())
		var doc struct {
			Session   string                      `json:"hotspot_session_ns"`
			Generated int64                       `json:"generated_at"`
			Mode      string                      `json:"mode"`
			Health    string                      `json:"health"`
			Clients   map[string]dpiClientSideRaw `json:"clients"`
		}
		if err != nil || jsonv2.Unmarshal(raw, &doc) != nil || doc.Clients == nil ||
			doc.Mode != "" && doc.Mode != "ok" || doc.Health == "degraded" {
			return false
		}
		if session == runfs.LegacySession {
			if doc.Session != "" {
				return false
			}
			if doc.Generated == 0 {
				doc.Generated = fi.ModTime().Unix()
			}
		} else if doc.Session != session {
			return false
		}
		next := make(map[string]dpiClientSideRaw, len(doc.Clients))
		for _, c := range doc.Clients {
			if mac := canonMAC(c.ClientMAC); mac != "" {
				if _, exists := next[mac]; exists {
					return false
				}
				next[mac] = c
			}
		}
		if !sameSession {
			s.prevMB = map[string]dpiBurstRaw{}
		}
		s.file, s.session, s.path, s.generated, s.byMAC = fi, session, path, doc.Generated, next
	}
	return s.generated > 0 && s.generated >= now-activityOnlineWindow && s.generated <= now+5
}

func satSubU32(cur, prev uint32) int {
	if cur >= prev {
		return int(cur - prev)
	}
	return int(cur) // dpid 重启回零时取当前值
}

// 侧信道按会话核验，独立的限速配置只用作双栈对照。
func loadSidechanSnapshot(hncDir string) (map[string]map[string]uint8, map[string]map[string]fgMicroFeat, map[string]fgDevSideHint) {
	s := globalSideSt
	s.mu.Lock()
	defer s.mu.Unlock()
	if hncDir == "" {
		s.clear()
		return nil, nil, nil
	}
	run := filepath.Join(hncDir, "run")
	path := filepath.Join(run, "dpi_state.json")
	session := runfs.HotspotSession(run)
	if !s.refresh(path, session, time.Now().Unix()) {
		s.clear()
		return nil, nil, nil
	}
	limByMAC := map[string]map[string]float64{}
	if raw, err := readStatusFile(filepath.Join(hncDir, appLimitsFlatRelPath), appLimitConfigMaxBytes); err == nil {
		if cfg, err := parseAppLimitFlat(raw); err == nil {
			for _, it := range cfg.Items {
				if limByMAC[it.MAC] == nil {
					limByMAC[it.MAC] = map[string]float64{}
				}
				limByMAC[it.MAC][it.AppID] = it.DownMbps
			}
		}
	}
	dscpByMAC := make(map[string]map[string]uint8, len(s.byMAC))
	microByMAC := make(map[string]map[string]fgMicroFeat, len(s.byMAC))
	hintsByMAC := make(map[string]fgDevSideHint, len(s.byMAC))

	for mac, c := range s.byMAC {
		if len(c.FlowDSCPClass) > 0 {
			dscpByMAC[mac] = c.FlowDSCPClass
		}
		hintsByMAC[mac] = fgDevSideHint{
			LastPushWakeAt: c.LastPushWakeAt,
			V6RxBytes:      c.V6RxBytes,
			V6TxBytes:      c.V6TxBytes,
			AppLimitsMbps:  limByMAC[mac],
		}
		if len(c.AppMicroBursts) > 0 {
			mm := make(map[string]fgMicroFeat, len(c.AppMicroBursts))
			for appID, cur := range c.AppMicroBursts {
				pk := mac + "|" + appID
				prev, had := s.prevMB[pk]
				s.prevMB[pk] = cur
				mf := fgMicroFeat{
					D2CImpulse:  cur.D2CImpulse,
					IBTCV:       cur.IBTCV,
					IBTEntropy:  cur.IBTEntropy,
					Periodicity: cur.Periodicity,
				}
				if had {
					mf.CausalTurns = satSubU32(cur.CausalTurns, prev.CausalTurns)
					mf.LightTurns = satSubU32(cur.LightTurns, prev.LightTurns)
					mf.D2CVerified = satSubU32(cur.D2CVerified, prev.D2CVerified)
					mf.CloseEvents = satSubU32(cur.CloseEvents, prev.CloseEvents)
				} else {
					// 首次观测保守计入最近单回合上限
					if cur.CausalTurns > 0 {
						mf.CausalTurns = 1
					}
					if cur.LightTurns > 0 {
						mf.LightTurns = 1
					}
				}
				mm[appID] = mf
			}
			microByMAC[mac] = mm
		}
	}
	if len(s.prevMB) > 4096 {
		s.prevMB = map[string]dpiBurstRaw{}
	}
	if !runfs.StillSource(path, s.file) || runfs.HotspotSession(run) != session {
		s.clear()
		return nil, nil, nil
	}
	return dscpByMAC, microByMAC, hintsByMAC
}

// dscpClassForDelta 匹配 conntrack 连接对应的上行 DSCP 等级 (1=Low, 2=Interactive, 3=Realtime)
func dscpClassForDelta(flowMap map[string]uint8, proto, dst string, dport int) uint8 {
	if len(flowMap) == 0 || dst == "" || dport <= 0 {
		return 0
	}
	pCh := "T"
	if proto == "udp" {
		pCh = "U"
	}
	return flowMap[pCh+"|"+dst+":"+strconv.Itoa(dport)]
}

// ─── 热点外部客户端无真值一致性自检 (GET /api/dpi_eval -> lan_self_consistency) ──

type dpiLANConflictItem struct {
	Host    string `json:"host"`
	DNSApp  string `json:"dns_app"`
	RuleApp string `json:"rule_app"`
}

type dpiLANSelfConsistency struct {
	CheckedIPs         int                  `json:"checked_ips"`
	PairedDualStack    int                  `json:"paired_dual_stack"`
	CMConflictRate     *float64             `json:"cm_conflict_rate"`
	HEV4V6Parity       *float64             `json:"he_v4v6_parity"`
	ActiveEscapeAlerts int                  `json:"active_escape_alerts"`
	TopConflicts       []dpiLANConflictItem `json:"top_conflicts,omitempty"`
}

func evalLANSelfConsistency(hncDir string, now time.Time) *dpiLANSelfConsistency {
	if hncDir == "" {
		return nil
	}
	run := filepath.Join(hncDir, "run")
	session := runfs.HotspotSession(run)
	if session == "" {
		return nil
	}
	appPath := filepath.Join(run, "ip_app_map.json")
	namePath := filepath.Join(hncDir, "run", "dpi_ipname.json")
	appRaw, appErr := readJSON(appPath)
	namesRaw, nameErr := readJSON(namePath)
	if appErr != nil && nameErr != nil {
		return nil
	}
	apps, _ := appRaw.(map[string]interface{})
	names, _ := namesRaw.(map[string]interface{})
	if entries, ok := names["entries"].(map[string]interface{}); ok {
		names = entries
	}
	n := now.Unix()
	_, stamped := apps["generated_ts"]
	gen, _ := evidenceInteger(apps["generated_ts"])
	freshApps := freshDPIFile(appPath, n)
	freshNames := freshDPIFile(namePath, n)
	entries, _ := apps["entries"].([]interface{})
	if stamped && !freshDPIObservation(gen, n) {
		entries = nil
	}

	shared := loadSharedInfra(hncDir)
	isSharedHost := func(h string) bool {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.Contains(h, "cloudflare-ech") {
			return true
		}
		if shared != nil && shared.Match(h) {
			return true
		}
		return false
	}

	checked := 0
	conflicts := 0
	var topC []dpiLANConflictItem
	type clientHost struct{ client, host string }
	byHost := map[clientHost]struct {
		v4App, v6App string
		conflict     bool
	}{}
	for _, entry := range entries {
		e, _ := entry.(map[string]interface{})
		if !currentDPIApp(e, n, freshApps, stamped) {
			continue
		}
		ip, appID := asString(e["ip"]), asString(e["app_id"])
		nip := net.ParseIP(ip)
		if nip == nil || appID == "" {
			continue
		}
		nm, _ := names[ip].(map[string]interface{})
		if !currentDPIName(nm, n, freshNames) {
			continue
		}
		// 两份证据必须属于同一热点客户端。旧版两份都无归属时仍按旧口径比对。
		client := strings.ToLower(strings.TrimSpace(asString(e["client"])))
		if client == selfDPIClient || isSimMAC(client) || !strings.EqualFold(client, strings.TrimSpace(asString(nm["client"]))) {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(asString(nm["name"])))
		if isSharedHost(host) {
			continue
		}
		// IP→应用本身源于同一个域名反查时，不能拿这两份数据互证。
		if app := asString(nm["app"]); app != "" && asString(e["src"]) != "ipname" {
			checked++
			if app != appID {
				conflicts++
				if len(topC) < 5 {
					topC = append(topC, dpiLANConflictItem{Host: host, DNSApp: app, RuleApp: appID})
				}
			}
		}
		key := clientHost{client, host}
		rec := byHost[key]
		addrFamily := &rec.v4App
		if nip.To4() == nil {
			addrFamily = &rec.v6App
		}
		if *addrFamily != "" && *addrFamily != appID {
			rec.conflict = true
		}
		*addrFamily = appID
		byHost[key] = rec
	}

	pairedDS, sameDS := 0, 0
	for _, r := range byHost {
		if !r.conflict && r.v4App != "" && r.v6App != "" {
			pairedDS++
			if r.v4App == r.v6App {
				sameDS++
			}
		}
	}

	// 没有分母时保持同名 JSON 键并输出 null；真实零冲突率仍输出 0。
	measured := func(count, total int) *float64 {
		if total == 0 {
			return nil
		}
		v := math.Round(float64(count)/float64(total)*1000) / 1000
		return &v
	}

	if session != runfs.HotspotSession(run) {
		return nil
	}
	escapes := fgSt.countActiveEscapes(now)
	return &dpiLANSelfConsistency{
		CheckedIPs:         checked,
		PairedDualStack:    pairedDS,
		CMConflictRate:     measured(conflicts, checked),
		HEV4V6Parity:       measured(sameDS, pairedDS),
		ActiveEscapeAlerts: escapes,
		TopConflicts:       topC,
	}
}

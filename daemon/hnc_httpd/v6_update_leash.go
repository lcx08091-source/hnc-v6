// v6_update_leash.go — HNC v6.0.0 · Vector (T4 模块 3):
// UpdateLeash 200MB 免死缓冲 + 后台系统/游戏巨兽温柔拴绳引擎。
//
// 核心机制:
//   1. 规则联动: 自动加载 data/dpi_rules.d/96-system-updates-v6.json (及 etc/dpi_rules.d 副本 + 内置兜底),
//      精准识别 Windows Update / Delivery Optimization、Apple 系统更新、Steam 大包更新及主机/ROM OTA。
//   2. 200MB 免死缓冲: 单向更新大流前 grace_mb (默认 200 MB) 100% 满速放行, 绝不误伤小补丁、插件与商店浏览。
//   3. 温柔拴绳: 累计下行达到或超过 grace_mb 后, 自动将该单向大流温和压制到 leash_kbps (默认 1500 Kbps),
//      同时支持一键 "bypass_once" 本次全速放行与一键 "pause_update" / "resume_update" 直联 conn_blocks 暂停!

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	leashDefaultGraceMB = 200
	leashMinGraceMB     = 10
	leashMaxGraceMB     = 10240
	leashDefaultKbps    = 1500
	leashMinKbps        = 128
	leashMaxKbps        = 1000000
	leashFlowIdleExpire = 10 * time.Minute

	leashStateWaiting  = "waiting_resume"
	leashStateGrace    = "grace_fullspeed"
	leashStateLeashed  = "leashed"
	leashStateBypassed = "bypassed"
	leashStatePaused   = "paused"

	leashMangleChainName = "HNC_V6_LEASH"
)

// 内置官方大包更新域名兜底集合（与 96-system-updates-v6.json 保持一致, 防测试空目录缺失规则文件）。
var builtinSystemUpdateSuffixes = []string{
	"dl.delivery.mp.microsoft.com",
	"do.dsp.mp.microsoft.com",
	"tlu.dl.delivery.mp.microsoft.com",
	"au.download.windowsupdate.com",
	"fg.ds.b1.download.windowsupdate.com",
	"emdl.ws.microsoft.com",
	"windowsupdate.com",
	"delivery.mp.microsoft.com",
	"swcdn.apple.com",
	"updates.cdn-apple.com",
	"updates-http.cdn-apple.com",
	"mesu.apple.com",
	"gdmf.apple.com",
	"oscdn.apple.com",
	"gg.apple.com",
	"gs.apple.com",
	"steamcontent.com",
	"lancache.steamcontent.com",
	"cache.steamcontent.com",
	"ota.googlezip.net",
	"assets1.xboxlive.com",
	"assets2.xboxlive.com",
	"gs2.ww.prod.dl.playstation.net",
}

var builtinUpdateRuleIDs = map[string]bool{
	"windows_update_v6":          true,
	"apple_system_update_v6":     true,
	"steam_bulk_update_v6":       true,
	"console_rom_ota_v6":         true,
	"playstation_xbox_update_v6": true,
	"android_rom_ota_v6":         true,
	"microsoft_update":           true,
	"apple_update":               true,
}

// UpdateLeashConfig 配置结构（直接数字型 grace_mb 与 leash_kbps）。
type UpdateLeashConfig struct {
	Enabled   bool `json:"enabled"`
	GraceMB   int  `json:"grace_mb"`
	LeashKbps int  `json:"leash_kbps"`
}

func defaultUpdateLeashConfig() UpdateLeashConfig {
	return UpdateLeashConfig{
		Enabled:   true,
		GraceMB:   leashDefaultGraceMB,
		LeashKbps: leashDefaultKbps,
	}
}

// UpdateFlowInput 单条观测流输入（支持 conntrack 自动采集与单元测试直接喂入）。
type UpdateFlowInput struct {
	FlowKey         string
	MAC             string
	SrcIP           string
	DstIP           string
	DstHost         string
	AppID           string
	AppName         string
	Proto           string
	UpBytes         uint64
	DownBytes       uint64
	DownBps         int64
	CountersMissing bool
	RateMissing     bool
}

// UpdateLeashSession 单个更新会话跟踪记录。
type UpdateLeashSession struct {
	SessionKey      string `json:"session_key"`
	MAC             string `json:"mac"`
	DeviceName      string `json:"device_name"`
	SrcIP           string `json:"src_ip,omitempty"`
	DstHost         string `json:"dst_host"`
	DstIP           string `json:"dst_ip,omitempty"`
	VendorLabel     string `json:"vendor_label"`
	DownBytes       uint64 `json:"down_bytes"`
	UpBytes         uint64 `json:"up_bytes"`
	DownBps         int64  `json:"down_bps"`
	GraceLimitBytes uint64 `json:"grace_limit_bytes"`
	GraceRemainingB uint64 `json:"grace_remaining_bytes"`
	AppliedKbps     int    `json:"applied_kbps"` // 0 表示没有已核验速率，包括待同步及失败。
	State           string `json:"state"`        // grace_fullspeed | leashed | bypassed | paused | waiting_resume
	BypassOnce      bool   `json:"bypass_once"`
	Paused          bool   `json:"paused"`
	FirstSeen       int64  `json:"first_seen"`
	UpdatedAt       int64  `json:"updated_at"`

	Accounting      string       `json:"accounting"` // available 完整，partial 累计下界，unavailable 无可信计数。
	RateAvailable   bool         `json:"rate_available"`
	OwnerVerified   bool         `json:"owner_verified"`
	AppliedVerified bool         `json:"applied_verified"`
	CoveringRules   []leashCover `json:"covering_rules,omitempty"`

	endpoints            []leashEndpoint
	fragments            map[string]leashFragment
	measured, historyGap bool
	updatedTime          time.Time
}

type updateLeashEngine struct {
	// 64 位原子字段严格置于 offset 0 (兼容 32-bit ARM)
	leashedCount atomic.Int64
	totalSavedB  atomic.Uint64

	// 非 64 位原子字段、通道与钩子严格排在全部 64 位原子字段之后
	loopMode atomic.Int32
	v6EngineSignals

	mu                 sync.Mutex
	cfg                UpdateLeashConfig
	sessions           map[string]*UpdateLeashSession // key = mac + "|" + targetHostOrIP
	bypassedSet        map[string]bool
	pausedSet          map[string]bool
	suffixCache        []string
	applyHook          func(active []UpdateLeashSession)
	lastPersistedKey   string
	hasPersistedState  bool
	dpMu               sync.Mutex // 单次采样、同步、读回和落盘串行；不持有 mu 等待内核。
	dp                 leashRuntime
	dpStatus, dpError  string
	lastMangleDigestV4 string
	lastMangleDigestV6 string
	cfgSaveMu          sync.Mutex
	configError        string
	sampleError        string
	pauseError         string
	blockRules         map[leashRuleKey][]leashCover

	pollInterval     time.Duration
	idleExpire       time.Duration
	flowsHook        func() []UpdateFlowInput
	applyDataplaneFn func(hncDir string, leashMark uint32, rateKbps int) error
	removeNativeFn   func(hncDir string, leashMark uint32) error
	mangleApplyFn    func(isIPv6 bool, payload string) error
	invalidateFn     func(hncDir, iface string)
}

func newUpdateLeashEngine(s *server) *updateLeashEngine {
	eng := &updateLeashEngine{
		v6EngineSignals: v6EngineSignals{srv: s},
		cfg:             defaultUpdateLeashConfig(),
		sessions:        make(map[string]*UpdateLeashSession),
		bypassedSet:     make(map[string]bool),
		pausedSet:       make(map[string]bool),
	}
	eng.loadConfigLocked()
	eng.reloadRuleSuffixesLocked()
	eng.setPauseRulesLocked(eng.readPauseRules())
	return eng
}

func (e *updateLeashEngine) effectivePollInterval() time.Duration {
	if e != nil && e.pollInterval > 0 {
		return e.pollInterval
	}
	return 5 * time.Second
}

func (e *updateLeashEngine) effectiveIdleExpire() time.Duration {
	if e != nil && e.idleExpire > 0 {
		return e.idleExpire
	}
	return leashFlowIdleExpire
}

// Wake 非阻塞唤醒更新拴绳协程（配置变更或手动放行/暂停后即时重算）。
func (e *updateLeashEngine) Wake() {
	if e != nil {
		e.wake()
	}
}

// LoopMode 返回当前更新拴绳协程的休眠/一次性释放定时器/活跃周期档位。
func (e *updateLeashEngine) LoopMode() v6EngineLoopMode {
	if e == nil {
		return v6EngineModeSleeping
	}
	return v6EngineLoopMode(e.loopMode.Load())
}

func (e *updateLeashEngine) sampleLiveFlows() leashFlowSample {
	if e == nil {
		return leashFlowSample{}
	}
	e.mu.Lock()
	active := e.cfg.Enabled && e.configError == ""
	e.mu.Unlock()
	if !active {
		return leashFlowSample{}
	}
	if e.flowsHook != nil {
		return leashFlowSample{rows: e.flowsHook()}
	}
	return e.collectLiveFlows()
}

func (e *updateLeashEngine) configPath() string {
	return filepath.Join(e.srv.hncDir, "data", "update_leash.json")
}

func (e *updateLeashEngine) activeRunPath() string {
	return filepath.Join(e.srv.hncDir, "run", "update_leash_active.json")
}

// ReloadFromDisk 在整机备份恢复后从磁盘重新加载 UpdateLeash 配置、更新规则后缀，并与 conn_blocks.json 对齐 pausedSet。
func (e *updateLeashEngine) ReloadFromDisk() {
	if e == nil {
		return
	}
	connBlockMu.Lock()
	f, readErr := e.readPauseRules()
	e.cfgSaveMu.Lock()
	e.mu.Lock()
	e.cfg = defaultUpdateLeashConfig()
	e.loadConfigLocked()
	e.suffixCache = nil
	e.reloadRuleSuffixesLocked()
	e.dpStatus = "pending_sync"
	e.lastMangleDigestV4 = ""
	e.lastMangleDigestV6 = ""
	e.hasPersistedState = false
	e.lastPersistedKey = ""

	e.setPauseRulesLocked(f, readErr)
	e.mu.Unlock()
	e.cfgSaveMu.Unlock()
	connBlockMu.Unlock()

	if !e.isHotspotOffReadOnly() {
		e.Wake()
	}
}

func (e *updateLeashEngine) reloadRuleSuffixesLocked() {
	seen := make(map[string]bool)
	add := func(suf string) {
		s := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(suf)), "."), ".")
		if s != "" && !seen[s] {
			seen[s] = true
			e.suffixCache = append(e.suffixCache, s)
		}
	}
	for _, s := range builtinSystemUpdateSuffixes {
		add(s)
	}
	if e.srv == nil || e.srv.hncDir == "" {
		return
	}
	candidates := []string{
		filepath.Join(e.srv.hncDir, "etc", "dpi_rules.d", "96-system-updates-v6.json"),
		filepath.Join(e.srv.hncDir, "data", "dpi_rules.d", "96-system-updates-v6.json"),
	}
	for _, p := range candidates {
		if backupDirCheck(filepath.Dir(p), false) != nil || backupDirCheck(filepath.Dir(filepath.Dir(p)), false) != nil {
			continue
		}
		b, _, err := readBackupRegular(p, v6BackupMaxBodyBytes)
		if err != nil {
			continue
		}
		var rf struct {
			Rules []struct {
				Suffixes []string `json:"suffixes"`
			} `json:"rules"`
		}
		if json.Unmarshal(b, &rf) == nil {
			for _, r := range rf.Rules {
				for _, suf := range r.Suffixes {
					add(suf)
				}
			}
		}
	}
}

func (e *updateLeashEngine) matchUpdateTargetLocked(host, appID string) (matched bool, vendor string) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	matchedSuffix := ""
	for _, suf := range e.suffixCache {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			if len(suf) > len(matchedSuffix) {
				matchedSuffix = suf
			}
		}
	}
	aid := strings.ToLower(strings.TrimSpace(appID))
	if matchedSuffix == "" && !builtinUpdateRuleIDs[aid] {
		return false, ""
	}
	ref := matchedSuffix
	if ref == "" {
		ref = h + "|" + aid
	}
	switch {
	case strings.Contains(ref, "microsoft") || strings.Contains(ref, "windows"):
		return true, "Windows Update"
	case strings.Contains(ref, "apple"):
		return true, "Apple 系统更新"
	case strings.Contains(ref, "steam"):
		return true, "Steam 内容更新"
	case strings.Contains(ref, "xbox") || strings.Contains(ref, "playstation"):
		return true, "主机大包更新"
	default:
		return true, "系统大包 OTA"
	}
}

func canonicalUpdateHostGroup(host, dstIP string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return strings.TrimSpace(dstIP)
	}
	for _, suf := range builtinSystemUpdateSuffixes {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return suf
		}
	}
	return h
}

// collectLiveFlows 从 conntrack 快照 + IP->域名/应用表提取候选流。
func (e *updateLeashEngine) collectLiveFlows() leashFlowSample {
	if e.srv == nil {
		return leashFlowSample{issue: "连接表无法读取，保留上次计量"}
	}
	sn := conntrackSnapshot()
	if sn == nil || !sn.readable {
		return leashFlowSample{issue: "连接表无法读取，保留上次计量"}
	}
	ipsBy := e.srv.deviceIPsByMAC()
	owner := make(map[string]string)
	for mac, ips := range ipsBy {
		for _, ip := range ips {
			owner[ip] = mac
		}
	}
	names := e.srv.loadIPNames()
	apps := e.srv.loadIPApps()

	e.mu.Lock()
	sample := leashFlowSample{rows: []UpdateFlowInput{}, present: e.trackedKeysLocked()}
	e.mu.Unlock()
	if sn.partial || sn.err != "" {
		sample.issue = "连接表不完整，部分分片待核对"
	}
	for _, ent := range sn.entries {
		mac := owner[ent.Src]
		if isPrivateIP(ent.Dst) {
			continue
		}
		if mac == "" && len(sample.present) == 0 {
			continue
		}
		k := ent.key()
		if mac == "" {
			if _, tracked := sample.present[k]; tracked {
				sample.present[k] = true
			}
			continue
		}
		speed, rateOK := sn.dnBps[k]
		apps, names := dpiFlowEvidence(mac, ent.Src, ent.Dst, apps, names)
		nm := names[ent.Dst]
		ap := apps[ent.Dst]
		appID := ap.ID
		appName := ap.Name
		if appID == "" {
			appID = nm.App
			appName = nm.AppName
		}
		sample.rows = append(sample.rows, UpdateFlowInput{
			FlowKey:         k,
			MAC:             mac,
			SrcIP:           ent.Src,
			DstIP:           ent.Dst,
			DstHost:         nm.Name,
			AppID:           appID,
			AppName:         appName,
			Proto:           ent.Proto,
			UpBytes:         ent.UpB,
			DownBytes:       ent.DnB,
			DownBps:         int64(speed / 8),
			CountersMissing: !ent.Acct,
			RateMissing:     !rateOK,
		})
	}
	return sample
}

// ObserveFlows 推演一轮 200MB 免死缓冲与 1500 Kbps 拴绳状态机。
func (e *updateLeashEngine) ObserveFlows(now time.Time, flows []UpdateFlowInput) []UpdateLeashSession {
	return e.observeSample(now, leashFlowSample{rows: flows})
}

func (e *updateLeashEngine) observeSample(now time.Time, sample leashFlowSample) []UpdateLeashSession {
	e.dpMu.Lock()
	defer e.dpMu.Unlock()
	nameByMAC, _ := e.srv.buildDeviceDirectory()
	var live map[string][]string
	if e.mangleApplyFn == nil {
		live = e.srv.deviceIPsByMAC()
		if live == nil {
			live = map[string][]string{}
		}
	}

	e.mu.Lock()
	cfg := e.cfg
	graceBytes := uint64(cfg.GraceMB) * 1024 * 1024
	// 唤醒后先用上次活动时间淘汰已到期的额度与本次放行，再合并新下载。
	e.expireSessionsLocked(now)
	e.mergeSampleLocked(now, sample)
	prevLeashed := e.leashedCount.Load()
	var leashedList []UpdateLeashSession
	var leashedCnt int64
	for skey, sess := range e.sessions {
		if nm := nameByMAC[sess.MAC]; nm != "" {
			sess.DeviceName = nm
		} else if sess.DeviceName == "" {
			sess.DeviceName = sess.MAC
		}
		sess.GraceLimitBytes = graceBytes
		if sess.Accounting == "available" && sess.DownBytes < graceBytes {
			sess.GraceRemainingB = graceBytes - sess.DownBytes
		} else {
			sess.GraceRemainingB = 0
		}
		sess.BypassOnce = e.bypassedSet[skey]
		sess.Paused = e.pausedSet[skey]
		sess.AppliedVerified = false
		sess.OwnerVerified = sess.ownsAllEndpoints(live)

		switch {
		case sess.Paused:
			sess.State = leashStatePaused
			sess.AppliedKbps = 0
		case !cfg.Enabled || sess.BypassOnce:
			if sess.BypassOnce {
				sess.State = leashStateBypassed
			} else {
				sess.State = leashStateGrace
			}
			sess.AppliedKbps = 0
		case len(sess.endpoints) == 0:
			sess.State = leashStateWaiting
			sess.AppliedKbps = 0
		case sess.DownBytes >= graceBytes:
			sess.State = leashStateLeashed
			sess.AppliedKbps = 0
			leashedCnt++
			leashedList = append(leashedList, *sess)
		default:
			// 前 200 MB 免死缓冲期: 100% 满速放行!
			sess.State = leashStateGrace
			sess.AppliedKbps = 0
		}
	}
	e.leashedCount.Store(leashedCnt)

	// 对外只发布核实过的速率。判定与提交分开，变更期间状态明确为待同步。
	reload := e.dpStatus == "pending_sync"
	e.dpStatus, e.dpError = "pending_sync", ""
	hook := e.applyHook
	e.mu.Unlock()

	verified, detail := e.syncLeashTargets(now, leashedList, cfg.LeashKbps, prevLeashed > 0, reload, false, live)
	e.mu.Lock()
	if e.cfg != cfg {
		verified = nil
		detail = "配置已变更，正在重新核验"
	}
	for i, target := range leashedList {
		sess := e.sessions[target.SessionKey]
		if verified[target.SessionKey] && sess != nil && sess.State == leashStateLeashed && !e.pausedSet[target.SessionKey] && !e.bypassedSet[target.SessionKey] {
			sess.AppliedKbps = cfg.LeashKbps
			sess.AppliedVerified = true
			leashedList[i].AppliedVerified = true
			leashedList[i].AppliedKbps = cfg.LeashKbps
		}
	}
	e.finishLeashStatusLocked(len(leashedList) > 0, detail)
	out := e.sortedSessionsLocked()
	e.mu.Unlock()
	e.persistActiveLeash(leashedList)
	if hook != nil {
		hook(leashedList)
	}
	return out
}

// BuildUpdateLeashManglePayloads 构造双栈 *mangle 表 HNC_V6_LEASH 后台更新拴绳打标链载荷:
// 严格限定在 [25:24] 高位掩码 0x03000000 (值 0x03000000), 严守低 16 位 0x0000ffff 零触碰。
func BuildUpdateLeashManglePayloads(leashed []UpdateLeashSession, devIPsByMAC map[string][]string) (v4Payload, v6Payload string) {
	const low16 = uint32(0x0000ffff)
	markMask := DefaultAppQoSMarkMask &^ low16
	if markMask == 0 {
		markMask = 0x03000000
	}
	markVal := (v6LeashDefaultMark & markMask) &^ low16

	var b4, b6 strings.Builder
	b4.WriteString("*mangle\n:" + leashMangleChainName + " - [0:0]\n")
	b6.WriteString("*mangle\n:" + leashMangleChainName + " - [0:0]\n")

	if len(leashed) > 0 && markVal != 0 {
		xmark := fmt.Sprintf("0x%08x/0x%08x", markVal, markMask)
		// PREROUTING 可能从旧连接恢复高位。若用户已放行某个更新，不能因为
		// 仍有其他活跃目标就继续给它限速；设备子树的 Tier3 标志仍须保留。
		for _, b := range []*strings.Builder{&b4, &b6} {
			fmt.Fprintf(b, "-A %s -m mark --mark 0x%08x/0x%08x -j MARK --set-xmark 0x0/0x%08x\n",
				leashMangleChainName, markVal, v6SpecialFilterMask, markMask)
		}

		sorted := make([]UpdateLeashSession, len(leashed))
		copy(sorted, leashed)
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].MAC != sorted[j].MAC {
				return sorted[i].MAC < sorted[j].MAC
			}
			if sorted[i].DstIP != sorted[j].DstIP {
				return sorted[i].DstIP < sorted[j].DstIP
			}
			if sorted[i].SrcIP != sorted[j].SrcIP {
				return sorted[i].SrcIP < sorted[j].SrcIP
			}
			return sorted[i].SessionKey < sorted[j].SessionKey
		})

		seenUp := make(map[leashDeviceEndpoint]bool)
		seenDn := make(map[leashEndpoint]bool)
		for _, sess := range sorted {
			mac := canonMAC(sess.MAC)
			dstIP := net.ParseIP(strings.TrimSpace(sess.DstIP))
			if mac == "" || dstIP == nil || dstIP.IsLoopback() || dstIP.IsUnspecified() || dstIP.IsLinkLocalUnicast() || dstIP.IsMulticast() {
				continue
			}
			dstCanon := dstIP.String()
			isDstV4 := dstIP.To4() != nil

			var cliIPs []string
			src := net.ParseIP(strings.TrimSpace(sess.SrcIP))
			if devIPsByMAC == nil && src != nil && (src.To4() != nil) == isDstV4 {
				cliIPs = append(cliIPs, src.String())
			}
			for _, rawCli := range devIPsByMAC[mac] {
				cIP := net.ParseIP(strings.TrimSpace(rawCli))
				if cIP == nil || (cIP.To4() != nil) != isDstV4 || cIP.IsLoopback() || cIP.IsUnspecified() || cIP.IsLinkLocalUnicast() {
					continue
				}
				if src == nil || src.Equal(cIP) {
					cliIPs = append(cliIPs, cIP.String())
				}
			}
			if devIPsByMAC != nil && len(cliIPs) == 0 {
				continue
			}
			sort.Strings(cliIPs)

			b, bits := &b6, 128
			if isDstV4 {
				b, bits = &b4, 32
			}
			for _, cli := range cliIPs {
				pair, valid := canonicalLeashEndpoint(leashEndpoint{cli, dstCanon})
				if !valid {
					continue
				}
				id := leashDeviceEndpoint{mac, pair}
				if !seenUp[id] {
					seenUp[id] = true
					fmt.Fprintf(b, "-A %s -s %s/%d -m mac --mac-source %s -d %s/%d -j MARK --set-xmark %s\n",
						leashMangleChainName, pair.src, bits, mac, pair.dst, bits, xmark)
				}
				if !seenDn[pair] {
					seenDn[pair] = true
					fmt.Fprintf(b, "-A %s -s %s/%d -d %s/%d -j MARK --set-xmark %s\n",
						leashMangleChainName, pair.dst, bits, pair.src, bits, xmark)
				}
			}
		}

		fmt.Fprintf(&b4, "-A %s -m mark --mark %s -j CONNMARK --save-mark --nfmask 0x%08x --ctmask 0x%08x\n",
			leashMangleChainName, xmark, markMask, markMask)
		fmt.Fprintf(&b6, "-A %s -m mark --mark %s -j CONNMARK --save-mark --nfmask 0x%08x --ctmask 0x%08x\n",
			leashMangleChainName, xmark, markMask, markMask)
	}

	b4.WriteString("COMMIT\n")
	b6.WriteString("COMMIT\n")
	return b4.String(), b6.String()
}

func (e *updateLeashEngine) syncLeashMangleDataplane(leashed []UpdateLeashSession) error {
	v4, v6 := BuildUpdateLeashManglePayloads(leashed, nil)
	return e.applyLeashMarks(v4, v6, len(leashed) > 0)
}

func (e *updateLeashEngine) sortedSessionsLocked() []UpdateLeashSession {
	out := make([]UpdateLeashSession, 0, len(e.sessions))
	for _, s := range e.sessions {
		cp := *s
		cp.fragments = nil
		if len(e.blockRules) > 0 {
			if kind, value, ok := normalizeBlockTarget(cp.DstHost); ok {
				cp.CoveringRules = e.coveringRulesLocked(cp.MAC, kind, value)
			}
		}
		cp.updatedTime = time.Time{}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DownBytes != out[j].DownBytes {
			return out[i].DownBytes > out[j].DownBytes
		}
		return out[i].SessionKey < out[j].SessionKey
	})
	return out
}

func (e *updateLeashEngine) applyLeashDataplane(leashKbps int) error {
	hncDir := ""
	if e.srv != nil {
		hncDir = e.srv.hncDir
	}
	if hncDir == "" && e.applyDataplaneFn == nil {
		return errors.New("UpdateLeash: missing HNC directory")
	}
	apFn := ApplyUpdateLeashNative
	if e.applyDataplaneFn != nil {
		apFn = e.applyDataplaneFn
	}
	return apFn(hncDir, 0, leashKbps)
}

func (e *updateLeashEngine) removeLeashDataplane(invalidate bool) error {
	hncDir := ""
	if e.srv != nil {
		hncDir = e.srv.hncDir
	}
	if hncDir == "" && e.removeNativeFn == nil && e.invalidateFn == nil {
		return errors.New("UpdateLeash: missing HNC directory")
	}
	rmFn := RemoveUpdateLeashNative
	if e.removeNativeFn != nil {
		rmFn = e.removeNativeFn
	}
	invFn := InvalidateDataplaneReconcileNative
	if e.invalidateFn != nil {
		invFn = e.invalidateFn
	}
	err := rmFn(hncDir, 0)
	if invalidate {
		invFn(hncDir, "")
	}
	return err
}

// resetForHotspotOff 在热点关闭时即刻删除非 pausedSet 动态会话(严格保留 pausedSet 与 conn_blocks),
// 归零 leashedCount、刷新 active JSON 并调用原生接口移除 1:9990 限速类及清空对账缓存。
func (e *updateLeashEngine) resetForHotspotOff() {
	e.dpMu.Lock()
	defer e.dpMu.Unlock()
	e.mu.Lock()
	hadLeashed := e.leashedCount.Load() > 0
	e.sampleError = ""
	e.dpStatus, e.dpError = "pending_sync", ""
	for skey, sess := range e.sessions {
		if !e.pausedSet[skey] {
			delete(e.sessions, skey)
			delete(e.bypassedSet, skey)
			continue
		}
		sess.State = leashStatePaused
		sess.Paused = true
		sess.AppliedKbps = 0
		sess.DownBps = 0
		sess.RateAvailable = false
		sess.AppliedVerified = false
		sess.OwnerVerified = false
		// 保留持久暂停。上次热点的连接和端点不能用于下一轮打标。
		sess.endpoints = nil
		clear(sess.fragments)
	}
	e.leashedCount.Store(0)
	hook := e.applyHook
	e.mu.Unlock()

	_, detail := e.syncLeashTargets(time.Now(), nil, 0, hadLeashed, true, true, nil)
	e.mu.Lock()
	e.finishLeashStatusLocked(false, detail)
	e.mu.Unlock()
	e.persistActiveLeash(nil)
	if hadLeashed && hook != nil {
		hook(nil)
	}
}

func (e *updateLeashEngine) needsHotspotOffCleanup() bool {
	if e.leashedCount.Load() > 0 {
		return true
	}
	e.mu.Lock()
	hasNonPaused := false
	for skey := range e.sessions {
		if !e.pausedSet[skey] {
			hasNonPaused = true
			break
		}
	}
	e.mu.Unlock()
	return hasNonPaused
}

func (e *updateLeashEngine) saveLeashReceipt(leashed []UpdateLeashSession, pending bool) error {
	path := e.activeRunPath()
	st, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if st != nil && !st.Mode().IsRegular() {
		return errors.New("UpdateLeash: invalid recovery record")
	}
	sorted := make([]UpdateLeashSession, len(leashed))
	copy(sorted, leashed)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].SessionKey < sorted[j].SessionKey
	})
	type leashDigestItem struct {
		SessionKey  string `json:"k"`
		MAC         string `json:"m"`
		SrcIP       string `json:"s"`
		DstHost     string `json:"h"`
		DstIP       string `json:"d"`
		AppliedKbps int    `json:"r"`
		State       string `json:"st"`
		BypassOnce  bool   `json:"b"`
		Paused      bool   `json:"p"`
	}
	digestList := make([]leashDigestItem, 0, len(sorted))
	for _, it := range sorted {
		digestList = append(digestList, leashDigestItem{
			SessionKey:  it.SessionKey,
			MAC:         it.MAC,
			SrcIP:       it.SrcIP,
			DstHost:     it.DstHost,
			DstIP:       it.DstIP,
			AppliedKbps: it.AppliedKbps,
			State:       it.State,
			BypassOnce:  it.BypassOnce,
			Paused:      it.Paused,
		})
	}
	digestBytes, err := json.Marshal(digestList)
	if err != nil {
		return err
	}
	digestKey := fmt.Sprintf("%t|%s", pending, digestBytes)
	e.mu.Lock()
	same := e.hasPersistedState && e.lastPersistedKey == digestKey
	e.mu.Unlock()
	if same && sameLeashReceipt(st, e.dp.receipt) {
		return nil
	}
	b, err := json.MarshalIndent(map[string]any{
		"updated_at": time.Now().Unix(), "leashed": sorted, "pending_cleanup": pending,
	}, "", "  ")
	if err != nil {
		return err
	}
	if len(b) > leashMaxReceiptBytes {
		return errors.New("UpdateLeash: recovery record too large")
	}
	if err := writeFileAtomicWithPerm(path, b, 0600); err != nil {
		return err
	}
	st, err = os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() != int64(len(b)) {
		return errors.New("UpdateLeash: receipt changed during save")
	}
	e.dp.receipt = st
	e.mu.Lock()
	e.lastPersistedKey = digestKey
	e.hasPersistedState = true
	e.mu.Unlock()
	return nil
}

func (e *updateLeashEngine) snapshot(refreshLive bool) map[string]any {
	if refreshLive {
		e.observeSample(time.Now(), e.sampleLiveFlows())
	} else {
		e.ObserveFlows(time.Now(), nil)
	}
	return e.leashSnapshot(false, false)
}

func (e *updateLeashEngine) summary() map[string]any {
	return e.leashSnapshot(false, true)
}

func (e *updateLeashEngine) evalNoClientsRelease(now time.Time) (time.Duration, bool) {
	idleExp := e.effectiveIdleExpire()
	findEarliestRem := func(ref time.Time) (time.Duration, bool, bool) {
		e.mu.Lock()
		defer e.mu.Unlock()
		var (
			found      bool
			anyExpired bool
			minRem     time.Duration
		)
		for skey, sess := range e.sessions {
			if e.pausedSet[skey] || sess.State != leashStateLeashed {
				continue
			}
			baseTs := sess.updatedTime
			if baseTs.IsZero() {
				baseTs = time.Unix(sess.UpdatedAt, 0)
			}
			rem := idleExp - ref.Sub(baseTs)
			if rem <= 0 {
				anyExpired = true
				continue
			}
			if !found || rem < minRem {
				found = true
				minRem = rem
			}
		}
		return minRem, found, anyExpired
	}

	minRem, found, anyExpired := findEarliestRem(now)
	if anyExpired {
		e.ObserveFlows(now, nil)
		minRem, found, _ = findEarliestRem(now)
	}
	if !found && e.leashedCount.Load() > 0 {
		return 50 * time.Millisecond, true
	}
	if !found {
		e.resumeIdleLeashOnce(now)
		return 0, false
	}
	return minRem + 15*time.Millisecond, true
}

func (e *updateLeashEngine) runLoop(stop <-chan struct{}) {
	if e == nil {
		<-stop
		return
	}
	wakeCh := e.ensureWakeCh()

	var timers v6PatrolTimers
	defer func() {
		timers.stop()
		e.loopMode.Store(int32(v6EngineModeSleeping))
	}()

	sampleDue := true
	var hotspotOffCleaned, releaseDue bool
	for {
		actCh, act, simOn := e.readActivity()
		now := time.Now()
		off := e.hotspotOff(act, simOn)
		poll := isV6EngineActive(act, simOn)
		if !poll {
			timers.stopTicker()
		}

		switch {
		case off:
			sampleDue = true
			timers.stopRelease()
			if !hotspotOffCleaned || e.needsHotspotOffCleanup() {
				e.resetForHotspotOff()
				hotspotOffCleaned = true
			}
		case poll:
			if sampleDue {
				hotspotOffCleaned = false
				timers.stopRelease()
				e.observeSample(now, e.sampleLiveFlows())
				sampleDue = false
			}
		default:
			sampleDue = true
			hotspotOffCleaned = false
			if releaseDue {
				e.ObserveFlows(now, nil)
			}
			timers.setRelease(e.evalNoClientsRelease(now))
		}

		// 接口可能先于活动度关停。清掉旧会话，仍按原周期核对，避免错过快速重开。
		if poll {
			timers.ensureTicker(e.effectivePollInterval())
		}
		e.loopMode.Store(int32(timers.mode()))
		releaseDue = false
		select {
		case <-stop:
			return
		case <-actCh:
		case <-wakeCh:
			// 唤醒和时钟都可能与关停同时到达。回到循环开头核对本轮活动状态后再采样。
			hotspotOffCleaned = false
			sampleDue = true
		case <-timers.ticks():
			sampleDue = true
		case <-v6TimerChannel(timers.release):
			timers.release = nil
			releaseDue = true
		}
	}
}

// ── HTTP: GET & POST /api/v6/update_leash ────────────────────────────────────

func (e *updateLeashEngine) isHotspotOffReadOnly() bool {
	if e == nil {
		return false
	}
	_, act, sim := e.readActivity()
	return e.hotspotOff(act, sim)
}

func (e *updateLeashEngine) hotspotOff(act Activity, sim bool) bool {
	return !sim && (act.Known && !act.HotspotActive || e.srv != nil && hotspotExplicitlyInactive(e.srv.hncDir))
}

// ReadOnlySnapshot 在 HotspotOff 期间返回零副作用的纯内存只读快照,
// 严禁采样 conntrack 或调用 ObserveFlows 覆写磁盘状态与触发数据面。
func (e *updateLeashEngine) ReadOnlySnapshot() map[string]any {
	return e.leashSnapshot(true, false)
}

func (s *server) apiUpdateLeash(w http.ResponseWriter, r *http.Request) {
	eng := s.v6State().leash
	isOffReadOnly := func() bool {
		if eng.isHotspotOffReadOnly() {
			return true
		}
		if act := activityNow(); act.Known && !act.HotspotActive && (s == nil || !s.simActive()) {
			return true
		}
		return false
	}
	if r.Method == http.MethodGet {
		// 采样和恢复由后台循环驱动，网页轮询不触发 conntrack 或内核写入。
		snap := eng.leashSnapshot(isOffReadOnly(), false)
		eng.addRepairState(snap)
		writeJSON(w, http.StatusOK, snap)
		return
	}
	s.requireMutation(func(w http.ResponseWriter, r *http.Request) {
		afterWrite := func() map[string]any {
			if isOffReadOnly() {
				return eng.ReadOnlySnapshot()
			}
			resp := eng.snapshot(false)
			eng.Wake()
			return resp
		}
		var req struct {
			RepairSHA256 json.RawMessage `json:"repair_sha256"`
			Action       string          `json:"action"` // "" | "config" | "bypass_once" | "pause_update" | "resume_update"
			Enabled      *bool           `json:"enabled"`
			GraceMB      *int            `json:"grace_mb"`
			LeashKbps    *int            `json:"leash_kbps"`
			SessionKey   string          `json:"session_key"`
			MAC          string          `json:"mac"`
			DstHost      string          `json:"dst_host"`
		}
		raw, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "bad json"})
			return
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad json", "detail": err.Error()})
			return
		}

		act := strings.ToLower(strings.TrimSpace(req.Action))
		if req.RepairSHA256 != nil && act != "config" {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "bad params", "detail": "修复需要显式提交完整配置"})
			return
		}
		switch act {
		case "", "config":
			p, err := parseLeashPatch(raw, false)
			if err != nil {
				writeJSON(w, 400, map[string]any{"ok": false, "error": "bad params", "detail": err.Error()})
				return
			}
			if s.rejectExpiredAction(w, r) {
				return
			}
			if code, err := s.saveLeashConfig(eng, p, act == "config"); err != nil {
				kind := "write failed"
				if code == 409 {
					kind = "conflict"
				}
				writeJSON(w, code, map[string]any{"ok": false, "error": kind, "detail": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, afterWrite())

		case "bypass_once":
			mac, _, target, valid := parseLeashSelector(req.MAC, req.DstHost, req.SessionKey, true)
			if !valid {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": "invalid or inconsistent update session"})
				return
			}
			host := canonicalUpdateHostGroup(target, "")
			skey := ""
			if mac != "" && host != "" {
				skey = mac + "|" + host
			}
			if !s.lockFilterWrite(w, r, false) {
				return
			}
			defer s.actionMu.Unlock()
			// 在确认配置来源前不要把会话提前改为“已放行”。同一组内只清本模块管理的项。
			keys := map[string]bool{}
			eng.mu.Lock()
			if skey != "" {
				keys[skey] = true
			} else {
				for k, sess := range eng.sessions {
					if (mac == "" || sess.MAC == mac) && (host == "" || sess.DstHost == host) {
						keys[k] = true
					}
				}
			}
			eng.mu.Unlock()
			cbResp := s.editConnBlocks(func(f *connBlockFile) actionResp {
				kept := f.Items[:0]
				for _, cur := range f.Items {
					group := canonicalUpdateHostGroup(cur.Value, cur.Value)
					if keys[cur.MAC+"|"+group] {
						if !isLeashBlock(cur) {
							return filterRejected("conflict", "同组存在其他来源或旧版封锁，已保留原规则")
						}
						continue
					}
					kept = append(kept, cur)
				}
				f.Items = kept
				return actionResp{OK: true}
			})
			if !cbResp.OK && cbResp.stepState("config") != actionStepVerified {
				writeActionResp(w, actionHTTPStatus(cbResp), cbResp)
				return
			}
			matched := 0
			eng.mu.Lock()
			for k := range keys {
				if sess := eng.sessions[k]; sess != nil && !eng.pausedSet[k] {
					// 只为可随真实会话过期的键记录一次性放行，避免注入永久豁免。
					eng.bypassedSet[k] = true
					matched++
					sess.BypassOnce = true
					sess.Paused = false
					sess.State = leashStateBypassed
					sess.AppliedKbps = 0
					sess.AppliedVerified = false
				}
			}
			eng.mu.Unlock()
			if !cbResp.OK {
				writeActionResp(w, actionHTTPStatus(cbResp), cbResp)
				return
			}
			resp := afterWrite()
			resp["action"] = "bypass_once"
			resp["bypassed_sessions"] = matched
			resp["status"], resp["steps"] = cbResp.Status, cbResp.Steps
			writeJSON(w, http.StatusOK, resp)

		case "pause_update", "resume_update":
			pause := act == "pause_update"
			mac, kind, normVal, ok := parseLeashSelector(req.MAC, req.DstHost, req.SessionKey, false)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": "invalid or inconsistent update session"})
				return
			}
			if !s.lockFilterWrite(w, r, false) {
				return
			}
			defer s.actionMu.Unlock()
			skey := mac + "|" + canonicalUpdateHostGroup(normVal, normVal)
			var before *UpdateLeashSession
			eng.mu.Lock()
			if old := eng.sessions[skey]; old != nil {
				cp := *old
				before = &cp
			}
			eng.mu.Unlock()
			cbResp, changed := s.changeUpdatePause(mac, kind, normVal, pause)
			if !cbResp.OK {
				writeActionResp(w, actionHTTPStatus(cbResp), cbResp)
				return
			}
			resp := afterWrite()
			resp["status"], resp["steps"], resp["action"] = cbResp.Status, cbResp.Steps, act
			eng.pauseReceipt(resp, mac, kind, normVal, changed, before)
			writeJSON(w, http.StatusOK, resp)

		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": "action must be config|bypass_once|pause_update|resume_update"})
		}
	})(w, r)
}

// self_studio.go — v5.37.0 「亮屏智能常驻 + 熄屏休眠自动增量蒸馏」统一 DPI 自训练控制器
//
// 彻底收口旧版 /api/self/* 三散装开关与 Studio 手动会话的锁竞态:
//  1. 支持三态统一策略 (持久化于 data/self_policy.json, 进程重启不丢失、不泄漏后台抓包):
//     - smart_screen (默认推荐): 亮屏智能常驻 — 手机亮屏时自动挂载双路真值采集与个人飞轮,
//     熄屏或屏幕未知时拆除常驻抓包句柄, 并在熄屏静默满 25 秒且有新增样本时自动执行增量蒸馏 + 编译下发 dpid;
//     - lease_15m (兼容旧参 full / observe): 15 分钟集中快训 — 到期自动增量蒸馏并无损退回原模式(smart_screen 或 off);
//     - off (兼容旧参 stop): 停止本机采集。
//  2. 修复 countLocalUsableArtifacts 未调用 fpFor(hncDir) + fpSt.loadLocked() 的统计与编译隐患。
package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type selfStudioPolicy struct {
	Mode            string `json:"mode"` // "smart_screen" | "lease_15m" | "off"
	PrevMode        string `json:"prev_mode,omitempty"`
	AutoExpand      bool   `json:"auto_expand"`
	AutoPromote     bool   `json:"auto_promote"`
	LeaseEndUnix    int64  `json:"lease_end_unix,omitempty"`
	LastDistillUnix int64  `json:"last_distill_unix,omitempty"`
	LastSampleSize  int64  `json:"last_sample_size,omitempty"`
	UpdatedUnix     int64  `json:"updated_unix"`
}

var (
	studioMu           sync.Mutex
	studioDistillRunMu sync.Mutex
	studioLoadedDir    string
	studioPolicy       selfStudioPolicy
	studioLeaseGen     uint64
	studioStopTimer    *time.Timer
	studioQuietTimer   *time.Timer
	studioDistilling   bool
	lastStudioDistill  *studioDistillSummary
)

type studioDistillSummary struct {
	Ts            int64    `json:"ts"`
	DurationMS    int64    `json:"duration_ms"`
	SamplesRead   int      `json:"samples_read"`
	ExclusiveFPs  int      `json:"exclusive_fps"`
	StartupUsable int      `json:"startup_usable"`
	PrototypeApps int      `json:"prototype_apps,omitempty"`
	NBTrained     int      `json:"nb_trained_samples"`
	NBClasses     int      `json:"nb_classes"`
	DPISynced     bool     `json:"dpi_synced"`
	Hints         []string `json:"hints,omitempty"`
}

func selfPolicyPath(hncDir string) string {
	return filepath.Join(hncDir, "data", "self_policy.json")
}

func selfOptInPath(hncDir string) string {
	return filepath.Join(hncDir, "data", "self_capture.optin")
}

func selfRuntimePath(hncDir string) string {
	return filepath.Join(hncDir, "run", "self_runtime.json")
}

func notifySelfCaptureWake(s *server) {
	if s != nil {
		if v, ok := v6Registry.Load(s); ok && v != nil {
			if st, ok2 := v.(*v6ServerState); ok2 && st != nil && st.leakGuard != nil {
				st.leakGuard.notifySSEChanged()
			}
		}
	}
	activityNotifySubscribers()
}

func ensureStudioPolicyLocked(s *server) {
	if studioLoadedDir == s.hncDir && studioPolicy.Mode != "" {
		return
	}
	studioLoadedDir = s.hncDir
	studioPolicy = loadStudioPolicy(s.hncDir)
}

// run/ 下的开关仅表示上次是否在采集。旧版甚至会默认创建，不能用作持久授权。
// 以配置文件为准，损坏、未知模式或显式关闭时不能回退到可能已过期的标记。
func loadStudioPolicy(hncDir string) selfStudioPolicy {
	fallback := selfStudioPolicy{Mode: "off", PrevMode: "off", UpdatedUnix: time.Now().Unix()}
	b, err := os.ReadFile(selfPolicyPath(hncDir))
	if err == nil {
		var p selfStudioPolicy
		if json.Unmarshal(b, &p) != nil {
			return fallback
		}
		switch p.Mode {
		case "smart_screen", "off", "lease_15m":
			return p
		case "", "always":
			// 兼容旧版带显式意向的备份。若多个字段冲突，关闭优先。
			var legacy map[string]any
			if json.Unmarshal(b, &legacy) != nil {
				return fallback
			}
			consent := false
			for _, key := range []string{"self_capture_opt_in", "self_capture_enabled", "opt_in", "enabled"} {
				if val, ok := legacy[key]; ok {
					if val != true {
						return fallback
					}
					consent = true
				}
			}
			if consent {
				p.Mode, p.PrevMode, p.LeaseEndUnix = "smart_screen", "smart_screen", 0
				return p
			}
		}
		return fallback
	}
	if !os.IsNotExist(err) {
		return fallback
	}

	// 旧版仅有持久授权时恢复亮屏采集，不额外开启自动写规则。
	for _, name := range []string{"self_capture.optin", "self_capture.enabled"} {
		path := filepath.Join(hncDir, "data", name)
		st, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !st.Mode().IsRegular() || st.Size() > 64 {
			return fallback
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fallback
		}
		switch strings.ToLower(strings.TrimSpace(string(raw))) {
		case "", "1", "true", "on", "enabled":
			fallback.Mode, fallback.PrevMode = "smart_screen", "smart_screen"
		}
		return fallback
	}
	// 保持全新安装原有的默认偏好，未主动开启采集时不会写运行标志。
	fallback.AutoExpand, fallback.AutoPromote = true, true
	return fallback
}

func saveStudioPolicyLocked(hncDir string) {
	if b, err := json.MarshalIndent(studioPolicy, "", "  "); err == nil {
		_ = discoverWriteAtomic(selfPolicyPath(hncDir), append(b, '\n'))
	}
}

func screenCurrentlyOn() bool {
	a := activityNow()
	// 屏幕状态不明时不启动可选的本机采集。用户主动发起的限时快训单独处理。
	return a.Known && a.ScreenKnown && a.ScreenOn
}

// self_runtime.json 会触发 dpid 的 inotify。只有策略或采集状态改变时才写入，
// 剩余秒数以 updated_unix 为起点，面板请求始终单独计算实时值。
type studioRuntimeKey struct {
	dir, mode                        string
	leaseEnd                         int64
	capture, screen, expand, promote bool
}

var lastStudioRuntime studioRuntimeKey // 由 studioMu 保护

func reconcileStudioFlagsLocked(s *server, now time.Time) (captureActive bool, screenOn bool, remSec int64) {
	ensureStudioPolicyLocked(s)
	nowU := now.Unix()
	screenOn = screenCurrentlyOn()

	if studioPolicy.Mode == "lease_15m" {
		if studioPolicy.LeaseEndUnix <= nowU || studioPolicy.LeaseEndUnix > nowU+180*60 {
			// 到期或时钟大幅回拨都不能无限延长采集。
			finishStudioLeaseLocked(s)
		} else {
			remSec = studioPolicy.LeaseEndUnix - nowU
		}
	}

	switch studioPolicy.Mode {
	case "smart_screen":
		captureActive = screenOn
	case "lease_15m":
		captureActive = true
	default:
		captureActive = false
	}

	_, prevSelfErr := os.Stat(s.selfFlagPath())
	prevCap := prevSelfErr == nil

	// 从关闭状态临时快训仅保存带期限的策略，不能留下无期限的常驻授权。
	resident := studioPolicy.Mode == "smart_screen" || (studioPolicy.Mode == "lease_15m" && studioPolicy.PrevMode == "smart_screen")
	_ = setStudioFlagFile(selfOptInPath(s.hncDir), resident)
	_ = setStudioFlagFile(s.selfFlagPath(), captureActive)
	_ = setStudioFlagFile(s.autoExpandFlagPath(), captureActive && studioPolicy.AutoExpand)
	_ = setStudioFlagFile(s.autoPromoteFlagPath(), captureActive && studioPolicy.AutoPromote)

	key := studioRuntimeKey{s.hncDir, studioPolicy.Mode, studioPolicy.LeaseEndUnix, captureActive, screenOn, studioPolicy.AutoExpand, studioPolicy.AutoPromote}
	if _, err := os.Stat(selfRuntimePath(s.hncDir)); key != lastStudioRuntime || err != nil {
		rt, _ := json.Marshal(map[string]interface{}{
			"mode":          studioPolicy.Mode,
			"capture_on":    captureActive,
			"screen_on":     screenOn,
			"auto_expand":   studioPolicy.AutoExpand,
			"auto_promote":  studioPolicy.AutoPromote,
			"lease_rem_sec": remSec,
			"updated_unix":  nowU,
		})
		if err := discoverWriteAtomic(selfRuntimePath(s.hncDir), rt); err == nil {
			lastStudioRuntime = key
		}
	}

	if prevCap != captureActive {
		notifySelfCaptureWake(s)
	}
	return captureActive, screenOn, remSec
}

func finishStudioLeaseLocked(s *server) {
	studioPolicy.Mode = studioPolicy.PrevMode
	if studioPolicy.Mode != "smart_screen" {
		studioPolicy.Mode = "off"
	}
	studioPolicy.LeaseEndUnix = 0
	saveStudioPolicyLocked(s.hncDir)
}

func cancelStudioLeaseLocked() {
	studioLeaseGen++
	if studioStopTimer != nil {
		studioStopTimer.Stop()
		studioStopTimer = nil
	}
}

// 服务重启与用户发起快训共用同一条到期路径。只等待剩余时间，旧回调不能结束新会话。
func armStudioLeaseLocked(s *server) {
	cancelStudioLeaseLocked()
	if studioPolicy.Mode != "lease_15m" {
		return
	}
	gen := studioLeaseGen
	d := time.Until(time.Unix(studioPolicy.LeaseEndUnix, 0))
	studioStopTimer = time.AfterFunc(d, func() {
		studioMu.Lock()
		if gen != studioLeaseGen || studioLoadedDir != s.hncDir {
			studioMu.Unlock()
			return
		}
		studioStopTimer = nil
		// 先撤销快训，再做可能耗时的本地模型更新。查询接口可能已经处理过到期。
		if studioPolicy.Mode == "lease_15m" {
			finishStudioLeaseLocked(s)
			reconcileStudioFlagsLocked(s, time.Now())
		}
		studioMu.Unlock()
		_, _ = runStudioDistillPipeline(s)
	})
}

// Android 深睡可能暂停单调时钟。复用已有活动采样，比对持久化的墙钟截止时间，
// 无需添加轮询。只提前触发尚未执行的回调，不在采样线程上执行蒸馏。
func (s *server) checkStudioLeaseDeadline(now time.Time) {
	if !studioMu.TryLock() {
		return
	}
	defer studioMu.Unlock()
	if studioLoadedDir != s.hncDir || studioStopTimer == nil || studioPolicy.Mode != "lease_15m" {
		return
	}
	if (studioPolicy.LeaseEndUnix <= now.Unix() || studioPolicy.LeaseEndUnix > now.Unix()+180*60) && studioStopTimer.Stop() {
		studioStopTimer.Reset(0)
	}
}

// SelfResidentLoop 监听全局亮屏/熄屏状态变化: 亮屏自动恢复常驻真值采集, 熄屏立即挂起抓包并按需静默增量蒸馏。
func (s *server) SelfResidentLoop(stopCh <-chan struct{}) {
	actCh := activityChanged()
	studioMu.Lock()
	reconcileStudioFlagsLocked(s, time.Now())
	armStudioLeaseLocked(s)
	studioMu.Unlock()

	for {
		select {
		case <-stopCh:
			studioMu.Lock()
			cancelStudioLeaseLocked()
			if studioQuietTimer != nil {
				studioQuietTimer.Stop()
				studioQuietTimer = nil
			}
			studioMu.Unlock()
			return
		case <-actCh:
			actCh = activityChanged()
			now := time.Now()
			studioMu.Lock()
			ensureStudioPolicyLocked(s)
			wasCapErr := func() bool { _, e := os.Stat(s.selfFlagPath()); return e == nil }()
			capNow, screenOn, _ := reconcileStudioFlagsLocked(s, now)
			needQuietDistill := !capNow && !screenOn && activityNow().screenOff() && studioPolicy.Mode == "smart_screen" && !studioDistilling &&
				now.Unix()-studioPolicy.LastDistillUnix >= 900 && hasNewLabelSamplesLocked(s.hncDir)
			if needQuietDistill && studioQuietTimer == nil {
				studioQuietTimer = time.AfterFunc(25*time.Second, func() {
					studioMu.Lock()
					ensureStudioPolicyLocked(s)
					if studioDistilling || studioPolicy.Mode == "off" || studioPolicy.Mode == "lease_15m" || !activityNow().screenOff() {
						studioQuietTimer = nil
						studioMu.Unlock()
						return
					}
					studioDistilling = true
					studioQuietTimer = nil
					studioMu.Unlock()

					_, _ = runStudioDistillPipeline(s)

					studioMu.Lock()
					studioDistilling = false
					studioPolicy.LastDistillUnix = time.Now().Unix()
					studioPolicy.LastSampleSize = todaySampleFileSize(s.hncDir)
					saveStudioPolicyLocked(s.hncDir)
					studioMu.Unlock()
				})
			} else if (screenOn || studioPolicy.Mode == "off") && studioQuietTimer != nil {
				studioQuietTimer.Stop()
				studioQuietTimer = nil
			}
			studioMu.Unlock()

			if wasCapErr != capNow {
				_ = pokeDPIDStudio(s.hncDir, 450*time.Millisecond)
			}
		}
	}
}

func todaySampleFileSize(hncDir string) int64 {
	name := "label_samples." + time.Now().Format("20060102") + ".jsonl"
	for _, dir := range selfStudioScanDirs(hncDir) {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return st.Size()
		}
	}
	return 0
}

func readLabelSamplesStatsRaw(hncDir string) ([]byte, error) {
	var lastErr error
	for _, dir := range selfStudioScanDirs(hncDir) {
		b, err := os.ReadFile(filepath.Join(dir, "label_samples.stats.json"))
		if err == nil {
			return b, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func hasNewLabelSamplesLocked(hncDir string) bool {
	sz := todaySampleFileSize(hncDir)
	return sz-studioPolicy.LastSampleSize >= 2048
}

func pokeDPIDStudio(hncDir string, waitMax time.Duration) bool {
	poke := filepath.Join(hncDir, "run", "self_studio.poke")
	_ = discoverWriteAtomic(poke, []byte("1\n"))
	deadline := time.Now().Add(waitMax)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(poke); os.IsNotExist(err) {
			return true
		}
		time.Sleep(45 * time.Millisecond)
	}
	return false
}

func setStudioFlagFile(path string, on bool) error {
	if on {
		// 不反复替换已有标志，避免每次刷新页面都触发 dpid 的文件监控。
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		return discoverWriteAtomic(path, []byte("enabled\n"))
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func countLocalUsableArtifacts(hncDir string, rp rpSources, now time.Time) (usableFPs int, usableStartups int) {
	nowUnix := now.Unix()
	fpSt := fpFor(hncDir)
	fpSt.mu.Lock()
	fpSt.loadLocked()
	for _, e := range fpSt.m {
		if e != nil && e.verdict(nowUnix).Usable {
			usableFPs++
		}
	}
	fpSt.mu.Unlock()
	usableFPs += len(rp.userJA4)

	learned, _ := startupFor(hncDir).learnedView(now)
	for _, a := range learned {
		if a.Usable {
			usableStartups++
		}
	}
	if usableFPs < len(rp.fps)+len(rp.userJA4) {
		usableFPs = len(rp.fps) + len(rp.userJA4)
	}
	if usableStartups < len(rp.startup) {
		usableStartups = len(rp.startup)
	}
	return usableFPs, usableStartups
}

func (s *server) apiSelfStudio(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "GET only"})
		return
	}
	now := time.Now()
	hncDir := s.hncDir

	studioMu.Lock()
	captureActive, screenOn, leaseRem := reconcileStudioFlagsLocked(s, now)
	curMode := studioPolicy.Mode
	expOn := studioPolicy.AutoExpand && curMode != "off"
	proOn := studioPolicy.AutoPromote && curMode != "off"
	lastD := lastStudioDistill
	studioMu.Unlock()

	var userApps, activeApps, tlsEvents, dnsEvents, candHigh, expRules, proRules int
	var activeIfaces []map[string]interface{}
	if b, err := os.ReadFile(filepath.Join(hncDir, "run", "dpi_state.json")); err == nil && len(b) < 8<<20 {
		var st struct {
			Self *struct {
				CandidateHigh     int `json:"candidate_high"`
				CandidatePromoted int `json:"candidate_promoted"`
				AutoExpandedCount int `json:"auto_expanded_count"`
				AutoPromotedCount int `json:"auto_promoted_count"`
				Interfaces        []struct {
					Name      string `json:"name"`
					RxBytes   uint64 `json:"rx_bytes"`
					TLSEvents uint64 `json:"tls_events"`
					DNSEvents uint64 `json:"dns_events"`
				} `json:"interfaces"`
				AppsByUID map[string]struct {
					IsSystem    bool `json:"is_system"`
					ActiveConns int  `json:"active_conns"`
				} `json:"apps_by_uid"`
			} `json:"self"`
		}
		if json.Unmarshal(b, &st) == nil && st.Self != nil {
			candHigh = st.Self.CandidateHigh
			expRules = st.Self.AutoExpandedCount
			proRules = st.Self.CandidatePromoted
			if st.Self.AutoPromotedCount > proRules {
				proRules = st.Self.AutoPromotedCount
			}
			for _, ifc := range st.Self.Interfaces {
				kind := "other"
				lowIf := strings.ToLower(ifc.Name)
				if strings.HasPrefix(lowIf, "wlan") {
					kind = "wifi"
				} else if strings.HasPrefix(lowIf, "rmnet") || strings.HasPrefix(lowIf, "ccmni") || strings.HasPrefix(lowIf, "wwan") || strings.HasPrefix(lowIf, "sipa_eth") || strings.HasPrefix(lowIf, "seth_") {
					kind = "cellular"
				} else if strings.HasPrefix(lowIf, "tun") || strings.HasPrefix(lowIf, "wg") || strings.HasPrefix(lowIf, "meta") || strings.HasPrefix(lowIf, "utun") || strings.HasPrefix(lowIf, "vpn") || strings.HasPrefix(lowIf, "tailscale") {
					kind = "tun"
				}
				tlsEvents += int(ifc.TLSEvents)
				dnsEvents += int(ifc.DNSEvents)
				activeIfaces = append(activeIfaces, map[string]interface{}{
					"name":       ifc.Name,
					"kind":       kind,
					"rx_bytes":   ifc.RxBytes,
					"tls_events": ifc.TLSEvents,
					"dns_events": ifc.DNSEvents,
				})
			}
			for _, ap := range st.Self.AppsByUID {
				if !ap.IsSystem {
					userApps++
				}
				if ap.ActiveConns > 0 {
					activeApps++
				}
			}
		}
	}

	samplesCnt := 0
	if stB, err := readLabelSamplesStatsRaw(hncDir); err == nil {
		var ls struct {
			Written int `json:"written"`
		}
		if json.Unmarshal(stB, &ls) == nil {
			samplesCnt = ls.Written
		}
	}
	rp := rpCollect(hncDir, now)
	if expRules == 0 && len(rp.autoExpanded) > 0 {
		expRules = len(rp.autoExpanded)
	}
	if proRules == 0 && len(rp.autoPromoted) > 0 {
		proRules = len(rp.autoPromoted)
	}
	localFPs, localStartups := countLocalUsableArtifacts(hncDir, rp, now)

	fcPoolMu.Lock()
	nbPool := len(fcPool)
	fcPoolMu.Unlock()
	fcModelMu.RLock()
	nbClasses := 0
	if fcLiveModel != nil {
		nbClasses = len(fcLiveModel.m.NCat)
	}
	fcModelMu.RUnlock()

	protoCnt := loadPrototypeStore(hncDir).AppCount()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":             true,
		"generated_at":   now.Unix(),
		"prototype_apps": protoCnt,
		"capture": map[string]interface{}{
			"mode":                 curMode,
			"enabled":              curMode != "off",
			"capturing_now":        captureActive,
			"screen_on":            screenOn,
			"screen_known":         activityNow().ScreenKnown,
			"lease_active":         curMode == "lease_15m" && leaseRem > 0,
			"auto_expand_enabled":  expOn,
			"auto_promote_enabled": proOn,
			"lease_rem_sec":        leaseRem,
			"active_ifaces":        activeIfaces,
			"tls_events":           tlsEvents,
			"dns_events":           dnsEvents,
		},
		"counters": map[string]interface{}{
			"user_apps":        userApps,
			"active_apps":      activeApps,
			"prototype_apps":   protoCnt,
			"samples_written":  samplesCnt,
			"expanded_rules":   expRules,
			"promoted_rules":   proRules,
			"candidate_high":   candHigh,
			"usable_fps":       localFPs,
			"usable_startups":  localStartups,
			"nb_pool_samples":  nbPool,
			"nb_classes_ready": nbClasses,
		},
		"rulepack": map[string]interface{}{
			"domains":  len(rp.userCustom) + len(rp.userDomain) + len(rp.autoExpanded) + len(rp.autoPromoted),
			"fps":      len(rp.fps) + len(rp.userJA4),
			"startups": len(rp.startup),
		},
		"last_distill": lastD,
	})
}

func dispatchStudioAction(s *server, action string, p map[string]string) (actionResp, bool) {
	switch action {
	case "self_studio_start":
		return actionSelfStudioStart(s, p), true
	case "self_studio_distill":
		return actionSelfStudioDistill(s, p), true
	case "self_studio_export":
		return actionSelfStudioExport(s, p), true
	case "dpi_distill_now":
		purgeDynamicVPNConduitSamples(s.hncDir)
		return actionDPIDistillNow(s, p), true
	case "flow_cls_retrain":
		n, cls, ok := TriggerFlowClsRetrain(s.hncDir, time.Now())
		b, _ := json.Marshal(map[string]interface{}{"samples": n, "classes": cls, "retrained": ok})
		return actionResp{OK: true, Detail: string(b)}, true
	default:
		return actionResp{}, false
	}
}

func actionSelfStudioStart(s *server, p map[string]string) actionResp {
	rawMode := strings.TrimSpace(p["mode"])
	if rawMode == "" {
		rawMode = "smart_screen"
	}
	var normMode string
	observeOnly := false
	switch rawMode {
	case "smart_screen":
		normMode = "smart_screen"
	case "lease_15m", "full":
		normMode = "lease_15m"
	case "observe":
		normMode = "lease_15m"
		observeOnly = true
	case "off", "stop":
		normMode = "off"
	default:
		return actionResp{OK: false, Error: "bad params", Detail: "mode must be smart_screen, lease_15m, full, observe, or off"}
	}

	now := time.Now()
	studioMu.Lock()
	ensureStudioPolicyLocked(s)
	cancelStudioLeaseLocked()
	if v := strings.TrimSpace(p["auto_expand"]); v != "" {
		if b, ok := parseBoolStr(v); ok {
			studioPolicy.AutoExpand = b
		}
	}
	if v := strings.TrimSpace(p["auto_promote"]); v != "" {
		if b, ok := parseBoolStr(v); ok {
			studioPolicy.AutoPromote = b
		}
	}

	if normMode == "off" {
		if studioQuietTimer != nil {
			studioQuietTimer.Stop()
			studioQuietTimer = nil
		}
		studioPolicy.Mode = "off"
		studioPolicy.PrevMode = "off"
		studioPolicy.LeaseEndUnix = 0
		studioPolicy.UpdatedUnix = now.Unix()
		saveStudioPolicyLocked(s.hncDir)
		_, _, _ = reconcileStudioFlagsLocked(s, now)
		studioMu.Unlock()
		if p["distill"] == "1" {
			_, _ = runStudioDistillPipeline(s)
		}
		woke := pokeDPIDStudio(s.hncDir, 900*time.Millisecond)
		b, _ := json.Marshal(map[string]interface{}{
			"mode":          "off",
			"auto_stop_min": 0,
			"lease_rem_sec": 0,
			"dpid_synced":   woke,
		})
		return actionResp{OK: true, Detail: string(b)}
	}

	if normMode == "smart_screen" {
		studioPolicy.Mode = "smart_screen"
		studioPolicy.PrevMode = "smart_screen"
		studioPolicy.LeaseEndUnix = 0
		studioPolicy.UpdatedUnix = now.Unix()
		saveStudioPolicyLocked(s.hncDir)
		_, _, _ = reconcileStudioFlagsLocked(s, now)
		studioMu.Unlock()
		woke := pokeDPIDStudio(s.hncDir, 900*time.Millisecond)
		b, _ := json.Marshal(map[string]interface{}{
			"mode":          "smart_screen",
			"auto_stop_min": 0,
			"lease_rem_sec": 0,
			"dpid_synced":   woke,
		})
		return actionResp{OK: true, Detail: string(b)}
	}

	// normMode == "lease_15m"
	if studioPolicy.Mode != "lease_15m" {
		studioPolicy.PrevMode = studioPolicy.Mode
		if studioPolicy.PrevMode == "" {
			studioPolicy.PrevMode = "smart_screen"
		}
	}
	studioPolicy.Mode = "lease_15m"
	if observeOnly {
		studioPolicy.AutoExpand = false
		studioPolicy.AutoPromote = false
	}
	autoMin := 15
	if m, err := strconv.Atoi(strings.TrimSpace(p["auto_stop_min"])); err == nil && m >= 1 && m <= 180 {
		autoMin = m
	}
	dur := time.Duration(autoMin) * time.Minute
	studioPolicy.LeaseEndUnix = now.Add(dur).Unix()
	studioPolicy.UpdatedUnix = now.Unix()
	saveStudioPolicyLocked(s.hncDir)
	_, _, rem := reconcileStudioFlagsLocked(s, now)

	armStudioLeaseLocked(s)
	studioMu.Unlock()

	woke := pokeDPIDStudio(s.hncDir, 900*time.Millisecond)
	b, _ := json.Marshal(map[string]interface{}{
		"mode":          rawMode,
		"auto_stop_min": autoMin,
		"lease_rem_sec": rem,
		"dpid_synced":   woke,
	})
	return actionResp{OK: true, Detail: string(b)}
}

// detectDynamicVPNConduitUIDsAndPkgs 汇总动态检测到的 VPN/代理导管 UID 与包名:
//  1. run/dpi_state.json 中 dpid 实时标记了 flywheel_excluded=true 的 UID/Pkg(含改包名持 /dev/tun 与高基数导管);
//  2. run/vpn_conduit_uids.json(可选辅助快照);
//  3. 当本机存在活跃 TUN 接口(/sys/class/net/*/tun_flags)时, 实时扫描 /proc/<pid>/fd 持有 /dev/tun 或 /dev/net/tun 的应用 UID(>=10000)。
func detectDynamicVPNConduitUIDsAndPkgs(hncDir string) (map[int]bool, map[string]bool) {
	uids := map[int]bool{}
	pkgs := buildConduitPkgSet(hncDir)

	if b, err := os.ReadFile(filepath.Join(hncDir, "run", "dpi_state.json")); err == nil && len(b) > 0 && len(b) < 8<<20 {
		var doc struct {
			Self *struct {
				AppsByUID map[string]struct {
					UID              int    `json:"uid"`
					Pkg              string `json:"pkg"`
					FlywheelExcluded bool   `json:"flywheel_excluded"`
				} `json:"apps_by_uid"`
			} `json:"self"`
		}
		if json.Unmarshal(b, &doc) == nil && doc.Self != nil {
			for k, ap := range doc.Self.AppsByUID {
				if !ap.FlywheelExcluded {
					continue
				}
				u := ap.UID
				if u <= 0 {
					u, _ = strconv.Atoi(strings.TrimSpace(k))
				}
				if u >= 10000 {
					uids[u] = true
				}
				if p := strings.TrimSpace(ap.Pkg); p != "" {
					pkgs[p] = true
				}
			}
		}
	}

	if b, err := os.ReadFile(filepath.Join(hncDir, "run", "vpn_conduit_uids.json")); err == nil && len(b) > 0 && len(b) < 64<<10 {
		var extra struct {
			UIDs []int    `json:"uids"`
			Pkgs []string `json:"pkgs"`
		}
		if json.Unmarshal(b, &extra) == nil {
			for _, u := range extra.UIDs {
				if u >= 10000 {
					uids[u] = true
				}
			}
			for _, p := range extra.Pkgs {
				if p = strings.TrimSpace(p); p != "" {
					pkgs[p] = true
				}
			}
		}
	}

	hasActiveTun := false
	if netDevs, err := os.ReadDir("/sys/class/net"); err == nil {
		for _, nd := range netDevs {
			if _, terr := os.Stat(filepath.Join("/sys/class/net", nd.Name(), "tun_flags")); terr == nil {
				hasActiveTun = true
				break
			}
		}
	}
	if hasActiveTun {
		if procs, err := os.ReadDir("/proc"); err == nil {
			for _, pe := range procs {
				if !pe.IsDir() {
					continue
				}
				name := pe.Name()
				if len(name) == 0 || name[0] < '1' || name[0] > '9' {
					continue
				}
				stBytes, err := os.ReadFile(filepath.Join("/proc", name, "status"))
				if err != nil {
					continue
				}
				procUID := 0
				for _, ln := range strings.Split(string(stBytes), "\n") {
					if strings.HasPrefix(ln, "Uid:") {
						fields := strings.Fields(ln)
						if len(fields) >= 2 {
							procUID, _ = strconv.Atoi(fields[1])
						}
						break
					}
				}
				if procUID < 10000 || uids[procUID] {
					continue
				}
				fdDir := filepath.Join("/proc", name, "fd")
				fds, err := os.ReadDir(fdDir)
				if err != nil {
					continue
				}
				for _, fd := range fds {
					target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
					if err != nil {
						continue
					}
					if target == "/dev/tun" || target == "/dev/net/tun" || strings.Contains(target, "[tun]") {
						uids[procUID] = true
						break
					}
				}
			}
		}
	}
	return uids, pkgs
}

// purgeDynamicVPNConduitSamples 在执行本机指纹/冷启动/原型蒸馏前清洗 label_samples.*.jsonl 中由动态 VPN 导管 UID 产生的代发污染样本。
// 若文件中无命中行则零写盘返回。
func purgeDynamicVPNConduitSamples(hncDir string) int {
	if strings.TrimSpace(hncDir) == "" {
		return 0
	}
	conduitUIDs, conduitPkgs := detectDynamicVPNConduitUIDsAndPkgs(hncDir)
	if len(conduitUIDs) == 0 && len(conduitPkgs) == 0 {
		return 0
	}
	files := selfStudioLabelSampleFiles(hncDir)
	removed := 0
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) == 0 || len(raw) > 32<<20 {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		var kept []string
		changed := false
		for _, ln := range lines {
			trimmed := strings.TrimSpace(ln)
			if trimmed == "" {
				continue
			}
			var sm struct {
				UID int    `json:"uid"`
				Pkg string `json:"pkg"`
			}
			if json.Unmarshal([]byte(trimmed), &sm) == nil {
				if (sm.UID >= 10000 && conduitUIDs[sm.UID]) || (sm.Pkg != "" && conduitPkgs[sm.Pkg]) {
					changed = true
					removed++
					continue
				}
			}
			kept = append(kept, trimmed)
		}
		if changed {
			var out []byte
			if len(kept) > 0 {
				out = []byte(strings.Join(kept, "\n") + "\n")
			}
			_ = discoverWriteAtomic(path, out)
		}
	}
	return removed
}

func runStudioDistillPipeline(s *server) (studioDistillSummary, error) {
	studioDistillRunMu.Lock()
	defer studioDistillRunMu.Unlock()

	t0 := time.Now()
	synced := pokeDPIDStudio(s.hncDir, 1200*time.Millisecond)
	purgeDynamicVPNConduitSamples(s.hncDir)
	now := time.Now()
	rep, err := s.DistillPersonalNow(now, DistillOptions{LookbackDays: 7, AllowUnmappedPkg: true})
	nbN, nbCls, _ := TriggerFlowClsRetrain(s.hncDir, now)
	protoApps := distillFewShotPrototypes(s.hncDir, now)
	_ = exportCompiledFPForDPID(s.hncDir, now)
	_ = os.Chtimes(rpRulesDir(s.hncDir), now, now)
	_ = discoverWriteAtomic(filepath.Join(s.hncDir, "run", "dpi_rules.reload"), []byte(strconv.FormatInt(now.UnixNano(), 10)+"\n"))

	sum := studioDistillSummary{
		Ts:            now.Unix(),
		DurationMS:    time.Since(t0).Milliseconds(),
		SamplesRead:   rep.SamplesScanned,
		ExclusiveFPs:  rep.ExclusiveCount,
		StartupUsable: rep.StartupUsable,
		PrototypeApps: protoApps,
		NBTrained:     nbN,
		NBClasses:     nbCls,
		DPISynced:     synced,
		Hints:         rep.Hints,
	}
	studioMu.Lock()
	lastStudioDistill = &sum
	studioPolicy.LastDistillUnix = now.Unix()
	studioPolicy.LastSampleSize = todaySampleFileSize(s.hncDir)
	saveStudioPolicyLocked(s.hncDir)
	studioMu.Unlock()
	return sum, err
}

func actionSelfStudioDistill(s *server, _ map[string]string) actionResp {
	sum, err := runStudioDistillPipeline(s)
	if err != nil {
		return actionResp{OK: false, Error: "distill failed", Detail: err.Error()}
	}
	b, _ := json.Marshal(sum)
	return actionResp{OK: true, Detail: string(b)}
}

func actionSelfStudioExport(s *server, p map[string]string) actionResp {
	if p["distill_first"] != "0" {
		_, _ = runStudioDistillPipeline(s)
	}
	return actionDPIRulepackExport(s, p)
}

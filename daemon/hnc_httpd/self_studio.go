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
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/output"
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
	studioSource       struct {
		dir  string
		info os.FileInfo
	}
	studioPolicy selfStudioPolicy
	studioUndo   struct {
		version       undoVersion
		before, after selfStudioPolicy
	}
	studioLeaseGen    uint64
	studioStopTimer   *time.Timer
	studioQuietTimer  *time.Timer
	studioDistilling  bool
	lastStudioDistill *studioDistillSummary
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

func studioSourceCurrentLocked(dir string) bool {
	if studioSource.dir != dir {
		return true
	}
	current, err := os.Lstat(selfPolicyPath(dir))
	return (err == nil || os.IsNotExist(err)) && sameStatusFile(studioSource.info, current)
}

func rememberStudioSourceLocked(dir string) {
	studioSource.dir = dir
	studioSource.info, _ = os.Lstat(selfPolicyPath(dir))
}

func ensureStudioPolicyLocked(s *server) {
	cached := studioLoadedDir == s.hncDir && studioPolicy.Mode != ""
	if cached && studioSourceCurrentLocked(s.hncDir) {
		return
	}
	studioLoadedDir = s.hncDir
	rememberStudioSourceLocked(s.hncDir)
	studioPolicy = loadStudioPolicy(s.hncDir)
	if cached && studioStopTimer != nil {
		armStudioLeaseLocked(s)
	}
}

// run/ 下的开关仅表示上次是否在采集。旧版甚至会默认创建，不能用作持久授权。
// 以配置文件为准，损坏、未知模式或显式关闭时不能回退到可能已过期的标记。
func loadStudioPolicy(hncDir string) selfStudioPolicy {
	fallback := selfStudioPolicy{Mode: "off", PrevMode: "off", UpdatedUnix: time.Now().Unix()}
	b, err := readDPIRulesFile(selfPolicyPath(hncDir), studioPolicyLimit)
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

const studioPolicyLimit = 64 << 10

func studioPolicyBytes(hncDir string) ([]byte, error) {
	b, err := readDPIRulesFile(selfPolicyPath(hncDir), studioPolicyLimit)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return b, validateStudioPolicy(b)
}

func validateStudioPolicy(b []byte) error {
	var policy selfStudioPolicy
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &policy) != nil || json.Unmarshal(b, &raw) != nil || raw == nil {
		return errors.New("本机采集策略已损坏，保留原文件")
	}
	switch policy.Mode {
	case "off", "smart_screen", "lease_15m", "always", "":
	default:
		return errors.New("无法识别本机采集策略版本，保留原文件")
	}
	return nil
}

func writeStudioPolicy(hncDir string, p selfStudioPolicy) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return discoverWriteAtomic(selfPolicyPath(hncDir), append(b, '\n'))
}

// 调用者持有 studioMu；跨进程 JSON 锁只覆盖文件操作，不在其中等待 dpid。
func saveStudioPolicyLocked(hncDir string) error {
	release, err := acquireConfigWriteLock(hncDir)
	if err != nil {
		return err
	}
	defer release()
	if _, err = studioPolicyBytes(hncDir); err != nil {
		return err
	}
	if !studioSourceCurrentLocked(hncDir) {
		return errors.New("本机采集策略已变化，跳过旧会话保存")
	}
	if err = writeStudioPolicy(hncDir, studioPolicy); err == nil {
		rememberStudioSourceLocked(hncDir)
	}
	return err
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

func studioLeaseExpired(p selfStudioPolicy, now int64) bool {
	return p.Mode == "lease_15m" && (p.LeaseEndUnix <= now || p.LeaseEndUnix > now+180*60)
}
func finishStudioLease(p *selfStudioPolicy) {
	p.Mode = p.PrevMode
	if p.Mode != "smart_screen" {
		p.Mode = "off"
	}
	p.LeaseEndUnix = 0
}

func reconcileStudioFlagsLocked(s *server, now time.Time) (bool, bool, int64) {
	on, screen, rem, err := syncStudioFlagsLocked(s, now)
	if err != nil {
		log.Printf("本机采集运行标志同步失败: %v", err)
	}
	return on, screen, rem
}

func syncStudioFlagsLocked(s *server, now time.Time) (bool, bool, int64, error) {
	ensureStudioPolicyLocked(s)
	var err error
	if studioLeaseExpired(studioPolicy, now.Unix()) {
		finishStudioLease(&studioPolicy)
		// 到期必须先撤销采集，落盘锁忙也不能延长旧会话。
		on, screen, rem, applyErr := applyStudioFlagsLocked(s, now)
		err = saveStudioPolicyLocked(s.hncDir)
		return on, screen, rem, errors.Join(err, applyErr)
	}
	on, screen, rem, applyErr := applyStudioFlagsLocked(s, now)
	return on, screen, rem, errors.Join(err, applyErr)
}

func studioCaptureRequested(p selfStudioPolicy, screenOn bool) bool {
	return p.Mode == "lease_15m" || (p.Mode == "smart_screen" && screenOn)
}

// 策略决定要做什么。实际状态始终从调和后的文件读取，句柄状态另由 dpid 回报。
func applyStudioFlagsLocked(s *server, now time.Time) (bool, bool, int64, error) {
	p := studioPolicy
	screen := screenCurrentlyOn()
	want := studioCaptureRequested(p, screen)
	rem := int64(0)
	if p.Mode == "lease_15m" {
		rem = max(p.LeaseEndUnix-now.Unix(), int64(0))
	}
	prev := output.ControlFlagEnabled(s.selfFlagPath())
	resident := p.Mode == "smart_screen" || (p.Mode == "lease_15m" && p.PrevMode == "smart_screen")
	var err error
	if want {
		// 先检查所有目标，避免在目录/管道等异常文件尚未处理时开启一部分权限。
		for _, target := range []string{s.selfFlagPath(), s.autoExpandFlagPath(), s.autoPromoteFlagPath(), selfOptInPath(s.hncDir), selfRuntimePath(s.hncDir)} {
			if _, e := studioFlagExists(target); e != nil {
				return prev, screen, rem, e
			}
		}
		if err = setStudioFlagFile(selfOptInPath(s.hncDir), resident); err == nil {
			err = setStudioFlagFile(s.autoExpandFlagPath(), p.AutoExpand)
		}
		if err == nil {
			err = setStudioFlagFile(s.autoPromoteFlagPath(), p.AutoPromote)
		}
		if err == nil {
			err = setStudioFlagFile(s.selfFlagPath(), true)
		}
	} else {
		// 关闭时尽力撤销每一个授权，不能因为一个失败就跳过其余开关。
		err = errors.Join(setStudioFlagFile(s.selfFlagPath(), false), setStudioFlagFile(s.autoExpandFlagPath(), false), setStudioFlagFile(s.autoPromoteFlagPath(), false), setStudioFlagFile(selfOptInPath(s.hncDir), resident))
	}
	actual := output.ControlFlagEnabled(s.selfFlagPath())
	if prev != actual {
		notifySelfCaptureWake(s)
	}
	if actual != want || output.ControlFlagEnabled(s.autoExpandFlagPath()) != (want && p.AutoExpand) || output.ControlFlagEnabled(s.autoPromoteFlagPath()) != (want && p.AutoPromote) || output.ControlFlagEnabled(selfOptInPath(s.hncDir)) != resident {
		err = errors.Join(err, errors.New("本机采集开关回读不一致"))
	}
	if err != nil {
		return actual, screen, rem, err
	}
	key := studioRuntimeKey{s.hncDir, p.Mode, p.LeaseEndUnix, actual, screen, p.AutoExpand, p.AutoPromote}
	exists, err := studioFlagExists(selfRuntimePath(s.hncDir))
	if err != nil {
		return actual, screen, rem, err
	}
	if key != lastStudioRuntime || !exists {
		rt, _ := json.Marshal(map[string]interface{}{"mode": p.Mode, "capture_on": actual, "screen_on": screen, "auto_expand": p.AutoExpand, "auto_promote": p.AutoPromote, "lease_rem_sec": rem, "updated_unix": now.Unix()})
		if err := discoverWriteAtomic(selfRuntimePath(s.hncDir), rt); err != nil {
			return actual, screen, rem, err
		}
		lastStudioRuntime = key
	}
	return actual, screen, rem, nil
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
		if !studioSourceCurrentLocked(s.hncDir) {
			reconcileStudioFlagsLocked(s, time.Now())
			armStudioLeaseLocked(s)
			studioMu.Unlock()
			return
		}
		// 先撤销快训，再做可能耗时的本地模型更新。查询接口可能已经处理过到期。
		if studioPolicy.Mode == "lease_15m" {
			finishStudioLease(&studioPolicy)
			reconcileStudioFlagsLocked(s, time.Now())
			if err := saveStudioPolicyLocked(s.hncDir); err != nil {
				log.Printf("快训到期策略保存失败: %v", err)
			}
		}
		studioMu.Unlock()
		if _, err := runStudioDistillPipeline(s); err != nil {
			log.Printf("快训到期蒸馏失败: %v", err)
		}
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
			wasCapErr := output.ControlFlagEnabled(s.selfFlagPath())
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

					if _, err := runStudioDistillPipeline(s); err != nil {
						log.Printf("熄屏蒸馏失败: %v", err)
					}
					studioMu.Lock()
					studioDistilling = false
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
	for _, dir := range selfStudioScanDirs(hncDir) {
		raw, err := readEvalFile(filepath.Join(dir, "label_samples.stats.json"), 64<<10)
		if !os.IsNotExist(err) {
			return raw, err
		}
	}
	return nil, os.ErrNotExist
}

func hasNewLabelSamplesLocked(hncDir string) bool {
	sz := todaySampleFileSize(hncDir)
	return sz-studioPolicy.LastSampleSize >= 2048
}

var studioPokeMu sync.Mutex

func pokeDPIDStudio(hncDir string, waitMax time.Duration) bool {
	// 同一标记最多等待一次，后续请求有独立的运行文件通知，未确认就返回待同步。
	if !studioPokeMu.TryLock() {
		return false
	}
	defer studioPokeMu.Unlock()
	poke := filepath.Join(hncDir, "run", "self_studio.poke")
	if err := output.UpdateStudioPoke(poke, nil, func() error { return discoverWriteAtomic(poke, []byte("1\n")) }); err != nil {
		return false
	}
	if !output.ControlFlagEnabled(filepath.Join(hncDir, "run", "dpid.pid")) {
		return false
	}
	deadline := time.Now().Add(waitMax)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(poke); os.IsNotExist(err) {
			return true
		} else if err != nil {
			return false
		}
		time.Sleep(45 * time.Millisecond)
	}
	return false
}

func studioFlagExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%s 不是普通文件", filepath.Base(path))
	}
	return true, nil
}

func setStudioFlagFile(path string, on bool) error {
	exists, err := studioFlagExists(path)
	if err != nil || exists == on {
		return err
	}
	if on {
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

func currentSelfSample(ts, now int64) bool {
	return ts > 0 && ts >= now-90 && ts <= now+5
}

func (s *server) apiSelfStudio(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "GET only"})
		return
	}
	now := time.Now()
	hncDir := s.hncDir

	studioMu.Lock()
	captureActive, screenOn, leaseRem, syncErr := syncStudioFlagsLocked(s, now)
	requested := studioCaptureRequested(studioPolicy, screenOn)
	curMode := studioPolicy.Mode
	policyAt := studioPolicy.UpdatedUnix
	expOn := studioPolicy.AutoExpand
	proOn := studioPolicy.AutoPromote
	lastD := lastStudioDistill
	studioMu.Unlock()

	var userApps, activeApps, tlsEvents, dnsEvents, candHigh, expRules, proRules int
	activeIfaces := make([]map[string]interface{}, 0)
	interfaceStatus := make([]map[string]interface{}, 0)
	var capturing, known, packageMapAvailable bool
	var sourcesRead, sourcesExpected int
	var lastAttribTick int64
	attributionStatus := "unknown"
	if !captureActive {
		attributionStatus = "disabled"
	}
	syncError := ""
	if syncErr != nil {
		syncError = syncErr.Error()
	}
	if b, err := readDPIRulesFile(filepath.Join(hncDir, "run", "dpi_state.json"), 8<<20); err == nil {
		var st struct {
			GeneratedAt int64 `json:"generated_at"`
			Self        *struct {
				PackageMapAvailable bool   `json:"package_map_available"`
				AttributionExpected int    `json:"attribution_expected"`
				AttributionSources  int    `json:"attribution_sources"`
				AttributionStatus   string `json:"attribution_status"`
				LastAttribTick      int64  `json:"last_attrib_tick"`
				ObservedAt          int64  `json:"observed_at"`
				Enabled             bool   `json:"enabled"`
				CandidateHigh       int    `json:"candidate_high"`
				CandidatePromoted   int    `json:"candidate_promoted"`
				AutoExpandedCount   int    `json:"auto_expanded_count"`
				AutoPromotedCount   int    `json:"auto_promoted_count"`
				Interfaces          []struct {
					CaptureOpen *bool  `json:"capture_open"`
					LastError   string `json:"last_error"`
					Name        string `json:"name"`
					RxBytes     uint64 `json:"rx_bytes"`
					TLSEvents   uint64 `json:"tls_events"`
					DNSEvents   uint64 `json:"dns_events"`
				} `json:"interfaces"`
				AppsByUID map[string]struct {
					IsSystem    bool `json:"is_system"`
					ActiveConns int  `json:"active_conns"`
				} `json:"apps_by_uid"`
			} `json:"self"`
		}
		if json.Unmarshal(b, &st) == nil && st.Self != nil && currentSelfSample(st.GeneratedAt, now.Unix()) && st.GeneratedAt >= policyAt && (st.Self.ObservedAt == 0 || (currentSelfSample(st.Self.ObservedAt, now.Unix()) && st.Self.ObservedAt >= policyAt)) {
			if captureActive && st.Self.Enabled {
				sourcesRead, sourcesExpected = st.Self.AttributionSources, st.Self.AttributionExpected
				packageMapAvailable, lastAttribTick = st.Self.PackageMapAvailable, st.Self.LastAttribTick
				switch st.Self.AttributionStatus {
				case "waiting", "unavailable", "stale":
					attributionStatus = st.Self.AttributionStatus
				case "active", "partial":
					switch {
					case lastAttribTick <= 0 || lastAttribTick > now.Unix()+1 || now.Unix()-lastAttribTick > int64(3*output.SelfAttribInterval/time.Second):
						attributionStatus = "stale"
					case sourcesRead <= 0 || sourcesExpected < sourcesRead:
						attributionStatus = "unavailable"
					case !packageMapAvailable || sourcesRead < sourcesExpected || st.Self.AttributionStatus == "partial":
						attributionStatus = "partial"
					default:
						attributionStatus = "active"
					}
				}
			}
			candHigh = st.Self.CandidateHigh
			expRules = st.Self.AutoExpandedCount
			proRules = st.Self.CandidatePromoted
			if st.Self.AutoPromotedCount > proRules {
				proRules = st.Self.AutoPromotedCount
			}
			for _, ifc := range st.Self.Interfaces {
				if ifc.CaptureOpen != nil {
					known = true
				}
				open := captureActive && st.Self.Enabled && ifc.Name != "" && ifc.CaptureOpen != nil && *ifc.CaptureOpen && ifc.LastError == ""
				capturing = capturing || open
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
				status := map[string]interface{}{
					"name": ifc.Name,
					"kind": kind, "capture_open": open, "last_error": ifc.LastError,
					"rx_bytes":   ifc.RxBytes,
					"tls_events": ifc.TLSEvents,
					"dns_events": ifc.DNSEvents,
				}
				interfaceStatus = append(interfaceStatus, status)
				if open {
					activeIfaces = append(activeIfaces, status)
				}
			}
			for _, ap := range st.Self.AppsByUID {
				if !ap.IsSystem {
					userApps++
				}
				if ap.ActiveConns > 0 && (attributionStatus == "active" || attributionStatus == "partial" || attributionStatus == "unknown") {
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
			"mode":                  curMode,
			"enabled":               curMode != "off",
			"capturing_now":         capturing,
			"capture_requested":     requested,
			"self_capture_enabled":  captureActive,
			"capture_state_known":   known,
			"sync_error":            syncError,
			"screen_on":             screenOn,
			"screen_known":          activityNow().ScreenKnown,
			"lease_active":          curMode == "lease_15m" && leaseRem > 0,
			"auto_expand_enabled":   expOn,
			"auto_promote_enabled":  proOn,
			"lease_rem_sec":         leaseRem,
			"active_ifaces":         activeIfaces,
			"interface_status":      interfaceStatus,
			"attribution_status":    attributionStatus,
			"attribution_sources":   sourcesRead,
			"attribution_expected":  sourcesExpected,
			"package_map_available": packageMapAvailable,
			"last_attrib_tick":      lastAttribTick,
			"auto_expand_active":    output.ControlFlagEnabled(s.autoExpandFlagPath()),
			"auto_promote_active":   output.ControlFlagEnabled(s.autoPromoteFlagPath()),
			"tls_events":            tlsEvents,
			"dns_events":            dnsEvents,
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
		if _, err := purgeDynamicVPNConduitSamplesChecked(s.hncDir); err != nil {
			return actionResp{OK: false, Error: "sample cleanup failed", Detail: err.Error()}, true
		}
		return actionDPIDistillNow(s, p), true
	case "flow_cls_retrain":
		n, cls, ok := TriggerFlowClsRetrain(s.hncDir, time.Now())
		b, _ := json.Marshal(map[string]interface{}{"samples": n, "classes": cls, "retrained": ok})
		return actionResp{OK: true, Detail: string(b)}, true
	default:
		return actionResp{}, false
	}
}

type studioChange struct {
	undoToken          string
	Mode               string `json:"mode"`
	Status             string `json:"status"`
	Enabled            bool   `json:"enabled"`
	CaptureRequested   bool   `json:"capture_requested"`
	SelfCaptureEnabled bool   `json:"self_capture_enabled"`
	LeaseRemaining     int64  `json:"lease_rem_sec"`
	AutoStopMin        int    `json:"auto_stop_min"`
	Synced             bool   `json:"dpid_synced"`
}

func changeStudioPolicy(s *server, revoke bool, undoToken string, change func(*selfStudioPolicy, time.Time)) (studioChange, error) {
	studioMu.Lock()
	out, err := commitStudioChangeLocked(s, revoke, undoToken, change)
	studioMu.Unlock()
	if err != nil {
		return out, err
	}
	out.Synced = pokeDPIDStudio(s.hncDir, 900*time.Millisecond)
	out.Status = "pending_sync"
	if out.Synced {
		out.Status = "ok"
	}
	return out, nil
}

func commitStudioChangeLocked(s *server, revoke bool, undoToken string, change func(*selfStudioPolicy, time.Time)) (studioChange, error) {
	release, err := acquireConfigWriteLock(s.hncDir)
	if err == nil {
		defer release()
	}
	ensureStudioPolicyLocked(s)
	var raw []byte
	if err == nil {
		raw, err = studioPolicyBytes(s.hncDir)
	}
	now := time.Now()
	before := studioPolicy
	if studioLeaseExpired(before, now.Unix()) {
		finishStudioLease(&before)
	}
	next := before
	if undoToken != "" {
		if err != nil {
			return studioChange{}, err
		}
		if before != studioUndo.after || !studioUndo.version.matches(selfPolicyPath(s.hncDir), undoToken) {
			return studioChange{}, errStudioUndoConflict
		}
		// 恢复原截止时间和原常驻偏好，跨过截止点只允许恢复原长期模式。
		next = studioUndo.before
		if studioLeaseExpired(next, now.Unix()) {
			finishStudioLease(&next)
		}
		revoke = next.Mode == "off"
	} else {
		change(&next, now)
	}
	next.UpdatedUnix = now.Unix()
	if err == nil {
		err = writeStudioPolicy(s.hncDir, next)
		if err == nil {
			rememberStudioSourceLocked(s.hncDir)
		}
	}
	if err != nil && !revoke {
		return studioChange{}, err
	}

	// 用户显式撤销时，即使持久化失败也撤掉运行授权，不能为回滚而重新抓包。
	studioPolicy = next
	actual, screen, rem, applyErr := applyStudioFlagsLocked(s, now)
	if applyErr != nil && !revoke {
		studioPolicy = before
		_, _, _, restoreFlags := applyStudioFlagsLocked(s, now)
		var restorePolicy error
		if raw == nil {
			restorePolicy = os.Remove(selfPolicyPath(s.hncDir))
			if os.IsNotExist(restorePolicy) {
				restorePolicy = nil
			}
		} else {
			restorePolicy = discoverWriteAtomic(selfPolicyPath(s.hncDir), raw)
		}
		if restorePolicy == nil {
			rememberStudioSourceLocked(s.hncDir)
		}
		if restoreFlags != nil || restorePolicy != nil {
			return studioChange{}, fmt.Errorf("同步失败，恢复未完全确认: %w", errors.Join(applyErr, restoreFlags, restorePolicy))
		}
		return studioChange{}, applyErr
	}
	if next.Mode != "smart_screen" && studioQuietTimer != nil {
		studioQuietTimer.Stop()
		studioQuietTimer = nil
	}
	armStudioLeaseLocked(s)
	if err != nil || applyErr != nil {
		return studioChange{}, errors.Join(err, applyErr)
	}
	studioUndo.version = undoVersion{}
	if undoToken == "" {
		studioUndo.version = rememberUndoVersion(selfPolicyPath(s.hncDir))
		studioUndo.before, studioUndo.after = before, next
	}
	return studioChange{undoToken: studioUndo.version.token, Mode: next.Mode, Enabled: next.Mode != "off", SelfCaptureEnabled: actual, CaptureRequested: studioCaptureRequested(next, screen), LeaseRemaining: rem}, nil
}

var errStudioUndoConflict = errors.New("采集策略已变化，不能撤销")

func actionSelfStudioStart(s *server, p map[string]string) actionResp {
	rawMode := strings.TrimSpace(p["mode"])
	if token, supplied := p["undo_token"]; supplied || rawMode == "undo" {
		if rawMode != "undo" || token == "" || len(p) != 2 {
			return actionResp{Error: "bad params", Detail: "撤销采集策略仅需 mode=undo 和 undo_token"}
		}
		out, err := changeStudioPolicy(s, false, token, nil)
		if errors.Is(err, errStudioUndoConflict) {
			return undoConflict()
		}
		if err != nil {
			return actionResp{Error: "本机采集策略未完全应用", Detail: err.Error()}
		}
		b, _ := json.Marshal(out)
		return actionResp{OK: true, Status: out.Status, Detail: string(b)}
	}
	if rawMode == "" {
		rawMode = "smart_screen"
	}
	mode := rawMode
	switch rawMode {
	case "smart_screen", "off":
	case "lease_15m", "full", "observe":
		mode = "lease_15m"
	case "stop":
		mode = "off"
	default:
		return actionResp{OK: false, Error: "bad params", Detail: "mode must be smart_screen, lease_15m, full, observe, or off"}
	}
	opts := make(map[string]bool, 2)
	for _, name := range []string{"auto_expand", "auto_promote", "distill"} {
		if v, supplied := p[name]; supplied {
			b, ok := parseBoolStr(v)
			if !ok {
				return actionResp{OK: false, Error: "bad params", Detail: name + " must be boolean"}
			}
			opts[name] = b
		}
	}
	autoMin := 15
	if raw, ok := p["auto_stop_min"]; ok && mode == "lease_15m" {
		m, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || m < 1 || m > 180 {
			return actionResp{OK: false, Error: "bad params", Detail: "auto_stop_min must be 1..180"}
		}
		autoMin = m
	}

	out, err := changeStudioPolicy(s, mode == "off", "", func(next *selfStudioPolicy, now time.Time) {
		if b, ok := opts["auto_expand"]; ok {
			next.AutoExpand = b
		}
		if b, ok := opts["auto_promote"]; ok {
			next.AutoPromote = b
		}
		if mode == "lease_15m" {
			if next.Mode != "lease_15m" {
				next.PrevMode = next.Mode
			}
			if rawMode == "observe" {
				next.AutoExpand = false
				next.AutoPromote = false
			}
			next.LeaseEndUnix = now.Add(time.Duration(autoMin) * time.Minute).Unix()
		} else {
			next.PrevMode = mode
			next.LeaseEndUnix = 0
		}
		next.Mode = mode
	})
	if err != nil {
		return actionResp{OK: false, Error: "本机采集策略未完全应用", Detail: err.Error()}
	}
	if mode == "off" && opts["distill"] {
		if _, err = runStudioDistillPipeline(s); err != nil {
			return actionResp{OK: false, Status: "partial", Error: "已停止采集，蒸馏失败", Detail: err.Error()}
		}
	}
	if mode == "lease_15m" {
		out.AutoStopMin = autoMin
		out.Mode = rawMode
	}
	b, _ := json.Marshal(out)
	return actionResp{OK: true, Status: out.Status, Detail: string(b), UndoToken: out.undoToken}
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
	removed, err := purgeDynamicVPNConduitSamplesChecked(hncDir)
	if err != nil {
		log.Printf("self studio: %v", err)
	}
	return removed
}

func purgeDynamicVPNConduitSamplesChecked(hncDir string) (int, error) {
	if strings.TrimSpace(hncDir) == "" {
		return 0, nil
	}
	uids, pkgs := detectDynamicVPNConduitUIDsAndPkgs(hncDir)
	if len(uids) == 0 && len(pkgs) == 0 {
		return 0, nil
	}
	removed := 0
	files, err := selfStudioLabelSampleFiles(hncDir)
	if err != nil {
		return 0, err
	}
	for _, path := range files {
		n, err := purgeLabelFile(path, uids, pkgs)
		if err != nil {
			return removed, fmt.Errorf("清洗样本 %s: %w", filepath.Base(path), err)
		}
		removed += n
	}
	return removed, nil
}

func runStudioDistillPipeline(s *server) (studioDistillSummary, error) {
	studioDistillRunMu.Lock()
	defer studioDistillRunMu.Unlock()

	t0 := time.Now()
	synced := pokeDPIDStudio(s.hncDir, 1200*time.Millisecond)
	if _, err := purgeDynamicVPNConduitSamplesChecked(s.hncDir); err != nil {
		return studioDistillSummary{}, err
	}
	now := time.Now()
	rep, err := s.distillPersonalNow(now, DistillOptions{LookbackDays: 7, AllowUnmappedPkg: true}, true)
	if err != nil {
		return studioDistillSummary{}, err
	}
	nbN, nbCls, _ := TriggerFlowClsRetrain(s.hncDir, now)
	protoApps := rep.prototypeApps
	if err := exportCompiledFPForDPID(s.hncDir, now); err != nil {
		return studioDistillSummary{}, err
	}
	if err := discoverWriteAtomic(filepath.Join(s.hncDir, "run", "dpi_rules.reload"), []byte(strconv.FormatInt(now.UnixNano(), 10)+"\n")); err != nil {
		return studioDistillSummary{}, err
	}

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
	defer studioMu.Unlock()
	ensureStudioPolicyLocked(s)
	before := studioPolicy
	studioPolicy.LastDistillUnix = now.Unix()
	studioPolicy.LastSampleSize = todaySampleFileSize(s.hncDir)
	if err := saveStudioPolicyLocked(s.hncDir); err != nil {
		studioPolicy = before
		return sum, err
	}
	lastStudioDistill = &sum
	return sum, nil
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
		if _, err := runStudioDistillPipeline(s); err != nil {
			return actionResp{OK: false, Error: "distill failed", Detail: err.Error()}
		}
	}
	return actionDPIRulepackExport(s, p)
}

// action_v5.go — v5.0 B 路线新 action handlers
// 取代前端 kexec 直接调 shell 的 13 个 backend. 所有 shell exec 走 runBin
// 所有用户输入走严格白名单校验 (macRE / 整数 / 数值范围等).
//
// 设计原则:
//   - 每个 action 独立, 参数类型/范围在 Go 层验证
//   - shell 命令字符串绝不由 Go 拼接, runBin 直接 argv exec
//   - 错误 detail 带原始 stdout/stderr, 让前端 toast 显示有用信息

package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ────────────────────────────────────────────────────────────────
// 延迟注入
// ────────────────────────────────────────────────────────────────

// 整数范围校验 (前端不可信)
var intRE = regexp.MustCompile(`^[0-9]+$`)
var floatRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

// 与设备限速使用同一份在线快照。无可信 IPv4 不代表撤销失败。
// MAC 仍可用于撤销该设备的规则，不能用历史地址替代实时归属。
func lookupCurrentDeviceIP(hncDir, mac string) string {
	return currentClientIPv4(hncDir, readHotspotIfaceName(hncDir), mac)
}

func currentClientIPv4(hncDir, iface, mac string) string {
	devices, err := readLimitLiveDevices(hncDir, iface, time.Now())
	if err != nil {
		return ""
	}
	d := devices[strings.ToLower(strings.TrimSpace(mac))]
	if !d.Online {
		return ""
	}
	return d.IP
}

func lookupRuleDeviceField(hncDir, mac, field string) string {
	if useNativeDataplane(hncDir) {
		v, err := rulesStore.GetDeviceField(hncDir, mac, field)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(v)
	}
	rc, out := runBin(hncDir, "json_set.sh", "device_get", mac, field)
	if rc != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

func ruleNumberPositive(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.Trim(s, `"`)
	s = strings.TrimSuffix(s, "mbit")
	s = strings.TrimSuffix(s, "kbit")
	s = strings.TrimSuffix(s, "m")
	s = strings.TrimSuffix(s, "k")
	if s == "" {
		return false
	}
	v, err := strconv.ParseFloat(s, 64)
	return err == nil && v > 0
}

func deviceHasPositiveLimit(hncDir, mac string) bool {
	if lookupRuleDeviceField(hncDir, mac, "limit_enabled") != "true" {
		return false
	}
	return ruleNumberPositive(lookupRuleDeviceField(hncDir, mac, "down_mbps")) ||
		ruleNumberPositive(lookupRuleDeviceField(hncDir, mac, "up_mbps"))
}

func notifyOffloadLimit(hncDir, mac string, enabled bool) {
	flag := "0"
	if enabled {
		flag = "1"
	}
	if rc, out := runExe(hncDir, "hnc_ipc", "OFFLOAD_NOTIFY_LIMIT", mac, flag); rc != 0 {
		log.Printf("WARN: OFFLOAD_NOTIFY_LIMIT mac=%s flag=%s failed rc=%d out=%q", mac, flag, rc, out)
	}
}

func atoiClamp(s string, min, max int) (int, bool) {
	if !intRE.MatchString(s) {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < min || n > max {
		return 0, false
	}
	return n, true
}

// 普通整机限速调整的是 HTB 父类速率，可以与 netem 共存。单应用限速和
// 应用优先级需要把同一父类变为内部节点，此时不能再给设备本身挂 netem。
func delayLeafConflict(hncDir, iface, mac string, mid int) actionResp {
	a, err := readAppOwners(hncDir)
	if err != nil {
		return appOwnerConflict()
	}
	dm, _, err := rulesStore.limitDeviceAndSlot(hncDir, mac)
	if err != nil {
		return actionResp{Error: "rules read failed", Detail: err.Error()}
	}
	return a.delayConflict(iface, mac, mid, dm)
}

func (a appOwners) delayConflict(iface, mac string, mid int, dm map[string]any) actionResp {
	if a.limited(iface, mac, mid) {
		return actionResp{Error: "conflict", Detail: "该设备已启用单应用限速。请先清除单应用限速，再开启弱网模拟。整机限速可以保留。"}
	}
	if a.priority(iface, mid, dm) {
		return actionResp{Error: "conflict", Detail: "该设备已启用按应用分优先级。请先关闭它，再开启弱网模拟。"}
	}
	return actionResp{}
}

func delayTCFailure(kind string, rc int, out string) actionResp {
	switch rc {
	case 66:
		return actionResp{Error: "unsupported", Status: actionStatusUnsupported, Detail: "当前内核或 tc 缺少弱网模拟所需的 HTB 或 netem。"}
	case 11, 12:
		if out == delayBudgetExhausted {
			return actionResp{Error: "tc_busy", Status: actionStatusFailed, Detail: out}
		}
		return actionResp{Error: "tc_busy", Status: actionStatusFailed, Detail: "流量控制队列正在更新，弱网设置未保存。请稍后重试。"}
	case 13:
		return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: "应用限速或优先级正在占用该设备的下行队列。请先关闭对应功能，再尝试弱网模拟。"}
	}
	detail := strings.TrimSpace(out)
	if detail == "" {
		detail = "弱网队列更新失败，原配置已保留。请检查热点状态和内核 netem 支持。"
	}
	return actionResp{Error: kind, Status: actionStatusFailed, Detail: detail}
}

func appLimitDelayConflict() actionResp {
	return actionResp{Error: "conflict", Detail: "该设备已启用弱网模拟。请先关闭延迟、抖动和丢包，再设置单应用限速。整机限速可以与弱网模拟同时使用。"}
}

// actionDelaySet 对零目标执行清除，其他请求必须拿到脚本下发收据后才能保存。
func actionDelaySet(hncDir string, p map[string]string) actionResp {
	return queueWindow{}.setDelay(hncDir, p)
}

func (window queueWindow) setDelay(hncDir string, p map[string]string) actionResp {
	t, err := parseDelayTarget(p["delay_ms"], p["jitter_ms"], p["loss_pct"])
	if err != nil {
		return actionResp{Error: "bad params", Detail: err.Error()}
	}
	if !t.active() {
		return window.clearDelay(hncDir, p)
	}
	d, r := window.start(hncDir, p["mac"])
	if d == nil {
		return r
	}
	if conflict := d.owners.delayConflict("", d.mac, d.mid, d.before); conflict.Error != "" {
		return conflict
	}
	if supported, known := tcHTBSupported(hncDir); known && !supported {
		return actionResp{Error: "unsupported", Status: actionStatusUnsupported, Detail: "tc_htb=false，当前内核缺少弱网模拟所需的 HTB。"}
	}
	if supported, known := tcNetemSupported(hncDir); known && !supported {
		return actionResp{Error: "unsupported", Status: actionStatusUnsupported, Detail: "tc_netem=false，当前内核或 tc 不支持弱网模拟。"}
	}
	if r = d.detectIface(); r.Error != "" {
		return r
	}
	if r = d.allocate(delayClearSeconds); r.Error != "" {
		return r
	}
	// 双向 netem 要读回两侧队列，纯 IPv6 还需同步过滤器。
	// 新标记和预设 SQM 涉及额外的恢复步骤，缩短首次命令，预留后续时间。
	budget := delaySetSeconds
	switch {
	case d.repairedMID:
		// 中断遗留的裸编号可能要首次建双向类、IPv4 和 IPv6 过滤器。
		budget = d.queueActionBudget(delaySetSeconds, 60, false)
	case d.newMID:
		budget = d.firstQueueBudget(delayClearSeconds)
	case !d.old.active() && anyToRuleBool(d.before["sqm_enabled"]):
		budget = delayClearSeconds
	}
	rc, out := d.apply(t, budget)
	if rc != 0 {
		return d.failTC("netem apply failed", rc, out)
	}
	mode, verified := delayReceipt(out)
	if mode != "full" && mode != "egress_only" {
		return d.compensate(actionResp{Error: "netem apply failed", Detail: "弱网脚本未返回有效的下发方向。"})
	}
	fields := d.delayFields(t, mode)
	if err := d.writeFields(fields); err != nil {
		return d.compensate(actionResp{Error: "json write failed", Detail: err.Error()})
	}
	if !d.completeQueueRepair(fields) {
		return d.savedQueuePending()
	}
	notifyOffloadLimit(hncDir, d.mac, true)
	if mode == "egress_only" {
		return actionResp{OK: true, Status: actionStatusPartial, Detail: "弱网模拟仅应用于下行，当前上行队列不可用。",
			Steps: map[string]string{"down": actionStepApplied, "up": actionStepUnsupported}}
	}
	status := actionStatusApplied
	if verified {
		status = actionStatusVerified
	}
	return actionResp{OK: true, Status: status, Detail: "delay injected", Steps: map[string]string{"down": status, "up": status}}
}

// actionDelayClear 有其他持有者时只清 netem，否则清类、过滤器和标记。
// 清除导致的配置变更一次性落盘；任一步失败均不得提前通知 offload 已解除。
func actionDelayClear(hncDir string, p map[string]string) actionResp {
	return queueWindow{}.clearDelay(hncDir, p)
}

func (window queueWindow) clearDelay(hncDir string, p map[string]string) actionResp {
	d, r := window.start(hncDir, p["mac"])
	if d == nil {
		return r
	}
	if d.mid == 0 {
		if d.old.active() || anyToRuleBool(d.before["delay_enabled"]) || anyToRuleBool(d.before["delay_pending_sync"]) {
			if err := d.writeFields(d.delayFields(delayTarget{}, "none")); err != nil {
				return actionResp{Error: "json write failed", Detail: err.Error()}
			}
		}
		return actionResp{OK: true, Status: actionStatusApplied, Detail: "already cleared (no mid)"}
	}
	if r = d.detectIface(); r.Error != "" {
		return r
	}
	hasLimit := anyToRuleBool(d.before["limit_enabled"]) || deviceHasPositiveLimit(hncDir, d.mac)
	owners, err := readAppOwners(hncDir)
	if err != nil {
		return appOwnerConflict()
	}
	hasSecondary := anyToRuleBool(d.before["sqm_enabled"]) || owners.holds(d.iface, d.mac, d.mid, d.before)
	var sqm actionResp
	if hasLimit || hasSecondary {
		rc, out := d.apply(delayTarget{}, delayClearSeconds)
		if rc != 0 {
			return d.failTC("netem clear failed", rc, out)
		}
		if mode, verified := delayReceipt(out); mode != "none" || !verified {
			return d.compensate(actionResp{Error: "netem clear failed", Detail: "弱网清除未返回可核验的队列结果。"})
		}
		// 清除和重挂是两次独立的 TC 操作，旧地址可能已分配给另一台设备。
		d.refreshIP()
		if !hasLimit && !d.ratesAlreadyDefault() {
			if rc, out := d.runTC("set_limit"); rc != 0 {
				return d.compensate(delayTCFailure("rate reset failed", rc, out))
			} else if !delayRateCleared(out, true) {
				return d.compensate(actionResp{Error: "rate reset failed", Detail: "设备速率重置未经核验。"})
			}
		}
		if anyToRuleBool(d.before["sqm_enabled"]) && delayLeafConflict(hncDir, d.iface, d.mac, d.mid).Error == "" {
			// 重挂需再次核验两侧的低延迟队列。只在本轮剩余窗口内扩展，
			// 保留取锁、回收和失败后恢复旧 netem 的时间。
			sqm = d.applySQMWithin(true, d.queueActionBudget(delayCommandSeconds, delaySetSeconds, false))
			if !sqm.OK && sqm.stepState("sqm") != actionStepUnsupported {
				return d.compensate(sqm)
			}
		}
	} else {
		rc, out := d.removeLastQueue()
		if rc != 0 {
			if rc == 11 || rc == 12 || rc == 13 {
				return d.failTC("netem clear failed", rc, out)
			}
			return d.compensate(delayTCFailure("netem clear failed", rc, out))
		}
		if !delayRateCleared(out, false) {
			return d.compensate(actionResp{Error: "netem clear failed", Detail: "移除弱网队列未经核验，已保留设备标记。"})
		}
		d.refreshIP()
		if !rulesStore.IsBlacklisted(hncDir, d.mac) {
			if err := d.iptables("unmark"); err != nil {
				return d.compensate(actionResp{Error: "unmark failed", Detail: err.Error()})
			}
		}
	}
	if err := d.writeFields(d.delayFields(delayTarget{}, "none")); err != nil {
		return d.compensate(actionResp{Error: "json write failed", Detail: err.Error()})
	}
	if d.unmarked {
		notifyOffloadLimit(hncDir, d.mac, false)
	}
	if hasSecondary {
		if err := markAppLimitsDirtyIfNeeded(hncDir); err != nil {
			r := actionResp{Status: actionStatusPartial, Error: "partial", Detail: "弱网已清除，应用队列未能收到更新通知。"}.withStep("readback", actionStepVerified).withStep("app_limits", actionStepFailed)
			if markLimitRepair(hncDir) != nil {
				return r.withStep("repair", actionStepFailed)
			}
			return r.withStep("repair", actionStepPending)
		}
	}
	if sqm.stepState("sqm") == actionStepUnsupported {
		// 已核实撤销 netem，不能因 SQM 不可用而重新施加丢包或延迟。
		return actionResp{OK: true, Status: actionStatusPartial,
			Detail: "弱网模拟已清除。当前内核不支持低延迟队列，已保留低延迟设置。",
			Steps:  map[string]string{"delay": actionStepVerified, "sqm": actionStepUnsupported}}
	}
	if sqm.Status == actionStatusPartial {
		sqm.Detail = "弱网模拟已清除。" + sqm.Detail
		// down/up 在此描述 SQM 恢复。弱网已核实清除并保存，客户端不能据此重试清除。
		return sqm.withStep("delay", actionStepVerified).withStep("sqm", actionStepPartial)
	}
	return d.releaseResult(actionResp{OK: true, Status: actionStatusApplied, Detail: "delay cleared"})
}

// ────────────────────────────────────────────────────────────────
// 模板 (单设备 apply) — 修 Bug S
// ────────────────────────────────────────────────────────────────

// actionTemplateApply · 单设备应用模板
// params: mac, rate_down, rate_up (前端已展开模板字段, 复用 rule_set 逻辑)
// 当上下行均为零速率(如 "0"/"0mbit"/"0kbit"/"0gbit")时直接转调 actionRuleClear, 避免落入 apply_device_rule.sh 离线报错。
func actionTemplateApply(hncDir string, p map[string]string) actionResp {
	mac := p["mac"]
	if !macRE.MatchString(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	if isProtectedMAC(hncDir, mac) {
		return actionResp{OK: false, Error: "protected mac",
			Detail: "cannot modify host/broadcast/null mac"}
	}
	rateDown := p["rate_down"]
	rateUp := p["rate_up"]
	if rateDown == "" && rateUp == "" {
		return actionResp{OK: false, Error: "bad params", Detail: "at least one of rate_down/rate_up required"}
	}
	if rateDown != "" {
		if err := validateRate(rateDown); err != nil {
			return actionResp{OK: false, Error: "bad params", Detail: "rate_down: " + err.Error()}
		}
	}
	if rateUp != "" {
		if err := validateRate(rateUp); err != nil {
			return actionResp{OK: false, Error: "bad params", Detail: "rate_up: " + err.Error()}
		}
	}
	if (rateDown == "" || isZeroRateStr(rateDown)) && (rateUp == "" || isZeroRateStr(rateUp)) {
		return actionRuleClear(hncDir, p)
	}
	return actionRuleSet(hncDir, p)
}

// ────────────────────────────────────────────────────────────────
// 热点控制 · 修 Bug M
// ────────────────────────────────────────────────────────────────

// rc5.1.1 UTF-8 支持: 原 ssidRE/passRE 正则只接受 ASCII, 中文/日文/emoji SSID
// 全部被拒. IEEE 802.11 实际允许 SSID 为 32 字节任意 UTF-8, WPA 密码为 8-63
// 字节 UTF-8, Android 从 4.x 起就支持中文 SSID.
func validSSID(s string) bool {
	b := []byte(s)
	if len(b) == 0 || len(b) > 32 {
		return false
	}
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) { // 拒绝控制字符
			return false
		}
	}
	return true
}

func validPass(s string) bool {
	b := []byte(s)
	if len(b) < 8 || len(b) > 63 {
		return false
	}
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func hotspotWorkerReady(hncDir string) bool {
	bin := filepath.Join(hncDir, "bin")
	dir, err := os.Lstat(bin)
	if err != nil || !dir.IsDir() {
		return false
	}
	f, err := os.Lstat(filepath.Join(bin, "hotspot_autostart.sh"))
	return err == nil && f.Mode().IsRegular() && f.Size() > 0 && f.Mode().Perm()&0444 != 0
}

// 在启动后台脚本前记录最近一次停止热点的代次。
// 如果用户随后又停了热点，延迟运行的旧任务就不能重开热点。
func hotspotStopGeneration(hncDir string) (string, bool) {
	run := filepath.Join(hncDir, "run")
	if f, err := os.Lstat(run); os.IsNotExist(err) {
		return "none", true
	} else if err != nil || !f.IsDir() {
		return "", false
	}
	path := filepath.Join(run, "hotspot.cancel")
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "none", true
	}
	if err != nil {
		return "", false
	}
	b, _, err := readRegularSnapshot(path, st, 33)
	token := strings.TrimSuffix(string(b), "\n")
	if err != nil || len(token) != 32 {
		return "", false
	}
	for _, ch := range token {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return "", false
		}
	}
	return token, true
}

func actionHotspotStart(hncDir string) actionResp {
	if !hotspotWorkerReady(hncDir) {
		return actionResp{Error: "hotspot helper unavailable"}
	}
	if _, err := os.Lstat(filepath.Join(hncDir, "data", "hnc.paused")); !os.IsNotExist(err) {
		return actionResp{Error: "hotspot start blocked", Detail: "请先恢复 HNC 服务"}
	}
	m, err := readControlRules(hncDir, nil)
	_, _, valid := hotspotStartupOptions(m)
	if err != nil || !valid {
		return actionResp{Error: "hotspot config unavailable"}
	}
	for key, check := range map[string]func(string) bool{"hotspot_ssid": validSSID, "hotspot_pass": validPass} {
		if v, ok := m[key]; ok {
			if s, ok := v.(string); !ok || (s != "" && !check(s)) {
				return actionResp{Error: "invalid hotspot settings"}
			}
		}
	}
	// rc24: run DETACHED with start-now (skips the boot delay). hotspot_autostart.sh
	// can take 10-90s (SELinux inject + wifi service wait + cmd retries); running it
	// synchronously under the global write lock timed out the HTTP request (~9s
	// frontend) and froze every /api poll until the 30s server timeout. Fire-and-
	// forget; the WebUI polls /api/live hotspot_active for the real result.
	generation, ok := hotspotStopGeneration(hncDir)
	if !ok {
		return actionResp{Error: "hotspot request state unavailable"}
	}
	if err := runBinDetached(hncDir, "hotspot_autostart.sh", "start-now", "", "", generation); err != nil {
		return actionResp{OK: false, Error: "hotspot start failed", Detail: err.Error()}
	}
	return actionResp{OK: true, Status: "queued", Detail: "已提交热点启动请求，等待系统确认"}
}

func actionHotspotStop(hncDir string) actionResp {
	if !hotspotWorkerReady(hncDir) {
		return actionResp{Error: "hotspot helper unavailable"}
	}
	rc, _ := runBin(hncDir, "hotspot_autostart.sh", "stop")
	if rc != 0 {
		return actionResp{OK: false, Error: "hotspot stop failed", Detail: "热点停止或共享规则清理失败，请检查热点日志"}
	}
	return actionResp{OK: true, Status: "requested", Detail: "已提交热点停止请求，等待系统确认"}
}

// actionHotspotSave · 保存热点配置
// params: ssid, password, delay_sec, autostart("true"/"false")
func actionHotspotSave(hncDir string, p map[string]string) actionResp {
	ssid := p["ssid"]
	pass := p["password"]
	delayStr := p["delay_sec"]
	autostart := p["autostart"]
	if ssid != "" && !validSSID(ssid) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid ssid"}
	}
	if pass != "" && !validPass(pass) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid password (8-63 UTF-8 bytes, no control characters)"}
	}
	delay, ok := atoiClamp(delayStr, 0, 3600)
	if delayStr != "" && !ok {
		return actionResp{OK: false, Error: "bad params", Detail: "delay_sec out of range (0-3600)"}
	}
	if autostart != "" && autostart != "true" && autostart != "false" {
		return actionResp{OK: false, Error: "bad params", Detail: "autostart must be true/false"}
	}
	// 内核能力降级不应改变配置写入语义。一次持锁事务保存整组键，
	// SSID 和密码始终按字符串处理，也不经过 shell argv 或回传执行输出。
	if ssid == "" && pass == "" && delayStr == "" && autostart == "" {
		return actionResp{Error: "bad params", Detail: "no hotspot settings supplied"}
	}
	// 空密码意为保留当前密码。已损坏的源文件不能默默回滚到备份里的旧密码或自启状态。
	if _, err := readControlRules(hncDir, nil); err != nil && !os.IsNotExist(err) {
		return actionResp{Error: "hotspot config unavailable"}
	}
	err := rulesStore.Mutate(hncDir, func(m map[string]any) error {
		if ssid != "" {
			m["hotspot_ssid"] = ssid
		}
		if pass != "" {
			m["hotspot_pass"] = pass
		}
		if delayStr != "" {
			m["hotspot_delay"] = delay
		}
		if autostart != "" {
			m["hotspot_auto"] = autostart == "true"
		}
		return nil
	})
	if err != nil {
		return actionResp{Error: "save hotspot config failed"}
	}
	saved, err := readControlRules(hncDir, nil)
	if err != nil || ssid != "" && saved["hotspot_ssid"] != ssid || pass != "" && saved["hotspot_pass"] != pass ||
		delayStr != "" && saved["hotspot_delay"] != json.Number(strconv.Itoa(delay)) ||
		autostart != "" && saved["hotspot_auto"] != (autostart == "true") {
		return actionResp{Error: "hotspot config verification failed", Detail: "写入后的读回不一致，请刷新配置后重试"}
	}
	return actionResp{OK: true, Status: "saved", Detail: "热点配置已保存"}
}

// ────────────────────────────────────────────────────────────────
// 白名单 / 鉴权 toggle · 修 Bug 2
// ────────────────────────────────────────────────────────────────

// actionSetTopBool 是 whitelist_mode / auth_required / remote_enabled 一类
// "rules.json 顶层布尔开关" action 的公共实现 (v6 review: 此前 5 处同构复制)。
// onDetail/offDetail 为空时返回裸 OK。
func actionSetTopBool(hncDir, key string, p map[string]string, onDetail, offDetail string) actionResp {
	v := p["enabled"]
	if v != "true" && v != "false" {
		return actionResp{OK: false, Error: "bad params", Detail: "enabled must be true/false"}
	}
	if useNativeDataplane(hncDir) {
		if err := rulesStore.SetTop(hncDir, key, v == "true"); err != nil {
			return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
		}
	} else {
		rc, out := runBin(hncDir, "json_set.sh", "top", key, v)
		if rc != 0 {
			return actionResp{OK: false, Error: "write failed", Detail: out}
		}
		rulesStore.Invalidate(hncDir)
	}
	if v == "true" && onDetail != "" {
		return actionResp{OK: true, Detail: onDetail}
	}
	if v == "false" && offDetail != "" {
		return actionResp{OK: true, Detail: offDetail}
	}
	return actionResp{OK: true}
}

func actionWhitelistSet(hncDir string, p map[string]string) actionResp {
	if p["enabled"] != "true" && p["enabled"] != "false" {
		return filterRejected("bad params", "enabled must be true/false")
	}
	// 检查与修改必须共用规则锁，防止最后一台设备在开启时被同时移除。
	return applyWhitelist(hncDir, "", p["enabled"] == "true")
}

func actionAuthRequiredSet(hncDir string, p map[string]string) actionResp {
	// rc3.1.13: cfg_set (config.json) → top (rules.json) 单源化, 见 middleware.go 注释
	return actionSetTopBool(hncDir, "auth_required", p, "", "")
}

// rc3.1.3 修: actionRemoteEnabledSet · 启停远程访问 :8443(写 rules.json 顶层 remote_enabled)。
// v5.33: 写完立刻让 remoteListener 重看一次(remote_listener.go), 几秒内生效。之前提示
// 「约 1 分钟内」靠的是看门狗的 httpd 漂移检查, 那个检查依赖的 run/httpd_bind_ip 从
// v5.26 起就没人写, 实际要等 httpd 下次重启才生效(而看门狗重启 httpd 又不带远程参数)。
func actionRemoteEnabledSet(s *server, p map[string]string) actionResp {
	r := actionSetTopBool(s.hncDir, "remote_enabled", p,
		"remote access enabled · 几秒内远程 URL 可访问",
		"remote access disabled · 几秒内 :8443 关闭")
	if r.OK {
		s.remote.Kick()
	}
	return r
}

// ────────────────────────────────────────────────────────────────
// 其他 · refresh / pair / cleanup
// ────────────────────────────────────────────────────────────────

func actionRefresh(hncDir string) actionResp {
	rc, out := runBin(hncDir, "device_detect.sh", "scan")
	if rc != 0 {
		return actionResp{OK: false, Error: "scan failed", Detail: out}
	}
	observeRefreshAckForNeighFallback(hncDir)
	return actionResp{OK: true, Detail: strings.TrimSpace(out)}
}

func actionPairNew(hncDir string) actionResp {
	rc, out := runBin(hncDir, "pair_gen.sh")
	if rc != 0 {
		return actionResp{OK: false, Error: "pair_gen failed", Detail: out}
	}
	// pair_gen.sh 返回 JSON, 直接透传给前端
	return actionResp{OK: true, Detail: strings.TrimSpace(out)}
}

func actionPairRevoke(s *server, p map[string]string) actionResp {
	token := p["token"]
	// v6 review: 复用 server.go 的 tokenRevokeIDRe —— 长度上下界 (8-256,
	// 防空串绕过/超长滥用) 与 base64url 字符集一次校验。此前这里手写长度
	// 检查 + 函数内 MustCompile, 与 server.go 的规则各自演化。
	// token 可能是完整 cookie (<TokenID>.<Secret>, ~44 字符), 上界 256 合理。
	if !tokenRevokeIDRe.MatchString(token) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid token format (8-256, base64url)"}
	}
	// v5.9.0 单写者化: 不再 runBin json_set.sh token_revoke(那会让 shell 改
	// tokens.json,而 shell 侧现在也只写 marker 桥)——httpd 自己就是唯一写者,
	// 直接走内存 Revoke + 原子落盘。token 不存在保持旧的静默 OK 语义。
	changed, err := s.tokens.revoke([]string{token}, false)
	if err != nil {
		log.Printf("pair_revoke: save failed: %v", err)
		return actionResp{OK: false, Error: "revoke_persist_failed", Detail: revokeFailureDetail}
	}
	log.Printf("pair_revoke: tid=%s changed=%d", TokenIDLogPrefix(token), changed)
	return actionResp{OK: true}
}

func actionCleanupRules(hncDir string) actionResp {
	rc, out := runBin(hncDir, "cleanup.sh", "rules", "--daemon")
	// 部分执行也会改变实际状态，禁止继续沿用清理前缓存。
	rulesStore.Invalidate(hncDir)
	InvalidateDataplaneReconcileNative(hncDir, "")
	detail := strings.TrimSpace(out)
	if err := finishTun0ShellCleanup(hncDir, rc, detail); err == nil {
		return actionResp{OK: true, Status: actionStatusVerified}.withStep("cleanup", actionStepVerified)
	} else {
		log.Printf("cleanup rules incomplete: %v", err)
	}
	if rc == 0 || detail == "" {
		detail = "未能确认清理结果，请检查服务日志并重试"
	}
	return actionResp{OK: false, Status: actionStatusPartial, Error: "cleanup failed", Detail: detail}.withStep("cleanup", actionStepFailed)
}

func actionCleanupAll(hncDir string) actionResp {
	// v5.3.0-rc13: WebUI 的“释放所有资源”不能再执行纯 all。
	// 纯 all 会杀掉 hnc_httpd/watchdog/hotspotd，退出重进后前端仍在但后端死亡。
	// safe_release 与 restart 都先停机，清理核验成功且未暂停时才重启。
	// 异步响应只确认脚本已启动。
	if err := runBinDetached(hncDir, "cleanup.sh", "safe_release"); err != nil {
		return actionResp{OK: false, Error: "spawn failed", Detail: err.Error()}
	}
	InvalidateDataplaneReconcileNative(hncDir, "")
	return actionResp{OK: true, Detail: "已提交释放请求，清理失败时不会自动重启"}
}

func actionRestartService(hncDir string) actionResp {
	// rc3 修 N-15: 同上, 异步跑防止自杀前响应丢失
	if err := runBinDetached(hncDir, "cleanup.sh", "restart"); err != nil {
		return actionResp{OK: false, Error: "spawn failed", Detail: err.Error()}
	}
	return actionResp{OK: true, Detail: "已提交重启请求，清理失败时不会自动重启"}
}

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
	"log"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ────────────────────────────────────────────────────────────────
// 延迟注入
// ────────────────────────────────────────────────────────────────

// 整数范围校验 (前端不可信)
var intRE = regexp.MustCompile(`^[0-9]+$`)
var floatRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

func lookupCurrentDeviceIP(hncDir, mac string) string {
	raw, err := readJSON(hncDir + "/data/devices.json")
	if err != nil {
		return ""
	}
	devices, _ := raw.(map[string]interface{})
	dev, _ := devices[mac].(map[string]interface{})
	if dev == nil {
		return ""
	}
	ip, _ := dev["ip"].(string)
	ip = strings.TrimSpace(ip)
	if ip != "" && ipv4RE.MatchString(ip) {
		return ip
	}
	return ""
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
	if deviceHasAppLimitsForMAC(hncDir, iface, mac, mid) {
		return actionResp{Error: "conflict", Detail: "该设备已启用单应用限速。请先清除单应用限速，再开启弱网模拟。整机限速可以保留。"}
	}
	if deviceAppQosOn(hncDir, mac) || stateFileHasDevClass(filepath.Join(hncDir, "run", "app_qos.state"), iface, classIDStringForMid(mid)) {
		return actionResp{Error: "conflict", Detail: "该设备已启用按应用分优先级。请先关闭它，再开启弱网模拟。"}
	}
	return actionResp{}
}

func delayTCFailure(kind string, rc int, out string) actionResp {
	switch rc {
	case 66:
		return actionResp{Error: "unsupported", Status: actionStatusUnsupported, Detail: "当前内核或 tc 缺少弱网模拟所需的 HTB 或 netem。"}
	case 12:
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

// actionDelaySet · 延迟注入
// params: mac, delay_ms(0-10000), jitter_ms(0-5000), loss_pct(0-100)
func actionDelaySet(hncDir string, p map[string]string) actionResp {
	mac := p["mac"]
	if !macRE.MatchString(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	delay, ok1 := atoiClamp(p["delay_ms"], 0, 10000)
	jitter, ok2 := atoiClamp(p["jitter_ms"], 0, 5000)
	if !ok1 || !ok2 {
		return actionResp{OK: false, Error: "bad params", Detail: "delay_ms(0-10000)/jitter_ms(0-5000) out of range"}
	}
	lossStr := p["loss_pct"]
	if !floatRE.MatchString(lossStr) {
		return actionResp{OK: false, Error: "bad params", Detail: "loss_pct must be number"}
	}
	loss, err := strconv.ParseFloat(lossStr, 64)
	if err != nil || loss < 0 || loss > 100 {
		return actionResp{OK: false, Error: "bad params", Detail: "loss_pct out of range (0-100)"}
	}

	if delay == 0 && jitter == 0 && loss == 0 {
		return actionDelayClear(hncDir, p)
	}
	// 先查已保存的策略，避免为冲突请求分配 mark_id。脚本拿到锁后再检查实际子类。
	if conflict := delayLeafConflict(hncDir, "", mac, 0); conflict.Error != "" {
		return conflict
	}
	if supported, known := tcHTBSupported(hncDir); known && !supported {
		return actionResp{Error: "unsupported", Detail: "tc_htb=false，当前内核缺少弱网模拟所需的 HTB。"}
	}
	if supported, known := tcNetemSupported(hncDir); known && !supported {
		return actionResp{Error: "unsupported", Detail: "tc_netem=false，当前内核或 tc 不支持弱网模拟。"}
	}

	// 需要 iface + mark_id — 从 device_detect.sh iface + rules.json 查
	rc, out := runBin(hncDir, "device_detect.sh", "iface")
	if rc != 0 {
		return actionResp{OK: false, Error: "iface detect failed", Detail: out}
	}
	iface := strings.TrimSpace(out)
	if iface == "" {
		return actionResp{OK: false, Error: "no hotspot iface"}
	}

	// rc3 修 N-1: mark_id 是 per-device, 不是顶层. v5.40.0 真机优先走 rulesStore + 原生双栈防火墙快速通道
	mid := ""
	newMid := false
	if useNativeDataplane(hncDir) {
		existMid, readErr := rulesStore.GetDeviceField(hncDir, mac, "mark_id")
		if readErr != nil {
			return actionResp{Error: "mid read failed", Detail: readErr.Error()}
		}
		existMid = strings.TrimSpace(existMid)
		if _, ok := atoiClamp(existMid, 1, 99); ok {
			mid = existMid
		} else {
			allocN, aErr := rulesStore.AllocMarkID(hncDir, mac)
			if aErr != nil {
				return actionResp{OK: false, Error: "mid assign failed", Detail: aErr.Error()}
			}
			mid = strconv.Itoa(allocN)
			newMid = true
			curIP := lookupCurrentDeviceIP(hncDir, mac)
			if fwErr := applyDeviceFirewallAtomic(hncDir, iface, mac, curIP, allocN, true, rulesStore.IsBlacklisted(hncDir, mac)); fwErr != nil {
				return actionResp{OK: false, Error: "mid assign failed", Detail: fwErr.Error()}
			}
		}
	} else {
		rcM, outM := runBin(hncDir, "json_set.sh", "device_get", mac, "mark_id")
		mid = strings.TrimSpace(outM)
		if rcM != 0 || mid == "" || mid == "0" {
			rc0, out0 := runBin(hncDir, "apply_device_rule.sh", "alloc_mid", mac)
			if rc0 != 0 {
				return actionResp{OK: false, Error: "mid assign failed", Detail: out0}
			}
			mid = strings.TrimSpace(out0)
			newMid = true
			if _, ok := atoiClamp(mid, 1, 99); !ok {
				return actionResp{OK: false, Error: "mid assign failed",
					Detail: "alloc_mid returned invalid mid (must be 1..99): " + mid}
			}
		} else if _, ok := atoiClamp(mid, 1, 99); !ok {
			return actionResp{OK: false, Error: "mid invalid",
				Detail: "device_get returned invalid mid (must be 1..99): " + mid}
		}
	}

	// rc3 修 N-1: tc_manager.sh 实际子命令是 set_delay, 不是 set_netem
	// 签名: set_delay <iface> <mark_id> <delay_ms> <jitter_ms> <loss_pct> [ip]
	// v5.1.0-rc1 hotfix: delay-only 场景也传当前 IP,确保 ifb0 u32 src filter 能创建。
	ip := lookupCurrentDeviceIP(hncDir, mac)
	rc3, out3 := runBin(hncDir, "tc_manager.sh", "set_delay", iface, mid,
		strconv.Itoa(delay), strconv.Itoa(jitter), lossStr, ip, "strict")
	if rc3 != 0 {
		// 并发下分配的标记可能已经被其他限速或子类接管。归属不明时禁止清除。
		dm, exists, readErr := rulesStore.GetDeviceMap(hncDir, mac)
		midInt, _ := strconv.Atoi(mid)
		if newMid && readErr == nil && exists && anyToRuleInt(dm["mark_id"]) == midInt &&
			!anyToRuleBool(dm["limit_enabled"]) && !deviceHasSecondaryQdiscOwner(hncDir, iface, mac, midInt, dm) &&
			!rulesStore.IsBlacklisted(hncDir, mac) && rc3 != 13 {
			rollbackIP := ip
			if rollbackIP == "" {
				rollbackIP = lookupRuleDeviceField(hncDir, mac, "ip")
			}
			if rc, _ := runBin(hncDir, "iptables_manager.sh", "unmark", rollbackIP, mac, mid); rc == 0 {
				if err := rulesStore.SetDeviceField(hncDir, mac, "mark_id", 0); err != nil {
					log.Printf("WARN: delay_set rollback mark_id failed: %v", err)
				}
			}
		}
		return delayTCFailure("netem apply failed", rc3, out3)
	}
	notifyOffloadLimit(hncDir, mac, true)
	// rc3.1.13.2 修 P1 (review §一致性-1): 之前 4 次 json_set 用 _, _= 吞错,
	// 任意一次失败 → JSON 半状态 (tc 应用了但 rules.json 部分字段没更新),
	// 下次 watchdog restore 行为不可预测. 现在累计失败再上报.
	jsonWrites := []struct{ field, value string }{
		{"delay_enabled", "true"},
		{"delay_ms", strconv.Itoa(delay)},
		{"jitter_ms", strconv.Itoa(jitter)},
		{"loss_pct", lossStr},
	}
	// rc38 (DELAY-1): 原子批量写 4 字段(json_set_batch → hnc_json set-device-batch:
	// 一次校验/备份/锁/提交),避免逐字段写中途失败留半状态。hnc_json 缺失时该脚本
	// 自动退回逐字段串行(与旧行为等价)。
	if useNativeDataplane(hncDir) {
		fields := make(map[string]interface{}, len(jsonWrites))
		for _, w := range jsonWrites {
			fields[w.field] = w.value
		}
		if err := rulesStore.SetDeviceBatch(hncDir, mac, fields); err != nil {
			return actionResp{OK: false, Error: "json write failed", Detail: err.Error()}
		}
	} else {
		batchArgs := make([]string, 0, 2+2*len(jsonWrites))
		batchArgs = append(batchArgs, "device", mac)
		for _, w := range jsonWrites {
			batchArgs = append(batchArgs, w.field, w.value)
		}
		if rc, out := runBin(hncDir, "json_set_batch.sh", batchArgs...); rc != 0 {
			// tc 已应用但 JSON 写失败。返回失败让 UI 不显示“假成功”，用户可重试收敛。
			return actionResp{OK: false, Error: "json write failed", Detail: strings.TrimSpace(out)}
		}
	}
	if strings.Contains(out3, "DELAY_APPLY_MODE=egress_only") {
		return actionResp{OK: true, Status: actionStatusPartial, Detail: "弱网模拟仅应用于下行，当前上行队列不可用。",
			Steps: map[string]string{"down": actionStepApplied, "up": actionStepUnsupported}}
	}
	return actionResp{OK: true, Detail: "delay injected"}
}

// actionDelayClear · 清除延迟
func actionDelayClear(hncDir string, p map[string]string) actionResp {
	mac := p["mac"]
	if !macRE.MatchString(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	rc, out := runBin(hncDir, "device_detect.sh", "iface")
	if rc != 0 {
		return actionResp{OK: false, Error: "iface detect failed", Detail: out}
	}
	iface := strings.TrimSpace(out)
	// rc3 修 N-1: 读 per-device mark_id
	mid := ""
	if useNativeDataplane(hncDir) {
		v, err := rulesStore.GetDeviceField(hncDir, mac, "mark_id")
		if err != nil {
			return actionResp{Error: "mid read failed", Detail: err.Error()}
		}
		mid = strings.TrimSpace(v)
	} else {
		rcM, outM := runBin(hncDir, "json_set.sh", "device_get", mac, "mark_id")
		if rcM != 0 {
			return actionResp{Error: "mid read failed", Detail: strings.TrimSpace(outM)}
		}
		mid = strings.TrimSpace(outM)
	}
	if mid == "" || mid == "0" {
		return actionResp{OK: true, Detail: "already cleared (no mid)"}
	}
	// rc3.1.33 修 #2: 同 delay_set, 防垃圾 mid 传给 tc
	midInt, ok := atoiClamp(mid, 1, 99)
	if !ok {
		return actionResp{OK: false, Error: "mid invalid",
			Detail: "device_get returned invalid mid (must be 1..99): " + mid}
	}
	// 读取配置失败时不能把仍在使用的 HTB 父类当作纯延迟队列删除。
	dm, _, readErr := rulesStore.GetDeviceMap(hncDir, mac)
	if readErr != nil {
		return actionResp{Error: "rules read failed", Detail: "读取设备限速配置失败，保留现有队列。"}
	}
	hasLimit := anyToRuleBool(dm["limit_enabled"]) || deviceHasPositiveLimit(hncDir, mac)
	hasSecondary := deviceHasNonDelaySecondaryOwner(hncDir, iface, mac, midInt)
	ip := lookupCurrentDeviceIP(hncDir, mac)
	if ip == "" {
		ip = lookupRuleDeviceField(hncDir, mac, "ip")
	}

	// 有限速时只清 netem，保留 class/rate；
	// 无整机限速但存在二级子树持有者(sqm / app_qos / app_limits)时，清 netem 并将 1:<cid> 恢复默认 1000mbit，保留 HNC_MARK 与根过滤器；
	// 纯 delay-only 时清理整套 tc/iptables，避免残留 mark/class。
	if hasLimit || hasSecondary {
		rc2, out2 := runBin(hncDir, "tc_manager.sh", "set_delay", iface, mid, "0", "0", "0", ip)
		if rc2 != 0 {
			return delayTCFailure("netem clear failed", rc2, out2)
		}
		if !hasLimit && !tryNativeResetDeviceRateToDefault(hncDir, iface, mac, ip, midInt) {
			if rcL, outL := runBin(hncDir, "tc_manager.sh", "set_limit", iface, mid, "0", "0", ip); rcL != 0 {
				return delayTCFailure("rate reset failed", rcL, outL).withStatus(actionStatusPartial)
			}
		}
		if hasSecondary {
			markAppLimitsDirtyIfNeeded(hncDir)
		}
	} else {
		if rc2, out2 := runBin(hncDir, "tc_manager.sh", "remove", iface, mid); rc2 != 0 {
			return delayTCFailure("netem clear failed", rc2, out2)
		}
		if rc, out := runBin(hncDir, "iptables_manager.sh", "unmark", ip, mac, mid); rc != 0 {
			return actionResp{Error: "unmark failed", Status: actionStatusPartial, Detail: "弱网队列已移除，但设备标记未清理完成，请重试。" + strings.TrimSpace(out)}
		}
		if !rulesStore.IsBlacklisted(hncDir, mac) {
			notifyOffloadLimit(hncDir, mac, false)
		}
	}

	clearFields := []struct{ key, val string }{
		{"delay_enabled", "false"},
		{"delay_ms", "0"},
		{"jitter_ms", "0"},
		{"loss_pct", "0"},
	}
	// rc38 (DELAY-1): 原子批量写(同 delay_set)。
	if useNativeDataplane(hncDir) {
		fields := make(map[string]interface{}, len(clearFields))
		for _, f := range clearFields {
			fields[f.key] = f.val
		}
		if err := rulesStore.SetDeviceBatch(hncDir, mac, fields); err != nil {
			return actionResp{OK: false, Error: "json write failed", Detail: err.Error()}
		}
	} else {
		batchArgs := make([]string, 0, 2+2*len(clearFields))
		batchArgs = append(batchArgs, "device", mac)
		for _, f := range clearFields {
			batchArgs = append(batchArgs, f.key, f.val)
		}
		if rcJ, outJ := runBin(hncDir, "json_set_batch.sh", batchArgs...); rcJ != 0 {
			return actionResp{OK: false, Error: "json write failed", Detail: strings.TrimSpace(outJ)}
		}
	}
	return actionResp{OK: true, Detail: "delay cleared"}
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
		if r < 0x20 { // 拒绝控制字符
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
		if r < 0x20 {
			return false
		}
	}
	return true
}

func actionHotspotStart(hncDir string) actionResp {
	// rc24: run DETACHED with start-now (skips the boot delay). hotspot_autostart.sh
	// can take 10-90s (SELinux inject + wifi service wait + cmd retries); running it
	// synchronously under the global write lock timed out the HTTP request (~9s
	// frontend) and froze every /api poll until the 30s server timeout. Fire-and-
	// forget; the WebUI polls /api/live hotspot_active for the real result.
	if err := runBinDetached(hncDir, "hotspot_autostart.sh", "start-now"); err != nil {
		return actionResp{OK: false, Error: "hotspot start failed", Detail: err.Error()}
	}
	return actionResp{OK: true, Detail: "已触发启动,正在后台拉起热点(请稍候)"}
}

func actionHotspotStop(hncDir string) actionResp {
	rc, out := runBin(hncDir, "hotspot_autostart.sh", "stop")
	if rc != 0 {
		return actionResp{OK: false, Error: "hotspot stop failed", Detail: out}
	}
	return actionResp{OK: true, Detail: "hotspot stopped"}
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
		return actionResp{OK: false, Error: "bad params", Detail: "invalid password (8-63 UTF-8 chars, no control characters)"}
	}
	delay, ok := atoiClamp(delayStr, 0, 3600)
	if delayStr != "" && !ok {
		return actionResp{OK: false, Error: "bad params", Detail: "delay_sec out of range (0-3600)"}
	}
	if autostart != "" && autostart != "true" && autostart != "false" {
		return actionResp{OK: false, Error: "bad params", Detail: "autostart must be true/false"}
	}
	// rc3 修 N-3: hotspot_autostart.sh 没有 save 子命令, 直接写 rules.json.
	// 字段名用 hotspot_auto / hotspot_ssid / hotspot_pass / hotspot_delay
	// (这是 service.sh:141 + watchdog 实际读的名字, 开机自启动才能生效)
	if useNativeDataplane(hncDir) {
		batch := map[string]interface{}{}
		if ssid != "" {
			batch["hotspot_ssid"] = ssid
		}
		if pass != "" {
			batch["hotspot_pass"] = pass
		}
		if delayStr != "" {
			batch["hotspot_delay"] = delay
		}
		if autostart != "" {
			batch["hotspot_auto"] = (autostart == "true")
		}
		if err := rulesStore.SetTopBatch(hncDir, batch); err != nil {
			return actionResp{OK: false, Error: "save config failed", Detail: err.Error()}
		}
	} else {
		if ssid != "" {
			if rc, out := runBin(hncDir, "json_set.sh", "top", "hotspot_ssid", ssid); rc != 0 {
				return actionResp{OK: false, Error: "save ssid failed", Detail: out}
			}
		}
		if pass != "" {
			if rc, out := runBin(hncDir, "json_set.sh", "top", "hotspot_pass", pass); rc != 0 {
				return actionResp{OK: false, Error: "save pass failed", Detail: out}
			}
		}
		if delayStr != "" {
			if rc, out := runBin(hncDir, "json_set.sh", "top", "hotspot_delay", strconv.Itoa(delay)); rc != 0 {
				return actionResp{OK: false, Error: "save delay failed", Detail: out}
			}
		}
		if autostart != "" {
			if rc, out := runBin(hncDir, "json_set.sh", "top", "hotspot_auto", autostart); rc != 0 {
				return actionResp{OK: false, Error: "save autostart failed", Detail: out}
			}
		}
		rulesStore.Invalidate(hncDir)
	}
	return actionResp{OK: true, Detail: "config saved"}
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

func hasRealWhitelistedDevice(hncDir string) bool {
	raw, err := readJSON(hncDir + "/data/rules.json")
	if err != nil || raw == nil {
		return false
	}
	root, ok := raw.(map[string]interface{})
	if !ok {
		return false
	}
	devs, ok := root["devices"].(map[string]interface{})
	if !ok {
		return false
	}
	for rawMAC, item := range devs {
		mac := normalizeMAC(rawMAC)
		if mac == "" || isSimMAC(mac) {
			continue
		}
		dm, ok := item.(map[string]interface{})
		if !ok || dm == nil {
			continue
		}
		switch wl := dm["whitelist"].(type) {
		case bool:
			if wl {
				return true
			}
		case string:
			if strings.EqualFold(strings.TrimSpace(wl), "true") {
				return true
			}
		}
	}
	return false
}

func actionWhitelistSet(hncDir string, p map[string]string) actionResp {
	if p["enabled"] == "true" && !hasRealWhitelistedDevice(hncDir) {
		return actionResp{
			OK:     false,
			Error:  "empty whitelist",
			Detail: "请至少先将 1 台真实设备加入白名单后再开启全局白名单模式（模拟设备不计入真实放行白名单，直接开启会导致全部真机断网）",
		}
	}
	r := actionSetTopBool(hncDir, "whitelist_mode", p, "", "")
	if !r.OK {
		return r
	}
	// v5.11: 此前只改 rules.json, 从没人调用 iptables_manager.sh 的
	// whitelist_on/add —— 开关打开后不拦截任何设备。现在同步落到 iptables。
	return syncWhitelist(hncDir, r)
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
	found := s.tokens.Revoke(token)
	log.Printf("pair_revoke: tid=%s found=%v", TokenIDLogPrefix(token), found)
	return actionResp{OK: true}
}

func actionCleanupRules(hncDir string) actionResp {
	rc, out := runBin(hncDir, "cleanup.sh", "rules")
	if rc != 0 {
		return actionResp{OK: false, Error: "cleanup failed", Detail: out}
	}
	rulesStore.Invalidate(hncDir)
	InvalidateDataplaneReconcileNative(hncDir, "")
	return actionResp{OK: true}
}

// actionCleanupOfflineDevices · rc29
// WebUI "清理离线设备" 按钮。
// params:
//
//	include_rules · "1" 时连带规则一起清(否则保留有规则的设备)
//
// 返回 Detail 透传脚本的 JSON {removed, kept_with_rules, skipped_online}
// 给前端 toast 用。
func actionCleanupOfflineDevices(hncDir string, p map[string]string) actionResp {
	args := []string{}
	if p["include_rules"] == "1" || p["include_rules"] == "true" {
		args = append(args, "--include-with-rules")
	}
	rc, out := runBin(hncDir, "cleanup_offline_devices.sh", args...)
	if rc != 0 {
		return actionResp{OK: false, Error: "cleanup_offline failed", Detail: out}
	}
	rulesStore.Invalidate(hncDir)
	invalidateJSONCaches(hncDir + "/data/devices.json")
	// stdout is JSON {"ok":true,"removed":N,...}. Pass it through as Detail.
	return actionResp{OK: true, Detail: strings.TrimSpace(out)}
}

func actionCleanupAll(hncDir string) actionResp {
	// v5.3.0-rc13: WebUI 的“释放所有资源”不能再执行纯 all。
	// 纯 all 会杀掉 hnc_httpd/watchdog/hotspotd，退出重进后前端仍在但后端死亡。
	// 对用户入口改成 safe_release/restart：先清 tc/iptables + 停子进程，再由
	// cleanup.sh 直接 fork service.sh 拉起后端。卸载/禁用模块仍可手动调用 cleanup.sh all。
	if err := runBinDetached(hncDir, "cleanup.sh", "safe_release"); err != nil {
		return actionResp{OK: false, Error: "spawn failed", Detail: err.Error()}
	}
	InvalidateDataplaneReconcileNative(hncDir, "")
	return actionResp{OK: true, Detail: "safe release scheduled · service will be restarted automatically"}
}

func actionRestartService(hncDir string) actionResp {
	// rc3 修 N-15: 同上, 异步跑防止自杀前响应丢失
	if err := runBinDetached(hncDir, "cleanup.sh", "restart"); err != nil {
		return actionResp{OK: false, Error: "spawn failed", Detail: err.Error()}
	}
	return actionResp{OK: true, Detail: "restart scheduled · 30s 内 watchdog 重启所有服务"}
}

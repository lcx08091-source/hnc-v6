// action.go — Patch 3.a · 远程写操作白名单分发
//
// 安全模型(v4_0_design Patch 3):
//   1. 所有写操作统一走 POST /api/action, 便于加 auth / rate limit / audit
//   2. 严格 action 白名单,不允许任意操作
//   3. 每个 action 的参数用正则校验,拒绝任何未通过的请求
//   4. 参数通过后 exec 固定 shell 命令(复用 WebUI-tested 脚本链),
//      参数作为独立 argv element 传递,不走字符串拼接
//   5. 所有尝试(成功/失败/拒绝)都写 audit.log
//
// Action 列表(3.a 初版,4 个):
//   rule_set       · 设置限速      params: mac, rate_down, rate_up
//   rule_clear     · 清除限速      params: mac
//   bl_add         · 加入黑名单    params: mac
//   bl_del         · 移出黑名单    params: mac
//
// 留给 3.b / 3.c 的未来 action:
//   template_apply, device_name_set, refresh

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"hnc.io/dpid/procfind"

	"hnc.io/dpid/safeexec"
)

// ── 参数校验正则 ───────────────────────────────────────────────

// MAC 严格格式: 小写 hex, 冒号分隔
// 强制小写防止 aa:bb... 和 AA:BB... 被当两个 key 写入 rules.json
var macRE = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// Rate 格式: 数字 + 单位, 或 "0" 表示不限速
// 不允许指数/小数/kbps(历史上 tc 不支持).  最小 64kbit 防打脚
var rateRE = regexp.MustCompile(`^[0-9]+(kbit|mbit)$`)

// IP v4, 宽松一点(只校验基础格式)
var ipv4RE = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$`)

// 网卡名 (Linux iface 命名字符集, 拒绝前导 '-' / '.' 与任意 '..' 片段, 配合 isValidHotspotIfaceName 限长 32)。
// v6 review: 从 actionDPIRebind 的函数内 MustCompile 提升为包级, 与 macRE/rateRE 同处一地。
var ifaceNameRE = regexp.MustCompile(`^[A-Za-z0-9_](?:[A-Za-z0-9_:-]|\.[A-Za-z0-9_:-]){0,31}$`)

// v4.0 Patch 3.a Gemini: 受保护的特殊 MAC
// broadcast/null MAC 永远不能被 bl_add / rule_set
var protectedSpecialMACs = map[string]bool{
	"ff:ff:ff:ff:ff:ff": true, // broadcast
	"00:00:00:00:00:00": true, // null
}

// isProtectedMAC 返回 true 表示该 MAC 受保护 (不能被 bl_add / rule_set)
// 1. 写死的特殊 MAC(broadcast/multicast/null)
// 2. 热点 iface 自己的 MAC (即主人手机网卡,被加黑=主人自己断网)
// 读 sysfs 不缓存 — iface 可能切换(patch 1.5 Defer Init 场景)
// 读失败时 fail-open(允许通过),这是业务风险权衡:宁可少保护也不能因为 sysfs 问题
// 让所有写操作瘫痪
func isProtectedMAC(hncDir, mac string) bool {
	if protectedSpecialMACs[mac] {
		return true
	}
	// 读当前热点 iface 的 MAC
	ifaceMAC := readHotspotIfaceMAC(hncDir)
	if ifaceMAC != "" && strings.EqualFold(ifaceMAC, mac) {
		return true
	}
	return false
}

// readHotspotIfaceMAC 读当前活跃热点 iface 的 MAC
// $HNC_DIR/run/hnc_state 格式是 "PENDING" 或 "ACTIVE:<iface>"
// 活跃时读 /sys/class/net/<iface>/address
// 任何一步失败返 "" (caller 会 fail-open)
func readHotspotIfaceMAC(hncDir string) string {
	stateBytes, err := os.ReadFile(filepath.Join(hncDir, "run", "hnc_state"))
	if err != nil {
		return ""
	}
	state := strings.TrimSpace(string(stateBytes))
	if !strings.HasPrefix(state, "ACTIVE:") {
		return ""
	}
	iface := strings.TrimSpace(strings.TrimPrefix(state, "ACTIVE:"))
	if !isValidHotspotIfaceName(iface) {
		return ""
	}
	macBytes, err := os.ReadFile("/sys/class/net/" + iface + "/address")
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(macBytes)))
}

// ── 最小速率阈值(防自锁) ────────────────────────────────────

const (
	minRateKbit    = 64               // 不允许设成 < 64kbit, 防用户把自己限速到 0
	maxRateKbit    = 10 * 1024 * 1024 // 10 Gbit 上限, 防整数溢出 + tc 爆参数 (Gemini 审查建议)
	execTimeoutSec = 10               // exec shell 最长等待秒数
)

// ── action 请求/响应 struct ──────────────────────────────────

type actionReq struct {
	Action string            `json:"action"`
	Params map[string]string `json:"params"`
}

type actionResp struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Detail string `json:"detail,omitempty"`
	// v6.1.1 (HNC-01/03/04/08): 结构化结果, 旧客户端只读上面三个字段。
	Status string            `json:"status,omitempty"`
	Steps  map[string]string `json:"steps,omitempty"`
}

// handleAction POST /api/action
// 已经被 authMiddleware 保护,这里只管参数校验 + dispatch
func (s *server) handleAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// rc3 修 N-6 配套: 强制 application/json
	// 防 text/plain 绕过 CORS preflight (不需要 preflight 的 simple request)
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/json") {
		writeActionResp(w, http.StatusUnsupportedMediaType, actionResp{
			OK: false, Error: "content-type must be application/json",
		})
		return
	}

	// CSRF 简单防御: 要求 X-HNC-CSRF: 1 header
	// SameSite=Strict cookie 已经防了大部分 CSRF, 这里多一层
	// 跨域网页发 fetch 时默认不带自定义 header; 有自定义 header 的 POST
	// 必须经过 CORS preflight, 我们没声明 allow 所以会被浏览器拒
	if r.Header.Get("X-HNC-CSRF") != "1" {
		writeActionResp(w, http.StatusBadRequest, actionResp{
			OK: false, Error: "csrf header missing",
		})
		return
	}

	// 取 TokenID 给 audit 用(authMiddleware 放到 context 里)
	// v3.a: /api/action 已经被 authMiddleware 的 isWritePath 强制要求有 cookie,
	// tid 必定非空. 若为空属于 bug, 这里额外防御.
	// v5.1: loopback 在 authMiddleware 里已经放行(免 cookie), context 没 tid,
	// 这里用 "loopback" 作为伪 tid 给 audit, 不再挡下。
	tid := ""
	if v := r.Context().Value(ctxKeyTokenID); v != nil {
		if s, ok := v.(string); ok {
			tid = s
		}
	}
	if tid == "" {
		// rc3 修 N-6: 只有"无 Origin/Referer 的 loopback"才回退 tid=loopback,
		// 否则走正常鉴权失败路径. 防 DNS rebinding 攻击.
		if isLoopbackRequest(r) && r.Header.Get("Origin") == "" && r.Header.Get("Referer") == "" {
			tid = "loopback"
		} else {
			writeActionResp(w, http.StatusUnauthorized, actionResp{
				OK: false, Error: "auth required for write",
			})
			return
		}
	}

	// 解码 body
	// rc2 修 G7: 16KB 上限, 防止大 body 耗内存
	//          action 请求最大的是 hotspot_save (SSID/pass + 其他字段), 远 <1KB
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	var req actionReq
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		auditLog(s.hncDir, tid, "?", nil, "error", "bad json: "+err.Error())
		writeActionResp(w, http.StatusBadRequest, actionResp{
			OK: false, Error: "bad json",
		})
		return
	}
	if req.Params == nil {
		req.Params = map[string]string{}
	}
	// v5.22: webui_access_set 的自锁检查需要请求源 IP —— 由服务端注入, 覆盖
	// 客户端可能伪造的同名参数(webui_access.go)。
	if req.Action == "webui_access_set" {
		req.Params[webuiClientIPParam] = ipOnly(r.RemoteAddr)
	}

	// write rate limit: 用 TokenID 作 key
	// tid 此处必定非空(见上面强制校验)
	rlKey := "wr-" + tid
	if !s.checkWriteRate(rlKey) {
		auditLog(s.hncDir, tid, req.Action, nil, "error", "write rate limited")
		writeActionResp(w, http.StatusTooManyRequests, actionResp{
			OK: false, Error: "write rate limited (60/min)",
		})
		return
	}

	// v5.20: 自检(selfcheck_run / selfcheck_export)是只读诊断, 最长 ~20s, 不进
	// actionMu —— 否则自检期间所有写操作都要排队。自身串行化见 selfcheck_api.go。
	if resp, ok := dispatchSelfcheckAction(s, req.Action, req.Params); ok {
		auditLog(s.hncDir, tid, req.Action, redactSensitive(req.Params),
			map[bool]string{true: "ok", false: "error"}[resp.OK], resp.Error)
		writeActionResp(w, selfcheckActionStatus(resp), resp)
		return
	}

	// v5.40.0 T2.9: 纯只读数据面自检(不带 resync/repair 参数时)在全局写锁 actionMu 外执行, 避免阻塞控制操作
	if req.Action == "dataplane_verify_run" && !dpParamTruthy(req.Params["resync"]) && !dpParamTruthy(req.Params["repair"]) {
		if resp, ok := dispatchDataplaneVerifyAction(s, req.Action, req.Params); ok {
			st := http.StatusOK
			if !resp.OK {
				st = http.StatusInternalServerError
			}
			auditLog(s.hncDir, tid, req.Action, redactSensitive(req.Params),
				map[bool]string{true: "ok", false: "error"}[resp.OK], resp.Error)
			writeActionResp(w, st, resp)
			return
		}
	}

	// v5.36.0: 本机自训练工作台动作(含最长 1.2s pokeDPIDStudio 等待)在全局 actionMu 外执行,
	// 避免阻塞局域网设备限速/拉黑并发写操作; 内部由 studioMu / fpStore.mu / sfp.mu 各自保护。
	if resp, ok := dispatchStudioAction(s, req.Action, req.Params); ok {
		st := http.StatusOK
		if !resp.OK {
			if resp.Error == "bad params" || isBadParamErr(resp.Error) {
				st = http.StatusBadRequest
			} else {
				st = http.StatusInternalServerError
			}
		}
		auditLog(s.hncDir, tid, req.Action, redactSensitive(req.Params),
			map[bool]string{true: "ok", false: "error"}[resp.OK], resp.Error)
		writeActionResp(w, st, resp)
		return
	}

	// v6.1: debug_bundle 是只读诊断打包(最长 90s), 使用独立 debugBundleMu 移出全局 s.actionMu,
	// 避免阻塞后台 autorate 与其他实时设备控制按钮长达 90 秒。
	if req.Action == "debug_bundle" {
		resp := runDebugBundleIsolated(s.hncDir)
		st := http.StatusOK
		if !resp.OK {
			st = http.StatusInternalServerError
		}
		auditLog(s.hncDir, tid, req.Action, redactSensitive(req.Params),
			map[bool]string{true: "ok", false: "error"}[resp.OK], resp.Error+resp.Detail)
		writeActionResp(w, st, resp)
		return
	}

	// v5.9.0: serialize state-changing actions. The underlying shell
	// scripts mutate tc, iptables and JSON files in several steps; concurrent
	// writes from two remote clients can interleave and leave UI/API state out
	// of sync. Reads (/api/devices, /api/live) no longer share this lock —
	// they rely on each JSON file's atomic tmp+rename publish (see
	// buildDevicesPayload), so a slow action cannot freeze the whole UI.
	waitStart := time.Now()
	s.actionMu.Lock()
	waited := time.Since(waitStart)
	if waited > 200*time.Millisecond {
		log.Printf("handleAction: queued action=%s waited=%s", req.Action, waited)
	}
	resp := func() actionResp {
		defer s.actionMu.Unlock()
		return dispatchAction(s, req.Action, req.Params, tid == "loopback" || isLoopbackRequest(r))
	}()
	if resp.OK {
		// 手动规则/策略变更后让配额/时段控制器尽快重算(外部修改会被采纳为新基线)
		s.limitCtl.Poke()
	}
	result := "ok"
	if !resp.OK {
		result = "error"
	}
	// rc3 修 N-5: 敏感字段(password/secret/token/pin)脱敏后再记 audit
	// 避免 WiFi 密码明文落盘, 减少 MDLP / 云备份泄漏风险
	auditParams := redactSensitive(req.Params)
	// v5.22: pair_new 的 Detail 是 pair_gen.sh 的 JSON, 含明文 PIN —— 不落审计
	auditDetail := resp.Error + resp.Detail
	if req.Action == "pair_new" {
		auditDetail = resp.Error
	}
	auditLog(s.hncDir, tid, req.Action, auditParams, result, auditDetail)

	writeActionResp(w, actionHTTPStatus(resp), resp)
}

// dispatchAction 按 action 白名单分发(已通过 auth + rate limit + CSRF)
// v5.9.0: 增加 *server 参数 —— pair_revoke 需要直达 s.tokens(单写者化,
// 不再绕 shell);其余 handler 继续只用 hncDir。
func dispatchAction(s *server, action string, p map[string]string, isLoopback bool) actionResp {
	hncDir := s.hncDir
	// rc2 修 G1: loopback-only guard 合并为单 switch (rc5.1.1 只合了注释没合代码)
	switch action {
	case "pair_new", "pair_revoke", "auth_required_set", "remote_enabled_set":
		if !isLoopback {
			return actionResp{OK: false, Error: "forbidden", Detail: "this action is loopback-only (use the on-device KSU WebUI)"}
		}
	}

	// 模拟环境(sim.go): mac 是模拟设备(02:5e:00:*)的任何设备级动作只改 sim 状态,
	// 绝不调用脚本 / tc / iptables。真实 MAC 只多一次字符串前缀比较。
	if r, handled := simInterceptAction(s, action, p); handled {
		return r
	}

	switch action {
	case "sim_set": // 模拟环境(sim.go)
		return actionSimSet(s, p)
	case "sim_device_add":
		return actionSimDeviceAdd(s, p)
	case "sim_device_update":
		return actionSimDeviceUpdate(s, p)
	case "sim_device_del":
		return actionSimDeviceDel(s, p)
	case "sim_clear":
		return actionSimClear(s)
	case "sim_preset":
		return actionSimPreset(s, p)
	case "rule_set":
		return actionRuleSet(hncDir, p)
	case "rule_clear":
		return actionRuleClear(hncDir, p)
	case "bl_add":
		return actionBLAdd(hncDir, p)
	case "bl_del":
		return actionBLDel(hncDir, p)
	// v5.0 新增 action (B 路线 · 取代前端 kexec shell 的 13 个 backend)
	case "delay_set":
		return actionDelaySet(hncDir, p)
	case "delay_clear":
		return actionDelayClear(hncDir, p)
	case "rule_sqm": // rc20: per-device low-latency (smart queue) toggle
		return actionDeviceSQMSet(hncDir, p)
	case "global_shaper_set": // rc32: opt-in global bandwidth shaper (off by default)
		return actionGlobalShaperSet(s, p)
	case "autorate_set": // v5.37.0: upstream 5G adaptive total bandwidth controller
		return actionAutorateSet(s, p)
	case "rmac_policy_set": // v5.37.0: randomized MAC auto-inherit & default guardrail policy
		return actionRMACPolicySet(s, p)
	case "rmac_trust": // v5.37.0: trust randomized MAC and lift default guardrail
		return actionRMACTrust(s, p)
	case "client_isolation_set": // v5.37.0: AP client-to-client L3 isolation toggle
		return actionClientIsolationSet(s, p)
	case "flywheel_exclude_set": // rc35: manage VPN/proxy flywheel exclusion list
		return actionFlywheelExcludeSet(hncDir, p)
	case "template_apply":
		return actionTemplateApply(hncDir, p)
	case "hotspot_start":
		return actionHotspotStart(hncDir)
	case "hotspot_stop":
		return actionHotspotStop(hncDir)
	case "hotspot_save":
		return actionHotspotSave(hncDir, p)
	case "whitelist_set":
		return actionWhitelistSet(hncDir, p)
	case "app_qos_set": // v5.30 T4: 按应用分优先级(action_app_qos.go)
		return actionAppQosSet(hncDir, p)
	// v5.11: 新 WebUI(v6) 前后端对齐补齐的动作, 取代旧前端直接 shell 写状态
	case "device_whitelist_set":
		return actionDeviceWhitelistSet(hncDir, p)
	case "qos_set":
		return actionQosSet(hncDir, p)
	case "template_set":
		return actionTemplateSet(hncDir, p)
	case "template_del":
		return actionTemplateDel(hncDir, p)
	case "cache_clear":
		return actionCacheClear(hncDir)
	case "dpi_fg_engine": // v5.27 T4: 前台识别引擎 classic | hmm(fg_hmm.go)
		return actionDPIFgEngine(hncDir, p)
	case "dpi_rulepack_export": // v5.27 T6: 导出「我的规则包」(rulepack.go)
		return actionDPIRulepackExport(s, p)
	case "dpi_rulepack_clear": // v5.27 T6: 删除全部已导入的规则包内容
		return actionDPIRulepackClear(hncDir)
	case "dpi_eval_clear": // v5.24 T4: 删除本机样本 / 前台真值 / 评估结果
		return actionDPIEvalClear(hncDir)
	case "debug_bundle": // 正常由 handleAction 在锁外经 debugBundleMu 处理, 这里兜底
		return runDebugBundleIsolated(hncDir)
	case "selfcheck_run", "selfcheck_export": // v5.20: 正常由 handleAction 在锁外处理, 这里兜底
		r, _ := dispatchSelfcheckAction(s, action, p)
		return r
	case "compat_report", "capture_record", "capture_record_stop": // v5.29 T5/T4: 同上, 锁外分发, 这里兜底
		r, _ := dispatchSelfcheckAction(s, action, p)
		return r
	case "dataplane_verify_run": // v5.40.0 T2.9: 数据面命中自检与可选重同步修复
		r, _ := dispatchDataplaneVerifyAction(s, action, p)
		return r
	case "self_studio_start", "self_studio_distill", "self_studio_export", "dpi_distill_now", "flow_cls_retrain": // v5.35.0: 本机真值自训练工作台锁外分发兜底
		r, _ := dispatchStudioAction(s, action, p)
		return r
	case "dpi_rules_reset":
		return actionDPIRulesReset(hncDir)
	case "dpi_rules_update":
		return actionDPIRulesUpdate(hncDir, p)
	// v5.12
	case "hotspot_schedule_set":
		return actionHotspotScheduleSet(hncDir, p)
	case "stale_ttl_set":
		return actionStaleTTLSet(hncDir, p)
	// v5.14
	case "quic_block_set":
		return actionQUICBlockSet(hncDir, p)
	// v5.15: 未知应用发现
	case "discover_confirm":
		return actionDiscoverConfirm(s, p)
	case "discover_ignore":
		return actionDiscoverIgnore(s, p)
	case "discover_unignore":
		return actionDiscoverUnignore(s, p)
	case "user_rule_del":
		return actionUserRuleDel(s, p)
	case "device_ident_set":
		return actionDeviceIdentSet(hncDir, p)
	// v6.x DPI v2: 用户纠正连接归属(fp_user_rules.go)
	case "dpi_correct":
		return actionDPICorrect(s, p)
	case "dpi_correct_list":
		return actionDPICorrectList(s)
	case "dpi_correct_del":
		return actionDPICorrectDel(s, p)
	case "conn_block_add":
		return actionConnBlockAdd(s, p)
	case "conn_block_del":
		return actionConnBlockDel(s, p)
	case "app_time_limit_set": // v6.x app_time.go
		return actionAppTimeLimitSet(s, p)
	case "app_time_limit_del":
		return actionAppTimeLimitDel(s, p)
	case "category_block_set":
		return actionCategoryBlockSet(s, p)
	case "encdns_set": // v5.21 encdns.go
		return actionEncdnsSet(s, p)
	case "dns_takeover_set": // DPI v2 dns_takeover.go
		return actionDNSTakeoverSet(s, p)
	case "discover_probe":
		return actionDiscoverProbe(s, p)
	case "apk_scan":
		return actionAPKScan(hncDir)
	case "discover_cert_probe_set":
		return actionSetTopBool(hncDir, "discover_cert_probe", p, "", "")
	case "auth_required_set":
		return actionAuthRequiredSet(hncDir, p)
	case "remote_enabled_set":
		return actionRemoteEnabledSet(s, p)
	case "hotspot_iface_set":
		return actionHotspotIfaceSet(hncDir, p)
	case "webui_access_set": // v5.22: WebUI 访问白名单(webui_access.go + bin/webui_guard.sh)
		return actionWebUIAccessSet(s, p)
	case "refresh":
		return actionRefresh(hncDir)
	case "pair_new":
		return actionPairNew(hncDir)
	case "pair_revoke":
		return actionPairRevoke(s, p)
	case "cleanup_rules":
		return actionCleanupRules(hncDir)
	case "cleanup_all":
		return actionCleanupAll(hncDir)
	case "cleanup_offline_devices":
		return actionCleanupOfflineDevices(hncDir, p)
	case "restart_service":
		return actionRestartService(hncDir)
	case "dpi_rebind":
		return actionDPIRebind(hncDir, p)
	case "device_rename":
		return actionDeviceRename(hncDir, p)
	case "device_merge": // v5.21: 随机 MAC —— 旧 MAC 的全部设置/历史并到新 MAC(mac_merge_action.go)
		return actionDeviceMerge(s, p)
	case "device_merge_dismiss":
		return actionDeviceMergeDismiss(s, p)
	case "device_unmerge": // v6.1: 误合并无损秒拆(mac_merge_action.go)
		return actionDeviceUnmerge(s, p)
	case "alert_mark_seen":
		return actionAlertMarkSeen(hncDir, p)
	case "alert_mark_known":
		return actionAlertMarkKnown(hncDir, p)
	case "alert_dismiss_all":
		return actionAlertDismissAll(hncDir, p)
	case "alert_clear":
		return actionAlertClear(hncDir, p)
	case "app_limit_set":
		return actionAppLimitSet(hncDir, p)
	case "app_limit_clear":
		return actionAppLimitClear(hncDir, p)
	case "app_limit_shared_ips_set": // v5.20: 逃生口, 共享 CDN IP 也纳入应用限速
		return actionAppLimitSharedIPsSet(hncDir, p)
	case "tc_leaf_aqm_set": // v5.20: 设备默认叶子 auto|on|off
		return actionTCLeafAQMSet(hncDir, p)
	// v5.7.0-rc2: candidate approval (走法2). promote → user-approved apex
	// list dpid force-promotes; reject → shared-infra blocklist.
	case "candidate_promote":
		return actionCandidatePromote(hncDir, p)
	case "candidate_reject":
		return actionCandidateReject(hncDir, p)
	// BUG-002 (回移自 5.9.91 分叉): 手动清空膨胀的 self_attrib JSONL。
	// 与 32MB 日封顶 + 签名去重配合, 给用户一个立即回收磁盘的入口。
	case "alert_config_set":
		return actionAlertConfigSet(hncDir, p)
	case "phone_usage_set": // 本机流量: 计费日 / 每卡套餐 GB / 预警百分比
		return actionPhoneUsageSet(hncDir, p)
	case "self_attrib_purge":
		purged := 0
		for _, dir := range selfStudioScanDirs(hncDir) {
			files, _ := filepath.Glob(filepath.Join(dir, "self_attrib.*.jsonl"))
			for _, f := range files {
				if os.Remove(f) == nil {
					purged++
				}
			}
		}
		return actionResp{OK: true, Detail: fmt.Sprintf("purged %d file(s)", purged)}
	// v5.9.7: clsact BPF (T1 tier) 状态查询/修复/开关
	case "clsact_check":
		return actionClsactCheck(hncDir)
	case "clsact_repair":
		return actionClsactRepair(hncDir)
	// 设备流量配额 + 分时段限速(limit_policy.go)
	case "quota_set":
		return s.limitCtl.actionQuotaSet(p)
	case "quota_clear":
		return s.limitCtl.actionQuotaClear(p)
	case "schedule_set":
		return s.limitCtl.actionScheduleSet(p)
	case "schedule_clear":
		return s.limitCtl.actionScheduleClear(p)
	case "clsact_mode_set": // v5.18: auto | on | off
		return actionClsactModeSet(hncDir, p)
	case "json_doctor_repair":
		return actionJSONDoctorRepair(s)
	case "self_firewall_set", "self_firewall_remove", "self_firewall_clear", "self_dns_block", "self_dns_unblock":
		return dispatchSelfFirewallAction(s, action, p)
	default:
		return actionResp{OK: false, Error: "unknown action"}
	}
}

// ── action 实现 ───────────────────────────────────────────────

// readUplinkCapability returns (supported, known).
// v6.0 兼容性加固: GKI 6.1/6.6 内核普遍裁剪 CONFIG_IFB 导致 uplink_supported=false,
// 但只要 capability_probe 探出 uplink_police_supported=true, 即可走双栈 ingress police 限速!
func readUplinkCapability(hncDir string) (bool, bool) {
	sup, known := readCapabilityBool(hncDir, "uplink_supported")
	if known && sup {
		return true, true
	}
	if polSup, polKnown := readCapabilityBool(hncDir, "uplink_police_supported"); polKnown && polSup {
		return true, true
	}
	return sup, known
}

func isZeroRateStr(r string) bool {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "0", "0kbit", "0mbit", "0gbit":
		return true
	}
	return false
}

func numberStringPositive(s string) bool {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return err == nil && v > 0
}

func rateStringPositive(r string) bool {
	r = strings.TrimSpace(strings.ToLower(r))
	if r == "" || isZeroRateStr(r) {
		return false
	}
	for _, suf := range []string{"kbit", "mbit", "gbit"} {
		if strings.HasSuffix(r, suf) {
			n, err := strconv.Atoi(strings.TrimSuffix(r, suf))
			return err == nil && n > 0
		}
	}
	return numberStringPositive(r)
}

// blProcNetRoutePath 默认路由表路径(单测可替换为临时路由表 fixture)。
var blProcNetRoutePath = "/proc/net/route"

func parseDefaultGatewayIPsFromProcRoute(routePath string) map[string]bool {
	out := map[string]bool{}
	f, err := os.Open(routePath)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		dst, err1 := strconv.ParseUint(fields[1], 16, 32)
		gw, err2 := strconv.ParseUint(fields[2], 16, 32)
		flags, err3 := strconv.ParseUint(fields[3], 16, 32)
		mask, err4 := strconv.ParseUint(fields[7], 16, 32)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		// RTF_UP=0x1, Destination=0, Mask=0, Gateway!=0
		if dst != 0 || mask != 0 || (flags&0x1) == 0 || gw == 0 {
			continue
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(gw))
		ip := net.IPv4(b[0], b[1], b[2], b[3]).To4()
		if ip != nil && !ip.IsUnspecified() {
			out[ip.String()] = true
		}
	}
	return out
}

func readPersistedDeviceIPFromRules(hncDir, mac string) string {
	b, err := os.ReadFile(filepath.Join(hncDir, "data", "rules.json"))
	if err != nil || len(b) == 0 {
		return ""
	}
	var root map[string]interface{}
	if json.Unmarshal(b, &root) != nil {
		return ""
	}
	devs, _ := root["devices"].(map[string]interface{})
	for k, v := range devs {
		if strings.EqualFold(k, mac) {
			if dm, ok := v.(map[string]interface{}); ok {
				if ip, ok := dm["ip"].(string); ok {
					ip = strings.TrimSpace(ip)
					if ipv4RE.MatchString(ip) {
						return ip
					}
				}
			}
			break
		}
	}
	return ""
}

// isProtectedTargetForBlacklist 拦截拉黑受保护特殊/热点接口 MAC、本机自身 IP 及当前默认路由网关 IP/MAC。
func isProtectedTargetForBlacklist(hncDir, mac string) (bool, string) {
	if isProtectedMAC(hncDir, mac) {
		return true, "cannot blacklist host/broadcast/null mac"
	}
	if ifs, err := net.Interfaces(); err == nil {
		for _, ifi := range ifs {
			if len(ifi.HardwareAddr) == 6 && strings.EqualFold(ifi.HardwareAddr.String(), mac) {
				return true, "cannot blacklist host interface mac"
			}
		}
	}
	ownIPs := map[string]bool{}
	for _, ifi := range webuiListIfaces() {
		for _, ipn := range ifi.Addrs {
			if ipn == nil || ipn.IP == nil || ipn.IP.IsUnspecified() || ipn.IP.IsMulticast() {
				continue
			}
			if v4 := ipn.IP.To4(); v4 != nil {
				ownIPs[v4.String()] = true
			} else {
				ownIPs[ipn.IP.String()] = true
			}
		}
	}
	gwIPs := parseDefaultGatewayIPsFromProcRoute(blProcNetRoutePath)

	candIPs := map[string]bool{}
	addCandIP := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if ip := net.ParseIP(raw); ip != nil && !ip.IsUnspecified() {
			if v4 := ip.To4(); v4 != nil {
				candIPs[v4.String()] = true
			} else {
				candIPs[ip.String()] = true
			}
		}
	}
	addCandIP(lookupCurrentDeviceIP(hncDir, mac))
	addCandIP(readPersistedDeviceIPFromRules(hncDir, mac))

	if af, err := os.Open(neighArpPath); err == nil {
		sc := bufio.NewScanner(af)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			f := strings.Fields(sc.Text())
			if len(f) < 4 || f[2] == "0x0" {
				continue
			}
			arpMAC := strings.ToLower(f[3])
			arpIP := net.ParseIP(f[0])
			if arpIP == nil || arpIP.To4() == nil || arpMAC == "00:00:00:00:00:00" {
				continue
			}
			ipStr := arpIP.To4().String()
			if gwIPs[ipStr] && arpMAC == mac {
				_ = af.Close()
				return true, "cannot blacklist default gateway (" + ipStr + ")"
			}
			if arpMAC == mac {
				candIPs[ipStr] = true
			}
		}
		_ = af.Close()
	}

	for ipStr := range candIPs {
		if ownIPs[ipStr] {
			return true, "cannot blacklist host own ip (" + ipStr + ")"
		}
		if gwIPs[ipStr] {
			return true, "cannot blacklist default gateway ip (" + ipStr + ")"
		}
	}
	return false, ""
}

// actionRuleSet · 设置限速
// params: mac(必需), rate_down(可选, 如"10mbit"/"5120kbit"), rate_up(可选)
// 行为: exec apply_device_rule.sh limit, 一次完成 iptables mark + tc set_limit + rules.json 更新
//
// v4.0 Patch 3.b.1 hotfix: 之前(3.a/3.b)只写 rules.json 没调 tc/iptables,
// 错误假设 watchdog 60s 内会 sync. 实际 watchdog check_health 不读 rules.json,
// 只验证 HTB qdisc + iptables 链存在,不应用具体限速规则. 真机症状:Toast 显示
// "限速已设置" 但实际网速没变. 修法:封装 apply_device_rule.sh 完成完整链路.
func actionRuleSet(hncDir string, p map[string]string) actionResp {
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

	// 转 "10mbit" / "5120kbit" → mbps 字符串传给 shell (v5.1 P2-8 修: 精度保留)
	// 没填的方向 = "0" (不限速)
	dnMbps, err := rateToMbpsStr(rateDown)
	if err != nil {
		return actionResp{OK: false, Error: "bad params", Detail: "rate_down: " + err.Error()}
	}
	upMbps, err := rateToMbpsStr(rateUp)
	if err != nil {
		return actionResp{OK: false, Error: "bad params", Detail: "rate_up: " + err.Error()}
	}

	wantDown := numberStringPositive(dnMbps)
	wantUp := numberStringPositive(upMbps)

	// 上下行均为零速率时直接转调 actionRuleClear, 严禁将双 0 落入 apply_device_rule.sh limit 触发离线报错。
	// HNC-03: 只有「用户明确要双零」才允许清除; 仅上行 + 上行不支持必须走下面的拒绝分支。
	if !wantDown && !wantUp {
		return actionRuleClear(hncDir, p)
	}

	// hotfix16.9: capabilities.json is authoritative for unsupported HTB too.
	// Do not call shell/tc paths that would block/timeout on ROMs where HTB probing failed.
	if supported, known := tcHTBSupported(hncDir); known && !supported {
		return actionResp{OK: false, Error: "unsupported",
			Detail: "tc_htb=false; current kernel/TC does not support HTB downlink shaping",
			Status: actionStatusUnsupported,
			Steps:  map[string]string{"htb": actionStepUnsupported}}
	}

	// hotfix16.5: capabilities.json is authoritative for unsupported uplink.
	// Do not call shell paths that would try IFB/mirred and block/timeout on MIUI14.
	// HNC-03: 仅上行且上行不支持 → 整项拒绝(ok=false + unsupported), 绝不能转成 clear,
	// 也不能返回 ok=true 的 skipped 让旧客户端误报成功; 已有下行 / 延迟保持原样。
	// 双向且上行不支持 → 只下发下行, 并以 status=partial 回报实际生效方向。
	upSupported, upKnown := readUplinkCapability(hncDir)
	upBlocked := upKnown && !upSupported && wantUp
	if upBlocked && !wantDown {
		log.Printf("rule_set: uplink-only rejected (uplink unsupported) mac=%s up=%s; no rules changed", mac, upMbps)
		return actionResp{OK: false, Error: "unsupported",
			Detail: "uplink unsupported on this ROM; uplink-only limit rejected, no rules changed",
			Status: actionStatusUnsupported,
			Steps:  map[string]string{"up": actionStepUnsupported}}
	}
	if upBlocked {
		upMbps = "0"
		log.Printf("rule_set: uplink unsupported; applying downlink-only mac=%s down=%s", mac, dnMbps)
	}

	// v5.40.0 T3: 真机优先走 Go 原生 RTNetlink + 双栈 iptables-restore --noflush 快速通道; 任何失败无缝回退脚本
	if useNativeDataplane(hncDir) {
		res := tryNativeRuleSetEx(hncDir, mac, dnMbps, upMbps)
		if res.OK {
			return ruleSetOKResp(res.Detail, wantDown, wantUp, upBlocked)
		}
		if res.PendingRepair {
			// HNC-08: 补偿或读回核验没能回到上一次有效状态 → 明确标为部分失效 + 可重试,
			// 不再叠加脚本回退(避免在不确定的内核状态上二次写入)。
			detail := "limit partially applied and not restored: " + res.Cause
			if res.CompensateErr != "" {
				detail += "; compensate: " + res.CompensateErr
			}
			if res.VerifyErr != "" {
				detail += "; verify: " + res.VerifyErr
			}
			return actionResp{OK: false, Error: "partial", Detail: detail, Status: actionStatusPartial, Steps: res.Steps}
		}
	}

	// 一次 exec 完成完整链路 · 传字符串(整数或小数)
	rc, out := runBin(hncDir, "apply_device_rule.sh", "limit", mac, dnMbps, upMbps)
	detail := strings.TrimSpace(out)
	if rc != 0 {
		return limitScriptFailure(rc, detail, nil)
	}
	rulesStore.Invalidate(hncDir)
	// HNC-08: 脚本回退成功后读回核验最终值 —— 配置回写成功不能证明内核已恢复。
	if okV, why := verifyDeviceLimitApplied(hncDir, mac, dnMbps, upMbps); !okV {
		return actionResp{OK: false, Error: "verify failed",
			Detail: "shell apply reported success but kernel readback disagrees: " + why,
			Status: actionStatusPartial,
			Steps:  map[string]string{"down": actionStepFailed, "up": actionStepFailed}}
	}
	if strings.Contains(detail, "partial_tc_fail=uplink") || strings.Contains(detail, "limit_apply_mode=down_only") {
		return actionResp{OK: true, Detail: "download limit applied; uplink unsupported/disabled on this ROM, kept up=0",
			Status: actionStatusPartial,
			Steps:  map[string]string{"down": actionStepApplied, "up": actionStepUnsupported}}
	}
	if upBlocked {
		return actionResp{OK: true, Detail: "download limit applied; uplink unsupported on this ROM, kept up=0",
			Status: actionStatusPartial,
			Steps:  map[string]string{"down": actionStepApplied, "up": actionStepUnsupported}}
	}
	return actionResp{OK: true, Detail: "limit applied",
		Status: actionStatusApplied,
		Steps:  map[string]string{"down": stepStateOf(wantDown), "up": stepStateOf(wantUp)}}
}

// apply_device_rule.sh 可能将 tc 的退出码包装进错误文本后以 1 退出。
func limitScriptFailure(rc int, out string, steps map[string]string) actionResp {
	result := actionResp{Error: "apply failed", Detail: strings.TrimSpace(out), Status: actionStatusFailed, Steps: steps}
	if rc == 12 || strings.Contains(out, "TC_ACTION_BUSY=1") || (strings.Contains(out, "tc ") && strings.Contains(out, "rc=12)")) {
		result.Error = "tc_busy"
		result.Detail = "流量控制队列正在更新，限速操作未完成。请稍后重试。"
	}
	return result
}

// stepStateOf 把「本次是否请求了该方向」映射成结构化步骤状态。
func stepStateOf(wanted bool) string {
	if wanted {
		return actionStepApplied
	}
	return actionStepNotApplicable
}

// ruleSetOKResp 组装 rule_set 成功响应: 区分 已下发 / 待同步(离线预设) / 部分生效(上行不支持)。
// detail 文案保持与旧版一致, 新增 status/steps 供新客户端按方向展示。
func ruleSetOKResp(natDetail string, wantDown, wantUp, upBlocked bool) actionResp {
	pending := natDetail == nativeLimitPresetDetail
	resp := actionResp{OK: true, Detail: natDetail}
	if wantDown {
		resp = resp.withStep("down", map[bool]string{true: actionStepPending, false: actionStepApplied}[pending])
	}
	if wantUp {
		if upBlocked {
			resp = resp.withStep("up", actionStepUnsupported)
		} else {
			resp = resp.withStep("up", map[bool]string{true: actionStepPending, false: actionStepApplied}[pending])
		}
	}
	switch {
	case upBlocked && pending:
		resp.Status = actionStatusPartial
		resp.Detail = natDetail + "; uplink unsupported on this ROM, kept up=0"
	case upBlocked:
		resp.Status = actionStatusPartial
		resp.Detail = "download limit applied; uplink unsupported on this ROM, kept up=0"
	case pending:
		resp.Status = actionStatusPendingSync
	default:
		resp.Status = actionStatusApplied
	}
	return resp
}

// actionRuleClear · 清除限速
// params: mac
func actionRuleClear(hncDir string, p map[string]string) actionResp {
	mac := p["mac"]
	if !macRE.MatchString(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	// 脚本可能移除 mark_id，必须在写入前记录旧队列的身份。
	before := captureClearTarget(hncDir, mac)
	var res limitNativeResult
	if useNativeDataplane(hncDir) {
		res = tryNativeRuleClearEx(hncDir, mac)
		if res.PendingRepair {
			return actionResp{Error: "partial", Status: actionStatusPartial, Steps: res.Steps, Detail: strings.TrimSpace(res.Cause + " " + res.CompensateErr + " " + res.VerifyErr)}
		}
	}
	if !res.OK {
		rc, out := runBin(hncDir, "apply_device_rule.sh", "clear", mac)
		rulesStore.Invalidate(hncDir)
		if rc != 0 {
			return limitScriptFailure(rc, out, res.Steps)
		}
	}
	return checkClearedLimit(hncDir, mac, before, res)
}

// rateToMbpsStr · v5.1 P2-8: 保留小数精度把速率转 mbps 字符串.
//
//	"500kbit"  → "0.5"
//	"5120kbit" → "5.12"
//	"10mbit"   → "10"
//	"" 或 "0" / "0kbit" / "0mbit" / "0gbit" → "0"
//
// shell 侧 mbps_to_rate 用 awk 浮点能接 "0.5" → 500kbit, 精度无损.
// 前端 rules.json.down_mbps 也保持小数 (0.5 mbps), 读取时 Number() 直接用.
func rateToMbpsStr(r string) (string, error) {
	if r == "" || isZeroRateStr(r) {
		return "0", nil
	}
	for i, c := range r {
		if c < '0' || c > '9' {
			nStr := r[:i]
			unit := r[i:]
			switch unit {
			case "mbit":
				return nStr, nil
			case "kbit":
				n, err := strconv.Atoi(nStr)
				if err != nil {
					return "", err
				}
				// kbit → mbps: n / 1000, 保留 3 位小数
				if n == 0 {
					return "0", nil
				}
				if n%1000 == 0 {
					return strconv.Itoa(n / 1000), nil
				}
				// 小数: 避免 float 科学计数, 手工拼
				integer := n / 1000
				frac := n % 1000
				// 去末尾 0: 500 → 5, 250 → 25, 100 → 1
				fracStr := fmt.Sprintf("%03d", frac)
				// trim trailing zeros
				for len(fracStr) > 1 && fracStr[len(fracStr)-1] == '0' {
					fracStr = fracStr[:len(fracStr)-1]
				}
				return strconv.Itoa(integer) + "." + fracStr, nil
			default:
				return "", fmt.Errorf("unknown unit: %s", unit)
			}
		}
	}
	return "", fmt.Errorf("no unit in %q", r)
}

// actionBLAdd · 加入黑名单
// params: mac
// v4.0 Patch 3.b.1 hotfix: 之前只写 rules.json,iptables drop 规则没挂,设备其实没断网.
// 走 apply_device_rule.sh bl_add 完成 iptables blacklist_add + json 维护.
func actionBLAdd(hncDir string, p map[string]string) actionResp {
	mac := p["mac"]
	if !macRE.MatchString(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	if blocked, why := isProtectedTargetForBlacklist(hncDir, mac); blocked {
		return actionResp{OK: false, Error: "protected mac", Detail: why}
	}
	return applyBlacklistAction(hncDir, mac, true)
}

// actionBLDel · 移出黑名单
// params: mac
func actionBLDel(hncDir string, p map[string]string) actionResp {
	mac := p["mac"]
	if !macRE.MatchString(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	return applyBlacklistAction(hncDir, mac, false)
}

func applyBlacklistAction(dir, mac string, blocked bool) actionResp {
	op, detail := "bl_del", "removed from blacklist"
	if blocked {
		op, detail = "bl_add", "blacklisted"
	}
	var res blNativeResult
	if useNativeDataplane(dir) {
		res = tryNativeBlacklistSetEx(dir, mac, blocked)
		if res.OK {
			return blacklistResp(dir, mac, blocked, detail, res.Commit, true)
		}
		// 已有补偿任务时不再并行用脚本覆盖同一份规则。
		if res.Partial {
			return actionResp{OK: false, Status: actionStatusPartial, Error: "partial", Detail: "firewall pending repair: " + strings.Join(res.Missing, ", "), Steps: res.Commit.steps()}
		}
	}
	cancelFirewallCompensation(dir, mac)
	rc, out := runBin(dir, "apply_device_rule.sh", op, mac)
	rulesStore.Invalidate(dir)
	if rc != 0 {
		r := actionResp{OK: false, Error: "apply failed", Detail: strings.TrimSpace(out), Status: actionStatusFailed}
		if res.RolledBack {
			r.Steps = res.Commit.steps()
		}
		return r
	}
	r := blacklistResp(dir, mac, blocked, detail, fwCommitResult{}, false)
	if res.RolledBack {
		// 已知原生提交失败时，脚本退出码无法证明回退成功。
		stored, err := storedBlacklistIntent(dir, mac)
		if r.Status != actionStatusVerified || err != nil || stored != blocked {
			r.OK = false
			r.Status, r.Error, r.Detail = actionStatusPartial, "partial", "firewall fallback not confirmed in rules and kernel"
			for k, v := range res.Commit.steps() {
				r = r.withStep("native_"+k, v)
			}
		}
	}
	return r
}

// blacklistStackState 单个协议栈的读回结论: 拉黑要「链已挂接 + 全量阻断」, 解封要「不再被全量阻断」。
func blacklistStackState(v fwBlockVerdict, known, blocked bool) string {
	if !known {
		return actionStepUnknown
	}
	if blocked {
		switch {
		case v.Effective():
			return actionStepVerified
		case v.PartialBlock:
			return actionStepPartial
		default:
			return actionStepFailed
		}
	}
	switch {
	case v.FullBlock && v.ChainPresent:
		return actionStepFailed
	case v.PartialBlock:
		return actionStepPartial
	default:
		return actionStepVerified
	}
}

// blacklistResp 组装拉黑/解封响应(HNC-01): 逐协议栈读回核验, 未满足请求时不能报完整成功。
//
// 旧客户端只看 ok: 因此「必需协议栈没生效」时 ok=false(error=partial / apply failed);
// 读不回内核(没有 iptables / 读取失败)时只能报 applied, 不能声称 verified。
func blacklistResp(hncDir, mac string, blocked bool, detail string, commit fwCommitResult, haveCommit bool) actionResp {
	resp := actionResp{OK: true, Detail: detail}
	if haveCommit {
		for k, v := range commit.steps() {
			resp = resp.withStep(k, v)
		}
	}
	v4, v6, v4Known, v6Known := readbackDeviceBlockVerdict(mac)
	v6Need, v6Why := fwV6Needed(hncDir)
	if haveCommit {
		v6Need = commit.v6Required()
		if !v6Need {
			v6Why = commit.V6Skip
			if v6Why == "" && commit.V6Stack == fwStackDisabled {
				v6Why = "ipv6 stack disabled"
			}
		}
	}
	v4State := blacklistStackState(v4, v4Known, blocked)
	v6State := blacklistStackState(v6, v6Known, blocked)
	resp = resp.withStep("v4_block", v4State)
	if v6Need {
		resp = resp.withStep("v6_block", v6State)
	} else {
		resp = resp.withStep("v6_block", actionStepNotApplicable)
	}

	bad := func(s string) bool { return s == actionStepFailed || s == actionStepPartial }
	v4Bad := bad(v4State)
	v6Bad := v6Need && bad(v6State)
	switch {
	case v4Bad && v6Bad:
		resp.OK, resp.Error, resp.Status = false, "apply failed", actionStatusFailed
		resp.Detail = detail + "; 内核读回: IPv4 与 IPv6 均未生效"
	case v4Bad:
		resp.OK, resp.Error, resp.Status = false, "partial", actionStatusPartial
		resp.Detail = detail + "; 内核读回: IPv4 未生效"
	case v6Bad:
		resp.OK, resp.Error, resp.Status = false, "partial", actionStatusPartial
		resp.Detail = detail + "; 内核读回: IPv6 未生效"
	case v4State == actionStepVerified && (!v6Need || v6State == actionStepVerified):
		resp.Status = actionStatusVerified
	default:
		// 读不回(unknown) → 只能报已下发, 不能声称已核验
		resp.Status = actionStatusApplied
		if !v6Need && v6Why != "" {
			resp.Detail = detail + " (v6 不适用: " + v6Why + ")"
		}
	}
	return resp
}

// ── helper ─────────────────────────────────────────────────────

// validateRate 校验速率格式 + 最小值
// "0" / "0kbit" / "0mbit" / "0gbit" 视为不限速(允许), 其它必须 >= 64kbit
func validateRate(r string) error {
	if isZeroRateStr(r) {
		return nil
	}
	if !rateRE.MatchString(r) {
		return fmt.Errorf("format must be <n>kbit or <n>mbit")
	}
	// 提取数字部分算 kbit (统一用 int64 防止 32 位 ARM 上 int32 乘法回绕)
	var num int64
	var unit string
	for i, c := range r {
		if c < '0' || c > '9' {
			n, err := strconv.ParseInt(r[:i], 10, 64)
			if err != nil {
				return fmt.Errorf("bad number")
			}
			num = n
			unit = r[i:]
			break
		}
	}
	// v5.11 + v6 加固: 乘法前先卡上界。num 来自 ParseInt(int64), 直接 num*1000
	// 或 32 位 int 乘法都会溢出回绕, 必须按单位前置截断后再乘。
	if num > maxRateKbit {
		return fmt.Errorf("maximum rate is %dkbit (~10 Gbit)", maxRateKbit)
	}
	var kbit int64
	switch unit {
	case "kbit":
		kbit = num
	case "mbit":
		// rc2 修 G4: 1000 不是 1024. tc k/m 后缀是十进制 (iproute2 约定),
		//          且本文件 mbit→k 转换也是 *1000, 统一.
		if num > maxRateKbit/1000 {
			return fmt.Errorf("maximum rate is %dkbit (~10 Gbit)", maxRateKbit)
		}
		kbit = num * 1000
	default:
		return fmt.Errorf("unit must be kbit or mbit")
	}
	if kbit < minRateKbit {
		return fmt.Errorf("minimum rate is %dkbit", minRateKbit)
	}
	// v4.0 Patch 3.a Gemini: 防 integer overflow / tc 参数爆
	if kbit > maxRateKbit {
		return fmt.Errorf("maximum rate is %dkbit (~10 Gbit)", maxRateKbit)
	}
	return nil
}

// execWaitDelay v5.11: 子进程被 ctx 超时杀掉后, 最多再等多久让 I/O 管道收尾。
//
// 原因: exec.CommandContext 超时只 kill 直接子进程(sh / 脚本解释器), 脚本
// fork 出的孙进程(tc / iptables / sleep / cmd wifi …)继承了 stdout 管道,
// CombinedOutput 的 Wait 会一直等到管道 EOF —— 超时形同虚设。handleAction
// 持 s.actionMu 调用 runBin, 一个卡住的孙进程就能让之后所有 /api/action 永久
// 排队。设置 Cmd.WaitDelay(Go ≥1.20)后, 超时再过 execWaitDelay 强制关闭管道
// 返回, 孙进程自生自灭, 锁得以释放。
const (
	execWaitDelay = 2 * time.Second
	hncExecPATH   = "/system/bin:/system/xbin:/vendor/bin:/usr/bin:/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
)

// debugBundleMu 独立串行化只读诊断打包 debug_bundle(最长 90s), 避免占用全局 s.actionMu。
var debugBundleMu sync.Mutex

func runDebugBundleIsolated(hncDir string) actionResp {
	debugBundleMu.Lock()
	defer debugBundleMu.Unlock()
	return actionDebugBundle(hncDir)
}

// hardenCmd 给 exec.Cmd 统一挂上进程组隔离(Setpgid + Cancel 向 -pid 发 SIGKILL)与 WaitDelay(见 execWaitDelay)。
func hardenCmd(cmd *exec.Cmd) *exec.Cmd {
	return safeexec.Harden(cmd, execWaitDelay)
}

// runExe execs a binary helper directly from <hncDir>/bin/<name>.
// Do not route ELF helpers through "sh"; Android will report syntax/ELF errors
// and callers may silently lose important side effects such as offload notify.
func runExe(hncDir, name string, args ...string) (int, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	path := filepath.Join(hncDir, "bin", name)
	cmd := hardenCmd(exec.CommandContext(ctx, path, args...))
	cmd.Env = hubAppendAndroidEnv(
		"HNC_DIR="+hncDir,
		"HNC="+hncDir,
		"PATH="+hncExecPATH,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		// v5.11: 先判超时 —— 被 ctx kill 的进程同样返回 *ExitError(ExitCode -1),
		// 旧顺序让 "timeout after 5s" 分支永远到不了, 调用方只看到 rc=-1。
		if ctx.Err() == context.DeadlineExceeded {
			return 124, "timeout after 5s"
		}
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(out)
		}
		return -1, err.Error() + "\n" + string(out)
	}
	return 0, string(out)
}

// runBin exec "sh <hncDir>/bin/<script>" with args, 返回 (rc, combined_output)
// 绝对不做 shell 字符串拼接, args 直接作为 argv 传入
func runBin(hncDir, script string, args ...string) (int, string) {
	// HNC-06: 真实外部命令执行观测(rc != 0 记为失败, 空闲不算故障)。
	finish := laneShellExec.begin()
	rc, out := runBinInner(hncDir, script, args...)
	if rc != 0 {
		finish(fmt.Errorf("%s rc=%d", script, rc))
	} else {
		finish(nil)
	}
	return rc, out
}

func runBinInner(hncDir, script string, args ...string) (int, string) {
	// rc3 修 N-7: 按 script 分级超时. cleanup / hotspot 整条链耗时 30s+,
	// 默认 10s 会在高负载下误杀 (比如并发 apply 多台设备时)
	timeoutSec := execTimeoutSec
	switch script {
	case "cleanup.sh":
		timeoutSec = 60
	case "hotspot_autostart.sh":
		timeoutSec = 30
	case "dpi_rebind.sh":
		timeoutSec = 30
	// v5.11: 新 WebUI 接入的慢脚本
	case "debug_bundle.sh", "dpi_rules_update.sh":
		timeoutSec = 90
	case "whitelist_sync.sh", "dpi_rules_import.sh":
		timeoutSec = 30
	case "webui_guard.sh": // v5.22: 白名单最多 32 条 × v4/v6 每条一次 exec
		timeoutSec = 30
	case "encdns_sync.sh": // v5.21: strict 档数百条 iptables 规则(每条一次 exec)
		timeoutSec = 60
	case "hnc_offload_guard.sh": // v5.18: apply 含 check_offload 5s 采样 + hotspotd IPC
		timeoutSec = 25
	case "json_doctor.sh":
		timeoutSec = 20
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	cmdArgs := append([]string{hncDir + "/bin/" + script}, args...)
	cmd := hardenCmd(exec.CommandContext(ctx, "sh", cmdArgs...)) // v5.11: WaitDelay, 见 execWaitDelay
	cmd.Env = hubAppendAndroidEnv(
		"HNC_DIR="+hncDir,
		"HNC="+hncDir, // rc3: json_set.sh / 其他脚本用 $HNC 不是 $HNC_DIR
		"PATH="+hncExecPATH,
	)
	out, err := cmd.CombinedOutput()
	rc := 0
	if err != nil {
		// v5.11: 先判超时(同 runExe): 被 kill 的 sh 也是 *ExitError, 旧顺序下
		// 超时只会得到 rc=-1, "timeout after Ns" 分支是死代码。
		if ctx.Err() == context.DeadlineExceeded {
			return 124, "timeout after " + strconv.Itoa(timeoutSec) + "s"
		} else if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else {
			rc = -1
		}
	}
	s := string(out)
	// rc3.1.14 修 P3 (review): 1024 字节硬切可能切坏多字节 UTF-8 (中文 3B/字),
	// 前端 JSON.parse 撞到无效 UTF-8 序列直接报 "JSON parse error", 用户看不到本应的
	// 中文错误信息. 改成往左退到合法 RuneStart.
	if len(s) > 1024 {
		cut := 1024
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		// rc2 修 G6: cut==0 极端 fallback (病态输入前 1024 全是 continuation bytes,
		// 实际上几乎不可能发生, 但 let's be defensive). 原代码 s[:0]+"..." = "...",
		// 用户看到纯 "...", 诊断价值为零. 改用 ToValidUTF8 把无效序列替换成 U+FFFD
		// 后硬切 1024, 至少保留可读前缀.
		if cut == 0 {
			s = strings.ToValidUTF8(s[:1024], "\uFFFD") + "..."
		} else {
			s = s[:cut] + "..."
		}
	}
	return rc, s
}

// actionDPIRebind · v5.3.0-rc17
// Manually restart the passive DPI guard/capture path.  This is intentionally
// low-risk: hnc_dpid is observe-only and does not touch tc/iptables.
func actionDPIRebind(hncDir string, p map[string]string) actionResp {
	iface := strings.TrimSpace(p["iface"])
	args := []string{}
	if iface != "" {
		if !isValidHotspotIfaceName(iface) {
			return actionResp{OK: false, Error: "bad params", Detail: "invalid iface"}
		}
		args = append(args, iface)
	}
	rc, out := runBin(hncDir, "dpi_rebind.sh", args...)
	if rc != 0 {
		return actionResp{OK: false, Error: "dpi rebind failed", Detail: strings.TrimSpace(out)}
	}
	return actionResp{OK: true, Detail: strings.TrimSpace(out)}
}

// ── clsact BPF (T1 tier, opt-in) ────────────────────────────────

// readHotspotIfaceName reads the current active hotspot interface from hnc_state.
// Returns empty string if not active or unreadable. (回移自 5.9.91 分叉)
func readHotspotIfaceName(hncDir string) string {
	stateBytes, err := os.ReadFile(filepath.Join(hncDir, "run", "hnc_state"))
	if err != nil {
		return ""
	}
	state := strings.TrimSpace(string(stateBytes))
	if !strings.HasPrefix(state, "ACTIVE:") {
		return ""
	}
	iface := strings.TrimSpace(strings.TrimPrefix(state, "ACTIVE:"))
	if !isValidHotspotIfaceName(iface) {
		return ""
	}
	return iface
}

// isValidHotspotIfaceName 统一校验热点接口名(兼容 ap_br_wlan2 / ap_br_ap0 / bt-pan / rndis0 / usb0 等合法内核接口, 同时拦截前导 '-' 选项注入与 '..' 路径穿越)。
func isValidHotspotIfaceName(iface string) bool {
	if iface == "" || len(iface) > 32 || strings.HasPrefix(iface, "-") || strings.HasPrefix(iface, ".") || strings.Contains(iface, "..") {
		return false
	}
	return ifaceNameRE.MatchString(iface)
}

// 控制器核验 qdisc、双向挂钩和映射，外层 ok 仅表示查询是否完成。
type clsactCheckResult struct {
	OK        bool   `json:"ok"`
	Clsact    bool   `json:"clsact"`
	BPFFilter bool   `json:"bpf_filter"`
	Map       bool   `json:"map"`
	Egress    bool   `json:"egress_filter"`
	Degraded  bool   `json:"egress_degraded"`
	Available bool   `json:"check_available"`
	Reason    string `json:"reason_code,omitempty"`
	Watchdog  bool   `json:"watchdog"`
	Iface     string `json:"iface"`
}

func clsactReadback(hncDir, iface string) (clsactCheckResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, filepath.Join(hncDir, "bin", "hnc_clsact_ctl"), "check", iface, "--hooks"))
	cmd.Env = hubAppendAndroidEnv("PATH="+hncExecPATH, "HNC_DIR="+hncDir)
	out, err := cmd.Output()
	var probe struct {
		clsactCheckResult
		Qdisc   bool `json:"qdisc"`
		MAC     bool `json:"mac_map"`
		Stats   bool `json:"stats_map"`
		Ifindex int  `json:"ifindex"`
	}
	if err != nil || json.Unmarshal(out, &probe) != nil || !probe.Available || probe.Iface != iface ||
		(probe.Ifindex > 0 && sysIfindex(iface) != probe.Ifindex) || readHotspotIfaceName(hncDir) != iface {
		return clsactCheckResult{}, fmt.Errorf("clsact check unavailable")
	}
	result := probe.clsactCheckResult
	result.Clsact = probe.Qdisc
	result.OK = result.OK && result.Clsact && result.BPFFilter && result.Map && result.Egress && !result.Degraded && probe.MAC && probe.Stats
	return result, nil
}

func actionClsactCheck(hncDir string) actionResp {
	iface := readHotspotIfaceName(hncDir)
	if iface == "" {
		return actionResp{OK: false, Error: "hotspot not active"}
	}
	result, err := clsactReadback(hncDir, iface)
	if err != nil {
		return actionResp{OK: false, Error: err.Error(), Status: actionStatusFailed}
	}
	fs := procfind.New()
	result.Watchdog = fs.FindPID(procfind.Spec("watchdog"), hncDir, fs.Table()) > 0
	data, _ := json.Marshal(result)
	return actionResp{OK: true, Detail: string(data)}
}

// 无操作、单侧降级和控制器返回成功但未读回均不能报告修复完成。
func actionClsactRepair(hncDir string) actionResp {
	iface := readHotspotIfaceName(hncDir)
	if iface == "" {
		return actionResp{OK: false, Error: "hotspot not active"}
	}
	rc, out := runBin(hncDir, "hnc_offload_guard.sh", "clsact_repair", iface)
	applied := strings.TrimSpace(lastLine(strings.TrimSpace(out)))
	if rc == 8 || applied == "degraded" {
		return actionResp{OK: false, Error: "clsact egress degraded", Status: actionStatusPartial, Detail: "入口已核验，出口仍需恢复"}
	}
	if rc != 0 || (applied != "installed" && applied != "ok") {
		return actionResp{OK: false, Error: "repair failed", Detail: applied, Status: actionStatusFailed}
	}
	result, err := clsactReadback(hncDir, iface)
	if err != nil || !result.OK {
		return actionResp{OK: false, Error: "repair not verified", Status: actionStatusFailed}
	}
	return actionResp{OK: true, Detail: "clsact repaired", Status: actionStatusVerified}
}

// actionClsactModeSet 写 rules.json 顶层 clsact_bpf_mode(v5.33 起不再同步写旧键
// clsact_bpf_enabled; v5.18 起的版本都只认 mode), 然后立即让
// offload guard 按新模式跑一轮(on/off 立刻施加/撤销; auto 会采样 5s),
// Detail 返回 guard 的状态 JSON(同 /api/config 的 offload_guard)。
func actionClsactModeSet(hncDir string, p map[string]string) actionResp {
	mode := strings.ToLower(strings.TrimSpace(p["mode"]))
	switch mode {
	case "auto", "on", "off":
	default:
		return actionResp{OK: false, Error: "bad params", Detail: "mode must be auto|on|off"}
	}
	if rc, out := runBin(hncDir, "json_set.sh", "top", "clsact_bpf_mode", mode); rc != 0 {
		return actionResp{OK: false, Error: "write failed", Detail: strings.TrimSpace(out)}
	}
	var stored struct {
		Mode string `json:"clsact_bpf_mode"`
	}
	data, err := os.ReadFile(filepath.Join(hncDir, "data", "rules.json"))
	if err != nil || json.Unmarshal(data, &stored) != nil || stored.Mode != mode {
		return actionResp{OK: false, Error: "mode write not verified", Status: actionStatusFailed}
	}

	rc, out := runBin(hncDir, "hnc_offload_guard.sh", "apply")
	st := strings.TrimSpace(lastLine(strings.TrimSpace(out)))
	var guard struct {
		Mode   string `json:"mode"`
		State  string `json:"offload_state"`
		Reason string `json:"reason_code"`
		Clsact string `json:"clsact"`
		Active bool   `json:"fallback_active"`
	}
	if rc != 0 || json.Unmarshal([]byte(st), &guard) != nil || guard.Mode != mode || guard.State == "" || guard.Clsact == "" {
		return actionResp{OK: false, Error: "mode pending sync", Status: actionStatusPendingSync, Detail: "模式已保存，运行状态尚未核验"}.withStep("config", actionStepVerified).withStep("runtime", actionStepPending)
	}
	status := actionStatusApplied
	step := actionStepApplied
	if guard.Reason == "restore_failed" || guard.Reason == "tether_setting_failed" ||
		(mode == "on" && (!guard.Active || guard.Clsact != "installed")) ||
		(mode == "off" && (guard.Active || guard.Clsact != "off")) ||
		(mode == "auto" && (guard.Clsact == "failed" || guard.Clsact == "degraded")) {
		status = actionStatusPartial
		step = actionStepPartial
	}
	return actionResp{OK: true, Detail: st, Status: status}.withStep("config", actionStepVerified).withStep("runtime", step)
}

// writeActionResp 响应 JSON
func writeActionResp(w http.ResponseWriter, status int, r actionResp) {
	setNoStore(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(r)
}

func isBadParamErr(msg string) bool {
	return msg == "bad params" || msg == "invalid mac" || msg == "invalid rate" || msg == "not merged" ||
		msg == "protected_uid" || msg == "protected_package"
}

// rc3 N-5: 敏感字段白名单. 记 audit log 前对 key 匹配的 value 替换成 <redacted>.
// 覆盖: password / pass / secret / token / pin.
// key 比较大小写不敏感.
var sensitiveKeys = map[string]bool{
	"password": true, "pass": true,
	"secret": true, "token": true,
	"pin": true,
}

func redactSensitive(p map[string]string) map[string]string {
	if len(p) == 0 {
		return p
	}
	out := make(map[string]string, len(p))
	for k, v := range p {
		if sensitiveKeys[strings.ToLower(k)] && v != "" {
			out[k] = "<redacted>"
		} else {
			out[k] = v
		}
	}
	return out
}

// detachedMaxLifetime runBinDetached 后台子进程最大存活寿命兜底, 防止卡死脚本产生永久泄漏的回收协程与孤儿进程组。
var detachedMaxLifetime = 5 * time.Minute

// runBinDetached · rc3 N-15: fork shell 脚本到后台, Go 立即返回.
// 用于会 kill httpd 自己的场景 (cleanup all/restart). nohup + setsid 让子进程
// 脱离父进程 session, httpd 被 kill 时子进程还活着继续跑完.
func runBinDetached(hncDir, script string, args ...string) error {
	cmdArgs := append([]string{hncDir + "/bin/" + script}, args...)
	cmd := exec.Command("sh", cmdArgs...)
	cmd.WaitDelay = execWaitDelay
	cmd.Env = hubAppendAndroidEnv(
		"HNC_DIR="+hncDir,
		"HNC="+hncDir, // rc3: json_set.sh 等脚本读 $HNC
		"PATH="+hncExecPATH,
	)
	// 重定向 stdout/stderr 到 cleanup.log · 脱离 httpd
	// M-3 (回移自 5.9.91 分叉): 0600 防 world-readable 日志泄敏感审计信息
	logPath := hncDir + "/logs/cleanup_async.log"
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err == nil {
		cmd.Stdout = f
		cmd.Stderr = f
		defer f.Close()
	}
	// SysProcAttr.Setsid 让子进程成新 session leader(兼具独立进程组 pgid==pid), httpd kill 不影响它
	cmd.SysProcAttr = detachedSysProcAttr()
	if err := cmd.Start(); err != nil {
		return err
	}
	// 不等, 让子进程继续; 若 httpd 未被重启且脚本卡死超过 5 分钟, 连根强杀进程组防泄漏。
	maxLife := detachedMaxLifetime
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("runBinDetached: cmd.Wait panicked: %v", r)
			}
		}()
		timer := time.AfterFunc(maxLife, func() {
			log.Printf("runBinDetached: script=%s exceeded max lifetime %s, killing process group", script, maxLife)
			_ = safeexec.KillGroup(cmd)
		})
		defer timer.Stop()
		_ = cmd.Wait()
	}()
	return nil
}

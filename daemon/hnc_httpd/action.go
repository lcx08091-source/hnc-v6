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
	"io"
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
	iface := readHotspotIfaceName(hncDir)
	if iface == "" {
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
	if !jsonContentType(r) {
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
	// 读到 EOF 才能确认完整请求未超限，也防止执行两个拼接 JSON 的第一条。
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		auditLog(s.hncDir, tid, "?", nil, "error", "bad json: trailing data or request too large")
		writeActionResp(w, http.StatusBadRequest, actionResp{Error: "bad json"})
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

	if s.rejectExpiredAction(w, r) {
		return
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

	// 从设置 HTTP 响应截止点之前起算，排队和脚本共用同一个时钟。
	responseStart := time.Now()
	if !prepareControlResponse(w, req.Action) {
		return
	}
	// DPI 规则包有独立的跨进程锁和总时限；慢速下载不应阻塞限速和撤销。
	if req.Action == "dpi_rules_update" {
		resp, handled := simInterceptAction(s, req.Action, req.Params)
		if !handled {
			resp = actionDPIRulesUpdateContext(r.Context(), s.hncDir, req.Params)
		}
		outcome := "ok"
		if !resp.OK {
			outcome = "error"
		}
		// CDN 错误可能包含临时签名 URL，审计中只记录操作模式和错误类别。
		auditLog(s.hncDir, tid, req.Action, map[string]string{"mode": req.Params["mode"]}, outcome, resp.Error)
		writeActionResp(w, actionHTTPStatus(resp), resp)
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
	manualRepair := req.Action == "dataplane_verify_run" && wantsDPRepair(req.Params)
	if req.Action == "dataplane_verify_run" && !manualRepair {
		if resp, ok := dispatchDPVerifyContext(r.Context(), s, req.Action, req.Params); ok {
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
		st := actionHTTPStatus(resp)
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
	if manualRepair {
		if !s.lockRepairForHTTP(w, r) {
			return
		}
	} else if !s.lockActionForHTTP(w, r) {
		return
	}
	waited := time.Since(waitStart)
	if waited > 200*time.Millisecond {
		log.Printf("handleAction: queued action=%s waited=%s", req.Action, waited)
	}
	resp := func() actionResp {
		defer s.actionMu.Unlock()
		if manualRepair {
			defer s.manualRepair.Store(false)
		}
		return dispatchActionAt(s, req.Action, req.Params, tid == "loopback" || isLoopbackRequest(r), queueWindow{started: responseStart})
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
	return dispatchActionAt(s, action, p, isLoopback, queueWindow{})
}

func dispatchActionAt(s *server, action string, p map[string]string, isLoopback bool, window queueWindow) actionResp {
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
		return s.limitCtl.manualResult(action, p, actionRuleSet(hncDir, p))
	case "rule_clear":
		return s.limitCtl.manualResult(action, p, actionRuleClear(hncDir, p))
	case "bl_add":
		return s.limitCtl.manualResult(action, p, actionBLAdd(hncDir, p))
	case "bl_del":
		return s.limitCtl.manualResult(action, p, actionBLDel(hncDir, p))
	// v5.0 新增 action (B 路线 · 取代前端 kexec shell 的 13 个 backend)
	case "delay_set":
		return window.setDelay(hncDir, p)
	case "delay_clear":
		return window.clearDelay(hncDir, p)
	case "rule_sqm": // rc20: per-device low-latency (smart queue) toggle
		return window.setSQM(hncDir, p)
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
	case "cleanup_offline_confirmed", "cleanup_offline_devices":
		return s.actionCleanupOfflineDevices(p)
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
	b, err := readStatusFile(filepath.Join(hncDir, "data", "rules.json"), controlRulesMaxBytes)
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

// 用户和自动策略共用限速事务，但只有用户意图可保存额外的待补挂上行。
// 请求参数不能选择操作来源。
func actionRuleSet(hncDir string, p map[string]string) actionResp {
	return actionSetLimit(hncDir, p, false, nil)
}

func actionRuleSetForPolicy(hncDir string, p map[string]string) actionResp {
	return actionSetLimit(hncDir, p, true, nil)
}

func actionSetLimit(hncDir string, p map[string]string, policy bool, expected map[string]any) actionResp {
	mac := strings.ToLower(p["mac"])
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
	targetUp := "0"
	if !policy && wantUp {
		targetUp = upMbps
	}
	write := limitWrite{enabled: true, expected: expected}
	if upBlocked {
		write.targetUp = targetUp
		upMbps = "0"
	}
	if useNativeDataplane(hncDir) {
		res := tryNativeLimit(hncDir, mac, dnMbps, upMbps, write)
		switch {
		case res.OK:
			r := ruleSetOKResp(res.Detail, wantDown, wantUp, upBlocked)
			if res.Verified {
				r = r.withStep("readback", actionStepVerified)
			}
			if state := res.Steps["app_limits"]; state != "" {
				r = r.withStep("app_limits", state)
			}
			return r
		case res.PendingRepair || res.Busy || res.Precondition != "":
			return nativeLimitFailure(res)
		}
	}
	// 仅预检未触碰或已完成补偿的事务允许进入兼容脚本。
	return scriptSetLimit(hncDir, mac, dnMbps, upMbps, targetUp, wantDown, wantUp, upBlocked, expected)
}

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
	mac := strings.ToLower(p["mac"])
	if !macRE.MatchString(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	if isProtectedMAC(hncDir, mac) {
		return actionResp{Error: "protected mac", Detail: "cannot modify host/broadcast/null mac"}
	}
	if useNativeDataplane(hncDir) {
		res := tryNativeRuleClearEx(hncDir, mac)
		switch {
		case res.OK:
			if res.Verified {
				res.mark(limitStepDown, actionStepVerified)
				res.mark(limitStepUp, actionStepVerified)
			}
			return actionResp{OK: true, Status: actionStatusApplied, Detail: res.Detail, Steps: res.Steps}
		case res.PendingRepair || res.Busy || res.Precondition != "":
			return nativeLimitFailure(res)
		}
	}
	return scriptClearLimit(hncDir, mac)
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

func blocklistCommand(blocked bool) (string, string) {
	if blocked {
		return "bl_add", "blacklisted"
	}
	return "bl_del", "removed from blacklist"
}

func applyBlacklistAction(dir, mac string, blocked bool) actionResp {
	op, detail := blocklistCommand(blocked)
	var res blNativeResult
	if useNativeDataplane(dir) {
		res = tryNativeBlacklistSetEx(dir, mac, blocked)
		if res.OK {
			r := blacklistResp(dir, mac, blocked, detail, res.Commit, true)
			return confirmBlacklistAction(dir, mac, blocked, r)
		}
		// 已有补偿任务时不再并行用脚本覆盖同一份规则。
		if res.Partial {
			return actionResp{OK: false, Status: actionStatusPartial, Error: "partial", Detail: "firewall pending repair: " + strings.Join(res.Missing, ", "), Steps: res.Commit.steps()}
		}
	}
	cancelFirewallCompensation(dir, mac)
	rc, out := runBin(dir, "apply_device_rule.sh", op, mac)
	rulesStore.Invalidate(dir)
	var r actionResp
	switch rc {
	case 0:
		r = confirmBlocklistScript(dir, mac, blocked, out)
	case 124, 125, 130, 143, -1:
		// The helper can be killed between a firewall change and the
		// rules.json commit, or after both. Do not replay the request.
		r = reconcileInterruptedBlocklist(dir, mac)
	default:
		r = actionResp{OK: false, Error: "apply failed", Detail: strings.TrimSpace(out), Status: actionStatusFailed}
		if strings.Contains(out, "filter and config saved,") || strings.Contains(out, "rollback_verified=0") {
			r.Status, r.Error, r.Detail = actionStatusPartial, "partial", "设备过滤未全部确认，请刷新设备并核对封锁状态"
		}
	}
	if res.RolledBack && !r.OK {
		for k, v := range res.Commit.steps() {
			r = r.withStep("native_"+k, v)
		}
	}
	return r
}

// Only the script can read the latest intent and synchronize this device
// under the same rule lock. No retry of the original addition or removal.
// A verified result describes the current state, not success of the click.
func reconcileInterruptedBlocklist(dir, mac string) actionResp {
	rc, out := runBin(dir, "apply_device_rule.sh", "bl_reconcile", mac)
	rulesStore.Invalidate(dir)
	r := actionResp{Status: actionStatusPartial, Error: "partial", Detail: "操作中断，封锁状态未确认。请刷新设备并核对规则"}
	r = r.withStep("reconciliation", actionStepUnknown)
	if rc != 0 {
		return r
	}
	blocked, err := storedBlacklistIntent(dir, mac)
	if err != nil {
		return r.withStep("rules", actionStepUnknown)
	}
	check := confirmBlocklistScript(dir, mac, blocked, out)
	for k, v := range check.Steps {
		r = r.withStep(k, v)
	}
	if check.OK && check.Status == actionStatusVerified {
		r.Detail = "操作中断，重新核对后设备未封锁"
		if blocked {
			r.Detail = "操作中断，重新核对后设备已封锁"
		}
		r = r.withStep("reconciliation", actionStepVerified)
	}
	return r
}

func confirmBlocklistScript(dir, mac string, blocked bool, out string) actionResp {
	op, detail := blocklistCommand(blocked)
	r := blacklistResp(dir, mac, blocked, detail, fwCommitResult{}, false)
	need6, _ := fwV6Needed(dir)
	want := "BLOCKLIST=applied action=" + op + " v6="
	ack := lastLine(out)
	if ack != want+"1" && (need6 || ack != want+"0") {
		r.OK = false
		r.Status, r.Error, r.Detail = actionStatusPartial, "partial", "设备过滤脚本未确认本次操作及所需协议栈"
		r = r.withStep("script", actionStepUnknown)
	} else {
		r = r.withStep("script", actionStepVerified)
	}
	// 首次建链与原生回退都必须有回执、配置和内核三层证据。
	if r.Status == actionStatusApplied {
		r.OK = false
		r.Status, r.Error, r.Detail = actionStatusPartial, "partial", "设备过滤脚本已返回，内核读回未确认"
	}
	return confirmBlacklistAction(dir, mac, blocked, r)
}

func confirmBlacklistAction(dir, mac string, blocked bool, r actionResp) actionResp {
	stored, err := storedBlacklistIntent(dir, mac)
	if err == nil && stored == blocked {
		return r.withStep("rules", actionStepVerified)
	}
	r.OK = false
	r.Status, r.Error, r.Detail = actionStatusPartial, "partial", "黑名单持久化未确认，请刷新设备状态"
	if err != nil {
		return r.withStep("rules", actionStepUnknown)
	}
	return r.withStep("rules", actionStepFailed)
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

// 直接子进程结束后，持有其输出管道的后代也必须在此期限内退出。
const (
	execWaitDelay = 2 * time.Second
	hncExecPATH   = "/system/bin:/system/xbin:/vendor/bin:/usr/bin:/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/data/local/hnc/bin"
)

// debugBundleMu 独立串行化只读诊断打包 debug_bundle(最长 90s), 避免占用全局 s.actionMu。
var debugBundleMu sync.Mutex

func runDebugBundleIsolated(hncDir string) actionResp {
	if !debugBundleMu.TryLock() {
		return actionResp{Error: "conflict", Detail: "诊断包仍在生成中，本次请求未执行"}
	}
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
	parent, done := httpCommands.acquire()
	defer done()
	return execHelper(parent, hncDir, name, args, false, 5, commandTextLimit)
}

// runBin exec "sh <hncDir>/bin/<script>" with args, 返回 (rc, combined_output)
// 绝对不做 shell 字符串拼接, args 直接作为 argv 传入
func runBin(hncDir, script string, args ...string) (int, string) {
	parent, done := httpCommands.acquire()
	defer done()
	return runBinContext(parent, hncDir, script, args...)
}

// runBinContext 保留统一脚本超时，允许调用方取消自己的任务。
func runBinContext(parent context.Context, hncDir, script string, args ...string) (int, string) {
	timeoutSec, limit := scriptExecutionLimits(script, args...)
	return runBinWithLimits(parent, hncDir, script, args, timeoutSec, limit)
}

func runBinWithLimits(parent context.Context, hncDir, script string, args []string, timeoutSec, limit int) (int, string) {
	// HNC-06: 真实外部命令执行观测(rc != 0 记为失败, 空闲不算故障)。
	finish := laneShellExec.begin()
	rc, out := execHelper(parent, hncDir, script, args, true, timeoutSec, limit)
	if rc != 0 {
		finish(fmt.Errorf("%s rc=%d", script, rc))
	} else {
		finish(nil)
	}
	return rc, out
}

func scriptExecutionLimits(script string, args ...string) (int, int) {
	// rc3 修 N-7: 按 script 分级超时. cleanup / hotspot 整条链耗时 30s+,
	// 默认 10s 会在高负载下误杀 (比如并发 apply 多台设备时)
	timeoutSec := execTimeoutSec
	limit := commandTextLimit
	switch script {
	case "apply_device_rule.sh":
		if len(args) > 0 {
			switch args[0] {
			case "limit", "clear":
				// 此流程还要在同一把锁下核验两端及保存结果，失败时有一次补偿。
				timeoutSec = 15
			case "bl_add", "bl_del", "bl_reconcile":
				// Includes rule-lock contention, dual-stack checks and persistent state.
				timeoutSec = 20
			}
		}
	case "tc_manager.sh":
		if len(args) > 0 && args[0] == "restore" {
			// 与守护进程冷重放相同的边界。保留末行回执，超出上限视为无法核验。
			timeoutSec, limit = 80, 64<<10
		}
	case "iptables_manager.sh":
		if len(args) > 0 && args[0] == "set_isolation" {
			// 可能需要核验全部客户端、多个接口和两族转发入口。
			timeoutSec = 30
		}
	case "cleanup.sh":
		timeoutSec = 60
	case "cleanup_offline_devices.sh":
		timeoutSec = int(offlineDeviceBudget / time.Second)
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
	case "encdns_sync.sh", "connblock_sync.sh": // 按规则和协议栈同步，旧设备逐条调用
		timeoutSec = 60
	case "hnc_offload_guard.sh": // v5.18: apply 含 check_offload 5s 采样 + hotspotd IPC
		timeoutSec = 25
		if len(args) > 0 && args[0] == "apply" {
			limit = 4096
		}
	case "json_doctor.sh":
		timeoutSec = 20
	}
	return timeoutSec, limit
}

// 等待运行中的采集器确认本轮接口与进程身份。此回执不证明有可见流量。
func actionDPIRebind(hncDir string, p map[string]string) actionResp {
	return actionDPIRebind620(hncDir, p)
}

// ── clsact BPF (T1 tier, opt-in) ────────────────────────────────

// 只有看门狗当前发布的 ACTIVE 才能用于操作设备。
func readHotspotIfaceName(hncDir string) string {
	return readLiveHotspotState(hncDir).iface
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
	if hncDir == "" {
		return clsactCheckResult{}, fmt.Errorf("clsact check unavailable")
	}
	env := controllerProbeEnv(hncDir)
	result, _ := clsactProbe(env, iface, true)
	if !result.Available {
		return result, fmt.Errorf("clsact check unavailable (%s)", result.Reason)
	}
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
	data, err := readStatusFile(filepath.Join(hncDir, "data", "rules.json"), controlRulesMaxBytes)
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

// runBinDetached 在后台运行脚本，立即返回。清理脚本需要停止 HTTPD，
// 因此另起一层 shell：清理脚本的父进程不能是持有实例锁的 HTTPD。
func runBinDetached(hncDir, script string, args ...string) error {
	if script == "" || script == "." || script == ".." || filepath.Base(script) != script {
		return fmt.Errorf("invalid helper name")
	}
	cmdArgs := append([]string{hncDir + "/bin/" + script}, args...)
	parent, done := context.Background(), func() {}
	// 只有负责停止或重启本进程的清理脚本需要在 httpd 之后继续工作。
	if script != "cleanup.sh" {
		parent, done = httpCommands.acquire()
	}
	ctx, cancel := context.WithTimeout(parent, detachedMaxLifetime)
	cmd := exec.CommandContext(ctx, "sh", cmdArgs...)
	if script == "cleanup.sh" {
		// cleanup.sh 会跳过 $PPID 以避免误杀自身的调用者。直接作为 HTTPD 子进程
		// 启动时会跳过 HTTPD，导致 VPN 离线维护进程拿不到 HTTPD 实例锁。
		// 中间 shell 等待清理完成，保留退出码及现有超时/日志处理。
		cmd = exec.CommandContext(ctx, "sh", append([]string{"-c", `sh "$@" </dev/null & wait $!`, "hnc-cleanup-handoff"}, cmdArgs...)...)
	}
	cmd.Env = hubAppendAndroidEnv(
		"HNC_DIR="+hncDir,
		"HNC="+hncDir, // rc3: json_set.sh 等脚本读 $HNC
		"PATH="+hncExecPATH,
	)
	// 重定向 stdout/stderr 到 cleanup.log · 脱离 httpd
	// M-3 (回移自 5.9.91 分叉): 0600 防 world-readable 日志泄敏感审计信息
	logPath := hncDir + "/logs/cleanup_async.log"
	f, err := openHTTPLog(logPath)
	if err == nil {
		cmd.Stdout = f
		cmd.Stderr = f
		defer f.Close()
	}
	// SysProcAttr.Setsid 让子进程成新 session leader(兼具独立进程组 pgid==pid), httpd kill 不影响它
	cmd.SysProcAttr = detachedSysProcAttr()
	hardenCmd(cmd)
	if err := cmd.Start(); err != nil {
		cancel()
		done()
		return err
	}
	go func() {
		defer done()
		defer cancel()
		if err := cmd.Wait(); err != nil && ctx.Err() != context.Canceled {
			log.Printf("runBinDetached: script=%s exited: %v", script, err)
		}
	}()
	return nil
}

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hnc01_audit_entries_test.go — HNC-01-3 补测:
// bl_add / bl_del / 规则修改(rule_set) 三条入口都必须同时给出
// API 结论、审计记录、持久化配置与最终读回(内核), 任何一层不一致都不得报完整成功。

// hnc01PostAction 走真实 HTTP 入口(CSRF / loopback 鉴权 / 写限流 / 审计都在 handleAction 内)。
func hnc01PostAction(t *testing.T, s *server, action string, params map[string]string) (int, actionResp) {
	t.Helper()
	body, err := json.Marshal(actionReq{Action: action, Params: params})
	if err != nil {
		t.Fatalf("marshal action req: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/action", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:54321" // loopback: 免 cookie, tid=loopback
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-HNC-CSRF", "1")
	rec := httptest.NewRecorder()
	s.handleAction(rec, req)
	var resp actionResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode action resp: %v (body=%s)", err, rec.Body.String())
	}
	return rec.Code, resp
}

func hnc01Audit(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "logs", "audit.log"))
	if err != nil {
		t.Fatalf("审计日志必须写入: %v", err)
	}
	return string(b)
}

// hnc01FilterDump 读回用的 filter 表: blocked=true 表示该 MAC 被有效全量阻断。
func hnc01FilterDump(mac string, blocked bool) string {
	if !blocked {
		return "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n"
	}
	return "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + mac + " -j DROP\n"
}

func hnc01ReadbackRunner(mac string, blocked bool) func(string, ...string) (string, error) {
	return func(_ string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "-t filter -S") {
			return hnc01FilterDump(mac, blocked), nil
		}
		return "", nil
	}
}

// HNC-01-3: bl_add 成功路径 —— API / 审计 / 配置 / 读回四层都必须一致。
func TestHNC01BLAddVerifiesAPIAuditConfigAndReadback(t *testing.T) {
	dir := hnc01Env(t)
	s := newServer(dir)
	nativeIptCmdRunner = hnc01ReadbackRunner(hnc01MAC, true)

	code, resp := hnc01PostAction(t, s, "bl_add", map[string]string{"mac": hnc01MAC})
	if code != http.StatusOK || !resp.OK {
		t.Fatalf("读回确认生效时 API 必须成功: code=%d resp=%+v", code, resp)
	}
	if resp.Status != actionStatusVerified || resp.stepState("v4_block") != actionStepVerified {
		t.Fatalf("必须逐协议栈报 verified: %+v", resp)
	}
	if !rulesStore.IsBlacklisted(dir, hnc01MAC) {
		t.Fatal("配置必须落盘为已拉黑")
	}
	audit := hnc01Audit(t, dir)
	if !strings.Contains(audit, "action=bl_add") || !strings.Contains(audit, "result=ok") || !strings.Contains(audit, "mac="+hnc01MAC) {
		t.Fatalf("审计必须记录成功的 bl_add 与参数: %s", audit)
	}
}

// HNC-01-3: bl_add 失败(原生分表失败 + Shell 回退也失败) —— 不得报成功, 审计记 error, 配置回滚。
func TestHNC01BLAddFailureIsAuditedAndConfigRolledBack(t *testing.T) {
	dir := hnc01Env(t)
	s := newServer(dir)
	nativePipeRestoreExecFn = func(_ string, _ []string, data []byte, _ time.Duration) error {
		if strings.Contains(string(data), "*filter") {
			return errors.New("kernel filter table broken")
		}
		return nil
	}
	if err := os.WriteFile(filepath.Join(dir, "bin", "apply_device_rule.sh"),
		[]byte("#!/bin/sh\necho 'bl_add failed' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	code, resp := hnc01PostAction(t, s, "bl_add", map[string]string{"mac": hnc01MAC})
	if resp.OK || code != http.StatusInternalServerError {
		t.Fatalf("原生与 Shell 都失败必须报错: code=%d resp=%+v", code, resp)
	}
	if rulesStore.IsBlacklisted(dir, hnc01MAC) {
		t.Fatal("失败后不得留下黑名单配置")
	}
	audit := hnc01Audit(t, dir)
	if !strings.Contains(audit, "action=bl_add") || !strings.Contains(audit, "result=error") {
		t.Fatalf("审计必须记录失败: %s", audit)
	}
}

// HNC-01-3: bl_del —— 读回确认解封才算成功; 配置已解封但内核仍全量阻断时不得报成功。
func TestHNC01BLDelVerifiesAPIAuditConfigAndReadback(t *testing.T) {
	dir := hnc01Env(t)
	s := newServer(dir)
	if err := rulesStore.SetBlacklist(dir, hnc01MAC, true); err != nil {
		t.Fatal(err)
	}

	// a) 读回确认已解封 → verified + 审计 ok + 配置已移出黑名单
	nativeIptCmdRunner = hnc01ReadbackRunner(hnc01MAC, false)
	code, resp := hnc01PostAction(t, s, "bl_del", map[string]string{"mac": hnc01MAC})
	if code != http.StatusOK || !resp.OK || resp.Status != actionStatusVerified {
		t.Fatalf("读回确认解封时必须成功: code=%d resp=%+v", code, resp)
	}
	if rulesStore.IsBlacklisted(dir, hnc01MAC) {
		t.Fatal("配置必须已移出黑名单")
	}
	if audit := hnc01Audit(t, dir); !strings.Contains(audit, "action=bl_del") || !strings.Contains(audit, "result=ok") {
		t.Fatalf("审计必须记录成功的 bl_del: %s", audit)
	}

	// b) 配置已解封但内核仍全量阻断 → 不得报成功, 审计记 error
	if err := rulesStore.SetBlacklist(dir, hnc01MAC, true); err != nil {
		t.Fatal(err)
	}
	nativeIptCmdRunner = hnc01ReadbackRunner(hnc01MAC, true)
	code2, resp2 := hnc01PostAction(t, s, "bl_del", map[string]string{"mac": hnc01MAC})
	if resp2.OK {
		t.Fatalf("内核仍全量阻断时不得报成功: %+v", resp2)
	}
	if code2 != http.StatusInternalServerError {
		t.Fatalf("失败必须映射为 5xx: code=%d resp=%+v", code2, resp2)
	}
	if resp2.stepState("v4_block") != actionStepFailed {
		t.Fatalf("读回必须报 failed: %+v", resp2.Steps)
	}
	if audit := hnc01Audit(t, dir); !strings.Contains(audit, "action=bl_del") || !strings.Contains(audit, "result=error") {
		t.Fatalf("审计必须记录失败的 bl_del: %s", audit)
	}
}

// HNC-01-3: 规则修改(rule_set)成功 —— API / 审计 / 配置 / 内核读回四层一致。
func TestHNC01RuleModifySuccessVerifiesAPIAuditConfigAndKernel(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	s := newServer(dir)

	code, resp := hnc01PostAction(t, s, "rule_set", map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"})
	if code != http.StatusOK || !resp.OK || resp.Status != actionStatusApplied {
		t.Fatalf("原生下发成功必须报 applied: code=%d resp=%+v", code, resp)
	}
	if dn, up := hnc08Cfg(t, dir); dn != "20" || up != "5" {
		t.Fatalf("配置必须更新为 20/5, got %s/%s", dn, up)
	}
	if got, ok := k.rate(hnc08Down, minor); !ok || got != hnc08Bps(t, "20") {
		t.Fatalf("内核下行读回必须是 20Mbps, got=%d ok=%v", got, ok)
	}
	if got, ok := k.rate(hnc08Up, minor); !ok || got != hnc08Bps(t, "5") {
		t.Fatalf("内核上行读回必须是 5Mbps, got=%d ok=%v", got, ok)
	}
	if audit := hnc01Audit(t, dir); !strings.Contains(audit, "action=rule_set") || !strings.Contains(audit, "result=ok") {
		t.Fatalf("审计必须记录成功的 rule_set: %s", audit)
	}
}

// HNC-01-3: 规则修改失败(下行写入即失败 + Shell 回退也失败) —— 不得报成功,
// 审计记 error, 配置与内核都必须回到旧值。
func TestHNC01RuleModifyFailureIsAuditedAndRolledBack(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	s := newServer(dir)
	k.upsertErr[hnc08Down] = errors.New("simulated kernel failure on wlan2")
	hnc08Script(t, dir, 3)

	code, resp := hnc01PostAction(t, s, "rule_set", map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"})
	if resp.OK || code != http.StatusInternalServerError {
		t.Fatalf("下发失败必须报错: code=%d resp=%+v", code, resp)
	}
	if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
		t.Fatalf("配置必须回滚到 10/2, got %s/%s", dn, up)
	}
	if got, _ := k.rate(hnc08Down, minor); got != hnc08Bps(t, "10") {
		t.Fatalf("内核下行必须仍是旧值 10Mbps, got=%d", got)
	}
	if audit := hnc01Audit(t, dir); !strings.Contains(audit, "action=rule_set") || !strings.Contains(audit, "result=error") {
		t.Fatalf("审计必须记录失败的 rule_set: %s", audit)
	}
}

// 锁内、锁外和独立串行入口均应按实际结果写一条审计。详细回执仍返回调用方。
func TestActionAuditCompletion(t *testing.T) {
	for _, tt := range []struct {
		action  string
		params  map[string]string
		code    int
		logged  string
		omitted string
	}{
		{"dpi_rules_update", map[string]string{"mode": "invalid", "note": "fixture-only"}, 400, "mode=invalid result=error detail=bad params", "fixture-only"},
		{"capture_record", map[string]string{"minutes": "0"}, 400, "minutes=0 result=error detail=bad params", "需为"},
		{"flow_cls_retrain", nil, 200, "result=ok", "detail="},
		{"debug_bundle", nil, 409, "result=error detail=conflict诊断包", "fixture-only"},
		{"fixture_unsupported", map[string]string{"arg": "check"}, 400, "arg=check result=error detail=unknown action", "fixture-only"},
	} {
		t.Run(tt.action, func(t *testing.T) {
			dir := t.TempDir()
			if tt.action == "debug_bundle" {
				debugBundleMu.Lock()
				defer debugBundleMu.Unlock()
			}
			code, resp := hnc01PostAction(t, newServer(dir), tt.action, tt.params)
			line := hnc01Audit(t, dir)
			if code != tt.code || resp.OK != (tt.code == 200) || strings.Count(line, "action="+tt.action+" ") != 1 || !strings.Contains(line, tt.logged) || strings.Contains(line, tt.omitted) {
				t.Fatalf("status=%d response=%+v log=%q", code, resp, line)
			}
			if tt.action != "fixture_unsupported" && resp.Detail == "" {
				t.Fatal("response detail lost")
			}
			t.Logf("observation %s %d ok=%t %s", tt.action, code, resp.OK, line[strings.Index(line, "action="):])
		})
	}
}

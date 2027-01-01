package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// HNC-03 回归: 仅上行模板在不支持上行时发出清除请求。
//
// 复现条件(交接清单): 设备已有下行 10 Mbps, HTB 可用, uplink_supported 与
// uplink_police_supported 都为 false, 套用「下行 0 / 上行 2 Mbps」。
// 旧行为: 前端 doLimit 发 rule_clear(旧下行被清掉); 后端独立调 rule_set 返回
// ok=true + "skipped"(旧客户端误报成功)。
// 修复后: 后端必须拒绝(ok=false / error=unsupported)且不改任何规则;
// 双向请求只下发下行并以 status=partial 回报。

const hnc03MAC = "aa:bb:cc:dd:ee:05"

const (
	hnc03CapsNoUplink   = `{"tc_htb":true,"uplink_supported":false,"uplink_police_supported":false}`
	hnc03CapsPoliceOnly = `{"tc_htb":true,"uplink_supported":false,"uplink_police_supported":true}`
)

// hnc03Env 准备: 强制 Shell 回退路径(单测不碰真实 netlink)+ 记录 apply_device_rule.sh 调用。
func hnc03Env(t *testing.T, caps string) (dir, scriptLog string) {
	t.Helper()
	dir = setupNativeTierTestEnv(t, "wlan2")
	if err := os.WriteFile(filepath.Join(dir, "run", "native_dp.disabled"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if caps != "" {
		if err := os.WriteFile(filepath.Join(dir, "run", "capabilities.json"), []byte(caps), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	scriptLog = filepath.Join(dir, "run", "apply_calls.log")
	ifb := 0
	if caps == "" {
		// 未探测能力时，实际可用的 IFB 仍须走完整上行。
		ifb = 6
	}
	installLimitScriptFixture(t, dir, 5, ifb)
	if err := os.WriteFile(filepath.Join(dir, "data", "devices.json"), []byte("{\""+hnc03MAC+"\":{\"ip\":\"192.168.43.55\",\"online\":true}}"), 0600); err != nil {
		t.Fatal(err)
	}
	// 设备已有下行 10 Mbps(旧规则必须原样保留)
	if _, err := rulesStore.UpdateDeviceLimit(dir, hnc03MAC, "192.168.43.55", "10", "0", true); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "bin", "apply_device_rule.sh")
	if err := os.Rename(script, script+".real"); err != nil {
		t.Fatal(err)
	}
	body := `echo "$*" >> "$HNC_DIR/run/apply_calls.log"
exec sh "$HNC_DIR/bin/apply_device_rule.sh.real" "$@"
`
	if err := os.WriteFile(script, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	return dir, scriptLog
}

func hnc03Calls(scriptLog string) string {
	b, err := os.ReadFile(scriptLog)
	if err != nil {
		return ""
	}
	return string(b)
}

func hnc03DownMbps(t *testing.T, dir string) string {
	t.Helper()
	dm, existed, err := rulesStore.GetDeviceMap(dir, hnc03MAC)
	if err != nil || !existed {
		t.Fatalf("device entry must still exist: existed=%v err=%v", existed, err)
	}
	return anyToRuleString(dm["down_mbps"])
}

// HNC-03-1: 仅上行 + 上行不支持 → 拒绝, 不发任何请求, 旧下行不变。
func TestHNC03UplinkOnlyUnsupportedRejectedWithoutTouchingRules(t *testing.T) {
	dir, scriptLog := hnc03Env(t, hnc03CapsNoUplink)
	before, err := os.ReadFile(filepath.Join(dir, "data", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}

	resp := actionRuleSet(dir, map[string]string{"mac": hnc03MAC, "rate_up": "2mbit"})
	if resp.OK {
		t.Fatalf("uplink-only on unsupported ROM must not report success: %+v", resp)
	}
	if resp.Error != "unsupported" || resp.Status != actionStatusUnsupported {
		t.Fatalf("expected error=unsupported status=unsupported, got error=%q status=%q", resp.Error, resp.Status)
	}
	if resp.stepState("up") != actionStepUnsupported {
		t.Fatalf("expected steps[up]=unsupported, got %+v", resp.Steps)
	}
	if calls := hnc03Calls(scriptLog); calls != "" {
		t.Fatalf("rejected uplink-only request must not run any script, got calls=%q", calls)
	}
	after, err := os.ReadFile(filepath.Join(dir, "data", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("rules.json must stay untouched:\nbefore=%s\nafter=%s", before, after)
	}
	if got := hnc03DownMbps(t, dir); got != "10" {
		t.Fatalf("old downlink limit must stay 10 Mbps, got %q", got)
	}
}

// HNC-03-3: 双向请求在上行不支持时只下发下行, 并明确回报部分生效。
func TestHNC03BidirectionalDegradesToDownlinkPartial(t *testing.T) {
	dir, scriptLog := hnc03Env(t, hnc03CapsNoUplink)

	resp := actionRuleSet(dir, map[string]string{"mac": hnc03MAC, "rate_down": "10mbit", "rate_up": "2mbit"})
	if !resp.OK {
		t.Fatalf("downlink part must still be applied: %+v", resp)
	}
	if resp.Status != actionStatusPartial {
		t.Fatalf("expected status=partial, got %q (%+v)", resp.Status, resp)
	}
	if resp.stepState("down") != actionStepApplied || resp.stepState("up") != actionStepUnsupported {
		t.Fatalf("expected down=applied up=unsupported, got %+v", resp.Steps)
	}
	calls := hnc03Calls(scriptLog)
	if !strings.Contains(calls, "limit "+hnc03MAC+" 10 0") {
		t.Fatalf("expected downlink-only script call, got %q", calls)
	}
}

// HNC-03-2: ingress police 可用时, 仅上行请求必须照常下发(不能误判成不支持)。
func TestHNC03IngressPoliceKeepsUplinkOnly(t *testing.T) {
	dir, scriptLog := hnc03Env(t, hnc03CapsPoliceOnly)

	resp := actionRuleSet(dir, map[string]string{"mac": hnc03MAC, "rate_up": "2mbit"})
	if !resp.OK || resp.Status != actionStatusApplied {
		t.Fatalf("police-supported uplink-only must be applied: %+v", resp)
	}
	if calls := hnc03Calls(scriptLog); !strings.Contains(calls, "limit "+hnc03MAC+" 0 2") {
		t.Fatalf("expected uplink script call, got %q", calls)
	}
}

// HNC-03-2: 能力尚未探明(没有 capabilities.json)时不能直接判不支持。
func TestHNC03CapabilityUnknownKeepsUplinkOnly(t *testing.T) {
	dir, scriptLog := hnc03Env(t, "")

	resp := actionRuleSet(dir, map[string]string{"mac": hnc03MAC, "rate_up": "2mbit"})
	if !resp.OK {
		t.Fatalf("unknown capability must not be treated as unsupported: %+v", resp)
	}
	if calls := hnc03Calls(scriptLog); !strings.Contains(calls, "limit "+hnc03MAC+" 0 2") {
		t.Fatalf("expected uplink script call, got %q", calls)
	}
}

// HNC-03-2: 用户明确要求双零时仍然清除。
func TestHNC03ExplicitDoubleZeroStillClears(t *testing.T) {
	dir, scriptLog := hnc03Env(t, hnc03CapsNoUplink)

	resp := actionRuleSet(dir, map[string]string{"mac": hnc03MAC, "rate_down": "0mbit", "rate_up": "0mbit"})
	if !resp.OK {
		t.Fatalf("explicit double-zero must clear: %+v", resp)
	}
	if calls := hnc03Calls(scriptLog); !strings.Contains(calls, "clear "+hnc03MAC) {
		t.Fatalf("expected clear script call, got %q", calls)
	}
}

// HNC-03: unsupported 必须映射成客户端错误, 不能默认落 500。
func TestHNC03UnsupportedMapsToClientError(t *testing.T) {
	if got := actionHTTPStatus(actionResp{OK: false, Error: "unsupported"}); got != 400 {
		t.Fatalf("unsupported must map to 400, got %d", got)
	}
	if got := actionHTTPStatus(actionResp{OK: false, Error: "apply failed"}); got != 500 {
		t.Fatalf("apply failed must stay 500, got %d", got)
	}
	if got := actionHTTPStatus(actionResp{OK: true}); got != 200 {
		t.Fatalf("ok must map to 200, got %d", got)
	}
}

// HNC-03: 成功响应必须能区分 已下发 / 待同步(离线预设) / 部分生效。
func TestHNC03RuleSetOKRespStructured(t *testing.T) {
	applied := ruleSetOKResp(nativeLimitAppliedDetail, true, true, false)
	if applied.Status != actionStatusApplied || applied.stepState("up") != actionStepApplied {
		t.Fatalf("applied: %+v", applied)
	}
	pending := ruleSetOKResp(nativeLimitPresetDetail, true, true, false)
	if pending.Status != actionStatusPendingSync || pending.stepState("down") != actionStepPending {
		t.Fatalf("pending: %+v", pending)
	}
	partial := ruleSetOKResp(nativeLimitAppliedDetail, true, true, true)
	if partial.Status != actionStatusPartial || partial.stepState("up") != actionStepUnsupported {
		t.Fatalf("partial: %+v", partial)
	}
	if partial.Detail != "download limit applied; uplink unsupported on this ROM, kept up=0" {
		t.Fatalf("partial detail must stay backward compatible, got %q", partial.Detail)
	}
	pendingPartial := ruleSetOKResp(nativeLimitPresetDetail, true, true, true)
	if pendingPartial.Status != actionStatusPartial || !strings.Contains(pendingPartial.Detail, nativeLimitPresetDetail) {
		t.Fatalf("pending+partial must keep preset info: %+v", pendingPartial)
	}
}

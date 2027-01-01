package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOffloadEvidenceAndCache(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"run", "data", "bin"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "run", name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := newServer(dir)
	get := func() map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		s.apiOffloadStatus(rec, httptest.NewRequest("GET", "/api/offload_status", nil))
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	write("hnc_state", "ACTIVE:ap0")
	now := time.Now().Unix()
	write("mtk_hwnat.json", fmt.Sprintf("{\"ts\":%d,\"action\":\"detected_no_knob\"}", now))
	guard := func(state, hw string, disabled bool, ts int64) {
		write("offload_guard.json", fmt.Sprintf("{\"last_check\":%d,\"mode\":\"auto\",\"iface\":\"ap0\",\"offload_state\":\"%s\",\"hwnat\":\"%s\",\"tether_offload_disabled\":%t,\"sample_available\":%t,\"sample_reason\":\"node_missing\"}", ts, state, hw, disabled, state == "ACTIVE"))
	}
	guard("CAPABLE", "detected_no_knob", false, now)
	s.runOffloadCheck()
	m := get()
	if m["active"] != false || m["detail"] != "CAPABLE" || m["sample_available"] != false || m["hwnat"] != "detected_no_knob" || strings.Contains(asString(m["hint"]), "=1") {
		t.Fatalf("unverified evidence: %v", m)
	}
	guard("ACTIVE", "none", false, now)
	m = get()
	if m["active"] != true || m["hint"] != nil || m["hwnat"] != nil {
		t.Fatalf("older no-knob result shadowed fresh active traffic: %v", m)
	}
	s.runOffloadCheck()
	write("hnc_state", "ACTIVE:ap1")
	m = get()
	if m["active"] != false || m["offload_guard"] != nil {
		t.Fatalf("old interface leaked: %v", m)
	}
	write("hnc_state", "PENDING")
	m = get()
	if m["detail"] != "NOHOTSPOT" || m["active"] != false || m["hint"] != nil {
		t.Fatalf("cached stale active state: %v", m)
	}
	write("hnc_state", "ACTIVE:ap0")
	// 测试机无需真的存在该网卡，不能核对正 ifindex 时也不应采信。
	write("offload_guard.json", fmt.Sprintf("{\"offload_state\":\"ACTIVE\",\"iface\":\"ap0\",\"ifindex\":2147483647,\"last_check\":%d}", now))
	if _, ok := offloadGuardFreshState(dir, 90*time.Second); ok {
		t.Fatal("old AP generation accepted")
	}
	guard("ACTIVE", "none", false, now+3600)
	if _, ok := offloadGuardFreshState(dir, 90*time.Second); ok {
		t.Fatal("future sample accepted")
	}
}

func TestOffloadProbeCommandFailureIsUnknown(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"run", "data", "bin"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeStub(t, dir, "check_offload.sh", "echo ACTIVE; exit 2\n")
	s := newServer(dir)
	s.runOffloadCheck()
	if s.offloadCache.Active || s.offloadCache.Detail != "UNKNOWN" {
		t.Fatalf("nonzero exit accepted: %+v", s.offloadCache)
	}
}

func TestClsactActionReadback(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"run", "bin", "data"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "hnc_state"), []byte("ACTIVE:lo"), 0600); err != nil {
		t.Fatal(err)
	}
	writeStub(t, dir, "hnc_offload_guard.sh", "echo installed\n")
	// 只读取回环接口索引，所有命令均由本地测试程序模拟。
	index := sysIfindex("lo")
	full := clsactTestReport("lo", index)
	missing := clsactTestReport("lo", index)
	missing["egress_filter"] = false
	degraded := clsactTestReport("lo", index)
	degraded["ok"] = false
	degraded["egress_degraded"] = true
	degraded["reason_code"] = "egress_degraded"
	for _, tc := range []struct {
		name, json      string
		exit            int
		available, good bool
	}{
		{"denied", `{"check_available":false,"iface":"wlan2","qdisc":true,"map":true,"bpf_filter":true}`, 5, false, false},
		{"malformed", `garbage "ok":true,"qdisc":true,"map":true,"bpf_filter":true`, 0, false, false},
		{"stale", `{"check_available":true,"iface":"ap0","ok":true,"qdisc":true,"map":true,"bpf_filter":true}`, 0, false, false},
		{"missing_egress", clsactReportText(missing), 0, true, false},
		{"degraded", clsactReportText(degraded), 0, true, false},
		{"full", clsactReportText(full), 0, true, true},
		{"exit_failure", clsactReportText(full), 3, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeStub(t, dir, "hnc_clsact_ctl", fmt.Sprintf("#!/bin/sh\necho '%s'\nexit %d\n", tc.json, tc.exit))
			check := actionClsactCheck(dir)
			var got clsactCheckResult
			if check.OK != tc.available || (tc.available && (json.Unmarshal([]byte(check.Detail), &got) != nil || got.OK != tc.good)) {
				t.Errorf("invalid check %+v", check)
			}
			repair := actionClsactRepair(dir)
			if repair.OK != tc.good || (tc.good && repair.Status != actionStatusVerified) {
				t.Errorf("repair unverified %+v", repair)
			}
		})
	}
	writeStub(t, dir, "hnc_offload_guard.sh", "echo not_wanted\n")
	if r := actionClsactRepair(dir); r.OK {
		t.Fatalf("skipped repair reported success: %+v", r)
	}
}

func TestClsactModeSetFailurePropagation(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"run", "bin", "data"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	p := map[string]string{"mode": "on"}
	writeStub(t, dir, "json_set.sh", "exit 0\n")
	writeStub(t, dir, "hnc_offload_guard.sh", "exit 12\n")
	if r := actionClsactModeSet(dir, p); r.OK {
		t.Fatalf("empty write claimed success: %+v", r)
	}
	writeStub(t, dir, "json_set.sh", `echo '{"clsact_bpf_mode":"on"}' > "$HNC_DIR/data/rules.json"`+"\n")
	if r := actionClsactModeSet(dir, p); r.Status != actionStatusPendingSync || r.OK {
		t.Fatalf("lock busy not pending: %+v", r)
	}
	writeStub(t, dir, "hnc_offload_guard.sh", `echo '{"mode":"off","clsact":"off"}'`+"\n")
	if r := actionClsactModeSet(dir, p); r.Status != actionStatusPendingSync || r.OK {
		t.Fatalf("stale mode reply accepted: %+v", r)
	}
	writeStub(t, dir, "hnc_offload_guard.sh", `echo '{"mode":"on","iface":"wlan2","offload_state":"IDLE","clsact":"degraded","fallback_active":true}'`+"\n")
	if r := actionClsactModeSet(dir, p); r.Status != actionStatusPartial || !r.OK {
		t.Fatalf("degraded mode lost: %+v", r)
	}
}

// 同一末行给共享加速、加密 DNS 和 DNS 接管三个读取入口。前面允许有诊断输出，
// 超限、非零退出或末行不完整都不能凭前一条回执报成功。
func TestControllerJSONReceipts(t *testing.T) {
	for _, tc := range []struct {
		size                 int
		mode, clsact, status string
	}{
		{299, "auto", "installed", "applied"},
		{300, "auto", "installed", "applied"},
		{301, "auto", "installed", "applied"},
		{458, "on", "unavailable", "partial"},
		{480, "on", "installed", "applied"},
		{407, "off", "off", "applied"},
		{1200, "auto", "installed", "applied"},
		// "notice" 和两处换行再占 8 字节。
		{4088, "auto", "installed", "applied"},
		{4089, "auto", "installed", "pending_sync"},
		{4097, "auto", "installed", "pending_sync"},
	} {
		t.Run(fmt.Sprintf("%s_%d", tc.mode, tc.size), func(t *testing.T) {
			dir, s := setupEncdnsDir(t)
			writeStub(t, dir, "json_set.sh", `printf '{"clsact_bpf_mode":"%s"}\n' "$3" > "$HNC_DIR/data/rules.json"`)
			line := fmt.Sprintf(`{"mode":%q,"clsact":%q,"offload_state":"CAPABLE","fallback_active":%t,"chain":true,"total_pkts":900000000,"total_bytes":180000000000,"present":true,"pkts":58,"detail":"加速"}`, tc.mode, tc.clsact, tc.mode != "off")
			line = strings.TrimSuffix(line, `"}`) + strings.Repeat("x", tc.size-len(line)) + `"}`
			output := "notice\n" + line + "\n"
			for _, script := range []string{"hnc_offload_guard.sh", "encdns_sync.sh"} {
				writeStub(t, dir, script, "printf '%s' '"+output+"'")
			}
			r := actionClsactModeSet(dir, map[string]string{"mode": tc.mode})
			ok := tc.status != "pending_sync"
			if r.Status != tc.status || r.OK != ok || r.Steps["config"] != "verified" ||
				(ok && (actionHTTPStatus(r) != 200 || r.Detail != line || r.Steps["runtime"] != tc.status)) || (!ok && r.Steps["runtime"] != "pending") {
				t.Errorf("模式 %s，末行 %d 字节，HTTP %d，状态 %q，步骤 %v", tc.mode, len(line), actionHTTPStatus(r), r.Status, r.Steps)
			}
			rr := httptest.NewRecorder()
			s.apiEncdns(rr, httptest.NewRequest("GET", "/api/encdns", nil))
			var got map[string]any
			if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &got) != nil {
				t.Fatal(rr.Code, rr.Body)
			}
			counts, _ := got["counters"].(map[string]any)
			if ok && (got["counters_error"] != nil || counts["total_pkts"] != float64(900000000) || counts["total_bytes"] != float64(180000000000)) ||
				!ok && (got["counters_error"] == nil || counts != nil) {
				t.Errorf("计数 %v，错误 %v", counts["total_pkts"], got["counters_error"])
			}
			present, n, parsed := parseDNSTKCounters(output)
			if parsed != ok || ok && (!present || n != 58) {
				t.Errorf("接管规则计数 %d，存在 %v，核验 %v", n, present, parsed)
			}
		})
	}
}

func TestEncdnsCountersErrorDetailBounded(t *testing.T) {
	dir, s := setupEncdnsDir(t)
	writeStub(t, dir, "encdns_sync.sh", "echo notice; echo "+strings.Repeat("x", 500)+"; exit 4")
	v, reason := s.encdnsCounters(t.Context())
	if v != nil || reason != strings.Repeat("x", 300) {
		t.Errorf("计数失败时的提示长度 %d", len(reason))
	}
}

func TestControllerJSONReceiptsFailure(t *testing.T) {
	dir, s := setupEncdnsDir(t)
	writeStub(t, dir, "json_set.sh", `echo '{"clsact_bpf_mode":"auto"}' > "$HNC_DIR/data/rules.json"`)
	line := `{"mode":"auto","offload_state":"CAPABLE","clsact":"installed","fallback_active":true,"chain":true,"total_pkts":5,"total_bytes":64}`
	for _, tail := range []string{"exit 1", "echo truncated"} {
		for _, script := range []string{"hnc_offload_guard.sh", "encdns_sync.sh"} {
			writeStub(t, dir, script, "echo '"+line+"'; "+tail)
		}
		r := actionClsactModeSet(dir, map[string]string{"mode": "auto"})
		if r.OK || r.Status != "pending_sync" || r.Steps["runtime"] != "pending" {
			t.Errorf("回执异常却确认设置已下发 %+v", r)
		}
		encdnsCountersInvalidate()
		if counts, reason := s.encdnsCounters(t.Context()); counts != nil || reason == "" {
			t.Errorf("回执异常却返回计数 %v", counts)
		}
	}
}

func TestClsactAutoGuardRuntime(t *testing.T) {
	dir, _ := setupEncdnsDir(t)
	writeStub(t, dir, "json_set.sh", `echo '{"clsact_bpf_mode":"auto"}' > "$HNC_DIR/data/rules.json"`)
	writeStub(t, dir, "tc_restore_plan.sh", `echo "auto 0 $(cat "$HNC_DIR/qos") 0"`)
	writeStub(t, dir, "hnc_offload_guard.sh", `
cd "$HNC_DIR" || exit 1
export HNC_TEST_MODE=1 HNC_SYS_NET="$HNC_DIR/net" HNC_SOC=qcom HNC_GUARD_CHECK_CMD="cat check"
exec sh "$HNC_DIR/bin/guard.sh" "$@"`)
	body, err := os.ReadFile("../../bin/hnc_offload_guard.sh")
	if err != nil {
		t.Fatal(err)
	}
	writeStub(t, dir, "guard.sh", string(body))
	if err := os.MkdirAll(filepath.Join(dir, "net/mock0"), 0700); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, filepath.Join(dir, "net/mock0/ifindex"), "7\n")
	writeFileT(t, filepath.Join(dir, "run/hnc_state"), "ACTIVE:mock0\n")
	for _, tc := range []struct {
		qos, sample, reason, status string
	}{
		{"0", "CAPABLE", "ok", "applied"},
		{"1", "FAILED", "probe_failed", "partial"},
		{"1", "CAPABLE", "slowpath_unavailable", "partial"},
		{"0", "IDLE", "ok", "applied"},
	} {
		t.Run(tc.sample+"_"+tc.qos, func(t *testing.T) {
			writeFileT(t, filepath.Join(dir, "qos"), tc.qos+"\n")
			writeFileT(t, filepath.Join(dir, "check"), tc.sample+"\n")
			r := actionClsactModeSet(dir, map[string]string{"mode": "auto"})
			var status struct {
				Reason string `json:"reason_code"`
			}
			if !r.OK || json.Unmarshal([]byte(r.Detail), &status) != nil || status.Reason != tc.reason {
				t.Fatalf("守护回执异常 %+v", r)
			}
			t.Logf("守护回执 %s，共 %d 字节", status.Reason, len(r.Detail))
			if r.Steps["config"] != "verified" || r.Steps["runtime"] != tc.status || r.Status != tc.status {
				t.Errorf("自动模式 %s，状态为 %s，预期 %s", status.Reason, r.Status, tc.status)
			}
		})
	}
}

func TestClsactRuntimeEvidence(t *testing.T) {
	dir, _ := setupEncdnsDir(t)
	writeStub(t, dir, "json_set.sh", `printf '{"clsact_bpf_mode":"%s"}\n' "$3" > "$HNC_DIR/data/rules.json"`)
	for _, tc := range []struct{ mode, extra, want string }{
		{"off", `,"fallback_active":false`, "applied"},
		{"off", "", "pending_sync"},
		{"auto", `,"fallback_active":null`, "pending_sync"},
		{"auto", `,"fallback_active":true,"hwnat":"failed"`, "partial"},
		{"auto", `,"fallback_active":true,"hwnat":"detected_no_knob"`, "partial"},
		{"on", `,"fallback_active":true,"hwnat":"failed"`, "partial"},
		{"auto", `,"fallback_active":true,"hwnat":"disabled"`, "applied"},
	} {
		cl := "installed"
		if tc.mode == "off" {
			cl = "off"
		}
		line := fmt.Sprintf(`{"mode":%q,"offload_state":"CAPABLE","clsact":%q%s}`, tc.mode, cl, tc.extra)
		writeStub(t, dir, "hnc_offload_guard.sh", "echo '"+line+"'")
		r := actionClsactModeSet(dir, map[string]string{"mode": tc.mode})
		if r.Status != tc.want || r.OK != (tc.want != "pending_sync") || r.Steps["config"] != "verified" {
			t.Errorf("%s 返回 %s，预期 %s", line, r.Status, tc.want)
		}
	}
}

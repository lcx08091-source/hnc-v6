package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 从真实 /api/action 经 rulesStore、./bin/tc_manager.sh 到有状态的 tc 替身。
// 网络命令和状态文件仅存在于 t.TempDir；不需要 CAP_NET_ADMIN 或真实端口。
func delayHTTPEnv(t *testing.T) string {
	t.Helper()
	dir := delayTestEnv(t, `"limit_enabled":true`, "exit 1")
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "logs"), 0700); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(testShellBin(), "-ec", `. "$HNC_REPO_ROOT/test/fixtures/tc_env.sh"; tc_state_bind "$HNC_DIR"`)
	c.Env = append(os.Environ(), "HNC_REPO_ROOT="+repo, "HNC_TEST_SH="+testShellBin(), "HNC_DIR="+dir, "MOCK_BIN_DIR="+filepath.Join(dir, "bin"))
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("setup: %v %s", err, out)
	}
	for _, name := range []string{"tc", "ip"} {
		if err := os.Chmod(filepath.Join(dir, "bin", name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"hnc_env.sh", "tc_ownership.sh", "hnc_capability_read.sh", "hnc_json", "json_guard.sh", "hnc_lock.sh", "hnc_constants.sh", "tc_rate_calc.sh", "tc_manager.sh"} {
		b, err := os.ReadFile(filepath.Join(repo, "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "tc_manager.sh" {
			name = "tc_inner.sh"
		}
		writeStub(t, dir, name, string(b))
	}
	for _, name := range []string{"iptables", "ip6tables", "iptables-save", "ip6tables-save", "sysctl"} {
		writeStub(t, dir, name, "#!"+testShellBin()+"\nexit 2\n")
	}
	writeStub(t, dir, "tc_manager.sh", `
export PATH="$HNC_DIR/bin:$PATH" HNC_TEST_MODE=1 HNC_SKIP_PATH_HARDENING=1
export HNC_SKIP_TC_SNAPSHOT=1 HNC_SKIP_INNER_V6_SYNC=1 HNC_SYS_NET="$HNC_DIR/net"
export TC_BIN="$HNC_DIR/bin/tc" IP_BIN="$HNC_DIR/bin/ip" MOCK_LOG="$HNC_DIR/run/tc.log"
exec sh "$HNC_DIR/bin/tc_inner.sh" "$@"
`)
	t.Setenv("HNC_SYS_NET", filepath.Join(dir, "net"))
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"`+delayTestMAC+`":{"online":true,"ip":"192.168.43.5"}}`)
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"`+delayTestMAC+`":{"mark_id":5,"ip":"192.168.43.5","limit_enabled":true,"down_mbps":3,"up_mbps":3,"delay_enabled":true,"delay_ms":20,"loss_pct":1}}}`)
	return dir
}

func delayRequest(t *testing.T, s *server, action string) actionResp {
	t.Helper()
	p := map[string]string{"mac": delayTestMAC, "delay_ms": "81", "jitter_ms": "7", "loss_pct": "0.5"}
	b, err := json.Marshal(map[string]interface{}{"action": action, "params": p})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/action", bytes.NewReader(b))
	req.RemoteAddr = "127.0.0.1:20000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-HNC-CSRF", "1")
	rec := httptest.NewRecorder()
	s.handleAction(rec, req)
	var response actionResp
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("%s: %v", rec.Body.String(), err)
	}
	if response.OK != (rec.Code == http.StatusOK) {
		t.Fatalf("HTTP %d: %+v", rec.Code, response)
	}
	return response
}

func delayRead(t *testing.T, dir, file string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestDelayHTTPApplyPartialPromoteClear(t *testing.T) {
	dir := delayHTTPEnv(t)
	s := newServer(dir)
	fail := filepath.Join(dir, "tc-wlan2.no-redirect")
	writeFileT(t, fail, "")
	r := delayRequest(t, s, "delay_set")
	if !r.OK || r.Status != actionStatusPartial || r.stepState("up") != actionStepUnsupported || !strings.Contains(delayRead(t, dir, "tc-wlan2.leaf"), "delay 81ms 7ms") || strings.Contains(delayRead(t, dir, "tc-ifb0.leaf"), "loss 1%") {
		t.Fatalf("egress only: %+v, down=%q up=%q", r, delayRead(t, dir, "tc-wlan2.leaf"), delayRead(t, dir, "tc-ifb0.leaf"))
	}
	check := func(want string) {
		t.Helper()
		dm, ok, err := rulesStore.GetDeviceMap(dir, delayTestMAC)
		if !ok || err != nil {
			t.Fatal(err)
		}
		if got, p := delayDeviceStatus(dir, delayTestMAC, dm); p || got != want {
			t.Fatalf("refresh: %+v (%q,%v), want %q", dm, got, p, want)
		}
		if dm["delay_apply_mode"] != want || dm["delay_pending_sync"] != false {
			t.Fatalf("saved: %+v", dm)
		}
	}
	check("egress_only")
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	r = delayRequest(t, s, "delay_set")
	if !r.OK || r.Status != actionStatusVerified || !strings.Contains(delayRead(t, dir, "tc-wlan2.leaf"), "delay 41ms 7ms") || !strings.Contains(delayRead(t, dir, "tc-ifb0.leaf"), "delay 40ms 7ms") {
		t.Fatalf("full: %+v", r)
	}
	check("full")
	r = delayRequest(t, s, "delay_clear")
	if !r.OK {
		t.Fatalf("clear: %+v", r)
	}
	check("none")
	for _, dev := range []string{"wlan2", "ifb0"} {
		if !strings.HasPrefix(delayRead(t, dir, "tc-"+dev+".rate"), "3") || strings.Contains(delayRead(t, dir, "tc-"+dev+".leaf"), "7ms") {
			t.Fatalf("%s retained weaknet or lost rate", dev)
		}
	}
}

func TestDelayHTTPPersistenceCompensation(t *testing.T) {
	for _, action := range []string{"delay_set", "delay_clear"} {
		t.Run(action, func(t *testing.T) {
			dir := delayHTTPEnv(t)
			writeFileT(t, filepath.Join(dir, "run", "native_dp.disabled"), "")
			writeStub(t, dir, "json_set_batch.sh", "echo read-only; exit 1\n")
			r := delayRequest(t, newServer(dir), action)
			if r.OK || r.Error != "json write failed" || r.stepState("rollback") != actionStepCompensated {
				t.Fatalf("persistence error: %+v", r)
			}
			for _, dev := range []string{"wlan2", "ifb0"} {
				v := delayRead(t, dir, "tc-"+dev+".leaf")
				if !strings.Contains(v, "delay 10ms") || !strings.Contains(v, "loss 1%") {
					t.Fatalf("%s old netem lost: %q", dev, v)
				}
			}
		})
	}
}

func TestDelayUnrecoverableSave(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":true,"delay_enabled":true,"delay_ms":50`, `[ "$4" != 50 ] || exit 1
echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified`)
	writeStub(t, dir, "json_set_batch.sh", "exit 1\n")
	r := actionDelaySet(dir, delayParams(delayTestMAC))
	if r.OK || r.Status != actionStatusPartial || r.stepState("rollback") != actionStepFailed {
		t.Fatalf("rollback failure: %+v", r)
	}
	for _, file := range []string{"tc_restore_pending", "tc_delay_5"} {
		if _, err := os.Stat(filepath.Join(dir, "run", file)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDelayNativeReplayEvidence(t *testing.T) {
	dir := delayTestEnv(t, `"delay_enabled":true,"jitter_ms":15`, `case "$2:$8" in
  wlan2:strict) echo DELAY_APPLY_MODE=full ;;
  *) echo DELAY_APPLY_MODE=egress_only ;;
esac
echo DELAY_VERIFY=verified`)
	err := replayNativeDelay(dir, []string{"wlan2", "ap0"}, delayTestMAC, "", 5)
	log := aqCalls(t, dir)
	if err == nil || queueReplayNeedsRetry(err) || !strings.Contains(err.Error(), "仅恢复下行") || !strings.Contains(log, "set_delay wlan2 5 0 15 0  strict_egress") ||
		!strings.Contains(log, "set_delay ap0 5 0 15 0  strict_egress") {
		t.Fatalf("multi interface: %v %q", err, log)
	}
	for _, script := range []string{"exit 0", "echo DELAY_APPLY_MODE=none", "echo DELAY_APPLY_MODE=egress_only"} {
		writeStub(t, dir, "tc_manager.sh", script)
		if err := replayNativeDelay(dir, []string{"wlan2"}, delayTestMAC, "", 5); err == nil {
			t.Fatalf("missing full receipt: %s", script)
		}
	}
	dir = delayTestEnv(t, `"delay_enabled":false,"delay_ms":20`, "exit 1")
	if err := replayNativeDelay(dir, []string{"wlan2"}, delayTestMAC, "", 5); err != nil || aqCalls(t, dir) != "" {
		t.Fatalf("disabled replay: %v %q", err, aqCalls(t, dir))
	}
}

func TestDelayClearCompensatesMark(t *testing.T) {
	dir := delayTestEnv(t, `"delay_enabled":true,"loss_pct":2`, `if [ "$1" = remove ]; then echo LIMIT_VERIFY=verified; else echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified; fi`)
	writeStub(t, dir, "json_set_batch.sh", "exit 1\n")
	r := actionDelayClear(dir, delayParams(delayTestMAC))
	log := aqCalls(t, dir)
	if r.OK || r.Error != "json write failed" || r.stepState("rollback") != actionStepCompensated ||
		!strings.Contains(log, "iptables unmark - "+delayTestMAC+" 5\niptables mark - "+delayTestMAC+" 5\n") ||
		!strings.Contains(log, "tc set_delay wlan2 5 0 0 2  strict") {
		t.Fatalf("clear compensation: %+v %q", r, log)
	}
}

func TestDelayRejectInvalidBeforeMutation(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":true`, "exit 1")
	for key, value := range map[string]string{"mac": "ff:ff:ff:ff:ff:ff", "jitter_ms": "5001", "delay_ms": "xx", "loss_pct": "nan"} {
		p := delayParams(delayTestMAC)
		p[key] = value
		if r := actionDelaySet(dir, p); r.OK || r.Error != "bad params" {
			t.Fatalf("%s: %+v", key, r)
		}
	}
	writeStub(t, dir, "device_detect.sh", "echo '-bad-iface'\n")
	for _, action := range []func(string, map[string]string) actionResp{actionDelaySet, actionDelayClear} {
		if r := action(dir, delayParams(delayTestMAC)); r.OK || r.Error != "no hotspot iface" {
			t.Fatalf("iface: %+v", r)
		}
	}
	if log := aqCalls(t, dir); log != "" {
		t.Fatalf("invalid input reached mutation: %q", log)
	}
}

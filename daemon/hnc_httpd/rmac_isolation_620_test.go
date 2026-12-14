package main

// 临时规则树 + shell 回执替身，不操作宿主的隔离链和网卡。
import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func config620(s *server) map[string]any {
	rr := httptest.NewRecorder()
	s.apiConfig(rr, httptest.NewRequest("GET", "/api/config", nil))
	var out map[string]any
	if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &out) != nil {
		return nil
	}
	return out
}

func TestRMAC620IsolationReadsRuleAuthority(t *testing.T) {
	dir, s := filterEnv(t)
	filterWrite(t, rulesFilePath(dir), `{"client_isolation_enabled":true,"devices":{}}`)
	filterWrite(t, rmacPolicyPath(dir), `{"auto_inherit":false,"client_isolation":false}`)
	got := config620(s)
	rp, _ := got["rmac_policy"].(map[string]any)
	if got["client_isolation_enabled"] != true || got["rmac_policy_available"] != true || rp["client_isolation"] != true || rp["auto_inherit"] != false {
		t.Fatalf("stale policy shadow: %v", rp)
	}
	filterWrite(t, rmacPolicyPath(dir), "{")
	got = config620(s)
	if got["client_isolation_enabled"] != true || got["rmac_policy_available"] != false || got["rmac_policy"] != nil {
		t.Fatalf("published defaults: %v", got["rmac_policy"])
	}
	before := filterRead(t, rulesFilePath(dir))
	r := actionClientIsolationSet(s, map[string]string{"enabled": "false"})
	assertFilter(t, r, false, "failed", "failed", "skipped")
	if filterRead(t, rulesFilePath(dir)) != before {
		t.Fatal("rules modified despite broken input")
	}
}
func TestRMAC620IsolationReceiptsAndRetry(t *testing.T) {
	for _, c := range []struct {
		script     string
		ok         bool
		status, fw string
	}{
		{"echo ISOLATION=on iface=wlan2", true, "verified", "verified"},
		{"exit 0", false, "partial", "unknown"},
		{"echo ISOLATION=on iface=wlan1", false, "partial", "unknown"},
		{"echo ISOLATION=off", false, "partial", "unknown"},
		{"echo ISOLATION=partial ipv6_filter=unsupported;exit 8", false, "partial", "partial"},
		{"echo private-message;exit 14", false, "partial", "failed"},
		{`echo ACTIVE:wlan1 > "$HNC_DIR/run/hnc_state";echo ISOLATION=on iface=wlan2`, false, "partial", "unknown"},
	} {
		t.Run(c.script, func(t *testing.T) {
			dir, s := filterEnv(t)
			state := filepath.Join(dir, "run", "hnc_state")
			filterWrite(t, state, "ACTIVE:wlan2\n")
			writeStub(t, dir, "iptables_manager.sh", `[ "$*" = "set_isolation wlan2 on" ] || exit 3
echo x >> "$HNC_DIR/run/iso.calls"
`+c.script+"\n")
			for i := 0; i < 2; i++ {
				filterWrite(t, state, "ACTIVE:wlan2\n")
				r := dispatchAction(s, "client_isolation_set", map[string]string{"enabled": "true"}, true)
				got := config620(s)
				v, _ := got["rmac_policy"].(map[string]any)
				if got["client_isolation_enabled"] != true || v["client_isolation"] != true || strings.Contains(r.Detail, "private-message") {
					t.Fatal("split config or leaked details", r)
				}
				assertFilter(t, r, c.ok, c.status, "verified", c.fw)
			}
			if filterRead(t, filepath.Join(dir, "run", "iso.calls")) != "x\nx\n" {
				t.Fatal("retry skipped")
			}
		})
	}
}
func TestRMAC620IsolationWithoutHotspot(t *testing.T) {
	dir, s := filterEnv(t)
	cleanupRMAC620(t, s)
	writeStub(t, dir, "iptables_manager.sh", `echo "$*" >> "$HNC_DIR/run/iso.calls"
echo ISOLATION=off
`)
	r := dispatchAction(s, "rmac_policy_set", map[string]string{"auto_inherit": "false", "client_isolation": "true"}, true)
	assertFilter(t, r, true, "pending_sync", "verified", "pending")
	if _, err := os.Stat(filepath.Join(dir, "run", "iso.calls")); !os.IsNotExist(err) {
		t.Fatal("activated without hotspot")
	}
	r = dispatchAction(s, "client_isolation_set", map[string]string{"enabled": "false"}, true)
	assertFilter(t, r, true, "pending_sync", "verified", "pending")
	filterWrite(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
	r = dispatchAction(s, "client_isolation_set", map[string]string{"enabled": "false"}, true)
	assertFilter(t, r, true, "verified", "verified", "verified")
	if got := config620(s); got["client_isolation_enabled"] != false {
		t.Fatal("disable not committed")
	}
}

func TestRMAC620ConcurrentConfigNeverSeesTransientIsolation(t *testing.T) {
	dir, s := filterEnv(t)
	cleanupRMAC620(t, s)
	filterWrite(t, rmacPolicyPath(dir), `{"auto_inherit":false,"auto_inherit_score":75,"client_isolation":false}`)
	filterWrite(t, rulesFilePath(dir), `{"client_isolation_enabled":false,"devices":{},"extra":77}`)
	filterWrite(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
	writeStub(t, dir, "iptables_manager.sh", `if [ "$3" = on ]; then echo ISOLATION=on iface=wlan2; else echo ISOLATION=off; fi
`)
	var wg sync.WaitGroup
	wg.Add(1)
	done := make(chan struct{})
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			got := config620(s)
			rp, _ := got["rmac_policy"].(map[string]any)
			isolated, ok := got["client_isolation_enabled"].(bool)
			want := float64(75)
			if isolated {
				want = 91
			}
			if !ok || got["rmac_policy_available"] != true || rp["client_isolation"] != isolated || rp["auto_inherit_score"] != want {
				t.Errorf("mixed snapshot: %v / %v", got["client_isolation_enabled"], rp)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	defer func() { close(done); wg.Wait() }()
	for i := 0; i < 8; i++ {
		v, score := "false", "75"
		if i%2 == 0 {
			v, score = "true", "91"
		}
		r := dispatchAction(s, "rmac_policy_set", map[string]string{"auto_inherit_score": score, "client_isolation": v}, true)
		assertFilter(t, r, true, "verified", "verified", "verified")
	}
	if got := mmRead(t, dir, "data/rules.json"); got["extra"] != float64(77) {
		t.Fatal("unrelated key lost")
	}
}

func TestRMAC620BackgroundRetryRespectsCooldownAndRechecksGoal(t *testing.T) {
	dir, s := filterEnv(t)
	state := filepath.Join(dir, "run", "hnc_state")
	filterWrite(t, state, "ACTIVE:wlan2\n")
	writeStub(t, dir, "iptables_manager.sh", `echo "$*" >> "$HNC_DIR/run/iso.calls"
if [ "$3" = on ]; then exit 14; else echo ISOLATION=off; fi
`)
	r := dispatchAction(s, "client_isolation_set", map[string]string{"enabled": "true"}, true)
	assertFilter(t, r, false, "partial", "verified", "failed")
	calls := func() string { return filterRead(t, filepath.Join(dir, "run", "iso.calls")) }
	now := time.Now()
	s.retryClientIsolation(now)
	s.retryClientIsolation(now)
	if got := calls(); strings.Count(got, " on") != 2 {
		t.Fatal("missing retry or no cooldown", got)
	}
	s.actionMu.Lock()
	s.retryClientIsolation(now.Add(20 * time.Minute))
	s.actionMu.Unlock()
	if err := rulesStore.SetTop(dir, isolationKey, false); err != nil {
		t.Fatal(err)
	}
	s.retryClientIsolation(now)
	s.retryClientIsolation(now.Add(20 * time.Minute))
	if got := calls(); strings.Count(got, " on") != 2 || strings.Count(got, " off") != 1 {
		t.Fatal("obsolete target or repeated writes", got)
	}
	if got := config620(s); got["client_isolation_status"] != "verified" || got["client_isolation_enabled"] != false {
		t.Fatal("status", got)
	}
	filterWrite(t, state, "ACTIVE:wlan1\n")
	if got := config620(s); got["client_isolation_status"] != "pending" {
		t.Fatal("stale receipt reused", got)
	}
	s.draining.Store(true)
	s.retryClientIsolation(now)
	if strings.Count(calls(), " off") != 1 {
		t.Fatal("draining server started retry")
	}
}

func TestRMAC620RetainsUnknownFieldsAndRefusesDisappearedPolicy(t *testing.T) {
	dir, s := filterEnv(t)
	p := rmacPolicyPath(dir)
	filterWrite(t, p, `{"auto_inherit":false,"unknown":{"value":71},"mode":"warn"}`)
	if r := actionClientIsolationSet(s, map[string]string{"enabled": "true"}); !r.OK {
		t.Fatal(r)
	}
	b := filterRead(t, p)
	if !strings.Contains(b, "unknown") || !strings.Contains(b, "warn") {
		t.Fatal("lost legacy fields", b)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if got := config620(s); got["rmac_policy_available"] != false {
		t.Fatal("lost config became defaults", got)
	}
	if r := actionClientIsolationSet(s, map[string]string{"enabled": "false"}); r.OK || !strings.Contains(filterRead(t, rulesFilePath(dir)), `"client_isolation_enabled":true`) {
		t.Fatal("modified despite disappearing policy", r)
	}
}

func TestRMAC620DualWriteRecovery(t *testing.T) {
	dir, s := filterEnv(t)
	oldRules := filterRead(t, rulesFilePath(dir))
	p := rmacPolicyPath(dir)
	oldPolicy := `{"auto_inherit":false,"client_isolation":false}`
	filterWrite(t, p, oldPolicy)
	d := filepath.Dir(p)
	items, err := stageBackupTransaction(d, map[string][]byte{"rules.json": []byte(`{"client_isolation_enabled":true}`), "rmac_policy.json": []byte(`{"auto_inherit":true,"client_isolation":true}`)})
	if err != nil || len(items) != 2 {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(d, backupTxnDir, "new.rmac_policy.json"), p); err != nil {
		t.Fatal(err)
	}
	if got := config620(s); got != nil {
		t.Fatal("pending journal exposed mixed config", got)
	}
	if err = recoverInterruptedBackup(dir); err != nil {
		t.Fatal(err)
	}
	if filterRead(t, rulesFilePath(dir)) != oldRules || filterRead(t, p) != oldPolicy {
		t.Fatal("interrupted pair not restored")
	}
}

func TestRMAC620ResponseBudgetAndPreflight(t *testing.T) {
	for _, name := range []string{"client_isolation_set", "rmac_policy_set"} {
		t.Run(name, func(t *testing.T) {
			dir, s := filterEnv(t)
			prior := filterRead(t, rulesFilePath(dir))
			w := &repairResponse620{ResponseRecorder: httptest.NewRecorder(), err: errors.New("response deadline unsupported by transport")}
			s.handleAction(w, repairReq620(fmt.Sprintf(`{"action":%q,"params":{"enabled":"true","client_isolation":"true"}}`, name)))
			if rem := time.Until(w.deadline); rem < 45*time.Second || rem > 51*time.Second || w.Code != 503 || !strings.Contains(w.Body.String(), "response unavailable") {
				t.Fatalf("action deadline=%s code=%d response=%s", rem, w.Code, w.Body.String())
			}
			if filterRead(t, rulesFilePath(dir)) != prior {
				t.Fatal("configuration mutated despite response failure")
			}
			if _, err := os.Stat(rmacPolicyPath(dir)); !os.IsNotExist(err) {
				t.Fatal("mirror created before deadline accepted")
			}
		})
	}
}

func TestRMAC620DelegatedWriteFailureRestoresPriorMirror(t *testing.T) {
	dir, s := filterEnv(t)
	if err := os.Remove(filepath.Join(dir, "bin", "hnc_constants.sh")); err != nil {
		t.Fatal(err)
	}
	prior := `{"auto_inherit":false,"client_isolation":false,"extra":"legacy"}`
	filterWrite(t, rmacPolicyPath(dir), prior)
	cfg := filterRead(t, rulesFilePath(dir))
	writeStub(t, dir, "json_set.sh", "echo private;exit 1\n")
	r := actionRMACPolicySet(s, map[string]string{"auto_inherit": "true", "client_isolation": "true"})
	assertFilter(t, r, false, "failed", "failed", "skipped")
	if filterRead(t, rmacPolicyPath(dir)) != prior || filterRead(t, rulesFilePath(dir)) != cfg || strings.Contains(r.Detail, "private") {
		t.Fatal("delegated rollback invalid", r)
	}
}

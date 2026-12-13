//go:build linux || android

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const repairBody620 = `{"action":"dataplane_verify_run","params":{"repair":"yes"}}`

func repairEnv620(t *testing.T, guard, tc string) (*server, *hnc07Kernel) {
	t.Helper()
	dir := hnc07Env(t, true, "100mbit", "50mbit")
	k := newHNC07Kernel()
	hnc07Install(t, k)
	s := newServer(dir)
	if !strings.HasPrefix(guard, "# custom") {
		guard = repairGuardReceipt620(hnc07Down) + guard
	}
	hnc07HookArbiter(s.shaperArbiter(), k, nil)
	for name, body := range map[string]string{"hnc_offload_guard.sh": guard, "tc_manager.sh": tc} {
		if err := os.WriteFile(filepath.Join(dir, "bin", name), []byte("echo \"$*\" >> \"$HNC_DIR/run/"+name+".calls\"\n"+body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	return s, k
}

func repairReq620(body string) *http.Request {
	return localMutationReq620("/api/action", body, "application/json")
}

type repairResponse620 struct {
	*httptest.ResponseRecorder
	deadline time.Time
	err      error
}

func (w *repairResponse620) SetWriteDeadline(d time.Time) error {
	w.deadline = d
	return w.err
}
func TestManualRepair620Deadline(t *testing.T) {
	for _, scenario := range []string{"otherAction", "busy", "controlled", "deadlineFailure", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			s, _ := repairEnv620(t, "exit 0", repairReceipt620)
			w := &repairResponse620{ResponseRecorder: httptest.NewRecorder()}
			body := repairBody620
			want := http.StatusOK
			switch scenario {
			case "otherAction":
				body = `{"action":"dataplane_verify_run"}`
			case "busy":
				s.actionMu.Lock()
				defer s.actionMu.Unlock()
				want = http.StatusConflict
			case "deadlineFailure":
				w.err = errors.New("I/O unavailable")
				want = http.StatusServiceUnavailable
			case "expired":
				want = http.StatusRequestTimeout
			}
			ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			defer cancel()
			if scenario == "expired" {
				cancel()
			}
			s.handleAction(w, repairReq620(body).WithContext(ctx))
			if w.Code != want || scenario == "busy" && !strings.Contains(w.Body.String(), "repair_busy") {
				t.Errorf("got code=%d want %d %.160s", w.Code, want, w.Body.String())
			}
			if scenario == "controlled" {
				if remaining := time.Until(w.deadline); remaining < 150*time.Second || remaining > 175*time.Second {
					t.Fatalf("incompatible UI write budget %s", remaining)
				}
			} else {
				if scenario != "deadlineFailure" && !w.deadline.IsZero() {
					t.Error("extended non-repair write deadline")
				}
				if _, err := os.Stat(filepath.Join(s.hncDir, "run", "hnc_offload_guard.sh.calls")); !os.IsNotExist(err) {
					t.Error("started repair without a usable response deadline/transaction")
				}
			}
		})
	}
}

func TestManualRepair620Continuity(t *testing.T) {
	for _, scenario := range []string{"empty", "wrongIface", "wrongIndex", "stale", "swapBefore", "swapDuring", "unavailable", "longOutput", "stateLink", "wrongOverride"} {
		t.Run(scenario, func(t *testing.T) {
			guard, tc := "exit 0", repairReceipt620
			swap := "echo ACTIVE:wlan3 > \"$HNC_DIR/run/hnc_state\"\n"
			switch scenario {
			case "empty":
				tc = "exit 0"
			case "wrongIface":
				tc = strings.Replace(tc, "wlan2", "wlan3", 1)
			case "wrongIndex":
				tc = strings.Replace(tc, "11", "19", 1)
			case "stale":
				tc += "echo 'stale result'\n"
			case "swapBefore":
				guard = swap
			case "swapDuring":
				tc = swap + tc
			case "longOutput":
				tc = "printf '%4096s\\n' ''\n" + tc
			}
			s, k := repairEnv620(t, guard, tc)
			before := k.writeCount()
			p := map[string]string{"resync": "1"}
			switch scenario {
			case "unavailable":
				k.resolveErr[hnc07Iface] = errors.New("disconnected")
			case "wrongOverride":
				p["iface"] = "ap7"
			case "stateLink":
				path := filepath.Join(s.hncDir, "run", "hnc_state")
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+".old", path); err != nil {
					t.Fatal(err)
				}
			}
			resp, handled := dispatchDataplaneVerifyAction(s, "dataplane_verify_run", p)
			if !handled || resp.OK != (scenario == "longOutput") {
				t.Errorf("repair result ok=%v status=%s error=%s %.100s", resp.OK, resp.Status, resp.Error, resp.Detail)
			}
			if scenario == "longOutput" {
				return
			}
			if k.writeCount() != before {
				t.Error("replayed dynamic policy on unverified interface")
			}
			switch scenario {
			case "wrongOverride", "unavailable", "stateLink":
				if _, err := os.Stat(filepath.Join(s.hncDir, "run", "hnc_offload_guard.sh.calls")); !os.IsNotExist(err) {
					t.Error("started guard on invalid interface")
				}
			case "swapBefore":
				if _, err := os.Stat(filepath.Join(s.hncDir, "run", "tc_manager.sh.calls")); !os.IsNotExist(err) {
					t.Error("TC started after guard observed a different interface")
				}
				fallthrough
			default:
				if _, err := os.Stat(filepath.Join(s.hncDir, "run", "tc_restore_pending")); err != nil {
					t.Error("no recovery request after uncertain repair")
				}
			}
		})
	}
}

// 人工屏障使修复和其它写入真实重叠。取消已接手的客户端不能改变收尾结果。
func TestManualRepair620Overlap(t *testing.T) {
	s, k := repairEnv620(t, `n=0
while [ ! -f "$HNC_DIR/run/ready" ];do
    n=$((n+1))
    [ "$n" -lt 500 ]||exit 7
    sleep 0.02
done
`, repairReceipt620)
	dir := s.hncDir
	start := k.writeCount()
	w := httptest.NewRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.handleAction(w, repairReq620(repairBody620).WithContext(ctx)) }()
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		cancel()
		_ = os.WriteFile(filepath.Join(dir, "run", "ready"), nil, 0600)
		<-done
	}
	defer release()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "run", "hnc_offload_guard.sh.calls")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first repair didn't start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	for _, body := range []string{repairBody620, `{"action":"sim_set","params":{"enabled":"true"}}`} {
		rctx, stop := context.WithTimeout(context.Background(), 700*time.Millisecond)
		rw := httptest.NewRecorder()
		s.handleAction(rw, repairReq620(body).WithContext(rctx))
		stop()
		if rw.Code != 409 || !strings.Contains(rw.Body.String(), "repair_busy") {
			t.Errorf("busy response %d %.100s", rw.Code, rw.Body.String())
		}
	}
	release()
	if w.Code != 200 || k.writeCount() == start {
		t.Fatalf("disconnected repair not finalized %d %.100s", w.Code, w.Body.String())
	}
	if b, err := os.ReadFile(filepath.Join(dir, "run", "tc_manager.sh.calls")); err != nil || string(b) != "restore wlan2\n" {
		t.Fatalf("unexpected restore calls %s (%v)", b, err)
	}
	if _, err := os.Stat(simPath(dir)); !os.IsNotExist(err) {
		t.Fatal("busy mutation leaked")
	}
	w = httptest.NewRecorder()
	s.handleAction(w, repairReq620(`{"action":"sim_set","params":{"enabled":"true"}}`))
	if w.Code != 200 {
		t.Fatalf("busy latch leaked: %d", w.Code)
	}
}

// 真 HTTP 响应与真实子进程等待。长时验证通过 HNC_LONG_RESTORE 扩展，日常套件覆盖短写超时。
func TestManualRepair620HTTP(t *testing.T) {
	delay := "0.45"
	if os.Getenv("HNC_LONG_RESTORE") == "1" {
		delay = "65"
	}
	s, _ := repairEnv620(t, "exit 0", fmt.Sprintf("sleep %s\n", delay)+repairReceipt620)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(s.handleAction))
	ts.Config.WriteTimeout = 120 * time.Millisecond
	ts.Start()
	defer ts.Close()
	rq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/action", strings.NewReader(repairBody620))
	if err != nil {
		t.Fatal(err)
	}
	rq.Header.Set("X-HNC-CSRF", "1")
	rq.Header.Set("Content-Type", "application/json")
	c := ts.Client()
	c.Timeout = 100 * time.Second
	resp, err := c.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out actionResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || !out.OK || resp.StatusCode != 200 {
		t.Fatalf("manual repair HTTP %d err=%v %.160s", resp.StatusCode, err, out.Detail)
	}
}

func TestManualRepair620GuardReceipt(t *testing.T) {
	for _, tc := range []struct {
		mode, state, reason      string
		idx                      int
		fresh, visible, complete bool
	}{
		{"auto", "IDLE", "ok", 11, true, true, true},
		{"on", "ACTIVE", "ok", 11, true, true, false},
		{"auto", "CAPABLE", "ok", 11, true, true, true},
		{"auto", "IDLE", "ok", 12, true, true, false},
		{"auto", "UNKNOWN", "probe_failed", 11, true, false, false},
		{"off", "SKIPPED", "restore_failed", 11, true, false, false},
		{"auto", "IDLE", "ok", 11, false, true, false},
		{"auto", "IDLE", "ok", 11, true, false, false},
		{"", "", "", 0, false, false, false},
	} {
		t.Run(tc.mode+"-"+tc.state, func(t *testing.T) {
			ts := "$(date +%s)"
			if !tc.fresh {
				ts = "1"
			}
			guard := "# custom\n"
			if tc.mode != "" {
				guard += fmt.Sprintf(`echo '{"mode":"%s","offload_state":"%s","reason_code":"%s","ifindex":%d,"iface":"wlan2","last_check":'%s',"sample_available":%t}'`, tc.mode, tc.state, tc.reason, tc.idx, ts, tc.visible)
			}
			s, k := repairEnv620(t, guard, repairReceipt620)
			before := k.writeCount()
			resp := repairCurrentDataplane(s, "wlan2")
			if k.writeCount() <= before || resp.OK != tc.complete || !tc.complete && (resp.Status != actionStatusPartial || !strings.Contains(resp.Detail, "offload")) {
				t.Fatalf("wrong result for %+v: %+v", tc, resp)
			}
		})
	}
}

func TestControlBudget620(t *testing.T) {
	for _, action := range []string{"debug_bundle", "cleanup_rules", "cleanup_offline_confirmed", "cleanup_offline_devices", "encdns_set", "conn_block_add", "conn_block_del", "app_time_limit_set", "app_time_limit_del", "category_block_set", "device_merge", "device_unmerge", "delay_clear", "delay_set", "rule_sqm", "native"} {
		t.Run(action, func(t *testing.T) {
			s := newServer(t.TempDir())
			w := &repairResponse620{ResponseRecorder: httptest.NewRecorder(), err: errors.New("transport unavailable")}
			if action == "native" {
				s.apiV6NativeSubtreesPost(w, repairReq620(`{"action":"full_restore"}`))
			} else {
				s.handleAction(w, repairReq620(fmt.Sprintf(`{"action":%q}`, action)))
			}
			if action == "cleanup_offline_confirmed" || action == "cleanup_offline_devices" {
				if rem := time.Until(w.deadline); rem < 85*time.Second || rem > 91*time.Second {
					t.Errorf("离线规则撤销响应时间 %v", rem)
				}
			}
			if action == "delay_set" || action == "delay_clear" || action == "rule_sqm" {
				if rem := time.Until(w.deadline); rem < 115*time.Second || rem > 121*time.Second {
					t.Errorf("弱网补偿响应时间 %v", rem)
				}
			}
			if action == "device_merge" || action == "device_unmerge" {
				if rem := time.Until(w.deadline); rem < 415*time.Second || rem > 421*time.Second {
					t.Errorf("MAC 迁移或拆分预算 %v", rem)
				}
			}
			if w.Code != 503 || w.deadline.IsZero() || !strings.Contains(w.Body.String(), "response unavailable") {
				t.Errorf("got status %d %s", w.Code, w.Body.String())
			}
			if s.manualRepair.Load() || !s.actionMu.TryLock() {
				t.Fatal("failed deadline retained lock")
			}
			s.actionMu.Unlock()
		})
	}
	s := newServer(t.TempDir())
	debugBundleMu.Lock()
	defer debugBundleMu.Unlock()
	w := &repairResponse620{ResponseRecorder: httptest.NewRecorder()}
	s.handleAction(w, repairReq620(`{"action":"debug_bundle"}`))
	if rem := time.Until(w.deadline); rem < 95*time.Second || rem > 101*time.Second || w.Code != 409 {
		t.Fatalf("duplicate debug bundle status=%d budget=%s %s", w.Code, rem, w.Body.String())
	}
}

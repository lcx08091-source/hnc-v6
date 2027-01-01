package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/output"
)

func savedUndoToken(t *testing.T, r actionResp) string {
	t.Helper()
	b, err := json.Marshal(r)
	var fields map[string]any
	if err != nil || json.Unmarshal(b, &fields) != nil || !r.OK {
		t.Fatalf("写入失败 %s %v", b, err)
	}
	token, _ := fields["undo_token"].(string)
	if token == "" {
		t.Fatalf("写入缺少撤销凭据 %s", b)
	}
	return token
}

func TestStudioUndoRetainsLease(t *testing.T) {
	for _, tc := range []struct {
		previous  string
		remaining int64
		screen    bool
	}{
		{"off", 42, true}, {"off", 1, true}, {"off", 1, false},
		{"smart_screen", 42, false}, {"smart_screen", 1, true},
	} {
		t.Run(fmt.Sprintf("%s/%ds/screen=%t", tc.previous, tc.remaining, tc.screen), func(t *testing.T) {
			prev := actState.ch
			defer func() { actState.ch = prev }()
			synctest.Test(t, func(t *testing.T) {
				actState.ch = make(chan struct{})
				s := studioSaveFixture(t)
				defer func() { studioMu.Lock(); cancelStudioLeaseLocked(); studioMu.Unlock() }()
				actState.cur.Store(&Activity{Known: true, ScreenKnown: true, ScreenOn: tc.screen})
				apply := func(p map[string]string) actionResp {
					t.Helper()
					r := actionSelfStudioStart(s, p)
					if !r.OK {
						t.Fatal(r)
					}
					return r
				}
				apply(map[string]string{"mode": tc.previous})
				apply(map[string]string{"mode": "lease_15m", "auto_expand": "false", "auto_promote": "true"})
				first := loadStudioPolicy(s.hncDir)
				time.Sleep(time.Until(time.Unix(first.LeaseEndUnix-tc.remaining, 0)))
				token := savedUndoToken(t, apply(map[string]string{"mode": "smart_screen", "auto_expand": "true", "auto_promote": "false"}))
				time.Sleep(2 * time.Second)
				undo := map[string]string{"mode": "undo", "undo_token": token}
				apply(undo)
				current := loadStudioPolicy(s.hncDir)
				if current.AutoExpand || !current.AutoPromote || current.PrevMode != tc.previous {
					t.Fatal(current)
				}
				if tc.remaining > 2 && (current.Mode != "lease_15m" || current.LeaseEndUnix != first.LeaseEndUnix) {
					t.Fatalf("原期限 %d，撤销后 %+v", first.LeaseEndUnix, current)
				}
				if tc.remaining <= 2 && (current.Mode != tc.previous || current.LeaseEndUnix != 0) {
					t.Fatal(current)
				}
				if r := actionSelfStudioStart(s, undo); r.OK || r.Error != "conflict" {
					t.Fatal(r)
				}
				studioMu.Lock()
				cancelStudioLeaseLocked()
				studioLoadedDir = ""
				studioPolicy = selfStudioPolicy{}
				reconcileStudioFlagsLocked(s, time.Now())
				armStudioLeaseLocked(s)
				studioMu.Unlock()
				time.Sleep(time.Until(time.Unix(first.LeaseEndUnix+3, 0)))
				synctest.Wait()
				end := loadStudioPolicy(s.hncDir)
				resident := tc.previous == "smart_screen"
				if end.Mode != tc.previous || end.LeaseEndUnix != 0 ||
					output.ControlFlagEnabled(selfOptInPath(s.hncDir)) != resident ||
					output.ControlFlagEnabled(s.selfFlagPath()) != (resident && tc.screen) {
					t.Fatalf("到期策略或运行标志不一致 %+v", end)
				}
			})
		})
	}
}

func TestStudioUndoRefusesNewerChange(t *testing.T) {
	s := studioSaveFixture(t)
	set := map[string]string{"mode": "smart_screen"}
	token := savedUndoToken(t, actionSelfStudioStart(s, set))
	if w := studioRequest(s.apiAutoExpandToggle, "POST", `{"enabled":false}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if r := actionSelfStudioStart(s, map[string]string{"mode": "undo", "undo_token": token}); r.OK || r.Error != "conflict" {
		t.Fatal(r)
	}
	if actual := loadStudioPolicy(s.hncDir); actual.Mode != "smart_screen" || actual.AutoExpand {
		t.Fatal(actual)
	}
}

func TestAppLimitUndoExactValue(t *testing.T) {
	const mac = "02:00:00:00:19:21"
	for _, previous := range []string{"", "0.0004", "0.001", "1.2346", "12"} {
		t.Run("old="+previous, func(t *testing.T) {
			dir := clockTestDir(t)
			set := func(app, rate string) actionResp {
				t.Helper()
				r := actionAppLimitSet(dir, map[string]string{"mac": mac, "app_id": app, "down_mbps": rate})
				if !r.OK || r.Status != "pending_sync" {
					t.Fatal(r)
				}
				return r
			}
			set("control", "7")
			if previous != "" {
				set("video", previous)
			}
			check := func(rate string) {
				t.Helper()
				f, err := readAppLimits(dir)
				flat, e := os.ReadFile(filepath.Join(dir, appLimitsFlatRelPath))
				want := mac + " control 7\n"
				if rate != "" {
					want += mac + " video " + rate + "\n"
				}
				if err != nil || e != nil || string(flat) != want || len(f.Items) < 1 || f.Items[0].DownMbps != 7 {
					t.Fatalf("%v %v %q %+v", err, e, flat, f)
				}
				v, _ := strconv.ParseFloat(rate, 64)
				if rate == "" && len(f.Items) != 1 || rate != "" && (len(f.Items) != 2 || f.Items[1].DownMbps != v) {
					t.Fatal(f)
				}
			}
			undo := func(token string) actionResp {
				return actionAppLimitSet(dir, map[string]string{"mac": mac, "app_id": "video", "undo_token": token})
			}
			token := savedUndoToken(t, set("video", "14"))
			if r := undo(token); !r.OK || r.Status != "pending_sync" {
				t.Fatal(r)
			}
			check(previous)
			if r := undo(token); r.OK || r.Error != "conflict" {
				t.Fatal(r)
			}
			if previous != "" {
				token = savedUndoToken(t, actionAppLimitClear(dir, map[string]string{"mac": mac, "app_id": "video"}))
				check("")
				if r := undo(token); !r.OK {
					t.Fatal(r)
				}
				check(previous)
			}
			token = savedUndoToken(t, set("video", "14"))
			set("video", "21")
			if r := undo(token); r.OK || r.Error != "conflict" {
				t.Fatal(r)
			}
			check("21")
			set("video", "14")
			if r := undo(token); r.OK || r.Error != "conflict" {
				t.Fatal(r)
			}
			check("14")
		})
	}
}

func TestSimLimitUndoIsIsolated(t *testing.T) {
	s, marker := simTestEnv(t)
	mac := simAddOne(t, s, map[string]string{"type": "phone"})
	apply := func(rate, token string) actionResp {
		p := map[string]string{"mac": mac, "app_id": "video"}
		if token != "" {
			p["undo_token"] = token
		} else {
			p["down_mbps"] = rate
		}
		return dispatchAction(s, "app_limit_set", p, false)
	}
	mustOK(t, apply("0.0004", ""), "原始限速")
	token := savedUndoToken(t, apply("14", ""))
	mustOK(t, apply("", token), "撤销")
	if r := apply("", token); r.OK || r.Error != "conflict" {
		t.Fatal(r)
	}
	st := simFor(s.hncDir)
	st.mu.Lock()
	got := st.findLocked(mac).AppLimits["video"]
	st.mu.Unlock()
	if got != 0.0004 || execLog(marker) != "" {
		t.Fatal(got, execLog(marker))
	}
	if _, err := os.Stat(filepath.Join(s.hncDir, appLimitsJSONRelPath)); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestAppLimitUndoChecksCurrentConfig(t *testing.T) {
	const mac = "02:00:00:00:19:21"
	dir := clockTestDir(t)
	token := savedUndoToken(t, actionAppLimitSet(dir, map[string]string{"mac": mac, "app_id": "video", "down_mbps": "0.0004"}))
	undo := map[string]string{"mac": mac, "app_id": "video", "undo_token": token}
	// 备份恢复时可写回完全相同的旧内容。新文件仍然表示另一版配置。
	path := filepath.Join(dir, appLimitsJSONRelPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := discoverWriteAtomic(path, raw); err != nil {
		t.Fatal(err)
	}
	if r := actionAppLimitSet(dir, undo); r.OK || actionHTTPStatus(r) != 409 {
		t.Fatal(r)
	}
	undo["undo_token"] = savedUndoToken(t, actionAppLimitClear(dir, map[string]string{"mac": mac, "app_id": "video"}))
	if err := rulesStore.Mutate(dir, func(root map[string]any) error {
		dm, ok := getOrEnsureDeviceEntryLocked(root, mac, true)
		if !ok {
			return fmt.Errorf("无法写入设备设置")
		}
		dm["sqm_enabled"] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if r := actionAppLimitSet(dir, undo); r.OK || actionHTTPStatus(r) != 409 {
		t.Fatal(r)
	}
	if f, err := readAppLimits(dir); err != nil || len(f.Items) != 0 {
		t.Fatal(f, err)
	}
}

func TestStudioUndoRefusesReplacedConfig(t *testing.T) {
	s := studioSaveFixture(t)
	token := savedUndoToken(t, actionSelfStudioStart(s, map[string]string{"mode": "smart_screen"}))
	policy := loadStudioPolicy(s.hncDir)
	policy.AutoExpand = !policy.AutoExpand
	if err := writeStudioPolicy(s.hncDir, policy); err != nil {
		t.Fatal(err)
	}
	r := actionSelfStudioStart(s, map[string]string{"mode": "undo", "undo_token": token})
	if r.OK || actionHTTPStatus(r) != 409 || loadStudioPolicy(s.hncDir) != policy {
		t.Fatal(r)
	}
}

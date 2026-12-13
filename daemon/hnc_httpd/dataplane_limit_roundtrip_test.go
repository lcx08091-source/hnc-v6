//go:build linux || android

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLimitRoundTripRequiresBothDirections(t *testing.T) {
	for _, mode := range []string{"no-op-down", "no-op-up", "no-op-clear", "keep-up", "keep-down", "shell-keep-up", "shell-keep-down", "shell-missing-dump"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			upsert, del := nlUpsertDevHTBFn, nlDeleteDevHTBFn
			nlUpsertDevHTBFn = func(d string, idx int, m uint16, r, c uint64, b, cb, q, v, mask uint32, ip string, up bool) error {
				if (up && mode == "no-op-up") || (!up && mode == "no-op-down") {
					return nil
				}
				return upsert(d, idx, m, r, c, b, cb, q, v, mask, ip, up)
			}
			nlDeleteDevHTBFn = func(d string, idx int, m uint16, v, mask uint32) error {
				if mode == "no-op-clear" || (idx == hnc08Up && mode == "keep-up") || (idx == hnc08Down && mode == "keep-down") {
					return nil
				}
				return del(d, idx, m, v, mask)
			}
			switch {
			case strings.HasPrefix(mode, "shell-"):
				nlEnsureFWBaseHooksFn = func() bool { return false }
				hnc08Script(t, dir, 0)
				down, up := "10mbit", "0"
				if mode == "shell-keep-down" {
					down, up = "0", "2mbit"
				}
				if mode == "shell-missing-dump" {
					k.dumpErr[hnc08Up] = errors.New("netlink dump truncated")
				}
				r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": down, "rate_up": up})
				if r.OK || r.Status != actionStatusPartial {
					t.Fatalf("false shell success: %+v", r)
				}
			default:
				var r limitNativeResult
				switch mode {
				case "no-op-clear":
					r = tryNativeRuleClearEx(dir, hnc08MAC)
				case "keep-up":
					r = tryNativeRuleSetEx(dir, hnc08MAC, "10", "0")
				case "keep-down":
					r = tryNativeRuleSetEx(dir, hnc08MAC, "0", "2")
				default:
					r = tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
				}
				if r.OK || (!r.PendingRepair && (!r.Compensated || !r.Verified)) {
					t.Fatalf("missing verified rollback after ACK without change: %+v", r)
				}
			}
			if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
				t.Fatalf("prior config lost: %s/%s", dn, up)
			}
			if got, _ := k.rate(hnc08Down, minor); got != hnc08Bps(t, "10") {
				t.Fatalf("old down not restored: %d", got)
			}
			if got, _ := k.rate(hnc08Up, minor); got != hnc08Bps(t, "2") {
				t.Fatalf("old up not restored: %d", got)
			}
		})
	}
}

func TestLimitPreservesUnrelatedEditsDuringRollback(t *testing.T) {
	k, dir, _ := hnc08Env(t)
	k.upsertHook = func(_ int, c hnc08Call) error {
		if c.Ifidx == hnc08Up {
			if err := rulesStore.SetDeviceField(dir, hnc08MAC, "nickname", "updated-during-tc"); err != nil {
				t.Fatal(err)
			}
			return errors.New("ifb refused")
		}
		return nil
	}
	r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
	if r.OK || r.PendingRepair {
		t.Fatal(r)
	}
	dm, _, _ := rulesStore.GetDeviceMap(dir, hnc08MAC)
	if anyToRuleString(dm["nickname"]) != "updated-during-tc" {
		t.Fatalf("lost concurrent edit %+v", dm)
	}
}

func TestLimitPreservesNewerIntentDuringApply(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	k.upsertHook = func(n int, c hnc08Call) error {
		if n == 1 {
			hnc08Seed(t, dir, "8", "4")
		}
		return nil
	}
	r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
	if r.OK || !r.PendingRepair {
		t.Fatalf("changed user intent was overwritten: %+v", r)
	}
	if dn, up := hnc08Cfg(t, dir); dn != "8" || up != "4" {
		t.Fatalf("lost newer config: %s/%s", dn, up)
	}
	if got, _ := k.rate(hnc08Down, minor); got != hnc08Bps(t, "10") {
		t.Fatalf("previous down not restored: %d", got)
	}
}

func TestLimitFirewallRollbackErrorPreservesFailure(t *testing.T) {
	k, dir, _ := hnc08Env(t)
	k.upsertErr[hnc08Up] = errors.New("ifb rejected")
	count := 0
	nlPipeFirewallOnlyFn = func(_, _, _, _ string, _ int, _, _ bool) error {
		count++
		if count > 1 {
			return errors.New("rollback failure")
		}
		return nil
	}
	log := hnc08Script(t, dir, 0)
	r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"})
	if r.OK || r.Status != actionStatusPartial || !strings.Contains(r.Detail, "rollback failure") || hnc08ScriptCalls(log) != "" {
		t.Fatalf("unsafe retry: %+v calls=%q", r, hnc08ScriptCalls(log))
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); err != nil {
		t.Fatalf("pending recovery missing: %v", err)
	}
}

func TestLimitDefaultChildParticipatesInRollback(t *testing.T) {
	for _, mode := range []string{"ack-error", "ack-only", "later-error", "normal"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			wait := nativeSideEffectBarrier(t, dir)
			mid, _ := midFromHTBClassMinor(minor)
			child := v6AppLimitDefBase + uint16(mid)
			mockLimitChild620(t, mid)
			k.put(hnc08Down, child, hnc08Bps(t, "10"))
			if err := os.WriteFile(filepath.Join(dir, "data", "app_limits.json"), []byte(`{"version":1,"items":[{"mac":"`+hnc08MAC+`","app_id":"bilibili","down_mbps":4}]}`), 0600); err != nil {
				t.Fatal(err)
			}
			open, ack := nlOpenRuleSocketFn, nlSendSingleRtnlAckFn
			t.Cleanup(func() { nlOpenRuleSocketFn, nlSendSingleRtnlAckFn = open, ack })
			nlOpenRuleSocketFn = func() (int, error) { return -1, nil }
			nlSendSingleRtnlAckFn = func(_ int, msg []byte, _ uint32) error {
				switch mode {
				case "ack-error":
					return errors.New("child rejected")
				case "ack-only":
					return nil
				}
				out, err := parseTCClassDumpMsgs(msg, hnc08Down)
				if err != nil {
					return err
				}
				stat, ok := out[fmt.Sprintf("1:%x", child)]
				if !ok || stat.ParentRaw != rtnlHtbRootMaj|uint32(minor) {
					return errors.New("wrong parent")
				}
				k.put(hnc08Down, child, stat.CeilBps)
				return nil
			}
			if mode == "later-error" {
				k.upsertErr[hnc08Up] = errors.New("uplink failed after child change")
			}
			r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
			wait()
			if mode == "normal" {
				if f, err := os.Stat(filepath.Join(dir, "run", "app_limit.dirty")); err != nil || f.Mode().Perm() != 0600 {
					t.Fatalf("child notification missing or unsafe: %v %v", f, err)
				}
			}
			if r.OK != (mode == "normal") {
				t.Fatalf("child result not propagated: %+v", r)
			}
			want := "10"
			if mode == "normal" {
				want = "20"
			}
			for _, id := range []uint16{minor, child} {
				if got, _ := k.rate(hnc08Down, id); got != hnc08Bps(t, want) {
					t.Errorf("1:%x incorrect: got=%d want=%s Mbps", id, got, want)
				}
			}
		})
	}
}

func TestLimitExplicitOfflineWinsOverStaleFlat(t *testing.T) {
	k, dir, _ := hnc08Env(t)
	if err := os.WriteFile(filepath.Join(dir, "data", "devices.json"), []byte(`{"`+hnc08MAC+`":{"ip":"`+hnc08IP+`","online":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "devices.flat"), []byte(hnc08MAC+" "+hnc08IP+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
	if !r.OK || r.Detail != nativeLimitPresetDetail || k.countUpserts(0) > 0 {
		t.Fatalf("stale snapshot applied: %+v", r)
	}
}

func TestDeviceQueueQoSFailureKeepsEarlierIntent(t *testing.T) {
	for _, mode := range []string{"failed", "concurrent", "pending", "notification_failed"} {
		t.Run(mode, func(t *testing.T) {
			_, dir, _ := hnc08Env(t)
			prior := appQoSFirewallFn
			t.Cleanup(func() { appQoSFirewallFn = prior })
			appQoSFirewallFn = func(string, string, string, string, int, bool, bool) error {
				if mode == "pending" || mode == "notification_failed" {
					return nil
				}
				if mode == "concurrent" {
					if err := rulesStore.SetDeviceField(dir, hnc08MAC, "mark_id", 88); err != nil {
						t.Fatal(err)
					}
				}
				return errors.New("simulated firewall failure")
			}
			if mode == "notification_failed" {
				if err := os.Mkdir(filepath.Join(dir, "run", "app_limit.dirty"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			r := actionAppQosSet(dir, map[string]string{"mac": hnc08MAC, "enabled": "true"})
			dm, _, err := rulesStore.GetDeviceMap(dir, hnc08MAC)
			if err != nil || !anyToRuleBool(dm["limit_enabled"]) {
				t.Fatalf("limit lost %+v %v", dm, err)
			}
			switch mode {
			case "failed":
				if r.OK || r.Steps["config"] != actionStepCompensated || anyToRuleBool(dm["app_qos"]) {
					t.Fatalf("false commit %+v %+v", r, dm)
				}
				if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); err != nil {
					t.Fatal(err)
				}
			case "concurrent":
				if r.OK || r.Steps["config"] != actionStepUnknown || anyToRuleInt(dm["mark_id"]) != 88 || !anyToRuleBool(dm["app_qos"]) {
					t.Fatalf("concurrent edit lost %+v %+v", r, dm)
				}
			case "pending":
				if !r.OK || r.Status != actionStatusPendingSync || r.Steps["watchdog"] != actionStepPending {
					t.Fatalf("premature success: %+v", r)
				}
			case "notification_failed":
				if r.OK || r.Status != actionStatusPartial || r.Steps["watchdog"] != actionStepFailed || !anyToRuleBool(dm["app_qos"]) {
					t.Fatalf("watchdog failure hidden %+v %+v", r, dm)
				}
			}
		})
	}
}

func TestLimitSideEffectsRespectHubDirectory(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	prev := defaultGlobalHub.Load()
	foreign := NewCoreHub(&server{hncDir: t.TempDir()})
	defaultGlobalHub.Store(foreign)
	defer defaultGlobalHub.Store(prev)
	defer foreign.Close()
	blocker := make(chan struct{})
	defer close(blocker)
	started := make(chan struct{})
	if err := foreign.DataplaneBulkhead.TrySubmit(func(context.Context) error {
		close(started)
		<-blocker
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	<-started
	if err := os.WriteFile(filepath.Join(dir, "data", "app_limits.json"), []byte("{\"version\":1,\"items\":[{\"mac\":\""+hnc08MAC+"\",\"app_id\":\"douyin\",\"down_mbps\":4}]}"), 0600); err != nil {
		t.Fatal(err)
	}
	syncNativeDataplaneSideEffects(dir, hnc08MAC)
	fi, err := os.Stat(filepath.Join(dir, "run", "app_limit.dirty"))
	if err != nil {
		t.Fatalf("任务错误地被派往另一个实例的队列: %v", err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("marker mode=%v", fi.Mode())
	}
}

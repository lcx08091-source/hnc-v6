package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// 电话服务可能先返回 completed，然后才异步更新偏好。此时即使两处
// 回读仍然一致地显示原值，也不能撤掉恢复记录或重试切换。
func TestRadioTrialDelayedCompletion(t *testing.T) {
	for _, tt := range []struct {
		name, op                        string
		duration                        time.Duration
		verify, restart, canceled, late bool
	}{
		{"regular", "disable_nr", radioTrialDuration, false, false, false, true},
		{"regular restart", "disable_nr", radioTrialDuration, false, true, false, true},
		{"regular unchanged", "disable_nr", radioTrialDuration, false, false, false, false},
		{"regular enable", "allow_nr", radioTrialDuration, false, false, false, true},
		{"verify", "verify_nr", radioVerifyDuration, true, false, false, true},
		{"verify restart", "verify_nr", radioVerifyDuration, true, true, false, true},
		{"verify canceled", "verify_nr", radioVerifyDuration, true, false, true, true},
		{"verify unchanged", "verify_nr", radioVerifyDuration, true, false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := newTrialDevice(t)
				if tt.op == "allow_nr" {
					d.mask &^= radioNR
				}
				before := d.mask
				newServer := d.server
				offer := "state"
				if tt.verify {
					newServer = func() *server { return validationServer(d) }
					offer = "check"
				}
				s := newServer()
				token := trialOp(t, s, offer, "", "ready").Token
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				d.onFirstWrite = func() {
					d.mask = before
					if tt.canceled {
						cancel()
					}
				}
				v, err := s.radioPreference(ctx, tt.op, token)
				if err == nil || v.State != "recovering" || v.CanKeep || !v.CanRestore || v.Verifying != tt.verify || s.radioTrial.trial == nil {
					t.Fatal("acknowledged setter cleared the pending record before taking effect")
				}
				if tt.restart {
					s = newServer()
				}
				stop := make(chan struct{})
				defer close(stop)
				go s.radioTrialLoop(stop)
				synctest.Wait()
				time.Sleep(tt.duration - time.Second)
				synctest.Wait()
				if v := trialOp(t, s, "state", "", "recovering"); v.CanKeep || len(d.writes) != 1 {
					t.Fatal("allowed keep or repeated a write while awaiting confirmation")
				}
				if tt.late {
					s.radioTrial.mu.Lock()
					d.mask = before ^ radioNR
					s.radioTrial.mu.Unlock()
				}
				time.Sleep(time.Second)
				synctest.Wait()
				trialOp(t, s, "state", "", "restored")
				want := 1
				if tt.late {
					want++
				}
				if d.mask != before || len(d.writes) != want || s.radioTrial.trial != nil {
					t.Fatal("late operation not resolved exactly once at the original deadline")
				}
			})
		})
	}
}

func TestRadioTrialRecheckBeforeWrite(t *testing.T) {
	for _, mode := range []string{"locked", "firmware", "tether", "help", "user"} {
		t.Run(mode, func(t *testing.T) {
			d := newTrialDevice(t)
			s := d.server()
			r := trialOp(t, s, "state", "", "ready")
			d.mutate = func(key, out string) string {
				if _, err := os.Lstat(s.radioTrial.path()); err != nil {
					return out
				}
				switch mode {
				case "locked":
					d.locked = true
				case "firmware":
					if key == "getprop ro.build.fingerprint" {
						return "other-build"
					}
				case "tether":
					return strings.Replace(out, "[rmnet_data0]", "[wlan0]", 1)
				case "help":
					if key == "cmd phone help" {
						return "unsupported"
					}
				case "user":
					d.mask = 4096
				}
				return out
			}
			v, err := s.radioPreference(t.Context(), "disable_nr", r.Token)
			if err == nil || v.State != "conflict" || s.radioTrial.trial != nil || len(d.writes) != 0 {
				t.Fatal("used stale conditions to write after saving the recovery record")
			}
		})
	}
}

// 恢复允许断网，但注册表若已明确报告当前槽位换了卡，绝不能再依赖
// 尚未刷新的 isub 缓存。原卡重新匹配前保留记录。
func TestRadioTrialRecoveryRegistryConflict(t *testing.T) {
	for _, mode := range []string{"active", "peer", "duplicate", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			d := newTrialDevice(t)
			s := d.server()
			v := startTrial(t, s)
			d.disconnected = true
			d.mutate = func(key, out string) string {
				if key != "dumpsys telephony.registry" {
					return out
				}
				old, fields := "Phone Id=1", "\n  mSubId=8"
				switch mode {
				case "peer":
					old, fields = "Phone Id=0", "\n  mSubId=42"
				case "duplicate":
					fields = "\n  mSubId=8\n  mSubId=42"
				case "unknown":
					fields = "\n  mSubId=-1"
				}
				return strings.Replace(out, old, old+fields, 1)
			}
			v = trialOp(t, s, "restore", v.Token, "recovering")
			if len(d.writes) != 1 || v.Known || s.radioTrial.trial == nil {
				t.Fatal("restored to an ambiguous subscription")
			}
			d.mutate = nil
			trialOp(t, s, "restore", v.Token, "restored")
			if len(d.writes) != 2 || s.radioTrial.trial != nil {
				t.Fatal("lost recovery when the original card returned")
			}
		})
	}
}

// 恢复失败可能意味着 Binder 已经收到了命令，不能据此自动再发一次。
// 人工恢复或迟到的原恢复命令都可通过只读刷新完成核对。
func TestRadioTrialRestoreAtMostOnce(t *testing.T) {
	for _, verify := range []bool{false, true} {
		name := "regular"
		if verify {
			name = "verify"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := newTrialDevice(t)
				restart := d.server
				if verify {
					restart = func() *server { return validationServer(d) }
				}
				s := restart()
				var v radioPreferenceStatus
				if verify {
					v = trialOp(t, s, "verify_nr", verifyOffer(t, s), "trial")
				} else {
					v = startTrial(t, s)
				}
				old := v.Token
				d.denyRestore = true
				v = trialOp(t, s, "restore", old, "recovering")
				if v.CanRestore || v.CanKeep || !v.CanSettings || v.Token != "" || len(d.writes) != 2 {
					t.Fatal("unconfirmed restore offered another write")
				}
				s = restart()
				if s.radioTrial.trial == nil || !s.radioTrial.trial.RestoreAttempted {
					t.Fatal("lost durable restore marker")
				}
				stop := make(chan struct{})
				defer close(stop)
				go s.radioTrialLoop(stop)
				synctest.Wait()
				time.Sleep(time.Hour)
				synctest.Wait()
				v = trialOp(t, s, "state", "", "recovering")
				if v.CanRestore || v.Token != "" || len(d.writes) != 2 {
					t.Fatal("replayed a restore after restart")
				}
				if _, err := s.radioPreference(t.Context(), "restore", old); err == nil {
					t.Fatal("old confirmation replayed a restore")
				}
				trialOp(t, s, "settings", "", "settings")
				s.radioTrial.mu.Lock()
				d.mask |= radioNR
				s.radioTrial.mu.Unlock()
				trialOp(t, s, "state", "", "restored")
				if s.radioTrial.trial != nil || len(d.writes) != 2 {
					t.Fatal("manual restoration was not reconciled read-only")
				}
			})
		})
	}
}

func TestRadioTrialRecoveryWithoutProfile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newTrialDevice(t)
		s := d.server()
		startTrial(t, s)
		time.Sleep(2 * time.Minute)
		s = d.server()
		s.radioTrial.profiles = nil
		v := s.radioTrial.recover()
		if v.State != "recovering" || v.CanRestore || v.Token != "" || !v.CanSettings || len(d.writes) != 1 {
			t.Fatal("removed profile still offered a write")
		}
		d.mask |= radioNR
		trialOp(t, s, "state", "", "restored")
		if s.radioTrial.trial != nil || len(d.writes) != 1 {
			t.Fatal("removed profile blocked read-only manual reconciliation")
		}
	})
}

func TestRadioTrialRestorePreflight(t *testing.T) {
	for _, mode := range []string{"locked", "changed-card", "changed-user", "mode"} {
		t.Run(mode, func(t *testing.T) {
			d := newTrialDevice(t)
			s := d.server()
			v := startTrial(t, s)
			d.mutate = func(k, out string) string {
				if p := s.radioTrial.trial; p == nil || !p.RestoreAttempted {
					return out
				}
				switch mode {
				case "locked":
					d.locked = true
				case "changed-card":
					d.sub = 99
				case "changed-user":
					d.mask = 4096
				case "mode":
					if err := os.Chmod(s.radioTrial.path(), 0644); err != nil {
						t.Fatal(err)
					}
				}
				return out
			}
			v, err := s.radioPreference(t.Context(), "restore", v.Token)
			if err != nil || len(d.writes) != 1 || s.radioTrial.trial == nil {
				t.Fatal("wrote using stale restoration conditions")
			}
			if mode == "mode" {
				if v.State != "conflict" {
					t.Fatal("insecure journal permissions ignored")
				}
				return
			}
			if s.radioTrial.trial.RestoreAttempted || v.State != "recovering" {
				t.Fatal("withheld restore incorrectly marked as attempted")
			}
			d.mutate = nil
			d.locked = false
			d.sub = 42
			if mode == "changed-user" {
				trialOp(t, s, "state", "", "conflict")
				if len(d.writes) != 1 || d.mask != 4096 {
					t.Fatal("overwrote external preference")
				}
				return
			}
			// 未发过恢复命令，即使超过计时窗口，重启后仍要核对并尝试一次。
			s = d.server()
			if v := s.radioTrial.recover(); v.State != "restored" || len(d.writes) != 2 {
				t.Fatal("did not recover after the original preconditions returned")
			}
		})
	}
}

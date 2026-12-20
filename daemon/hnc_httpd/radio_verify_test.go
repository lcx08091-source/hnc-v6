package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The second simulated phone has a separate subscription and a distinct mask.
// Fail the test immediately if the controller tries to write the peer.
func pairServer(d *trialDevice) *server {
	s := d.server()
	s.radioTrial.run = func(ctx context.Context, name string, args ...string) (string, error) {
		k := name + " " + strings.Join(args, " ")
		if k == "cmd phone "+radioGetUser+" -s 0" {
			v := "LTE|LTE_CA"
			if d.mutate != nil {
				v = d.mutate(k, v)
			}
			return v, ctx.Err()
		}
		return d.command(ctx, name, args...)
	}
	return s
}

func TestRadioDualProbeNoQualification(t *testing.T) {
	d := newTrialDevice(t)
	s := pairServer(d)
	s.radioTrial.profiles = nil
	v := trialOp(t, s, "check", "", "readonly")
	if !v.Known || !v.NRAllowed || v.Token != "" || v.CanTrial || len(d.writes) > 0 {
		t.Fatalf("unexpected offer %+v", v)
	}
}

func TestRadioHelpExit255(t *testing.T) {
	const valid = "  get-allowed-network-types-for-users [-s SLOT_ID]\n  set-allowed-network-types-for-users [-s SLOT_ID] [NETWORK_TYPES_BITMASK]\n      is bitmask in binary format. Reference the NetworkTypeBitMask\n"
	exit := exec.Command("sh", "-c", "exit 255").Run()
	if !onlyRadioHelpExit(exit) {
		t.Fatalf("missing 255 fixture %v", exit)
	}
	for _, tt := range []struct {
		name, op, text string
		err            error
		over, ok       bool
	}{
		{"help", "help", valid, errors.Join(exit, nil), false, true},
		{"truncated", "help", valid, exit, true, false},
		{"read-error", "help", valid, errors.Join(exit, exec.ErrWaitDelay), false, false},
		{"timeout", "help", valid, context.DeadlineExceeded, false, false},
		{"denied", "help", valid + "Permission Denial", exit, false, false},
		{"error", "help", "Error: unsupported\n" + valid, exit, false, false},
		{"malformed", "help", strings.ReplaceAll(valid, "[-s SLOT_ID]", ""), exit, false, false},
		{"no-binary", "help", strings.ReplaceAll(valid, "binary", "decimal"), exit, false, true},
		{"get", radioGetUser, "LTE|NR", exit, false, false},
		{"set", radioSetUser, radioSetUser + " completed", exit, false, false},
		{"wrong", radioGetUser, valid, exit, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, err := radioCommandResult(t.Context(), "cmd", []string{"phone", tt.op}, []byte(tt.text), tt.over, tt.err)
			if tt.name == "no-binary" {
				if get, write := radioHelpCapabilities(out); !get || write {
					t.Fatal("ambiguous help authorised a write")
				}
			}
			if (err == nil) != tt.ok || (out != "") != tt.ok {
				t.Fatalf("unexpected result %q %v", out, err)
			}
		})
	}
}

func TestRadioDualCheckHTTP(t *testing.T) {
	d := newTrialDevice(t)
	s := notifServer621(t)
	s.radioTrial = pairServer(d).radioTrial
	s.radioTrial.profiles = nil
	h := s.handler()
	const path = "/api/radio/preference"
	for _, body := range []string{`{"op":"check","slot":1}`, `{"op":"check","token":"bad"}`, `{"op":"verify_nr"}`, `{"op":"verify_nr","token":"x","mask":123}`} {
		if w := featureResponse630(h, notifReq621("POST", path, body)); w.Code != 400 {
			t.Fatal(w.Code, body)
		}
	}
	for _, body := range []string{`{"op":"check"}`, `{"op":"verify_nr","token":"x"}`} {
		r := notifReq621("POST", path, body)
		r.RemoteAddr = "192.0.2.1:1234"
		if w := featureResponse630(http.HandlerFunc(s.apiRadioPreference), r); w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	w := featureResponse630(h, notifReq621("POST", path, `{"op":"check"}`))
	raw := w.Body.String()
	if w.Code != 200 || !strings.Contains(raw, `"paired":true`) || !strings.Contains(raw, `"qualified":false`) || !strings.Contains(raw, `"can_check":true`) {
		t.Fatal(w.Code, raw)
	}
	for _, bad := range []string{"DO_NOT_SAVE", "528385", "user=", "test-baseband", "subId", "test-model", "test-build", "allowedNetworkTypes"} {
		if strings.Contains(raw, bad) {
			t.Fatalf("private output %s", bad)
		}
	}
	if w := featureResponse630(h, notifReq621("POST", path, `{"op":"verify_nr","token":"x"}`)); w.Code != 409 || len(d.writes) != 0 {
		t.Fatal(w.Code, d.writes)
	}
}

func TestRadioDualCheckDegrade(t *testing.T) {
	for _, tt := range []struct{ name, from, to string }{
		{"peer-missing", "LTE|LTE_CA", "invalid"},
		{"peer-mismatch", "user=4096", "user=4097"},
		{"peer-id", "slot 0: subId=8", "slot 0: subId=42"},
		{"unknown-mask", "user=528385", "user=790529"},
		{"repeated-default", "defaultDataSubId=42", "defaultDataSubId=8\ndefaultDataSubId=42"},
		{"repeated-loaded", "areAllSubscriptionsLoaded=true", "areAllSubscriptionsLoaded=false\nareAllSubscriptionsLoaded=true"},
		{"incomplete-help", "binary format", "incomplete"},
		{"busy", "mCallState=0", "mCallState=2"},
		{"foreign", "test-build", "unapproved"},
		{"partial-registry", "mActiveDataSubId=42", "mActiveDataSubId=-1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := newTrialDevice(t)
			s := pairServer(d)
			d.mutate = func(key, v string) string {
				if tt.name == "peer-missing" && !strings.HasSuffix(key, "-s 0") {
					return v
				}
				return strings.Replace(v, tt.from, tt.to, 1)
			}
			v := trialOp(t, s, "check", "", "readonly")
			if v.Check == nil || !v.CanCheck || v.CanVerify || v.Token != "" || len(d.writes) != 0 {
				t.Fatal(v)
			}
			if !v.Check.Slots[1].Known || !v.Check.Slots[1].NR || v.Check.Slots[0].Known == (tt.name == "peer-missing") {
				t.Fatal(v.Check)
			}
			if tt.name == "partial-registry" && v.Known {
				t.Fatal("guessed data SIM")
			}
		})
	}
}

func validationServer(d *trialDevice) *server {
	s := pairServer(d)
	s.radioTrial.validation, s.radioTrial.profiles = s.radioTrial.profiles, nil
	return s
}

func verifyOffer(t *testing.T, s *server) string {
	t.Helper()
	v := trialOp(t, s, "check", "", "ready")
	if !v.CanVerify || v.CanTrial || v.Slot != 2 || !v.Known || !v.NRAllowed || v.Token == "" || v.Check == nil || !v.Check.Paired || !v.Check.Qualified || !v.Check.Syntax {
		t.Fatal(v)
	}
	return v.Token
}

func TestRadioVerifyConsent(t *testing.T) {
	for _, wrong := range []string{"allow_nr", "disable_nr", "stale", "invalidated", "changed-peer", "late-change", "no-nr"} {
		t.Run(wrong, func(t *testing.T) {
			d := newTrialDevice(t)
			s := validationServer(d)
			if v := trialOp(t, s, "state", "", "readonly"); v.CanTrial || v.Token != "" || !v.CanCheck {
				t.Fatal(v)
			}
			if wrong == "no-nr" {
				d.mask = 4097
				if v := trialOp(t, s, "check", "", "readonly"); v.CanVerify || v.Token != "" {
					t.Fatal(v)
				}
				return
			}
			token := verifyOffer(t, s)
			op := "verify_nr"
			switch wrong {
			case "disable_nr", "allow_nr":
				op = wrong
			case "stale":
				s.radioTrial.offeredAt = time.Now().Add(-2 * time.Minute)
			case "invalidated":
				trialOp(t, s, "state", "", "readonly")
			case "changed-peer", "late-change":
				d.mutate = func(k, r string) string {
					_, err := os.Lstat(s.radioTrial.path())
					if wrong == "late-change" && err != nil {
						return r
					}
					if strings.HasSuffix(k, "-s 0") {
						return "LTE|NR"
					}
					return r
				}
			}
			if _, err := s.radioPreference(t.Context(), op, token); err == nil || len(d.writes) != 0 || s.radioTrial.trial != nil {
				t.Fatal("invalid consent accepted", err)
			}
		})
	}
	d := newTrialDevice(t)
	s := pairServer(d)
	regular := trialOp(t, s, "state", "", "ready")
	if _, err := s.radioPreference(t.Context(), "verify_nr", regular.Token); err == nil || len(d.writes) > 0 {
		t.Fatal("verification reused generic consent")
	}
}

func TestRadioVerifyRestore(t *testing.T) {
	for _, mode := range []string{"expiry", "restart", "offline", "edit", "peer-change", "call", "manual", "late-restore"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := newTrialDevice(t)
				s := validationServer(d)
				v := trialOp(t, s, "verify_nr", verifyOffer(t, s), "trial")
				if !v.Verifying || v.CanKeep || !v.CanRestore || v.Seconds != 30 || v.NRAllowed || v.CanCheck {
					t.Fatal(v)
				}
				if _, err := s.radioPreference(t.Context(), "keep", v.Token); err == nil {
					t.Fatal("kept validation")
				}
				if _, err := s.radioPreference(t.Context(), "check", ""); err == nil {
					t.Fatal("interrupted validation")
				}
				path := filepath.Join(d.dir, "data", "radio_trial.pending")
				data, err := os.ReadFile(path)
				if err != nil || !strings.Contains(string(data), `"peer":`) || strings.Contains(string(data), "DO_NOT_SAVE") {
					t.Fatal("bad recovery record")
				}
				stop := make(chan struct{})
				defer close(stop)
				if mode == "restart" {
					s = validationServer(d)
				}
				go s.radioTrialLoop(stop)
				synctest.Wait()
				wait := func(dt time.Duration) { time.Sleep(dt); synctest.Wait() }
				change := func(f func()) { s.radioTrial.mu.Lock(); defer s.radioTrial.mu.Unlock(); f() }
				state := "restored"
				switch mode {
				case "expiry":
					wait(29 * time.Second)
					if v := trialOp(t, s, "state", "", "trial"); v.Seconds != 1 || v.CanKeep || v.NRAllowed {
						t.Fatal(v)
					}
					wait(time.Second)
				case "manual":
					trialOp(t, s, "restore", v.Token, "restored")
				case "offline":
					change(func() { d.disconnected = true })
					wait(6 * time.Second)
				case "edit":
					change(func() { d.mask = 4096 })
					wait(6 * time.Second)
					trialOp(t, s, "state", "", "conflict")
					if len(d.writes) != 1 || d.mask != 4096 {
						t.Fatal("overwrote manual change")
					}
					return
				case "peer-change":
					change(func() {
						d.mutate = func(k, v string) string {
							if strings.HasSuffix(k, "-s 0") {
								return "LTE|NR"
							}
							return v
						}
					})
					wait(6 * time.Second)
					state = "conflict"
				case "call", "late-restore":
					change(func() { d.busy = mode == "call"; d.denyRestore = mode == "late-restore"; d.disconnected = true })
					wait(6 * time.Second)
					if v := trialOp(t, s, "state", "", "recovering"); v.CanRestore != (mode == "call") || v.CanKeep || !v.Verifying {
						t.Fatal(v)
					}
					change(func() {
						d.busy = false
						if mode == "late-restore" {
							d.mask = 528385
						}
					})
					wait(5 * time.Second)
				}
				if mode != "manual" {
					trialOp(t, s, "state", "", state)
				}
				if d.mask != 528385 || s.radioTrial.trial != nil {
					t.Fatal("not restored", d.mask, d.writes)
				}
				if !slices.Equal(d.writes, []string{"1000000000001", "10000001000000000001"}) {
					t.Fatal("wrote unrelated mode", d.writes)
				}
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("recovery record left", err)
				}
			})
		})
	}
}

func TestRadioVerifyDelayedSetter(t *testing.T) {
	for _, restart := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			d := newTrialDevice(t)
			s := validationServer(d)
			token := verifyOffer(t, s)
			cmd := s.radioTrial.run
			s.radioTrial.run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "cmd" && len(args) > 1 && args[1] == radioSetUser && d.mask == 528385 {
					return "", context.DeadlineExceeded
				}
				return cmd(ctx, name, args...)
			}
			v, err := s.radioPreference(t.Context(), "verify_nr", token)
			if err == nil || v.State != "recovering" || s.radioTrial.trial == nil {
				t.Fatal("deleted journal while a delayed setter can still land", v)
			}
			if restart {
				s = validationServer(d)
			}
			stop := make(chan struct{})
			defer close(stop)
			go s.radioTrialLoop(stop)
			synctest.Wait()
			s.radioTrial.mu.Lock()
			d.mask = 4097
			s.radioTrial.mu.Unlock()
			time.Sleep(6 * time.Second)
			synctest.Wait()
			trialOp(t, s, "state", "", "restored")
			if d.mask != 528385 || len(d.writes) != 1 || s.radioTrial.trial != nil {
				t.Fatal("delayed write persisted", d.mask, d.writes)
			}
		})
	}
}

func TestRadioDualCheckUnknownSlotSyntax(t *testing.T) {
	d := newTrialDevice(t)
	s := pairServer(d)
	d.mutate = func(k, v string) string {
		switch k {
		case "cmd phone help":
			return "phone commands"
		case "dumpsys isub":
			return "unrecognised binding"
		default:
			return v
		}
	}
	v := trialOp(t, s, "check", "", "readonly")
	if v.Check == nil || v.Check.Slots[0].Known || v.Check.Slots[1].Known || v.Known || v.Token != "" {
		t.Fatal("unverified slot syntax", v.Check)
	}
}

func TestRadioVerifyUnknownOutcomeExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newTrialDevice(t)
		s := validationServer(d)
		token := verifyOffer(t, s)
		cmd := s.radioTrial.run
		s.radioTrial.run = func(ctx context.Context, name string, args ...string) (string, error) {
			if name == "cmd" && len(args) > 1 && args[1] == radioSetUser {
				return "", context.DeadlineExceeded
			}
			return cmd(ctx, name, args...)
		}
		if v, err := s.radioPreference(t.Context(), "verify_nr", token); err == nil || v.State != "recovering" {
			t.Fatal(v)
		}
		stop := make(chan struct{})
		defer close(stop)
		go s.radioTrialLoop(stop)
		synctest.Wait()
		time.Sleep(29 * time.Second)
		synctest.Wait()
		trialOp(t, s, "state", "", "recovering")
		time.Sleep(time.Second)
		synctest.Wait()
		trialOp(t, s, "state", "", "restored")
		if s.radioTrial.trial != nil || len(d.writes) != 0 {
			t.Fatal("indefinite journal or unintended write")
		}
	})
}

func TestRadioDualProfileCollision(t *testing.T) {
	d := newTrialDevice(t)
	s := pairServer(d)
	s.radioTrial.validation = s.radioTrial.profiles
	for _, op := range []string{"state", "check"} {
		if v := trialOp(t, s, op, "", "readonly"); v.CanVerify || v.CanTrial || v.Token != "" {
			t.Fatal("two profiles granted trial", v)
		}
	}
}

func TestRadioDualSlotOneIsActive(t *testing.T) {
	d := newTrialDevice(t)
	s := validationServer(d)
	// Only inspect the first-card offer. No fake setter for slot zero.
	orig := s.radioTrial.run
	s.radioTrial.run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "cmd" && len(args) == 4 && args[1] == radioGetUser {
			if args[3] == "0" {
				return "GPRS|LTE|NR", nil
			}
			return "LTE", nil
		}
		out, err := orig(ctx, name, args...)
		if name == "dumpsys" && args[0] == "isub" {
			out = strings.NewReplacer("slot 0:", "slot 1:", "slot 1:", "slot 0:", "simSlotIndex=1", "simSlotIndex=0", "simSlotIndex=0", "simSlotIndex=1").Replace(out)
		}
		if name == "dumpsys" && args[0] == "telephony.registry" {
			out = strings.NewReplacer("Phone Id=0", "Phone Id=1", "Phone Id=1", "Phone Id=0").Replace(out)
		}
		return out, err
	}
	for fw := range s.radioTrial.validation {
		s.radioTrial.validation[fw] = func(_ context.Context, _ radioTrialCommand, slot int) bool { return slot == 1 }
	}
	v := trialOp(t, s, "check", "", "ready")
	if !v.CanVerify || v.Slot != 1 || !v.Check.Slots[0].NR || v.Check.Slots[1].NR || len(d.writes) != 0 {
		t.Fatal(v, v.Check)
	}
}

package main

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// 两次读数相同可能只是 ROM 忽略了 -s。无独立映射时保留命令观察值
// 并提示未核对。若有明确相反证据，不可把另一槽偏好显示成当前槽的结果。
func TestRadioDualSlotContradictions(t *testing.T) {
	exit255 := exec.Command("sh", "-c", "exit 255").Run()
	for _, tt := range []struct {
		name   string
		known  [2]bool
		active bool
	}{
		{"ignored-active", [2]bool{false, true}, true},
		{"ignored-peer", [2]bool{true, false}, false},
		{"swapped", [2]bool{}, false},
		{"changed-active", [2]bool{true, false}, false},
		{"unbound-same", [2]bool{true, true}, false},
		{"unbound-distinct", [2]bool{true, true}, false},
		{"independent-same", [2]bool{true, true}, true},
		{"raw-peer", [2]bool{false, true}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := newTrialDevice(t)
			s := validationServer(d)
			if tt.name == "unbound-same" {
				// Android 可在输出有效帮助后返回 255。两槽都上报 4G/5G，
				// 缺少映射时仍须展示两个观察值且只读。
				s.radioTrial.validation = nil
				cmd := s.radioTrial.run
				s.radioTrial.run = func(ctx context.Context, name string, args ...string) (string, error) {
					out, err := cmd(ctx, name, args...)
					if name == "cmd" && len(args) == 2 && args[1] == "help" {
						return radioCommandResult(ctx, name, args, []byte(out), false, exit255)
					}
					return out, err
				}
			}
			activeReads := 0
			d.mutate = func(k, out string) string {
				if k == "dumpsys isub" {
					switch tt.name {
					case "unbound-same", "unbound-distinct":
						return "no mapping"
					case "independent-same":
						return strings.Replace(out, "user=4096", "user=528385", 1)
					case "raw-peer":
						return strings.Replace(out, "user=4096", "user=4097", 1)
					}
				}
				if k == "cmd phone "+radioGetUser+" -s 0" {
					switch tt.name {
					case "ignored-active", "swapped", "unbound-same", "independent-same":
						return "GPRS|LTE|NR"
					}
				}
				if k == "cmd phone "+radioGetUser+" -s 1" {
					activeReads++
					switch tt.name {
					case "ignored-peer", "swapped":
						return "LTE"
					case "changed-active":
						if activeReads > 1 {
							return "GPRS|LTE"
						}
					}
				}
				return out
			}
			v := trialOp(t, s, "check", "", "readonly")
			if v.Check == nil || v.CanVerify || v.CanTrial || v.Token != "" || len(d.writes) != 0 || v.Known != tt.active {
				t.Fatal("offered an unproven slot binding")
			}
			if strings.HasPrefix(tt.name, "unbound-") && (v.Check.Paired || v.Check.Exact || !strings.Contains(v.Detail, "未交叉核对")) {
				t.Fatal("unbound command observations lacked the uncertainty warning")
			}
			for i, want := range tt.known {
				slot := v.Check.Slots[i]
				if tt.name == "unbound-same" && (!slot.LTE || !slot.NR || v.Check.Qualified) {
					t.Fatal("lost read-only 4G/5G observations on 255 help")
				}
				if slot.Known != want || !want && (slot.LTE || slot.NR) {
					t.Fatalf("slot %d certainty mismatch", i+1)
				}
			}
			if tt.name == "ignored-peer" || tt.name == "swapped" {
				state, err := s.radioPreference(t.Context(), "state", "")
				if err != nil || state.Known || state.Token != "" {
					t.Fatal("reported the wrong active preference")
				}
			}
		})
	}
}

func TestRadioTrialMalformedSubscription(t *testing.T) {
	for _, tt := range []struct{ name, old, new string }{
		{"truncated-slot", "Active subscriptions:", "Logical SIM slot 1: subId=\nActive subscriptions:"},
		{"duplicate-section", "Active subscriptions:", "Active subscriptions:\nActive subscriptions:"},
		{"extra-active", "All subscriptions:", "[SubscriptionInfoInternal: id=17 simSlotIndex=1 allowedNetworkTypesForReasons=user=4096]\nAll subscriptions:"},
		{"truncated-entry", "other=1]", "other=1"},
		{"bad-peer-slot", "simSlotIndex=0", "simSlotIndex=1"},
		{"duplicate-peer-slot", "simSlotIndex=0", "simSlotIndex=0 simSlotIndex=1"},
		{"malformed-mask", "user=528385", "user=+528385"},
		{"truncated-mask", "user=528385", "user=528385,user="},
		{"spaced-duplicate", "activeDataSubId=42", "activeDataSubId = 8\nactiveDataSubId=42"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := newTrialDevice(t)
			s := d.server()
			d.mutate = func(k, out string) string {
				if k == "dumpsys isub" {
					return strings.Replace(out, tt.old, tt.new, 1)
				}
				return out
			}
			v, err := s.radioPreference(t.Context(), "state", "")
			if err != nil || v.CanTrial || v.Token != "" || len(d.writes) > 0 {
				t.Fatal("ambiguous subscription authorized a trial")
			}
		})
	}
}

func TestRadioHelpExitBoundaries(t *testing.T) {
	const get = radioGetUser + " [-s SLOT_ID]"
	const set = radioSetUser + " [-s SLOT_ID] [NETWORK_TYPES_BITMASK]"
	const binary = "is bitmask in binary format."
	const valid = get + "\n" + set + "\n  " + binary
	// Android 16 AOSP 的完整帮助在参数说明之前另有无参数的命令目录。
	const index = "Telephony Commands:\n  " + radioGetUser + "\n    Get the Allowed Network Types.\n  " +
		radioSetUser + "\n    Set the Allowed Network Types.\n"
	const section = "Allowed Network Types Commands:\n"
	const details = "  " + get + "\n  " + set + "\n    NETWORK_TYPES_BITMASK specifies the new value\n      " + binary
	const full = index + "IMS Commands:\n  ims help\n" + section + details + "\nRadio Commands:\n"
	exit := exec.Command("sh", "-c", "exit 255").Run()
	for _, tt := range []struct {
		name, text  string
		read, write bool
	}{
		{"read-only", get, true, false},
		{"valid", valid, true, true},
		{"aosp-index", full, true, true},
		{"aosp-index-crlf", strings.ReplaceAll(full, "\n", "\r\n"), true, true},
		{"index-only", index, false, false},
		{"bare-get-without-index", "  " + radioGetUser + "\n" + section + details, false, false},
		{"index-wrong-indent", "Telephony Commands:\n    " + radioGetUser + "\n" + section + details, false, false},
		{"index-wrong-section", index + "Radio Commands:\n" + details, false, false},
		{"index-read-only", index + section + "  " + get, true, false},
		{"duplicate-index-get", index + "  " + radioGetUser + "\n" + section + details, false, false},
		{"duplicate-index-set", index + "  " + radioSetUser + "\n" + section + details, true, false},
		{"late-bare-get", full + "  " + radioGetUser, false, false},
		{"index-ambiguous-set", full + "  " + radioSetUser + " [DECIMAL]", true, false},
		{"duplicate-detailed-get", full + section + details, false, false},
		{"index-with-error", full + "Permission Denied", false, false},
		{"index-split-details", index + section + "  " + get + "\n" + section + "  " + set + "\n    " + binary, false, false},
		{"index-unindented-binary", index + section + "  " + get + "\n  " + set + "\n" + binary, true, false},
		{"index-unrelated-binary", index + section + "  " + get + "\n  " + set + "\nOther Commands:\n    " + binary, true, false},
		{"multi-line", get + "\n" + set + "\n  Sets allowed network types.\n  " + binary + " Reference the NetworkTypeBitMask", true, true},
		{"detached", get + "\n" + set + "\nset-other-value [-s SLOT_ID]\n  " + binary, true, false},
		{"indented-other", get + "\n" + set + "\n  set-other-value [-s SLOT_ID]\n    " + binary, true, false},
		{"separate", get + "\n" + set + "\n\n  " + binary, true, false},
		{"wrong-get", valid + "\n" + radioGetUser + " [-s SUB_ID]", false, false},
		{"wrong-set", valid + "\n" + radioSetUser + " [DECIMAL]", true, false},
		{"nonzero", valid + "\nFailure [unsupported]", false, false},
		{"error-stream", valid + "\ncmd: Failure calling service phone: Broken pipe", false, false},
		{"exception", valid + "\njava.lang.IllegalArgumentException: unsupported", false, false},
		{"duplicate-binary", valid + "\n  " + binary, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			read, write := radioHelpCapabilities(tt.text)
			if read != tt.read || write != tt.write {
				t.Fatal("incorrect help capabilities")
			}
			_, err := radioCommandResult(t.Context(), "cmd", []string{"phone", "help"}, []byte(tt.text), false, errors.Join(exit))
			if (err == nil) != tt.read {
				t.Fatal("unexpected help exit conversion")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := radioCommandResult(ctx, "cmd", []string{"phone", "help"}, []byte(valid), false, exit); err == nil {
		t.Fatal("canceled help succeeded")
	}
}

func TestRadioRegularProfileDoesNotVerify(t *testing.T) {
	d := newTrialDevice(t)
	s := d.server()
	v := trialOp(t, s, "check", "", "readonly")
	if v.CanVerify || v.Token != "" || v.Check.Qualified || !v.Check.Paired {
		t.Fatal("a regular firmware gained validation consent")
	}
	regular := trialOp(t, s, "state", "", "ready")
	if !regular.CanTrial || regular.CanVerify || regular.Token == "" {
		t.Fatal("regular offer unavailable")
	}
}

func TestRadioTrialPeerSlotIgnored(t *testing.T) {
	for _, phase := range []string{"offer", "start", "keep"} {
		t.Run(phase, func(t *testing.T) {
			d := newTrialDevice(t)
			s := d.server()
			var v radioPreferenceStatus
			if phase == "start" {
				v = trialOp(t, s, "state", "", "ready")
			}
			if phase == "keep" {
				v = startTrial(t, s)
			}
			d.mutate = func(k, out string) string {
				if k == "cmd phone "+radioGetUser+" -s 0" {
					if phase == "keep" {
						return "GPRS|LTE"
					}
					return "GPRS|LTE|NR"
				}
				return out
			}
			switch phase {
			case "offer":
				v = trialOp(t, s, "state", "", "readonly")
				if v.CanTrial || v.Token != "" {
					t.Fatal("offered trial using ignored slot option")
				}
			case "start":
				if _, err := s.radioPreference(t.Context(), "disable_nr", v.Token); err == nil || s.radioTrial.trial != nil {
					t.Fatal("accepted trial after losing per-slot reads")
				}
			case "keep":
				v = trialOp(t, s, "keep", v.Token, "recovering")
				if v.CanKeep || len(d.writes) != 1 {
					t.Fatal("committed a trial without peer confirmation")
				}
				return
			}
			if len(d.writes) != 0 {
				t.Fatal("wrote without peer confirmation")
			}
		})
	}
}

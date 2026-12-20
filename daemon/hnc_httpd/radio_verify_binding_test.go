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
	exit := exec.Command("sh", "-c", "exit 255").Run()
	for _, tt := range []struct {
		name, text  string
		read, write bool
	}{
		{"read-only", get, true, false},
		{"valid", valid, true, true},
		{"multi-line", get + "\n" + set + "\n  Sets allowed network types.\n  " + binary + " Reference the NetworkTypeBitMask", true, true},
		{"detached", get + "\n" + set + "\nset-other-value [-s SLOT_ID]\n  " + binary, true, false},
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

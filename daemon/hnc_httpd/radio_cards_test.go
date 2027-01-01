package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Substitute only the private app_process pipe. Exercise the same public
// handler, per-slot token binding, journal, timer and restart code as Android.
type cardPhone struct {
	t           *testing.T
	role, guard string
	ids, links  [2]string
	masks       [2]int
	writes      []string
	intercept   func(string) string
}

func testPhone(t *testing.T) *cardPhone {
	return &cardPhone{t: t, role: "2 1", guard: "OK", ids: [2]string{strings.Repeat("1", 64), strings.Repeat("a", 64)},
		links: [2]string{"DOWN", "UP"}, masks: [2]int{790535, 790535}}
}

func (p *cardPhone) run(_ context.Context, line string) string {
	if p.intercept != nil {
		if out := p.intercept(line); out != "" {
			return out
		}
	}
	if line == "READ" || line == "CHECK" {
		raw := "CARDS " + p.role + " " + p.guard
		for i, id := range p.ids {
			if id == "" {
				raw += " ABSENT"
				continue
			}
			raw += fmt.Sprintf(" %s,%d,%s", id, p.masks[i], p.links[i])
		}
		return raw
	}
	f := strings.Split(line, " ")
	if (len(f) != 7 || f[0] != "SET") && (len(f) != 5 || f[0] != "RESTORE") {
		p.t.Fatal("unexpected bridge operation")
	}
	i := int(f[1][0] - '1')
	expected, _ := strconv.Atoi(f[3])
	target, _ := strconv.Atoi(f[4])
	if p.ids[i] != f[2] || radioComparable(p.masks[i]) != radioComparable(expected) {
		return "CHANGED"
	}
	if len(f) == 7 {
		other := p.ids[1-i]
		if other == "" {
			other = "-"
		}
		if other != f[5] || f[6] != strconv.Itoa(p.masks[1-i]) {
			return "CHANGED"
		}
	}
	if p.guard != "OK" {
		return p.guard
	}
	if expected^target != radioNR {
		p.t.Fatal("changed non-NR bits")
	}
	p.writes = append(p.writes, line)
	p.masks[i] = target
	return "ACK"
}

func (p *cardPhone) server() *server {
	s := newTrialDevice(p.t).server()
	s.radioTrial.bridge = p.run
	return s
}

func selectedTicket(t *testing.T, s *server, slot int) string {
	t.Helper()
	v := trialOp(t, s, "state", "", "ready")
	if v.Cards == nil || v.Cards.Slots[slot-1].Token == "" {
		t.Fatalf("missing card choice %+v", v)
	}
	return v.Cards.Slots[slot-1].Token
}

func TestRadioCardsLocalAPI(t *testing.T) {
	p := testPhone(t)
	s := notifServer621(t)
	s.radioTrial.bridge = p.run
	s.radioTrial.settings = true
	h := s.handler()
	const path = "/api/radio/preference"
	post := func(body string, code int) radioPreferenceStatus {
		t.Helper()
		w := featureResponse630(h, notifReq621("POST", path, body))
		raw := w.Body.String()
		if w.Code != code || strings.Contains(raw, p.ids[0]) || strings.Contains(raw, p.ids[1]) || strings.Contains(radioChallengeField.ReplaceAllString(raw, ""), "790535") {
			t.Fatalf("HTTP %d, private frame in result or unexpected status: %s", w.Code, raw)
		}
		var v struct {
			Preference radioPreferenceStatus `json:"preference"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v.Preference
	}
	v := post(`{"op":"state"}`, 200)
	if v.State != "ready" || v.Cards == nil || v.Cards.Default != 1 || v.Cards.Active != 2 || v.Token != "" || v.CanTrial {
		t.Fatalf("dual data roles or legacy offer %+v", v)
	}
	a, b := v.Cards.Slots[0], v.Cards.Slots[1]
	if a.Slot != 1 || b.Slot != 2 || a.Token == b.Token || a.Token == "" || b.Token == "" || !a.Known || !a.LTE || !a.NR {
		t.Fatalf("slots %+v", v.Cards)
	}
	post(`{"op":"disable_nr","slot":2,"token":"`+a.Token+`"}`, 400)
	body := `{"op":"disable_nr","token":"` + a.Token + `"}`
	r := notifReq621("POST", path, body)
	r.RemoteAddr = "192.0.2.42:443"
	if res := featureResponse630(http.HandlerFunc(s.apiRadioPreference), r); res.Code != 403 {
		t.Fatal("remote mutation")
	}
	if len(p.writes) != 0 {
		t.Fatal("malformed requests reached binder")
	}
	v = post(body, 200)
	if v.State != "trial" || v.Slot != 1 || v.NRAllowed || v.Seconds == 0 || !v.CanKeep || !v.CanRestore || p.masks != [2]int{266247, 790535} {
		t.Fatalf("wrong trial %+v %v", v, p.masks)
	}
	post(body, 409)
	post(`{"op":"disable_nr","token":"`+b.Token+`"}`, 409)
	if status := post(`{"op":"restore","token":"`+v.Token+`"}`, 200); status.State != "restored" || p.masks != [2]int{790535, 790535} || len(p.writes) != 2 {
		t.Fatal("restore failed", status)
	}
}

func TestRadioCardsNROnlyMayProbeButNotDisable(t *testing.T) {
	p := testPhone(t)
	p.masks = [2]int{radioNR, radioNR}
	s := p.server()
	v := trialOp(t, s, "state", "", "readonly")
	for _, row := range v.Cards.Slots {
		if !row.CanProbe || row.Token != "" {
			t.Fatal("probe and switching were coupled")
		}
	}
	v = trialOp(t, s, "check", "", "readonly")
	if v.Cards.Slots[0].CanProbe {
		t.Fatal("read-only comparison exposed selection")
	}
}

func TestRadioCardsSingleAndDirection(t *testing.T) {
	for _, slot := range []int{1, 2} {
		p := testPhone(t)
		other := 2 - slot
		p.ids[other] = ""
		p.masks[other] = 0
		p.masks[slot-1] = 1<<18 | 1<<20 | 1
		p.links[slot-1] = "DOWN"
		p.role = "0 0"
		s := p.server()
		v := trialOp(t, s, "check", "", "readonly")
		if v.Cards.Slots[slot-1].Token != "" {
			t.Fatal("check granted write intent")
		}
		if v.Cards.Slots[other].Token != "" || v.Cards.Slots[other].State != "absent" || !v.Check.Slots[slot-1].LTE {
			t.Fatal("single SIM", v)
		}
		before := p.masks
		v = trialOp(t, s, "allow_nr", selectedTicket(t, s, slot), "trial")
		if !v.NRAllowed || p.masks[slot-1] != before[slot-1]|radioNR || p.masks[other] != 0 {
			t.Fatal("unexpected allowed types")
		}
		p.masks[slot-1] = radioComparable(p.masks[slot-1])
		trialOp(t, s, "restore", v.Token, "restored")
		if p.masks != before {
			t.Fatal("raw LTE_CA, unknown bit or peer lost")
		}
		v = trialOp(t, s, "allow_nr", selectedTicket(t, s, slot), "trial")
		trialOp(t, s, "keep", v.Token, "kept")
		if s.radioTrial.trial != nil || p.masks[slot-1]&radioNR == 0 {
			t.Fatal("did not keep")
		}
	}
}

func TestRadioCardsRollback(t *testing.T) {
	for _, mode := range []string{"expiry", "shutdown", "restart", "role-change", "swap", "peer-edit", "external", "call", "drop", "flap", "lte-alias", "late", "restore-retries"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := testPhone(t)
				s := p.server()
				before := p.masks
				if mode == "late" {
					p.intercept = func(line string) string {
						if strings.HasPrefix(line, "SET ") {
							return "TIMEOUT"
						}
						return ""
					}
				}
				want := "trial"
				if mode == "late" {
					want = "recovering"
				}
				v := trialOp(t, s, "disable_nr", selectedTicket(t, s, 2), want)
				if v.Slot != 2 || !v.CanRestore {
					t.Fatal(v)
				}
				path := s.radioTrial.path()
				if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
					t.Fatal("journal permission", err)
				}
				if mode == "restart" {
					s.radioTrial = newRadioTrialController(s.hncDir)
					s.radioTrial.bridge = p.run
				}
				change := func(fn func()) { s.radioTrial.mu.Lock(); defer s.radioTrial.mu.Unlock(); fn() }
				tick := func(n int) { time.Sleep(time.Duration(n) * time.Second); synctest.Wait() }
				stop := make(chan struct{})
				go s.radioTrialLoop(stop)
				synctest.Wait()
				switch mode {
				case "restart":
				case "shutdown":
					close(stop)
					synctest.Wait()
				case "expiry":
					tick(59)
					if trialOp(t, s, "state", "", "trial").Seconds != 1 {
						t.Fatal("early expiry")
					}
					tick(1)
				case "role-change":
					change(func() { p.role = "1 2" })
					tick(60)
				case "swap", "call":
					change(func() {
						if mode == "swap" {
							p.ids[1] = strings.Repeat("c", 64)
						} else {
							p.guard = "CALL"
						}
					})
					tick(8)
					if len(p.writes) != 1 || s.radioTrial.trial == nil || trialOp(t, s, "state", "", "recovering").CanKeep {
						t.Fatal("unsafe recovery")
					}
					change(func() { p.ids[1] = strings.Repeat("a", 64); p.guard = "OK" })
					tick(8)
				case "peer-edit":
					change(func() { p.masks[0] ^= 1; before = p.masks; before[1] = 790535 })
					tick(7)
				case "external":
					change(func() { p.masks[1] ^= 1 })
					tick(8)
					if s.radioTrial.trial != nil || len(p.writes) != 1 || p.masks[1] != 266246 {
						t.Fatal("overwrote external edit")
					}
					close(stop)
					return
				case "drop", "flap":
					change(func() { p.links[1] = "DOWN" })
					tick(10)
					if trialOp(t, s, "state", "", "trial").CanKeep {
						t.Fatal("offered keep while offline")
					}
					if mode == "flap" {
						change(func() { p.links[1] = "UP" })
						tick(12)
						if !trialOp(t, s, "state", "", "trial").CanKeep {
							t.Fatal("short blip persisted")
						}
						tick(38)
					} else {
						tick(11)
					}
				case "lte-alias":
					change(func() { p.masks[1] &^= 1 << 18 })
					tick(60)
				case "late":
					tick(8)
					if s.radioTrial.trial == nil {
						t.Fatal("forgot possible late write")
					}
					change(func() { p.masks[1] ^= radioNR; p.writes = append(p.writes, "late") })
					tick(6)
				case "restore-retries":
					n := 0
					change(func() {
						p.intercept = func(line string) string {
							if strings.HasPrefix(line, "RESTORE ") {
								n++
								if n < 3 {
									return "TIMEOUT"
								}
							}
							return ""
						}
					})
					tick(83)
					if n != 3 {
						t.Fatalf("recovery attempts=%d", n)
					}
				}
				synctest.Wait()
				if mode != "shutdown" {
					close(stop)
					synctest.Wait()
				}
				if p.masks != before || s.radioTrial.trial != nil || len(p.writes) != 2 {
					t.Fatalf("lost recovery %v pending=%v commands=%d", p.masks, s.radioTrial.trial != nil, len(p.writes))
				}
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("left journal", err)
				}
			})
		})
	}
}

func TestRadioCardsRejectStale(t *testing.T) {
	p := testPhone(t)
	s := p.server()
	ticket := selectedTicket(t, s, 1)
	p.ids[0] = strings.Repeat("e", 64)
	trialOp(t, s, "disable_nr", ticket, "conflict")
	ticket = selectedTicket(t, s, 1)
	p.masks[1] ^= 1
	trialOp(t, s, "disable_nr", ticket, "conflict")
	ticket = selectedTicket(t, s, 1)
	if _, err := s.radioPreference(t.Context(), "allow_nr", ticket); err == nil {
		t.Fatal("mismatched direction")
	}
	if len(p.writes) != 0 {
		t.Fatal("stale consent")
	}
	p.intercept = func(line string) string {
		if line == "READ" {
			return "PRIVATE_DEVICE_MESSAGE"
		}
		return ""
	}
	if v := trialOp(t, s, "state", "", "unavailable"); strings.Contains(v.Detail, "PRIVATE") {
		t.Fatal("raw phone error escaped")
	}
}

func TestRadioCardsFailedPreflightAndLostReply(t *testing.T) {
	for _, result := range []string{"NOT_SENT DENIED", "NOT_SENT UNAVAILABLE", "UNAVAILABLE", "TIMEOUT"} {
		t.Run(result, func(t *testing.T) {
			p := testPhone(t)
			s := p.server()
			ticket := selectedTicket(t, s, 1)
			before := p.masks
			dispatched := !strings.HasPrefix(result, "NOT_SENT ")
			seen := false
			p.intercept = func(line string) string {
				if !strings.HasPrefix(line, "SET ") {
					return ""
				}
				seen = true
				// The same readback can be a foreign change before dispatch
				// or a committed SET whose reply did not arrive.
				p.masks[0] ^= radioNR
				return result
			}
			want := "conflict"
			if dispatched {
				want = "restored"
			}
			trialOp(t, s, "disable_nr", ticket, want)
			if !seen || s.radioTrial.trial != nil || p.masks[1] != before[1] {
				t.Fatal("unexpected trial state")
			}
			if dispatched {
				if p.masks != before || len(p.writes) != 1 || !strings.HasPrefix(p.writes[0], "RESTORE 1 ") {
					t.Fatal("missing compensation")
				}
			} else if len(p.writes) != 0 || p.masks[0] != before[0]^radioNR {
				t.Fatal("overwrote an external change")
			}
		})
	}
}

func TestRadioCardsFrames(t *testing.T) {
	p := testPhone(t)
	valid := p.run(t.Context(), "READ")
	for _, bad := range []string{"", "ACK", valid + "\n", valid + " 0", strings.Replace(valid, "2 1", "0 3", 1),
		strings.Replace(valid, "OK", "busy", 1), strings.Replace(valid, p.ids[1], p.ids[0], 1), strings.Replace(valid, "790535", "-1", 1),
		strings.Replace(valid, "790535", "2097152", 1), strings.Replace(valid, "DOWN", "ON", 1), "CARDS 2 1 OK ABSENT ABSENT"} {
		if _, ok := parseCardFrame(bad); ok {
			t.Fatalf("accepted malformed frame")
		}
	}
	for _, state := range []string{"LOCKED", "CALL", "READONLY"} {
		p.guard = state
		v := trialOp(t, p.server(), "state", "", "readonly")
		if slices.ContainsFunc(v.Cards.Slots[:], func(r radioCardRow) bool { return r.Token != "" || r.CanProbe }) {
			t.Fatal("unsafe token")
		}
	}
}

func TestRadioCardsExternalRebound(t *testing.T) {
	for _, mode := range []string{"keep", "monitor", "timeout", "alias", "canceled-recovery"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := testPhone(t)
				p.masks[0] &^= radioNR
				s := p.server()
				v := trialOp(t, s, "allow_nr", selectedTicket(t, s, 1), "trial")
				target := p.masks
				if mode == "alias" {
					p.masks[0] = radioComparable(p.masks[0])
					trialOp(t, s, "keep", v.Token, "kept")
					return
				}
				p.masks[0] ^= 1
				// 同一订阅给出明确的第三值。之后可能回到试用值，也可能读不到。
				s.radioTrial.bridge = func(ctx context.Context, op string) string {
					raw := p.run(ctx, op)
					if op == "READ" || op == "CHECK" {
						if p.masks == target && mode == "timeout" {
							return "TIMEOUT"
						}
						p.masks = target
					}
					return raw
				}
				if mode == "canceled-recovery" {
					c := s.radioTrial
					ctx, cancel := context.WithCancel(t.Context())
					read := c.bridge
					c.bridge = func(ctx context.Context, op string) string {
						raw := read(ctx, op)
						cancel()
						return raw
					}
					if st := c.reconcileCards(ctx, true, false); st.State != "conflict" {
						t.Fatal("已经核实第三值，取消后仍可能重试恢复", st)
					}
				} else if mode == "monitor" {
					stop := make(chan struct{})
					go s.radioTrialLoop(stop)
					synctest.Wait()
					time.Sleep(6 * time.Second)
					synctest.Wait()
					close(stop)
					synctest.Wait()
				} else {
					trialOp(t, s, "keep", v.Token, "conflict")
				}
				restarted := newRadioTrialController(s.hncDir)
				restarted.bridge = p.run
				if err := recoverCardOffline(restarted); err != nil || restarted.trial != nil || len(p.writes) != 1 || p.masks != target {
					t.Fatal(err, p.masks, len(p.writes))
				}
			})
		})
	}
}

func TestRadioCardsRestoreBridgeConflict(t *testing.T) {
	for _, reason := range []string{"MASK_REPLACED", "CHANGED"} {
		t.Run(reason, func(t *testing.T) {
			p := testPhone(t)
			s := p.server()
			before := p.masks
			v := trialOp(t, s, "disable_nr", selectedTicket(t, s, 1), "trial")
			target := p.masks
			p.intercept = func(line string) string {
				if !strings.HasPrefix(line, "RESTORE ") {
					return ""
				}
				// 桥写前核对时看见了变化，下一次查询已回到原卡和试用值。
				p.intercept = nil
				return "NOT_SENT " + reason
			}
			out, err := s.radioPreference(t.Context(), "restore", v.Token)
			if err != nil {
				t.Fatal(err)
			}
			restart := newRadioTrialController(s.hncDir)
			restart.bridge = p.run
			if err := recoverCardOffline(restart); err != nil {
				t.Fatal(err)
			}
			if reason == "MASK_REPLACED" {
				if out.State != "conflict" || out.Known || out.CanRestore || len(p.writes) != 1 || p.masks != target {
					t.Fatal("同卡第三值被恢复覆盖", out.State, len(p.writes), p.masks)
				}
			} else if out.State != "recovering" || len(p.writes) != 2 || p.masks != before {
				t.Fatal("换卡后原卡恢复机会丢失", out.State, len(p.writes), p.masks)
			}
		})
	}
}

func TestRadioCardsRejectedDoesNotClaimMatchingEdit(t *testing.T) {
	p := testPhone(t)
	s := p.server()
	ticket := selectedTicket(t, s, 2)
	p.intercept = func(line string) string {
		if strings.HasPrefix(line, "SET ") {
			p.masks[1] ^= radioNR
			return "REJECTED"
		}
		return ""
	}
	v, err := s.radioPreference(t.Context(), "disable_nr", ticket)
	if err != nil || v.State != "conflict" || v.CanRestore || s.radioTrial.trial != nil || len(p.writes) != 0 || p.masks[1]&radioNR != 0 {
		t.Fatal("系统拒绝后仍对相同的外部编辑执行恢复", err, v.State, len(p.writes), p.masks)
	}
}

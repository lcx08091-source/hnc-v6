//go:build hnc_trial_lab

// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"hnc_httpd/internal/qmibands"
)

func TestTrialPrivateProtocol(t *testing.T) {
	p := journalPair(t)
	for _, line := range []string{"", p.line() + "\n", " " + p.line(), strings.ToUpper(p.line()), strings.Replace(p.line(), "528384", "-1", 1), strings.Replace(p.line(), "528384", "262144", 1), p.line() + " LEAK"} {
		if _, ok := parsePair(line); ok {
			t.Fatal("non-canonical frame")
		}
		if _, msg := preflight(line); msg == "" || strings.Contains(msg, p.token) {
			t.Fatal("preflight leak")
		}
	}
	for _, raw := range []string{"41", "42\n", "41 \n", "41x\n", "\n", "041\n"} {
		if confirm(strings.NewReader(raw), 1) {
			t.Fatal(raw)
		}
	}
	if !confirm(strings.NewReader("42\n"), 2) {
		t.Fatal("second slot")
	}
	p.active = 2
	if p.ready() {
		t.Fatal("default mismatch")
	}
	p.preferred = 2
	p.mask[1] |= 3
	if !p.ready() || p.temporary().mask != [2]int{528384, 4099} {
		t.Fatal("wrong bit or card")
	}
	if cache("5GSA,LTE_CA\n") != [2]string{"nr", "lte"} || cache("NR_NSA,unknown") != [2]string{} || cache("NR,NR,NR") != [2]string{} {
		t.Fatal("ambiguous cache")
	}
	for _, state := range []string{"NA", "DOWN"} {
		p.link = state
		if p.ready() {
			t.Fatal("offline baseline")
		}
	}
	if strings.Contains(fmt.Sprintf("%+v", p), p.token) {
		t.Fatal("printable token")
	}
}

func TestTrialWindow(t *testing.T) {
	for _, name := range []string{"cancel", "late", "offline", "external", "swap", "peer", "location", "transient", "call", "lost-ack", "no-replay", "not-issued", "tamper", "stale"} {
		t.Run(name, func(t *testing.T) {
			db := openJournal(t, filepath.Join(t.TempDir(), "store"))
			synctest.Test(t, func(t *testing.T) {
				p := journalPair(t)
				p.active, p.preferred = 2, 2
				p.mask[0] |= 3
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				v := p
				e, err := db.start(p)
				if err != nil {
					t.Fatal(err)
				}
				reads, writes, drop, samples := 0, 0, 0, 0
				output := new(strings.Builder)
				c := controller{
					db:   db,
					say:  func(s string) { fmt.Fprintln(output, s) },
					rats: func(context.Context) [2]string { return [2]string{"nr", "lte"} },
					sample: func(context.Context) (qmibands.MappingSample, bool) {
						samples++
						return qmibands.MappingSample{Clients: p.temporary().slots([2]string{"nr", "lte"})}, true
					},
					phone: func(ctx context.Context, op, input string) string {
						if ctx.Err() != nil {
							t.Fatal("used canceled context")
						}
						switch op {
						case "drop":
							drop++
							if input != p.line()+"\n" {
								t.Fatal("wrong request")
							}
							if name == "late" {
								return "UNCERTAIN"
							}
							v = p.temporary()
							switch name {
							case "cancel":
								stop()
							case "swap":
								v.token = strings.Repeat("b", 64)
							case "external":
								v.mask[1] |= 1
							case "offline":
								v.link = "DOWN"
							case "peer":
								v.mask[0] ^= 1
							case "not-issued":
								return "CHANGED"
							}
							return "ACCEPTED"
						case "read":
							if name == "location" {
								return "LOCATION"
							}
							if name == "transient" && v.link == "UP" {
								v.link = "NA"
								return v.line()
							}
							if name == "transient" {
								tmp := v
								tmp.link = "UP"
								return tmp.line()
							}
							return v.line()
						case "verify":
							reads++
							if name == "late" && reads == 3 {
								v = p.temporary()
							}
							if name == "stale" && reads == 3 {
								v.token = strings.Repeat("b", 64)
							}
							return v.line()
						case "back":
							writes++
							if input != p.line()+"\n" || v.token != p.token || v.mask[1] != lte {
								t.Fatal("wrote from unsafe value")
							}
							if pending, err := db.load(); err != nil || !pending.attempted {
								t.Fatal("write not journaled")
							}
							if name == "no-replay" {
								return "UNCERTAIN"
							}
							if name == "call" && writes == 1 {
								return "CALL"
							}
							v.mask[1] = p.mask[1]
							if name == "lost-ack" {
								return "UNCERTAIN"
							}
							return "ACCEPTED"
						default:
							t.Fatalf("unexpected call %s", op)
						}
						return ""
					},
				}
				if name == "tamper" {
					if err := os.WriteFile(db.path, []byte("damaged"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				_, seen, issued := c.change(ctx, e)
				if name == "tamper" || name == "not-issued" {
					if issued || name == "tamper" && drop != 0 || writes != 0 {
						t.Fatal("operation should not be owned")
					}
					return
				}
				if !issued || drop != 1 {
					t.Fatal("missing change")
				}
				if name == "transient" && !seen {
					t.Fatal("reconnection missed")
				}
				if name == "offline" && (seen || samples != 0) {
					t.Fatal("sampled offline")
				}
				if (name == "location" || name == "cancel" || name == "late") && seen {
					t.Fatal("invalid observation")
				}
				result, ok := c.recover(e, !seen)
				if strings.Contains(output.String(), p.token) || strings.Contains(output.String(), fmt.Sprint(p.mask[0])) {
					t.Fatal("secret output")
				}
				switch name {
				case "external", "swap", "peer", "stale":
					if ok || absent(db.path) {
						t.Fatal("conflict not retained")
					}
					if name == "peer" {
						if writes != 1 || v.mask[0] == p.mask[0] || v.mask[1] != p.mask[1] {
							t.Fatal("touched peer or skipped owned card")
						}
					} else if name != "stale" && writes != 0 {
						t.Fatal("overwrote external edit")
					}
					return
				case "call", "no-replay":
					if ok || writes != 1 {
						t.Fatal("unsafe first retry")
					}
					e, err = db.load()
					if err != nil || e.attempted != (name == "no-replay") {
						t.Fatal("dispatch state lost")
					}
					result, ok = c.recover(e, true)
					if name == "no-replay" {
						if ok || writes != 1 || absent(db.path) {
							t.Fatal("ambiguous write replayed")
						}
						return
					}
					if writes != 2 {
						t.Fatal("pre-dispatch gate never reopened")
					}
				default:
					if writes != 1 {
						t.Fatalf("restored %d times", writes)
					}
				}
				if !ok || result.mask != p.mask || reads < 3 || !absent(db.path) {
					t.Fatal("failed to restore", name, reads)
				}
				if name == "offline" && (connected(result, p) || strings.Contains(output.String(), "数据连接已接通")) {
					t.Fatal("invented reconnect")
				}
			})
		})
	}
}

func TestObservationRejectsIncompleteEvidence(t *testing.T) {
	p := journalPair(t)
	for _, scenario := range []string{"stale", "missing", "one-sided", "changed", "unknown"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mid := p.temporary()
				n := 0
				c := controller{
					say: func(string) {},
					phone: func(context.Context, string, string) string {
						n++
						if scenario == "changed" && n > 1 {
							return p.line()
						}
						return mid.line()
					},
					rats: func(context.Context) [2]string {
						if scenario == "stale" {
							return [2]string{"nr", "nr"}
						}
						if scenario == "unknown" {
							return [2]string{"lte", ""}
						}
						return [2]string{"lte", "nr"}
					},
					sample: func(context.Context) (qmibands.MappingSample, bool) {
						if scenario == "one-sided" {
							return qmibands.MappingSample{}, true
						}
						return qmibands.MappingSample{Clients: mid.slots([2]string{"lte", "nr"})}, scenario != "missing"
					},
				}
				ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
				defer cancel()
				if _, ok := c.observe(ctx, mid); ok {
					t.Fatal("inconsistent observation")
				}
			})
		})
	}
}

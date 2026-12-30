package main

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestLeashActorRejectsUnverifiedState(t *testing.T) {
	for _, mode := range []string{"foreign", "ack-only", "stale", "same-index", "script", "swapped", "foreign-split"} {
		t.Run(mode, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			actor := NewDataplaneActor()
			defer actor.Close()
			writes, idx := 0, 9
			stale, missing := false, true
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				h.ifaceIndex = func(name string) (int, error) {
					if name == "wlan2" {
						return idx, nil
					}
					return 0, errors.New("absent")
				}
				h.ownedRoot = func(dir, dev string, ifindex int) bool {
					return mode != "foreign" && !stale && dev == "wlan2" && ifindex == idx
				}
				h.openSocket = func() (int, error) {
					if mode == "script" {
						return -1, errors.New("unsupported")
					}
					return 42, nil
				}
				h.closeSocket = func(int) {}
				h.applyBatchOnSock = func(_ int, msgs [][]byte) (int, error) {
					writes++
					if mode != "ack-only" {
						missing = false
					}
					return len(msgs), nil
				}
				h.acquireLock = func(string, string) (func(), error) {
					if mode == "swapped" {
						writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan3\n")
					}
					return func() {}, nil
				}
				h.resolveBin = func(string) string { return "mock-tc" }
				h.runTier3Cmd = func(string, []string, []byte) error { writes++; return nil }
			})
			origSend := sendLeashNativeBatch
			sendLeashNativeBatch = getDPTierHooks().applyBatchOnSock
			t.Cleanup(func() { sendLeashNativeBatch = origSend })
			old := inspectV6SpecialClass
			t.Cleanup(func() { inspectV6SpecialClass = old })
			inspectV6SpecialClass = func(_ string, dev string, i, fd int, spec v6SpecialClassSpec) (v6SpecialState, error) {
				st := v6SpecialState{}
				if mode == "foreign" || stale || dev != "wlan2" || i != idx {
					return st, errors.New("unowned generation")
				}
				st.def.RateBps, st.def.CeilBps = DefaultHTBRootRateBps, DefaultHTBRootRateBps
				if mode == "foreign-split" {
					st.def.RateBps = kbpsToBytesPerSec(5000)
				}
				if !missing {
					st.target = activeMockLeash(spec, 1500)
				}
				return st, nil
			}
			call := func() error { return applyUpdateLeashOnActor(actor, dir, 0, 1500) }
			err := call()
			if mode == "stale" || mode == "same-index" {
				if err != nil || writes != 1 || actor.Status().UpdateLeashKbps != 1500 {
					t.Fatalf("initial apply failed: %v writes=%d", err, writes)
				}
				if err = call(); err != nil || writes != 1 {
					t.Fatalf("duplicate apply: %v writes=%d", err, writes)
				}
				if mode == "same-index" {
					missing = true
					if err = call(); err != nil || writes != 2 {
						t.Fatalf("missing class hidden by stale digest: %v writes=%d", err, writes)
					}
					return
				}
				stale = true
				err = call()
			}
			if err == nil || actor.Status().UpdateLeashKbps != 0 {
				t.Fatalf("unverified operation was published: err=%v writes=%d kbps=%d", err, writes, actor.Status().UpdateLeashKbps)
			}
			if (mode == "foreign" || mode == "foreign-split" || mode == "swapped") && writes != 0 || mode == "stale" && writes != 1 {
				t.Fatalf("unsafe writes=%d", writes)
			}
		})
	}
}
func activeMockLeash(spec v6SpecialClassSpec, kbps int) v6SpecialSlot {
	return v6SpecialSlot{class: HTBClassStat{HandleRaw: spec.classID, ParentRaw: 0x10001, RateBps: kbpsToBytesPerSec(kbps), CeilBps: kbpsToBytesPerSec(kbps), Prio: 7}, leafHandle: spec.leafHandle, leafKind: "fq_codel", all: true, ipv6: true}
}

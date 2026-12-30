package main

import (
	"testing"
	"time"
)

func TestExpressUnknownDeviceBackgroundState(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		name, state, status, mode string
		review, fullspeed         bool
	}{
		{"idle", expressStateIdle, "idle", "off", false, true},
		{"startupReview", expressStateIdle, "idle", "off", true, false},
		{"active", expressStateActive, "verified", "full", false, false},
		{"downOnly", expressStateActive, "partial", "down_only", false, false},
		{"cooldown", expressStateCooldown, "verified", "full", false, false},
		{"releasing", expressStateIdle, "pending_sync", "", false, false},
		{"cleanupFailed", expressStateIdle, "failed", "", false, false},
		{"released", expressStateIdle, "verified", "off", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newVectorExpressEngine(nil)
			e.state, e.dpStatus, e.dpMode = tc.state, tc.status, tc.mode
			if tc.state != expressStateIdle {
				e.lastApplied.Active, e.lastApplied.BgPoolCeilPct = true, 85
			}
			if tc.review {
				e.dpCheckAfter = now
			}
			e.mu.Lock()
			snap := e.buildSnapshotLocked(now)
			e.mu.Unlock()
			for _, s := range []map[string]any{snap, e.ReadOnlySnapshot(now)} {
				if s["unknown_devices_fullspeed"] != tc.fullspeed {
					t.Fatalf("unexpected background state: %+v", s)
				}
			}
		})
	}
}

// 验证共享保底的补偿证据以及内核回读判定。独立类原有的上限相同，
// 不能仅凭相同的 ceil 复用证据或跳过下一次下发。
func TestExpressAndLeashSharedProof(t *testing.T) {
	for _, kbps := range []int{1000, 10000, 1000000} {
		root, bg := kbpsToBytesPerSec(kbps), kbpsToBytesPerSec(kbps*85/100)
		side := expressSide{
			enable: true, root: root, bg: bg,
			spec: v6SpecialClassSpec{classID: 0x18010, leafHandle: v6ExpressLeafDown},
			before: v6SpecialState{
				root: HTBClassStat{RateBps: root, CeilBps: root},
				def:  HTBClassStat{RateBps: htbSharedRate, CeilBps: DefaultHTBRootRateBps, Prio: 3},
			},
		}
		leash := newLeashSide("wlan2", 5, 1500)
		leash.shared = true
		for _, fd := range []int{-1, 42} {
			quick, update := side.newClassProof(fd), leash.newClassProof()
			for _, proof := range []v6SpecialSlot{quick, update} {
				c := proof.class
				if c.RateBps != 64 || !proof.matchesUnfinished(c, 0, "") {
					t.Fatalf("fd=%d, inexact floor in proof: %+v", fd, proof)
				}
				c.RateBps++
				if proof.matchesUnfinished(c, 0, "") {
					t.Fatal("changed guarantee reused for recovery")
				}
			}
			quick.leafHandle, quick.leafKind, quick.ipv4, quick.ipv6 = side.spec.leafHandle, "fq_codel", true, true
			update.leafHandle, update.leafKind, update.ipv4, update.ipv6 = leash.spec.leafHandle, "fq_codel", true, true
			st := side.before
			st.target, st.def.CeilBps, st.def.Prio = quick, bg, 7
			if !side.satisfied(st) || !leash.matches(update, "fq_codel") || update.class.CeilBps != kbpsToBytesPerSec(1500) {
				t.Fatalf("missing shared state: %+v %+v", st, update)
			}
			st.target.class.RateBps = htbExpressGuarantee(root)
			update.class.RateBps = update.class.CeilBps
			if side.satisfied(st) || leash.matches(update, "fq_codel") {
				t.Fatal("accepted independent rate under shared budget")
			}
			st.target, st.def.Prio = quick, 3
			if side.satisfied(st) {
				t.Fatal("accepted wrong background priority")
			}
			st.def.Prio, st.def.RateBps = 7, bg
			if side.satisfied(st) {
				t.Fatal("accepted background rate equal to ceiling under shared budget")
			}
		}
	}
}

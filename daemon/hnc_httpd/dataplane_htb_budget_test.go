//go:build linux || android

package main

import (
	"encoding/binary"
	"testing"
)

func TestGlobalBudget621LimitsCombinedGuarantees(t *testing.T) {
	// 10 Mbit/s root plus a 20 Mbit/s leaf and the default 1 Gbit/s class.
	// None of the configured ceilings must change.
	root := kbpsToBytesPerSec(10_000)
	classes := map[string]HTBClassStat{}
	for _, minor := range []uint16{0x92, rtnlDefMinor} {
		h := rtnlHtbRootMaj | uint32(minor)
		ceiling := kbpsToBytesPerSec(20_000)
		prio, quantum := uint32(3), uint32(60000)
		if minor == rtnlDefMinor {
			ceiling = DefaultHTBRootRateBps
			prio, quantum = 0, 200000
		}
		classes[formatTCHandle(h)] = HTBClassStat{
			HandleRaw: h, ParentRaw: rtnlHtbRootCls, RateBps: ceiling, CeilBps: ceiling,
			Buffer: 3001, CBuffer: 3001, Quantum: quantum, Prio: prio,
		}
	}
	if err := verifyHTBBudget(classes, root); err == nil {
		t.Fatal("full-rate children incorrectly reported as shaped")
	}
	for k, c := range classes {
		next, change := htbBudgetClass(c, root, 15.625)
		if !change || next.CeilBps != c.CeilBps || next.RateBps != 64 || next.CBuffer != c.CBuffer ||
			next.Buffer != tcCalcXmitTime(64, 1600, 15.625) || next.Prio != 3 || next.Quantum != 60000 {
			t.Fatalf("child %s: %+v", k, next)
		}
		if _, change := htbBudgetClass(next, root, 15.625); change {
			t.Fatal("duplicate child rewrite")
		}
		msg := htbBudgetMessage(123, next, 5, 15.625)
		// RTM_NEWTCLASS with change semantics must never recreate a deleted class.
		if binary.LittleEndian.Uint16(msg[6:8])&(rtnlFCreate|rtnlFReplace) != 0 {
			t.Fatal("unexpected create/replace flag")
		}
		decoded, err := parseTCClassDumpMsgs(msg, 5)
		if err != nil {
			t.Fatal(err)
		}
		stat, ok := decoded[k]
		if !ok || stat.HandleRaw != c.HandleRaw || stat.ParentRaw != c.ParentRaw || stat.RateBps != 64 ||
			stat.CeilBps != c.CeilBps || stat.Buffer != next.Buffer || stat.CBuffer != c.CBuffer ||
			stat.Prio != next.Prio || stat.Quantum != next.Quantum {
			t.Fatalf("class encoding: %+v", stat)
		}
		restored, change := htbBudgetClass(next, DefaultHTBRootRateBps, 15.625)
		if !change || restored != c {
			t.Fatalf("reset %s: %+v", k, restored)
		}
		classes[k] = next
	}
	if err := verifyHTBBudget(classes, root); err != nil {
		t.Fatal(err)
	}
	// An explicit, nonstandard split must not silently be flattened.
	custom := classes["1:92"]
	custom.RateBps = 100000
	if _, change := htbBudgetClass(custom, root, 15.625); change {
		t.Fatal("modified custom guarantee")
	}
	if _, change := htbBudgetClass(custom, DefaultHTBRootRateBps, 15.625); change {
		t.Fatal("modified custom reset")
	}
}

func TestGlobalBudget621LowestRateAndChildren(t *testing.T) {
	root := kbpsToBytesPerSec(64)
	classes := map[string]HTBClassStat{}
	for mid := 1; mid <= 100; mid++ {
		minor := uint16(rtnlDefMinor)
		if mid < 100 {
			var err error
			minor, err = htbClassMinorForMid(mid)
			if err != nil {
				t.Fatal(err)
			}
		}
		h := rtnlHtbRootMaj | uint32(minor)
		rate, burst := htbChildTerms(root, 125000, 125000, 8192)
		if rate != 64 || burst != 1600 {
			t.Fatalf("terms %d %d", rate, burst)
		}
		classes[formatTCHandle(h)] = HTBClassStat{ParentRaw: rtnlHtbRootCls, HandleRaw: h, RateBps: rate, CeilBps: 125000}
	}
	if len(classes) != 100 {
		t.Fatal("missing device slots")
	}
	if err := verifyHTBBudget(classes, root); err != nil {
		t.Fatal(err)
	}
	classes["1:a012"] = HTBClassStat{ParentRaw: rtnlHtbRootMaj | 2, HandleRaw: rtnlHtbRootMaj | 0xa012, RateBps: root, CeilBps: root}
	if err := verifyHTBBudget(classes, root); err == nil {
		t.Fatal("nested commitment not counted")
	}
	if rate, burst := htbChildTerms(DefaultHTBRootRateBps, 125000, 125000, 8192); rate != 125000 || burst != 8192 {
		t.Fatal("changed standalone device terms")
	}
	if rate, _ := htbChildTerms(root, 31, 31, 4096); rate != 31 {
		t.Fatal("increased a very low limit")
	}
}

func TestDeviceBudget621FollowsSharedDefault(t *testing.T) {
	const rate, burst = 1500000, 24576
	def := HTBClassStat{RateBps: DefaultHTBRootRateBps, CeilBps: DefaultHTBRootRateBps}
	root := kbpsToBytesPerSec(2500000)
	if r, b := htbDeviceTerms(root, def, rate, rate, burst); r != rate || b != burst {
		t.Fatalf("standalone background on 2.5 Gbit: rate=%d burst=%d", r, b)
	}
	def.RateBps = htbSharedRate
	if r, b := htbDeviceTerms(root, def, rate, rate, burst); r != htbSharedRate || b != htbSharedBurst {
		t.Fatalf("shared background on same root: rate=%d burst=%d", r, b)
	}
	if r, b := htbDeviceTerms(root, def, rate/2, rate, burst); r != rate/2 || b != burst {
		t.Fatalf("reserved allocation: rate=%d burst=%d", r, b)
	}
}

//go:build linux || android

package main

import (
	"strings"
	"testing"
)

func TestSharedSpecialClassEncoding(t *testing.T) {
	const idx = 4
	const tick = 15.625
	root, bg := kbpsToBytesPerSec(10000), kbpsToBytesPerSec(8500)
	decode := func(msg []byte, id string, rate, ceil uint64, prio uint32) {
		t.Helper()
		parsed, err := parseTCClassDumpMsgs(msg, idx)
		if err != nil {
			t.Fatal(err)
		}
		c := parsed[id]
		if c.ParentRaw != rtnlHtbRootCls || c.RateBps != rate || c.CeilBps != ceil || c.Prio != prio || c.CBuffer == 0 ||
			rate == htbSharedRate && c.Buffer != tcCalcXmitTime(rate, htbSharedBurst, tick) {
			t.Fatalf("unexpected %s terms %+v", id, c)
		}
	}
	for _, up := range []bool{false, true} {
		exp := buildVectorExpressUpsertBatch(idx, up, root, bg, v6ExpressDefaultMark, v6SpecialFilterMask, tick, true)
		decode(exp[0], "1:8010", htbSharedRate, root, 0)
		decode(exp[4], "1:9999", htbSharedRate, bg, 7)
		reset := buildVectorExpressRemoveBatch(idx, up, root, v6ExpressDefaultMark, v6SpecialFilterMask, tick, true)
		decode(reset[len(reset)-1], "1:9999", htbSharedRate, DefaultHTBRootRateBps, 3)
		full := buildVectorExpressRemoveBatch(idx, up, DefaultHTBRootRateBps, v6ExpressDefaultMark, v6SpecialFilterMask, tick, false)
		decode(full[len(full)-1], "1:9999", DefaultHTBRootRateBps, DefaultHTBRootRateBps, 0)
		leash := buildUpdateLeashUpsertBatch(idx, up, bg, v6LeashDefaultMark, v6SpecialFilterMask, tick, true)
		decode(leash[0], "1:9990", htbSharedRate, bg, 7)
	}
	lines := buildTier3VectorExpressBatchLines("wlan2", false, true, false, false, v6ExpressDefaultMark, v6SpecialFilterMask, 8500, 10000, 0)
	leash := buildTier3UpdateLeashBatchLines("wlan2", false, true, v6LeashDefaultMark, v6SpecialFilterMask, 1500)
	for _, tt := range []struct{ line, terms string }{
		{lines[0], "htb rate 512bit ceil 10000kbit prio 0 quantum 1514"},
		{lines[4], "htb rate 512bit ceil 8500kbit prio 7"},
		{leash[0], "htb rate 512bit ceil 1500kbit burst 1600b cburst 16k prio 7 quantum 1514"},
	} {
		got := sharedSpecialClassLine(tt.line)
		if !strings.Contains(got, tt.terms) || strings.Count(got, " burst 1600b") != 1 || strings.Count(got, " cburst ") != 1 || strings.Count(got, " quantum ") != 1 || sharedSpecialClassLine(got) != got {
			t.Fatalf("unexpected terms %s", got)
		}
	}
	if sharedSpecialClassLine(lines[1]) != lines[1] {
		t.Fatal("modified leaf")
	}
}

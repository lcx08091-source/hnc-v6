//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestHTBMarkerDoesNotFollowSymlinks(t *testing.T) {
	d := setupNativeTierTestEnv(t, "wlan2")
	writeFileT(t, filepath.Join(d, "run", "tc_ifindex_wlan2"), "11\n")
	writeFileT(t, filepath.Join(d, "run", "external"), "wlan2\n")
	if err := os.Symlink("external", filepath.Join(d, "run", "tc_root_owned_wlan2")); err != nil {
		t.Fatal(err)
	}
	if matchesHTBMarker(d, "wlan2", 11, rtnlTcHRoot) {
		t.Fatal("symlink granted full HTB ownership")
	}
}

func TestHTBBatchFailedDiscoveryMustNotSend(t *testing.T) {
	origQ, origSend := nlBatchDumpQdiscsFn, nlBatchSendAckFn
	t.Cleanup(func() { nlBatchDumpQdiscsFn, nlBatchSendAckFn = origQ, origSend })
	for _, tt := range []struct {
		name string
		dump []rtnlQdiscBrief
		err  error
	}{
		{"incomplete", nil, errors.New("dump interrupted")},
		{"empty", nil, nil},
		{"foreign", []rtnlQdiscBrief{{ifIndex: 9, kind: "cake", handle: rtnlHtbRootMaj, parent: rtnlTcHRoot}}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nlBatchDumpQdiscsFn = func(int, int) ([]rtnlQdiscBrief, error) { return tt.dump, tt.err }
			sent := 0
			nlBatchSendAckFn = func(int, []byte, uint32) error { sent++; return nil }
			batch := [][]byte{buildHTBClassUpsertMsg(8, 9, rtnlHtbRootCls, 0x10005, 1250000, 1250000, 0, 0, 1514, 3, pschedDefaultTickUsec)}
			n, e := nlApplyBatchWithFWFallbackOnSocket(-1, batch)
			if e == nil || n != 0 || sent != 0 {
				t.Fatalf("unsafe send: n=%d send=%d err=%v", n, sent, e)
			}
		})
	}
}

func mockOwnedHTBLinks(t *testing.T, indices ...int) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	prev := nlOwnedIfaceName
	t.Cleanup(func() { nlOwnedIfaceName = prev })
	names := map[int]string{}
	for _, idx := range indices {
		name := "wlan" + strconv.Itoa(idx)
		names[idx] = name
		writeFileT(t, filepath.Join(dir, "run", "tc_ifindex_"+name), strconv.Itoa(idx))
		writeFileT(t, filepath.Join(dir, "run", "tc_root_owned_"+name), name)
	}
	nlOwnedIfaceName = func(idx int) (string, error) {
		if name, ok := names[idx]; ok {
			return name, nil
		}
		return "", errors.New("test interface missing")
	}
	return dir
}

func mockHTBRootQdiscs(idx int) []rtnlQdiscBrief {
	return []rtnlQdiscBrief{{ifIndex: idx, kind: "htb", handle: rtnlHtbRootMaj, parent: rtnlTcHRoot, defaultMinor: rtnlDefMinor}}
}
func mockHTBRootClasses() map[string]HTBClassStat {
	return map[string]HTBClassStat{
		"1:1":    {ClassID: "1:1", ParentRaw: rtnlTcHRoot, HandleRaw: rtnlHtbRootCls, RateBps: 1250000, CeilBps: 1250000},
		"1:9999": {ClassID: "1:9999", ParentRaw: rtnlHtbRootCls, HandleRaw: rtnlHtbRootMaj | rtnlDefMinor, RateBps: 625000, CeilBps: 625000},
	}
}

func TestHTBDefaultMinorMessage(t *testing.T) {
	for _, want := range []uint16{rtnlDefMinor, 0x5555, 0} {
		var qs []rtnlQdiscBrief
		if _, e := parseQdiscBriefChunkWithSeq(buildHTBRootQdiscMsg(45, 9, want), 45, 9, &qs); e != nil || len(qs) != 1 || qs[0].defaultMinor != uint32(want) {
			t.Fatalf("HTB default minor %x: %+v %v", want, qs, e)
		}
	}
}

func TestHTBRootChecksDefaultClassAndLeaf(t *testing.T) {
	dir := mockOwnedHTBLinks(t, 9)
	for _, mode := range []string{"missing-default-id", "wrong-default-id", "wrong-parent", "foreign-leaf", "alternate-in-use", "shared-default", "primary", "secondary", "kernel"} {
		t.Run(mode, func(t *testing.T) {
			cs := mockHTBRootClasses()
			qs := mockHTBRootQdiscs(9)
			def := cs["1:9999"]
			leaf := rtnlQdiscBrief{ifIndex: 9, kind: "fq_codel", parent: def.HandleRaw, handle: 0x99990000}
			valid := false
			switch mode {
			case "missing-default-id":
				qs[0].defaultMinor = 0
			case "wrong-default-id":
				qs[0].defaultMinor = 0x100
			case "wrong-parent":
				def.ParentRaw = 0x10012
				cs["1:9999"] = def
			case "foreign-leaf":
				leaf.handle = 0x550000
			case "alternate-in-use":
				qs = append(qs, rtnlQdiscBrief{ifIndex: 9, parent: 0x10003, handle: 0x79990000, kind: "fq_codel"})
			case "shared-default":
				cs["1:9"] = HTBClassStat{ParentRaw: def.HandleRaw, HandleRaw: 0x10009}
			case "primary":
				valid = true
			case "secondary":
				leaf.handle = 0x79990000
				valid = true
			case "kernel":
				leaf.handle = 0
				leaf.kind = "pfifo"
				valid = true
			}
			state, err := inspectOwnedHTBRoot(dir, 9, rtnlDefMinor, append(qs, leaf), cs)
			if (err == nil) != valid {
				t.Fatalf("inspection: %+v err=%v", state, err)
			}
		})
	}
}

func TestHTBBatchRequiresAllRootsAndConfirmsRepair(t *testing.T) {
	dir := mockOwnedHTBLinks(t, 9, 10)
	q, c, s, u := nlBatchDumpQdiscsFn, nlBatchDumpClassesFn, nlBatchSendAckFn, nlBatchEnsureHTBRootFn
	t.Cleanup(func() {
		nlBatchDumpQdiscsFn, nlBatchDumpClassesFn, nlBatchSendAckFn, nlBatchEnsureHTBRootFn = q, c, s, u
	})
	for _, mode := range []string{"second-unknown", "class-dump-failed", "ensure-failed", "false-ack"} {
		t.Run(mode, func(t *testing.T) {
			nlBatchDumpQdiscsFn = func(_ int, idx int) ([]rtnlQdiscBrief, error) {
				if idx == 10 && mode == "second-unknown" {
					return nil, nil
				}
				return mockHTBRootQdiscs(idx), nil
			}
			nlBatchDumpClassesFn = func(_ int, idx int) (map[string]HTBClassStat, error) {
				if mode == "class-dump-failed" {
					return nil, errors.New("bad class dump")
				}
				cs := mockHTBRootClasses()
				if idx == 9 {
					delete(cs, "1:9999")
				}
				return cs, nil
			}
			sent, repairs := 0, 0
			nlBatchSendAckFn = func(int, []byte, uint32) error { sent++; return nil }
			nlBatchEnsureHTBRootFn = func(_ string, _ int, _ int, _ uint16, _ uint64) error {
				repairs++
				if mode == "ensure-failed" {
					return errors.New("cannot create missing class")
				}
				return nil
			}
			var batch [][]byte
			for _, idx := range []int{9, 10} {
				batch = append(batch, buildHTBClassUpsertMsg(uint32(idx), idx, rtnlHtbRootCls, 0x10005, 1250000, 1250000, 0, 0, 1514, 3, pschedDefaultTickUsec))
			}
			n, err := nlApplyOwnedBatchOnSocket(dir, -1, batch)
			wantRepairs := 0
			if mode == "ensure-failed" || mode == "false-ack" {
				wantRepairs = 1
			}
			if err == nil || n != 0 || sent != 0 || repairs != wantRepairs {
				t.Fatalf("repair=%d send=%d n=%d err=%v", repairs, sent, n, err)
			}
		})
	}
}

func TestHTBRootRepairPreservesCapAndChecksRate(t *testing.T) {
	dir := mockOwnedHTBLinks(t, 9)
	q, c, s := nlBatchDumpQdiscsFn, nlBatchDumpClassesFn, nlBatchSendAckFn
	t.Cleanup(func() { nlBatchDumpQdiscsFn, nlBatchDumpClassesFn, nlBatchSendAckFn = q, c, s })
	nlBatchDumpQdiscsFn = func(_ int, idx int) ([]rtnlQdiscBrief, error) {
		return append(mockHTBRootQdiscs(idx), rtnlQdiscBrief{ifIndex: 9, kind: "fq_codel", parent: 0x19999, handle: 0x99990000}), nil
	}
	nlBatchDumpClassesFn = func(int, int) (map[string]HTBClassStat, error) { return mockHTBRootClasses(), nil }
	sent := 0
	nlBatchSendAckFn = func(int, []byte, uint32) error { sent++; return nil }
	if err := ensureMissingHTBClasses(dir, -1, 9, rtnlDefMinor, DefaultHTBRootRateBps); err != nil || sent != 0 {
		t.Fatalf("recovery changed existing caps: %d %v", sent, err)
	}
	if err := reconcileOwnedHTBRoot(globalShaperProfile{dir: dir}, -1, 9, rtnlDefMinor, DefaultHTBRootRateBps, true); err == nil || sent != 2 {
		t.Fatalf("root ack accepted without readback: %d %v", sent, err)
	}
}

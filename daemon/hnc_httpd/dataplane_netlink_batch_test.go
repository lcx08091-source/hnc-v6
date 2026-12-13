//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"testing"
)

func TestTCBatchCompatErrorsReachCaller(t *testing.T) {
	orig := nlBatchSendAckFn
	t.Cleanup(func() { nlBatchSendAckFn = orig })
	b := buildUpdateLeashUpsertBatch(9, false, 250000, 0x3000000, 0x3000000, pschedDefaultTickUsec)
	off := buildPfifoScaledLeafMsg(rtnlNextSeq(), 9, 0x19990, v6LeashLeafDown, 250000)
	del := buildUpdateLeashRemoveBatch(9, false, 0x3000000, 0x3000000)[0]
	for _, tc := range []struct {
		name     string
		msgs     [][]byte
		causes   []error
		want     error
		wantSent int
		cont     bool
	}{
		{"split second denied", b[2:3], []error{syscall.EINVAL, nil, syscall.EPERM}, syscall.EPERM, 1, false},
		{"split first denied", b[2:3], []error{syscall.EINVAL, syscall.EPERM}, syscall.EPERM, 0, false},
		{"explicit v6 denied", b[3:], []error{syscall.EPERM}, syscall.EPERM, 0, false},
		{"permission not compatibility", b[2:3], []error{syscall.EACCES}, syscall.EACCES, 0, false},
		{"timeout not compatibility", b[1:2], []error{syscall.ETIMEDOUT}, syscall.ETIMEDOUT, 0, false},
		{"all aqm rejected", b[1:2], []error{syscall.ENOENT, syscall.ENOENT, syscall.ENOENT, syscall.EINVAL, syscall.EOPNOTSUPP}, syscall.EOPNOTSUPP, 0, false},
		{"off never enables aqm", [][]byte{off}, []error{syscall.ENOENT}, syscall.ENOENT, 0, false},
		{"delete bad arguments", [][]byte{del}, []error{syscall.EINVAL}, syscall.EINVAL, 0, false},
		{"delete absent", [][]byte{del}, []error{syscall.ENOENT}, nil, 0, false},
		{"partial best effort", b[1:3], []error{syscall.EPERM, nil}, syscall.EPERM, 1, true},
		{"stop failed parent", b[:2], []error{syscall.EINVAL}, syscall.EINVAL, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			nlBatchSendAckFn = func(int, []byte, uint32) error {
				calls++
				if calls > len(tc.causes) {
					return nil
				}
				if err := tc.causes[calls-1]; err != nil {
					return fmt.Errorf("ack: %w", err)
				}
				return nil
			}
			n, err := nlSendBatchWithCompatFallback(-1, tc.msgs, tc.cont)
			if n != tc.wantSent || !errors.Is(err, tc.want) || calls != len(tc.causes) {
				t.Fatalf("acknowledged=%d err=%v calls=%d; want %d %v %d", n, err, calls, tc.wantSent, tc.want, len(tc.causes))
			}
		})
	}
}

func TestTCBatchCompatMalformedStopsBeforeFirstWrite(t *testing.T) {
	orig := nlBatchSendAckFn
	t.Cleanup(func() { nlBatchSendAckFn = orig })
	calls := 0
	nlBatchSendAckFn = func(int, []byte, uint32) error { calls++; return nil }
	b := buildUpdateLeashUpsertBatch(9, false, 250000, 0x3000000, 0x3000000, pschedDefaultTickUsec)
	if _, err := nlSendBatchWithCompatFallback(-1, append(b, []byte{1}), true); err == nil || calls != 0 {
		t.Fatalf("malformed batch sent %d commands err=%v", calls, err)
	}
}

func TestTCBatchCompatPfifoByInterface(t *testing.T) {
	orig := nlBatchSendAckFn
	t.Cleanup(func() { nlBatchSendAckFn = orig })
	got := map[int]uint32{}
	nlBatchSendAckFn = func(_ int, m []byte, _ uint32) error {
		if binary.LittleEndian.Uint16(m[4:]) != rtnlNewQdisc {
			return nil
		}
		a, ok := readTCFilterAttrs(m[36:])
		if !ok {
			t.Fatal("malformed qdisc")
		}
		if rtnlCString(a[rtnlTcaKind]) != "pfifo" {
			return syscall.ENOENT
		}
		got[int(binary.LittleEndian.Uint32(m[20:]))] = a.u32(rtnlTcaOptions)
		return nil
	}
	down := buildUpdateLeashUpsertBatch(9, false, 125000, 0, 0, pschedDefaultTickUsec)
	up := buildUpdateLeashUpsertBatch(10, true, 12500000, 0, 0, pschedDefaultTickUsec)
	n, err := nlSendBatchWithCompatFallback(-1, append(down, up...), false)
	if err != nil || n != 4 || got[9] != 16 || got[10] != 256 {
		t.Fatalf("pfifo by link=%v n=%d err=%v", got, n, err)
	}
}

type tcBatchFixture struct {
	classes map[string]HTBClassStat
	leaves  []rtnlQdiscBrief
	filters []tcIngressFilter
	err     error
}

func leashReadbackFixture(proto uint16, leaf string, rate uint64) tcBatchFixture {
	f := tcIngressFilter{priority: 6, protocol: proto, kind: "fw", handle: 0x03000000, markMask: 0x03000000, classID: 0x19990}
	v6 := f
	v6.priority = 7
	v6.protocol = rtnlEthPIPv6
	return tcBatchFixture{
		classes: map[string]HTBClassStat{"1:9990": {ClassID: "1:9990", ParentRaw: 0x10001, HandleRaw: 0x19990, RateBps: rate, CeilBps: rate}},
		leaves:  []rtnlQdiscBrief{{ifIndex: 9, parent: 0x19990, handle: 0x99900000, kind: leaf}},
		filters: []tcIngressFilter{f, v6},
	}
}

// 两个独立快照，不根据发给内核的请求自动生成“成功”回包。
func installTCBatchFixtures(t *testing.T, before, after tcBatchFixture) {
	t.Helper()
	installTCBatchAt(t, before, after, 1)
	nlBatchSendAckFn = func(int, []byte, uint32) error { return nil }
}

func installTCBatchAt(t *testing.T, before, after tcBatchFixture, reads int) {
	t.Helper()
	q, c, f, s := nlBatchDumpQdiscsFn, nlBatchDumpClassesFn, nlBatchDumpFiltersFn, nlBatchSendAckFn
	t.Cleanup(func() { nlBatchDumpQdiscsFn, nlBatchDumpClassesFn, nlBatchDumpFiltersFn, nlBatchSendAckFn = q, c, f, s })
	read := 0
	which := func() tcBatchFixture {
		if read < reads {
			return before
		}
		return after
	}
	nlBatchDumpQdiscsFn = func(_ int, idx int) ([]rtnlQdiscBrief, error) {
		return append(mockHTBRootQdiscs(idx), which().leaves...), which().err
	}
	nlBatchDumpClassesFn = func(int, int) (map[string]HTBClassStat, error) {
		cs := mockHTBRootClasses()
		for k, v := range which().classes {
			cs[k] = v
		}
		return cs, which().err
	}
	nlBatchDumpFiltersFn = func(int, int, uint32) ([]tcIngressFilter, error) {
		v := which()
		read++
		return v.filters, v.err
	}
}

func TestTCBatchReadbackACKIsNotProof(t *testing.T) {
	initial := buildUpdateLeashUpsertBatch(9, false, 125000, 0x3000000, 0x3000000, pschedDefaultTickUsec)
	latest := buildUpdateLeashUpsertBatch(9, false, 250000, 0x3000000, 0x3000000, pschedDefaultTickUsec)
	b := append(initial, latest...)
	for _, test := range []struct {
		name   string
		change func(*tcBatchFixture)
		ok     bool
	}{
		{"final rate rounded", func(v *tcBatchFixture) {}, true},
		{"earlier rate", func(v *tcBatchFixture) { *v = leashReadbackFixture(rtnlEthPAll, "fq_codel", 125000) }, false},
		{"wrong ceil", func(v *tcBatchFixture) { c := v.classes["1:9990"]; c.CeilBps = 500000; v.classes[c.ClassID] = c }, false},
		{"wrong parent", func(v *tcBatchFixture) { c := v.classes["1:9990"]; c.ParentRaw = 0x10009; v.classes[c.ClassID] = c }, false},
		{"wrong leaf", func(v *tcBatchFixture) { v.leaves[0].kind = "sfq" }, false},
		{"no v6", func(v *tcBatchFixture) { v.filters = v.filters[:1] }, false},
		{"wrong mask", func(v *tcBatchFixture) { v.filters[0].markMask = 0xff000000 }, false},
		{"moved to other class", func(v *tcBatchFixture) { v.filters[1].classID = 0x10005 }, false},
		{"unexpected action", func(v *tcBatchFixture) { v.filters[0].hasActions = true }, false},
		{"duplicate", func(v *tcBatchFixture) { v.filters = append(v.filters, v.filters[0]) }, false},
		{"truncated", func(v *tcBatchFixture) { v.err = errors.New("dump interrupted") }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			after := leashReadbackFixture(rtnlEthPAll, "fq_codel", 249997)
			test.change(&after)
			installTCBatchFixtures(t, tcBatchFixture{}, after)
			n, err := nlSendVerifiedBatch(-1, b, false)
			if n != 6 || (err == nil) != test.ok {
				t.Fatalf("sent=%d err=%v", n, err)
			}
		})
	}
}

func TestTCBatchReadbackDeleteAndRecreate(t *testing.T) {
	remove := buildUpdateLeashRemoveBatch(9, false, 0x3000000, 0x3000000)
	replace := buildUpdateLeashUpsertBatch(9, false, 250000, 0x3000000, 0x3000000, pschedDefaultTickUsec)
	before := leashReadbackFixture(rtnlEthPIP, "fq", 100000)
	for _, test := range []struct {
		name   string
		target tcBatchFixture
		batch  [][]byte
		ok     bool
		sent   int
	}{
		{"removed", tcBatchFixture{}, remove, true, 4},
		{"stale fw", tcBatchFixture{filters: before.filters[1:]}, remove, false, 4},
		{"stale class", tcBatchFixture{classes: before.classes}, remove, false, 4},
		{"new", leashReadbackFixture(rtnlEthPAll, "fq_codel", 250000), append(remove, replace...), true, 8},
		{"still old", before, append(remove, replace...), false, 8},
	} {
		t.Run(test.name, func(t *testing.T) {
			installTCBatchFixtures(t, before, test.target)
			n, err := nlSendVerifiedBatch(-1, test.batch, false)
			if n != test.sent || (err == nil) != test.ok {
				t.Fatalf("sent=%d err=%v", n, err)
			}
		})
	}
}

func TestTCBatchReadbackU32DistinctSelectors(t *testing.T) {
	pair := func(src, dst string) []byte {
		msg, err := buildU32LANPairFilterMsg(rtnlNextSeq(), 9, 0x10000, 2, src, dst, 0x1fffe)
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	const a, b = "192.168.43.0/24", "172.19.0.0/16"
	first, second := pair(a, b), pair(b, a)
	var rows []tcIngressFilter
	for i, m := range [][]byte{first, second, pair("192.168.43.0/25", b)} {
		if _, err := parseTCFilterChunk(m, 0, 9, 0x10000, &rows); err != nil {
			t.Fatal(err)
		}
		rows[i].handle = uint32(0x80000800) + uint32(i)
	}
	for _, test := range []struct {
		name          string
		before, after []tcIngressFilter
		ok            bool
		sent          int
	}{
		{"both", nil, rows[:2], true, 2},
		{"already present", rows[:2], rows[:2], true, 0},
		{"one missing", nil, rows[:1], false, 2},
		{"wrong subnet mask", nil, rows[1:], false, 2},
		{"deleting stale exact handle", rows[:1], rows[:2], true, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			installTCBatchFixtures(t, tcBatchFixture{filters: test.before}, tcBatchFixture{filters: test.after})
			batch := [][]byte{first, second}
			if test.name == "deleting stale exact handle" {
				del := buildDelFilterMsg(rtnlNextSeq(), 9, 0x10000, rows[0].handle, 2, rtnlEthPIP, "u32")
				batch = append([][]byte{del}, batch...)
			}
			n, err := nlSendVerifiedBatch(-1, batch, false)
			if n != test.sent || (err == nil) != test.ok {
				t.Fatalf("sent=%d err=%v", n, err)
			}
		})
	}
}

func TestTCBatchUnsafeInputDoesNotSend(t *testing.T) {
	b := buildUpdateLeashUpsertBatch(9, false, 250000, 0x3000000, 0x3000000, pschedDefaultTickUsec)
	conflict := leashReadbackFixture(rtnlEthPAll, "fq_codel", 200000)
	conflict.filters[0].classID = 0x10005
	for _, test := range []struct {
		name   string
		before tcBatchFixture
		batch  [][]byte
	}{
		{"foreign", conflict, b},
		{"dump failure", tcBatchFixture{err: syscall.EACCES}, b},
		{"broad", tcBatchFixture{}, append(b, buildDelFilterMsg(1, 9, 0x10000, 0, 2, rtnlEthPIP, ""))},
		{"default class", tcBatchFixture{}, append(b, buildDelClassMsg(1, 9, 0x10001, 0x19999))},
	} {
		t.Run(test.name, func(t *testing.T) {
			installTCBatchFixtures(t, test.before, tcBatchFixture{})
			calls := 0
			nlBatchSendAckFn = func(int, []byte, uint32) error { calls++; return nil }
			n, err := nlSendVerifiedBatch(-1, test.batch, false)
			if err == nil || n != 0 || calls != 0 {
				t.Fatalf("unsafe writes=%d n=%d err=%v", calls, n, err)
			}
		})
	}
}

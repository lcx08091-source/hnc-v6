//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"strings"
	"syscall"
	"testing"
)

func TestSpecialFirstAddAckBoundToBatchAndClass(t *testing.T) {
	base := buildUpdateLeashUpsertBatch(9, false, 125000, 0x03000000, v6SpecialFilterMask, pschedDefaultTickUsec)
	add := exclusiveSpecialAdd(base[0])
	if !specialFirstAddAck(1, [][]byte{add}, 9, 0x19990) || binary.LittleEndian.Uint16(add[6:])&syscall.NLM_F_EXCL == 0 {
		t.Fatal("exclusive class addition not recognized")
	}
	for _, test := range []struct {
		name string
		n    int
		msgs [][]byte
		idx  int
		id   uint32
	}{
		{"no ACK", 0, [][]byte{add}, 9, 0x19990},
		{"preceding ACK", 1, [][]byte{base[2], add}, 9, 0x19990},
		{"replace", 1, base, 9, 0x19990},
		{"wrong interface", 1, [][]byte{add}, 8, 0x19990},
		{"wrong class", 1, [][]byte{add}, 9, 0x18010},
		{"short", 1, [][]byte{add[:28]}, 9, 0x19990},
		{"not class", 1, [][]byte{exclusiveSpecialAdd(base[2])}, 9, 0x19990},
	} {
		if specialFirstAddAck(test.n, test.msgs, test.idx, test.id) {
			t.Errorf("%s promoted an unrelated ACK", test.name)
		}
	}
}

func TestSpecialRecoveryScopeAndReadback(t *testing.T) {
	for _, mode := range []string{"initial", "teardown", "missing", "cold", "same-rate-foreign-leaf", "rate", "prio", "child", "inner", "root-fw", "signed", "generation", "unconfirmed", "send-denied"} {
		t.Run(mode, func(t *testing.T) {
			dir := mockOwnedHTBLinks(t, 9)
			spec := newLeashSide("wlan9", 9, 1500).spec
			proof := activeMockLeash(spec, 1500)
			c := proof.class
			c.ClassID = "1:9990"
			current := tcBatchFixture{classes: map[string]HTBClassStat{c.ClassID: c}}
			if mode != "teardown" {
				proof.all, proof.ipv6 = false, false
				proof.leafHandle, proof.leafKind = 0, ""
			}
			wantWrites, wantErr := 0, true
			switch mode {
			case "initial":
				wantWrites, wantErr = 1, false
			case "teardown", "same-rate-foreign-leaf":
				current.leaves = []rtnlQdiscBrief{{ifIndex: 9, parent: spec.classID, handle: spec.leafHandle, kind: "fq_codel"}}
				if mode == "teardown" {
					wantWrites, wantErr = 2, false
				}
			case "missing":
				delete(current.classes, c.ClassID)
				wantErr = false
			case "rate":
				c.RateBps--
				current.classes[c.ClassID] = c
			case "prio":
				c.Prio--
				current.classes[c.ClassID] = c
			case "child":
				current.classes["1:a001"] = HTBClassStat{HandleRaw: 0x1a001, ParentRaw: spec.classID}
			case "signed", "root-fw":
				target := spec.classID
				if mode == "root-fw" {
					target = 0x19999
				} else {
					wantErr = false
				}
				current.filters = []tcIngressFilter{{kind: "fw", priority: spec.prio4, protocol: rtnlEthPIP, classID: target, handle: spec.mark, markMask: spec.mask}}
			case "unconfirmed", "send-denied":
				wantWrites = 1
			}
			after := tcBatchFixture{}
			if mode == "unconfirmed" {
				after = current
			}
			installTCBatchAt(t, current, after, 2)
			base := nlBatchDumpFiltersFn
			nlBatchDumpFiltersFn = func(fd, idx int, parent uint32) ([]tcIngressFilter, error) {
				fs, err := base(fd, idx, parent)
				if parent == spec.classID {
					if mode == "inner" {
						return []tcIngressFilter{{kind: "u32", priority: 9}}, nil
					}
					return nil, err
				}
				return fs, err
			}
			if mode == "cold" {
				if _, err := inspectV6SpecialClass(dir, "wlan9", 9, 42, spec); err == nil {
					t.Fatal("cold orphan was claimed")
				}
				return
			}
			generationCalls := 0
			stable := func() bool { generationCalls++; return mode != "generation" || generationCalls == 1 }
			writes := 0
			err := cleanupInterruptedSpecial(dir, "wlan9", 9, 42, spec, proof, stable, func(msgs [][]byte, lines []string) error {
				if len(msgs) != len(lines) || len(lines) == 0 || lines[len(lines)-1] != "class del dev wlan9 parent 1:1 classid 1:9990" {
					t.Fatalf("unsafe cleanup: %v", lines)
				}
				for i, m := range msgs {
					op, e := decodeTCBatchOp(m)
					if e != nil || op.idx != 9 || !strings.Contains(lines[i], "1:9990") || (op.kind != rtnlDelTClass || op.handle != spec.classID) && (op.kind != rtnlDelQdisc || op.parent != spec.classID || op.handle != spec.leafHandle) {
						t.Fatalf("unexpected removal: %s %v", lines[i], e)
					}
					writes++
				}
				if mode == "send-denied" {
					return syscall.EPERM
				}
				return nil
			})
			if wantErr != (err != nil) || writes != wantWrites || mode == "send-denied" && !errors.Is(err, syscall.EPERM) {
				t.Fatalf("writes %d want %d, error %v wantErr %t", writes, wantWrites, err, wantErr)
			}
		})
	}
}

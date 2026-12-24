// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"strings"
	"testing"
)

// SHA-256 vectors calculated separately from the Go codec, over the GET
// message ID and sorted field bytes. A change in format breaks recovery.
func TestCellCodecRecoveryKey(t *testing.T) {
	for i, tc := range []struct {
		g      cellGoal
		msg    uint16
		fields map[byte][]byte
		want   string
	}{
		{cellGoal{"lte", 41, 40700, 503, -1}, 0xd7,
			map[byte][]byte{0x10: cellVector(t, "01f701fc9e")},
			"d903ecc8e040a39d004135f111a35d5d878c3cb16c417c3b90c922905c314f01"},
		{cellGoal{"lte", 41, 40700, 503, -1}, 0x15a,
			map[byte][]byte{0x10: cellVector(t, "01f701fc9e0000")},
			"02a85aa75c9607f531ea87789ee3e289fe9bc055dd8f2dbf87cc198bc8a41b76"},
		{cellGoal{"lte", 66, 66536, 0, -1}, 0x15a,
			map[byte][]byte{0x10: cellVector(t, "010000e8030100")},
			"cc7ab94cc94a8f75912a65578719cbeb2f55f490014d5f2a83011f623c7569db"},
		{cellGoal{"nr", 78, 630048, 1007, 1}, 0x10f,
			map[byte][]byte{0x11: cellVector(t, testCellN78), 0x10: {0, 0, 0, 0}},
			"666bd678e5ec6408207caa172df01e2019f6e33e6e58ebf231682575927cf84b"},
		{cellGoal{"nr", 41, 510030, -1, 1}, 0x10f,
			map[byte][]byte{0x12: cellVector(t, testCellN41), 0x10: {1, 0, 0, 0}},
			"df0b2c34ef7490a2ffe3fa13741e6268f3d54cc29156bcad253ab6ed49fdfad7"},
	} {
		tc.fields[2] = []byte{0, 0, 0, 0}
		intent, err := tc.g.expectedKey(tc.msg, []int{1, 3, 41, 66})
		if err != nil || intent != tc.want || cellPolicyKey(tc.msg, tc.fields) != tc.want {
			t.Fatalf("intent/readback mismatch %d", i)
		}
		for _, v := range tc.fields {
			for bit := range len(v) * 8 {
				v[bit/8] ^= 1 << (bit % 8)
				if key := cellPolicyKey(tc.msg, tc.fields); key == intent || key == "empty" {
					t.Fatalf("altered policy accepted %d", i)
				}
				v[bit/8] ^= 1 << (bit % 8)
			}
		}
		tc.fields[0xff] = nil
		if cellPolicyKey(tc.msg, tc.fields) != "unknown" {
			t.Fatalf("extra field accepted %d", i)
		}
	}
}

func TestCellCodecAlias(t *testing.T) {
	for i, tc := range []struct {
		band, channel int
		hw            []int
		safe          bool
	}{
		{1, 0, []int{1, 65}, false}, // B65 starts at 65536
		{1, 0, []int{1, 66}, true},
		{2, 899, []int{2, 66}, true},
		{2, 900, []int{2, 66}, false},  // B66 starts at 66436
		{3, 1799, []int{3, 66}, false}, // B66 ends at 67335
		{3, 1800, []int{3, 66}, true},
		{3, 1800, []int{3, 66, 67}, false},
		{41, 40700, []int{41, 106}, false}, // unknown high band
		{41, 40700, []int{41, 41}, false},
		{41, 40700, []int{3, 66}, false},
		{41, 40700, nil, false},
		{66, 66536, []int{66}, false},
	} {
		g := cellGoal{"lte", tc.band, tc.channel, 0, -1}
		key, err := g.expectedKey(0xd7, tc.hw)
		if (err == nil) != tc.safe || (len(key) == 64) != tc.safe {
			t.Errorf("D7 acceptance mismatch %d", i)
		}
		if _, err := g.expectedKey(0x15a, tc.hw); err != nil {
			t.Errorf("full GET rejected valid channel %d", i)
		}
	}
}

func TestCellCodecNoRecoveryKey(t *testing.T) {
	for i, tc := range []struct {
		msg    uint16
		fields map[byte][]byte
		want   string
	}{
		{0xd7, map[byte][]byte{0x10: {0}}, "empty"},
		{0x15a, map[byte][]byte{0x10: {0}}, "empty"},
		{0x10f, map[byte][]byte{0x10: {2, 0, 0, 0}}, "empty"},
		{0x10f, map[byte][]byte{}, "unknown"},
		{0xd7, map[byte][]byte{}, "unknown"},
		{0x15a, map[byte][]byte{}, "unknown"},
		{0x10f, map[byte][]byte{0x10: {2, 0, 0, 0}, 0x12: {0}}, "unknown"},
		{0xd7, map[byte][]byte{0x10: cellVector(t, "02f701fc9e0000fc9e")}, "other"},
		{0x10f, map[byte][]byte{0x10: {1, 0, 0, 0}, 0x12: cellVector(t, "024ec8070001000000209d090001000000")}, "other"},
		{0x10f, map[byte][]byte{0x10: {3, 0, 0, 0}, 0x13: cellVector(t, "01020000ef030200"+testCellN78[12:])}, "other"},
		{0x10f, map[byte][]byte{0x10: {4, 0, 0, 0}, 0x14: cellVector(t, "02"+strings.Repeat("00", 16)+"16")}, "other"},
		{0x10f, map[byte][]byte{0x10: {4, 0, 0, 0}, 0x14: cellVector(t, "02"+strings.Repeat("00", 16)+"15")}, "unknown"},
		{0x10f, map[byte][]byte{0x10: {3, 0, 0, 0}, 0x13: {1, 9}}, "unknown"},
		{0x10f, map[byte][]byte{0x10: {1, 0, 0, 0}, 0x11: cellVector(t, testCellN41)}, "unknown"},
		{0x10e, map[byte][]byte{0x10: {2, 0, 0, 0}}, "unknown"},
	} {
		tc.fields[2] = []byte{0, 0, 0, 0}
		if cellPolicyKey(tc.msg, tc.fields) != tc.want {
			t.Errorf("bad disposition %d", i)
		}
		delete(tc.fields, 2)
		if cellPolicyKey(tc.msg, tc.fields) != "unknown" {
			t.Errorf("missing status accepted %d", i)
		}
	}
	for _, msg := range []uint16{0, 0x34, 0xd8, 0x10e, 0xffff} {
		if id, p, err := cellClear(msg); err == nil || id != 0 || p != nil {
			t.Error("clear built for non-GET")
		}
	}
	for _, tc := range []struct {
		g   cellGoal
		msg uint16
	}{
		{cellGoal{"lte", 3, 1800, 0, -1}, 0x10f},
		{cellGoal{"nr", 78, 630048, 0, 1}, 0x15a},
		{cellGoal{"nr", 78, 630048, 1008, 1}, 0x10f},
		{cellGoal{"lte", 3, 1800, -1, -1}, 0xd7},
	} {
		if key, err := tc.g.expectedKey(tc.msg, []int{3}); err == nil || key != "" {
			t.Error("key built for invalid goal or mismatched GET")
		}
	}
}

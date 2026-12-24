// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Synthetic channels only. These vectors are fixed independently of the
// encoder, including the asymmetric GET/SET field IDs and little endian SCS.
const (
	testCellN78 = "ef0301000000209d0900" + // PCI 1007, 30 kHz, SSB 630048
		"00000000000000000020000000000000" + // just n78
		"00000000000000000000000000000000" +
		"00000000000000000000000000000000" +
		"00000000000000000000000000000000"
	testCellN41 = "014ec8070001000000" // one SSB 510030, 30 kHz
)

func cellVector(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal("bad fixture")
	}
	return b
}

func TestCellCodecSET(t *testing.T) {
	for i, tc := range []struct {
		goal  cellGoal
		msg   uint16
		set   string
		clear string
	}{
		{cellGoal{"lte", 1, 0, 0, -1}, 0xd8, "0107000100000000000010010001", "0101000010010001"},
		{cellGoal{"lte", 3, 1800, 503, -1}, 0xd8, "01070001f7010807000010010001", "0101000010010001"},
		{cellGoal{"lte", 66, 66536, 0, -1}, 0xd8, "010700010000e803010010010001", "0101000010010001"},
		{cellGoal{"nr", 78, 630048, 1007, 1}, 0x10e, "01040000000000104a00" + testCellN78, "01040002000000"},
		{cellGoal{"nr", 41, 510030, -1, 1}, 0x10e, "01040001000000110900" + testCellN41, "01040002000000"},
	} {
		for _, clear := range []bool{false, true} {
			id, payload, err := tc.goal.encode(clear)
			want := tc.set
			if clear {
				want = tc.clear
			}
			if err != nil || id != tc.msg || hex.EncodeToString(payload) != want {
				t.Errorf("wire mismatch %d clear=%t", i, clear)
			}
		}
		if data, err := json.Marshal(tc.goal); err != nil || string(data) != "{}" ||
			fmt.Sprint(tc.goal) != "[radio target]" || fmt.Sprintf("%#v", tc.goal) != "[radio target]" {
			t.Error("cell query leaked to JSON or diagnostics")
		}
	}
}

func TestCellCodecInput(t *testing.T) {
	for i, g := range []cellGoal{
		{}, {"LTE", 1, 0, 1, -1}, {"lte", 3, 1800, -1, -1}, {"lte", 3, 1800, 504, -1},
		{"lte", 3, 1800, 1, 1}, {"lte", 1, 1800, 1, -1}, {"lte", 29, 9700, 1, -1},
		{"lte", 66, 67200, 0, -1}, {"nr", 78, 630048, 1008, 1}, {"nr", 78, 630048, -2, 1},
		{"nr", 78, 630000, 1, 1}, {"nr", 78, 630048, 0, -1}, {"nr", 78, 630048, 0, 2},
		{"nr", 78, 630048, 0, 30}, {"nr", 41, 630048, -1, 1}, {"nr", 513, 630048, -1, 1},
		{"nr", 0, 630048, -1, 1}, {"nr", 78, 0, -1, 1}, {"nr", 78, -1, -1, 1},
	} {
		for _, clear := range []bool{false, true} {
			if id, p, err := g.encode(clear); err == nil || id != 0 || len(p) != 0 {
				t.Errorf("accepted invalid input %d clear=%t", i, clear)
			}
		}
	}
}

func TestCellCodecRaster(t *testing.T) {
	for i, p := range [][3]int{
		// Low range M=1,3,5. SSB may not be a nominal carrier centre.
		{1, 422410, 0}, {1, 422430, 0}, {1, 422450, 0}, {1, 433490, 0},
		{34, 403470, 0}, {38, 514590, 0}, {39, 382850, 0},
		{41, 499710, 0}, {41, 500190, 1}, {41, 537150, 1}, {41, 537390, 0},
		{77, 630048, 1}, {78, 620352, 1}, {78, 652992, 1}, {77, 679680, 1},
		{79, 694176, 1}, {79, 732576, 1}, {104, 874464, 1},
		{257, 2054683, 3}, {257, 2055259, 4}, {262, 2415259, 4},
	} {
		if !validSSB(p[0], p[1], p[2]) {
			t.Errorf("rejected valid SSB case %d", i)
		}
	}
	for i, p := range [][3]int{
		{1, 422400, 0}, {1, 422410, 1}, {1, 433510, 0},
		{38, 514610, 0}, {41, 499710, 1}, {41, 500210, 1}, {41, 537390, 1},
		{78, 620256, 1}, {78, 630047, 1}, {78, 653088, 1}, {78, 679680, 1},
		{79, 694272, 1}, {257, 2054683, 4}, {257, 2055259, 1}, {257, 2055547, 4},
	} {
		if validSSB(p[0], p[1], p[2]) {
			t.Errorf("accepted unsupported SSB case %d", i)
		}
	}
}

func TestCellCodecGET(t *testing.T) {
	lte := cellGoal{"lte", 41, 40700, 503, -1}
	high := cellGoal{"lte", 66, 66536, 0, -1}
	nr := cellGoal{"nr", 78, 630048, 1007, 1}
	freq := cellGoal{"nr", 41, 510030, -1, 1}
	otherBand := nr
	otherBand.Band = 77 // overlapping band, same SSB and PCI
	for i, tc := range []struct {
		goal cellGoal
		msg  uint16
		head string
		tail string
		want string
	}{
		{lte, 0xd7, "00", "", "empty"},
		{lte, 0xd7, "01f701fc9e", "", "target"},
		{lte, 0x15a, "01f701fc9e0000", "", "target"},
		{lte, 0xd7, "01f601fc9e", "", "other"},
		{lte, 0xd7, "02f701fc9e0000fc9e", "", "other"},
		{lte, 0xd7, "01f801fc9e", "", "unknown"},
		{lte, 0xd7, "01f701fc9e0000", "", "unknown"},
		{lte, 0x15a, "01f701fc9e", "", "unknown"},
		{lte, 0xd7, "0000", "", "unknown"},
		{lte, 0xd8, "00", "", "unknown"},
		{high, 0x15a, "00", "", "empty"},
		{high, 0x15a, "010000e8030100", "", "target"},
		{high, 0x15a, "010000e8030000", "", "other"},
		{high, 0x15a, "010000ffffffff", "", "unknown"},
		{high, 0xd7, "010000e803", "", "unknown"},
		{high, 0xd7, "00", "", "unknown"},
		{nr, 0x10f, "", "", "unknown"}, // success ACK only
		{nr, 0x10f, "02000000", "", "empty"},
		{nr, 0x10f, "02000000", "11" + testCellN78, "unknown"},
		{nr, 0x10e, "02000000", "", "unknown"},
		{nr, 0x10f, "00000000", "11" + testCellN78, "target"},
		{otherBand, 0x10f, "00000000", "11" + testCellN78, "other"},
		{nr, 0x10f, "00000000", "110000" + testCellN78[4:], "other"},
		{nr, 0x10f, "00000000", "11" + testCellN78[:20] + strings.Repeat("00", 64), "unknown"},
		{nr, 0x10f, "00000000", "11" + strings.Replace(testCellN78, "00200000", "00300000", 1), "unknown"},
		{nr, 0x10f, "00000000", "11" + testCellN78 + "00", "unknown"},
		{freq, 0x10f, "01000000", "12" + testCellN41, "target"},
		{freq, 0x10f, "01000000", "12014ec8070000000000", "other"},
		{freq, 0x10f, "01000000", "12014ec80700ffffffff", "unknown"},
		{freq, 0x10f, "01000000", "11014ec8070001000000", "unknown"},
		{freq, 0x10f, "01000000", "12024ec8070001000000", "unknown"},
		{freq, 0x10f, "03000000", "13ff", "unknown"},
		{nr, 0x10f, "01000000", "1201209d090001000000", "other"}, // same channel, missing PCI
		{freq, 0x10f, "00000000", "11" + testCellN78, "other"},
	} {
		f := map[byte][]byte{2: {0, 0, 0, 0}}
		if tc.head != "" {
			f[0x10] = cellVector(t, tc.head)
		}
		if tc.tail != "" {
			v := cellVector(t, tc.tail)
			f[v[0]] = v[1:]
		}
		if got := tc.goal.compare(tc.msg, f); got != tc.want {
			t.Errorf("GET case %d got %s want %s", i, got, tc.want)
		}
		f[0xfe] = nil
		if tc.goal.compare(tc.msg, f) != "unknown" {
			t.Errorf("unexpected vendor field accepted %d", i)
		}
		delete(f, 0xfe)
		f[2][2] = 5
		if tc.goal.compare(tc.msg, f) != "unknown" {
			t.Errorf("nonzero result code accepted %d", i)
		}
		delete(f, 2)
		if tc.goal.compare(tc.msg, f) != "unknown" {
			t.Errorf("missing result accepted %d", i)
		}
	}
}

// Exercise the existing transport decoder too. No single-bit corruption in
// any header, result, length, selector or target may verify a lock or clear.
func TestCellCodecFrames(t *testing.T) {
	const success = "02040000000000"
	for i, tc := range []struct {
		goal  cellGoal
		msg   uint16
		frame string
		want  string
	}{
		{cellGoal{"lte", 41, 40700, 503, -1}, 0xd7, "023412d7000b00" + success + "10010000", "empty"},
		{cellGoal{"lte", 66, 66536, 0, -1}, 0x15a, "0234125a011100" + success + "100700010000e8030100", "target"},
		{cellGoal{"nr", 78, 630048, 1007, 1}, 0x10f, "0234120f015b00" + success + "10040000000000114a00" + testCellN78, "target"},
		{cellGoal{"nr", 41, 510030, -1, 1}, 0x10f, "0234120f011a00" + success + "10040001000000120900" + testCellN41, "target"},
		{cellGoal{"nr", 41, 510030, -1, 1}, 0x10f, "0234120f010e00" + success + "10040002000000", "empty"},
	} {
		frame := cellVector(t, tc.frame)
		decode := func() string {
			fields, err := response(frame, tc.msg, 0x1234)
			if err != nil {
				return "unknown"
			}
			return tc.goal.compare(tc.msg, fields)
		}
		if got := decode(); got != tc.want {
			t.Fatalf("frame %d got %s want %s", i, got, tc.want)
		}
		for bit := range 8 * len(frame) {
			frame[bit/8] ^= 1 << (bit % 8)
			if got := decode(); got == "target" || got == "empty" {
				t.Fatalf("frame %d accepted corruption at bit %d", i, bit)
			}
			frame[bit/8] ^= 1 << (bit % 8)
		}
	}
}

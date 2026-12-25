// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import "slices"

// RFBands is one NAS RF observation. A band may belong to a secondary
// carrier. The response does not identify the primary carrier or SA/NSA.
type RFBands struct {
	LTE []int `json:"lte"`
	NR  []int `json:"nr"`
}

// QmiNasActiveBand (libqmi qmi-enums-nas.h), indexed by the wire enum.
// Class numbers are not 3GPP band numbers. Unassigned entries stay zero.
var rfLTEClasses = [...]int{
	120: 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
	130: 11, 12, 13, 14, 17, 33, 34, 35, 36, 37,
	140: 38, 39, 40, 18, 19, 20, 21, 24, 25, 41,
	150: 42, 43, 23, 26, 32, 125, 126, 127, 28, 29,
	160: 30, 66, 250, 46, 27, 31, 47, 48, 71,
}

var rfNRClasses = [...]int{
	250: 1, 2, 3, 5, 7, 8, 20, 28, 38, 41,
	260: 50, 51, 66, 70, 71, 74, 75, 76, 77, 78,
	270: 79, 80, 81, 82, 83, 84, 85, 257, 258, 259,
	280: 260, 261, 12, 25, 34, 39, 40, 65, 86, 48,
	290: 14, 13, 18, 26, 30, 29, 53, 46, 91, 92,
	300: 93, 94,
	315: 100, 101,
}

// Valid also checks the worker output against the DMS lists for this modem.
func (b RFBands) Valid(hwLTE, hwNR []int) bool {
	subset := func(bands, hw, classes []int, limit int) bool {
		if bands == nil || !ordered(hw, limit) || !ordered(bands, limit) {
			return false
		}
		for _, n := range bands {
			if _, ok := slices.BinarySearch(hw, n); !ok || !slices.Contains(classes, n) {
				return false
			}
		}
		return true
	}
	return len(b.LTE)+len(b.NR) > 0 && subset(b.LTE, hwLTE, rfLTEClasses[:], 256) &&
		subset(b.NR, hwNR, rfNRClasses[:], 512)
}

// NAS Get RF Band Information (0x0031), libqmi qmi-service-nas.json.
// Read only interface and active class. Skip the opaque channel bytes.
// The extended list, when present, is authoritative even when malformed.
func decodeRFBands(fields map[byte][]byte, hwLTE, hwNR []int) (RFBands, error) {
	if _, present := fields[2]; present && !successfulGET(fields) {
		return RFBands{}, errMalformed
	}
	rows, ok := fields[0x11]
	width := 7
	if !ok {
		rows, ok = fields[0x01]
		width = 5
	}
	if !ok {
		return RFBands{}, errMissing
	}
	if len(rows) < 1 || len(rows) != 1+width*int(rows[0]) {
		return RFBands{}, errMalformed
	}
	b := RFBands{LTE: []int{}, NR: []int{}}
	for row := rows[1:]; len(row) > 0; row = row[width:] {
		var dst *[]int
		var classes []int
		switch row[0] {
		case 0x08:
			dst, classes = &b.LTE, rfLTEClasses[:]
		case 0x0c:
			dst, classes = &b.NR, rfNRClasses[:]
		case 1, 2, 3, 4, 5, 9: // known non-LTE/NR interfaces
			continue
		case 0:
			return RFBands{}, errMissing
		default:
			return RFBands{}, errMalformed
		}
		code := u16(row[1:3])
		if code >= len(classes) || classes[code] == 0 {
			return RFBands{}, errMalformed
		}
		*dst = append(*dst, classes[code])
	}
	if len(b.LTE)+len(b.NR) == 0 {
		return RFBands{}, errMissing
	}
	slices.Sort(b.LTE)
	slices.Sort(b.NR)
	b.LTE, b.NR = slices.Compact(b.LTE), slices.Compact(b.NR)
	if !b.Valid(hwLTE, hwNR) {
		return RFBands{}, errMalformed
	}
	return b, nil
}

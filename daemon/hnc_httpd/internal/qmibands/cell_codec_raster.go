// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import "slices"

// 3GPP TS 38.104 V18.6.0, tables 5.4.2.1-1 and 5.4.3.1-1. For an
// explicit SSB NR-ARFCN, find its global synchronization channel number.
// Never round a carrier centre or an off-raster value to a nearby SSB.
func ssbGSCN(channel int) int {
	if !validNR(channel) {
		return -1
	}
	switch {
	case channel < 600000:
		// 5 kHz raster, 1200*N + 50*M kHz, M in {1, 3, 5}.
		n := channel / 240
		if n > 0 {
			switch channel % 240 {
			case 10:
				return 3*n - 1
			case 30:
				return 3 * n
			case 50:
				return 3*n + 1
			}
		}
	case channel < 2016667:
		// 15 kHz raster, 1.44 MHz step.
		if offset := channel - 600000; offset%96 == 0 {
			return 7499 + offset/96
		}
	default:
		// 60 kHz raster, 17.28 MHz step.
		if offset := channel - 2016667; offset%288 == 0 {
			return 22256 + offset/288
		}
	}
	return -1
}

// TS 38.104 V18.6.0, tables 5.4.3.3-1 and -2. Key: {band, QMI SCS
// enum}, value: first, last and step in GSCN. Only primary-capable bands
// with known rasters; exclude 3 MHz/punctured, unlicensed and FR2-2.
// Without bandwidth, use the common subset of both n79 and n90 rasters.
var ssbRaster = map[[2]int]nrRange{
	// 15 kHz
	{1, 0}: {5279, 5419, 1}, {2, 0}: {4829, 4969, 1}, {3, 0}: {4517, 4693, 1},
	{5, 0}: {2177, 2230, 1}, {7, 0}: {6554, 6718, 1}, {8, 0}: {2318, 2395, 1},
	{12, 0}: {1828, 1858, 1}, {13, 0}: {1871, 1885, 1}, {14, 0}: {1901, 1915, 1},
	{18, 0}: {2156, 2182, 1}, {20, 0}: {1982, 2047, 1}, {24, 0}: {3818, 3892, 1},
	{25, 0}: {4829, 4981, 1}, {26, 0}: {2153, 2230, 1}, {28, 0}: {1901, 2002, 1},
	{30, 0}: {5879, 5893, 1}, {31, 0}: {1161, 1162, 1}, {41, 0}: {6246, 6717, 3},
	{51, 0}: {3572, 3574, 1}, {53, 0}: {6215, 6232, 1}, {54, 0}: {4181, 4182, 1},
	{65, 0}: {5279, 5494, 1}, {66, 0}: {5279, 5494, 1}, {70, 0}: {4993, 5044, 1},
	{71, 0}: {1547, 1624, 1}, {72, 0}: {1157, 1159, 1}, {74, 0}: {3692, 3790, 1},
	{85, 0}: {1826, 1858, 1}, {90, 0}: {6246, 6717, 1}, {91, 0}: {3572, 3574, 1},
	{92, 0}: {3584, 3787, 1}, {93, 0}: {3572, 3574, 1}, {94, 0}: {3584, 3787, 1},
	{100, 0}: {2303, 2307, 1}, {101, 0}: {4754, 4768, 1}, {105, 0}: {1535, 1624, 1},
	{109, 0}: {3584, 3787, 1},
	// 30 kHz
	{5, 1}: {2183, 2224, 1}, {24, 1}: {3824, 3886, 1}, {34, 1}: {5036, 5050, 1},
	{38, 1}: {6437, 6538, 1}, {39, 1}: {4712, 4789, 1}, {40, 1}: {5762, 5989, 1},
	{41, 1}: {6252, 6714, 3}, {48, 1}: {7884, 7982, 1}, {50, 1}: {3590, 3781, 1},
	{53, 1}: {6221, 6226, 1}, {66, 1}: {5285, 5488, 1}, {77, 1}: {7711, 8329, 1},
	{78, 1}: {7711, 8051, 1}, {79, 1}: {8480, 8880, 16}, {90, 1}: {6252, 6714, 1},
	{101, 1}: {4760, 4764, 1}, {104, 1}: {9882, 10358, 7},
	// 120 and 240 kHz
	{257, 3}: {22388, 22558, 1}, {257, 4}: {22390, 22556, 2},
	{258, 3}: {22257, 22443, 1}, {258, 4}: {22258, 22442, 2},
	{259, 3}: {23140, 23369, 1}, {259, 4}: {23142, 23368, 2},
	{260, 3}: {22995, 23166, 1}, {260, 4}: {22996, 23164, 2},
	{261, 3}: {22446, 22492, 1}, {261, 4}: {22446, 22490, 2},
	{262, 3}: {23586, 23641, 1}, {262, 4}: {23588, 23640, 2},
}

// Discrete 15 kHz entries from table 5.4.3.3-1, notes 2, 3 and 4.
var ssbDiscrete = map[int][]int{
	38: {6432, 6443, 6457, 6468, 6479, 6493, 6507, 6518, 6532, 6543},
	34: {5032, 5043, 5054},
	39: {4707, 4715, 4718, 4729, 4732, 4743, 4747, 4754, 4761, 4768, 4772, 4782, 4786, 4793},
}

// Compatibility here only validates a supplied synchronization point.
// It cannot establish which band is serving, or even that a cell exists.
func validSSB(band, channel, scs int) bool {
	gscn := ssbGSCN(channel)
	if r, ok := ssbRaster[[2]int{band, scs}]; ok {
		return gscn >= r.first && gscn <= r.last && (gscn-r.first)%r.step == 0
	}
	return scs == 0 && slices.Contains(ssbDiscrete[band], gscn)
}

// A frequency-only GET has no band field. Check if any supported SSB
// entry is possible, without choosing a band for the user.
func knownSSB(channel, scs int) bool {
	for key := range ssbRaster {
		if key[1] == scs && validSSB(key[0], channel, scs) {
			return true
		}
	}
	if scs == 0 {
		for band := range ssbDiscrete {
			if validSSB(band, channel, scs) {
				return true
			}
		}
	}
	return false
}

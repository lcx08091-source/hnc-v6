// SPDX-License-Identifier: GPL-3.0-only
package qmibands

// The tables are downlink channel numbers, not MHz, uplink channels or SSB
// synchronization rasters. See docs/RADIO-TARGETS.md for editions and scope.
type channelRange struct{ first, last int }

// 3GPP TS 36.101 V18.6.0, Table 5.7.3-1 (NDL).
var lteDL = map[int]channelRange{
	1: {0, 599}, 2: {600, 1199}, 3: {1200, 1949}, 4: {1950, 2399},
	5: {2400, 2649}, 6: {2650, 2749}, 7: {2750, 3449}, 8: {3450, 3799},
	9: {3800, 4149}, 10: {4150, 4749}, 11: {4750, 4949}, 12: {5010, 5179},
	13: {5180, 5279}, 14: {5280, 5379}, 17: {5730, 5849}, 18: {5850, 5999},
	19: {6000, 6149}, 20: {6150, 6449}, 21: {6450, 6599}, 22: {6600, 7399},
	23: {7500, 7699}, 24: {7700, 8039}, 25: {8040, 8689}, 26: {8690, 9039},
	27: {9040, 9209}, 28: {9210, 9659}, 29: {9660, 9769}, 30: {9770, 9869},
	31: {9870, 9919}, 32: {9920, 10359}, 33: {36000, 36199}, 34: {36200, 36349},
	35: {36350, 36949}, 36: {36950, 37549}, 37: {37550, 37749}, 38: {37750, 38249},
	39: {38250, 38649}, 40: {38650, 39649}, 41: {39650, 41589}, 42: {41590, 43589},
	43: {43590, 45589}, 44: {45590, 46589}, 45: {46590, 46789}, 46: {46790, 54539},
	47: {54540, 55239}, 48: {55240, 56739}, 49: {56740, 58239}, 50: {58240, 59089},
	51: {59090, 59139}, 52: {59140, 60139}, 53: {60140, 60254}, 54: {60255, 60304},
	65: {65536, 66435}, 66: {66436, 67335}, 67: {67336, 67535}, 68: {67536, 67835},
	69: {67836, 68335}, 70: {68336, 68585}, 71: {68586, 68935}, 72: {68936, 68985},
	73: {68986, 69035}, 74: {69036, 69465}, 75: {69466, 70315}, 76: {70316, 70365},
	85: {70366, 70545}, 87: {70546, 70595}, 88: {70596, 70645}, 103: {70646, 70655},
}

// 3GPP TS 38.104 V18.6.0, Tables 5.4.2.3-1 and -2. Where the
// coarser raster is a subset, use the finer one. n90 has distinct steps.
// Bandwidth-specific lists and exceptional points need more context.
type nrRange struct{ first, last, step int }

var nrDL = map[int]nrRange{
	1: {422000, 434000, 20}, 2: {386000, 398000, 20}, 3: {361000, 376000, 20},
	5: {173800, 178800, 20}, 7: {524000, 538000, 20}, 8: {185000, 192000, 20},
	12: {145800, 149200, 20}, 13: {149200, 151200, 20}, 14: {151600, 153600, 20},
	18: {172000, 175000, 20}, 20: {158200, 164200, 20}, 24: {305000, 311800, 20},
	25: {386000, 399000, 20}, 26: {171800, 178800, 20}, 28: {151600, 160600, 20},
	29: {143400, 145600, 20}, 30: {470000, 472000, 20}, 31: {92500, 93500, 20},
	34: {402000, 405000, 20}, 38: {514000, 524000, 20}, 39: {376000, 384000, 20},
	40: {460000, 480000, 20}, 41: {499200, 537999, 3}, 48: {636667, 646666, 1},
	50: {286400, 303400, 20}, 51: {285400, 286400, 20}, 53: {496700, 499000, 20},
	54: {334000, 335000, 20}, 65: {422000, 440000, 20}, 66: {422000, 440000, 20},
	67: {147600, 151600, 20}, 70: {399000, 404000, 20}, 71: {123400, 130400, 20},
	72: {92200, 93200, 20}, 74: {295000, 303600, 20}, 75: {286400, 303400, 20},
	76: {285400, 286400, 20}, 77: {620000, 680000, 1}, 78: {620000, 653333, 1},
	79: {693334, 733333, 1}, 85: {145600, 149200, 20}, 90: {499200, 538000, 20},
	91: {285400, 286400, 20}, 92: {286400, 303400, 20}, 93: {285400, 286400, 20},
	94: {286400, 303400, 20}, 100: {183880, 185000, 20}, 101: {380000, 382000, 20},
	104: {828334, 875000, 1}, 105: {122400, 130400, 20}, 109: {286400, 303400, 20},
	257: {2054166, 2104165, 1}, 258: {2016667, 2070832, 1}, 259: {2270833, 2337499, 1},
	260: {2229166, 2279165, 1}, 261: {2070833, 2084999, 1}, 262: {2399166, 2415832, 1},
}

// CheckDownlink validates an explicitly identified LTE or NR downlink carrier.
// Observed means a compatible nominal raster only. It does not establish the
// actual band, bandwidth, device capability, serving role or permission to set.
// Missing covers both unlisted bands and cases needing additional parameters.
func CheckDownlink(rat string, band, channel int) State {
	switch rat {
	case "LTE":
		if band < 1 || band > 256 || channel < 0 || channel > 262143 {
			return Invalid
		}
		r, ok := lteDL[band]
		if !ok {
			return Missing
		}
		if r.first <= channel && channel <= r.last {
			return Observed
		}
	case "NR":
		if band < 1 || band > 512 || !validNR(channel) {
			return Invalid
		}
		switch band {
		case 80, 81, 82, 83, 84, 86, 89, 95, 97, 98, 99:
			return Invalid // Supplementary uplink only.
		}
		r, ok := nrDL[band]
		if !ok {
			return Missing
		}
		if channel < r.first || channel > r.last {
			return Invalid
		}
		offset := channel - r.first
		if offset%r.step == 0 || (band == 90 && offset%3 == 0) {
			return Observed
		}
		// Enhanced 10 kHz raster (Table 5.4.2.3-4). Without explicit
		// support we cannot claim these additional points are usable.
		if r.step == 20 && band != 31 && band != 51 && band != 72 && band != 109 && offset%2 == 0 {
			return Missing
		}
	}
	return Invalid
}

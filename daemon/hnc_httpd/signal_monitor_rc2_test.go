package main

import (
	"fmt"
	"strings"
	"testing"
)

// The parser consumes Android text only. No Telephony service is contacted.
func TestSignalRC2PartialCarrierWidths(t *testing.T) {
	const raw = `
  Phone Id=0
    mSubId=7
    mDataConnectionState=2
    mServiceState={mAccessTechnology=NR, mCellBandwidths=[%s]}
    mSignalStrength={mNr=CellSignalStrengthNr:{ ssRsrp=-87 ssRsrq=-11 ssSinr=16 }}
    mPhysicalChannelConfigList=[{mConnectionStatus=PrimaryServing,mNetworkType=NR,mBand=41,mCellBandwidthDownlinkKhz=%d},{mConnectionStatus=SecondaryServing,mNetworkType=NR,mBand=28,mCellBandwidthDownlinkKhz=%d}]
`
	for _, tc := range []struct {
		name, service            string
		primary, secondary, p, s int
	}{
		{"secondary missing", "100000,30000", 100000, 0, 100, 30},
		{"primary missing", "100000,30000", 0, 30000, 100, 30},
		{"primary hidden", "0,30000", 0, 0, 0, 30},
		{"primary placeholder", "2147483647,30000", 0, 30000, 0, 30},
		{"primary unreported", ",30000", 0, 0, 0, 30},
		{"secondary hidden", "100000,0", 0, 0, 100, 0},
		{"all hidden", "0,0", 0, 0, 0, 0},
		{"prefer physical widths", "20000,5000", 100000, 30000, 100, 30},
		{"partial physical widths", "20000,30000", 100000, 0, 100, 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := parseTelephonyRegistryDump(fmt.Sprintf(raw, tc.service, tc.primary, tc.secondary), "", 1800600000)
			if !st.Available || len(st.Carriers) != 2 || st.Carriers[0].BWMHz != tc.p || st.Carriers[1].BWMHz != tc.s ||
				st.BWMHz != tc.p || st.BandwidthMHz != tc.p || st.TotalBWMHz != tc.p+tc.s {
				t.Fatalf("want %d + %d MHz, got primary %d/%d, total %d, carriers %+v", tc.p, tc.s, st.BWMHz, st.BandwidthMHz, st.TotalBWMHz, st.Carriers)
			}
		})
	}
}

func TestSignalRC2SparseServiceWidths(t *testing.T) {
	const raw = `
  Phone Id=0
    mSubId=7
    mDataConnectionState=2
    mServiceState={mAccessTechnology=LTE, mCellBandwidths=[%s]}
    mSignalStrength={mLte=CellSignalStrengthLte: rssi=-61 rsrp=-80 rsrq=-7 rssnr=24}
`
	for _, tc := range []struct {
		service               string
		primary, total, count int
	}{
		{"0,0", 0, 0, 0}, {"0,20000", 0, 20, 1}, {"10000,0", 10, 10, 1},
		{"0,10000,0", 0, 10, 1}, {"10000,0,20000", 10, 30, 2},
	} {
		t.Run(tc.service, func(t *testing.T) {
			st := parseTelephonyRegistryDump(fmt.Sprintf(raw, tc.service), "", 1800600000)
			if !st.Available || st.TotalBWMHz != tc.total || st.BWMHz != tc.primary || st.CACount != tc.count ||
				(st.DisplayRAT == "4G+") != (tc.count > 1) {
				t.Fatalf("wrong hidden-width attribution: primary %d, total %d, count %d, RAT %q", st.BWMHz, st.TotalBWMHz, st.CACount, st.DisplayRAT)
			}
		})
	}
}

func TestSignalRC2CachedNRDoesNotReplaceLiveLTE(t *testing.T) {
	const raw = `
  Phone Id=0
    mSubId=7
    mDataConnectionState=2
    mServiceState={mAccessTechnology=LTE, isEnDcAvailable=true, %s}
    CellIdentityLte:{ mPci=123 mEarfcn=1650 mBands=[3] mBandwidth=20000 }
    mSignalStrength={mLte=CellSignalStrengthLte: rssi=-61 rsrp=-80 rsrq=-7 rssnr=24}
    mCellInfo=[CellInfoNr:{mRegistered=YES mTimeStamp=990 CellIdentityNr:{ mPci=399 mNrArfcn=504990 mBands=[41] } CellSignalStrengthNr:{ ssRsrp=-115 ssRsrq=-12 ssSinr=11 }}]
`
	for _, tc := range []struct {
		name, evidence string
		nr             bool
	}{
		{"LTE only", "", false},
		{"availability only", "nrState=NOT_RESTRICTED", false},
		{"NSA icon alone", "overrideNetwork=NR_NSA", false},
		{"advanced icon alone", "overrideNetworkType=NR_ADVANCED", false},
		{"explicit RIL", "mRilDataRadioTechnology=NR_NSA", true},
		{"explicit connection", "nrState=CONNECTED", true},
		{"explicit NSA", "accessNetworkTechnology=NR_NSA", true},
		{"serving NR", "mPhysicalChannelConfigList=[{mConnectionStatus=SecondaryServing,mNetworkType=NR,mBand=41,mCellBandwidthDownlinkKhz=100000}]", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := parseTelephonyRegistryDump(fmt.Sprintf(raw, tc.evidence), "", 1800600000)
			if !st.Available || !st.HasPCI {
				t.Fatalf("missing signal or PCI: %+v", st)
			}
			if tc.nr {
				if st.RAT != "5G NSA" || st.RSRPdBm != -115 || st.PCI != 399 || st.LTERSRPdBm != -80 {
					t.Fatalf("missing corroborated NR: %+v", st)
				}
			} else if st.RAT != "4G LTE" || st.RSRPdBm != -80 || st.Band != "B3" || st.PCI != 123 || st.Is5GA {
				t.Fatalf("cached NR replaced active LTE: RAT %q, level %d, band %q, PCI %d", st.RAT, st.RSRPdBm, st.Band, st.PCI)
			}
		})
	}
}

func TestSignalRC2CardAttribution(t *testing.T) {
	const first = `
  Phone Id=0
    mDataConnectionState=2
    mSignalStrength={mLte=CellSignalStrengthLte: rssi=-61 rsrp=-80 rsrq=-7 rssnr=24}
    mPreciseDataConnectionStates={InterfaceName: rmnet_data0}
`
	const second = `
  Phone Id=1
    mDataConnectionState=2
    mSignalStrength={mLte=CellSignalStrengthLte: rssi=-70 rsrp=-90 rsrq=-9 rssnr=16}
    mPreciseDataConnectionStates={InterfaceName: rmnet_data1}
`
	const active = "mActiveDataSubId=8\n"
	both := first + second
	withSub := strings.Replace(first, "mDataConnectionState", "mSubId=7\n    mDataConnectionState", 1) +
		strings.Replace(second, "mDataConnectionState", "mSubId=8\n    mDataConnectionState", 1)
	for _, tc := range []struct {
		name, raw, iface string
		slot, sub        int
	}{
		{"two connected", both, "", 0, 0},
		{"active ID unbound", active + both, "", 0, 0},
		{"default is not active", both + "mDefaultSubId=7\nmDefaultPhoneId=0\n", "", 0, 0},
		{"ambiguous active mapping", active + strings.Replace(withSub, "mSubId=7", "mSubId=8", 1), "", 0, 0},
		{"contradictory active IDs", active + "mActiveDataSubId=7\n" + withSub, "", 0, 0},
		{"unresolved active ID", "mActiveDataSubId=-1\n" + withSub, "rmnet_data1", 0, 0},
		{"partial active ID", "mActiveDataSubId=\n" + withSub, "rmnet_data1", 0, 0},
		{"no link state with default only", strings.ReplaceAll(both, "mDataConnectionState=2", "") + "mDefaultSubId=7\nmDefaultPhoneId=0\n", "", 0, 0},
		{"connected label", strings.Replace(first, "State=2", "State=0", 1) + strings.Replace(second, "State=2", "State=CONNECTED", 1), "", 2, 0},
		{"ambiguous interface", strings.Replace(both, "rmnet_data1", "rmnet_data0", 1), "rmnet_data0", 0, 0},
		{"conflicting sources", active + withSub, "rmnet_data0", 0, 0},
		{"two idle with default only", strings.ReplaceAll(both, "State=2", "State=0") + "mDefaultSubId=7\nmDefaultPhoneId=0\n", "", 0, 0},
		{"connected conflicts with subscription", active + strings.Replace(withSub, "mSubId=8\n    mDataConnectionState=2", "mSubId=8\n    mDataConnectionState=0", 1), "", 0, 0},
		{"two idle", strings.ReplaceAll(both, "State=2", "State=0"), "", 0, 0},
		{"single card", active + second, "", 2, 8},
		{"explicit subscription", active + withSub, "", 2, 8},
		{"one connected", active + strings.Replace(both, "State=2", "State=0", 1), "", 2, 8},
		{"unique interface", active + both, "v4-rmnet_data1", 2, 8},
		{"default on other slot", withSub + "mDefaultSubId=7\nmDefaultPhoneId=0\n", "rmnet_data1", 2, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := parseTelephonyRegistryDump(tc.raw, tc.iface, 1800600000)
			if st.Available != (tc.slot > 0) || st.Slot != tc.slot || st.SubID != tc.sub {
				t.Fatalf("want slot %d/sub %d, got available=%v slot %d/sub %d", tc.slot, tc.sub, st.Available, st.Slot, st.SubID)
			}
			if tc.slot == 0 && (!strings.Contains(st.DiagnosisCN, "上网卡") || st.RSRPdBm != 0 || st.RFCeilingFactor != 1) {
				t.Fatalf("ambiguous snapshot lacks neutral fallback: %+v", st)
			}
		})
	}
	t.Run("cached mapping alone", func(t *testing.T) {
		st := parseTelephonyRegistryDumpWithSubMap(active+both, "", 1800600000, map[int]int{1: 7, 2: 8})
		if st.Available || st.Slot != 0 || !strings.Contains(st.DiagnosisCN, "待确认") {
			t.Fatalf("cached mapping selected unconfirmed SIM %d", st.Slot)
		}
	})
}

func TestSignalRC2LTEWidthsAndPrimaryOrder(t *testing.T) {
	const raw = `
  Phone Id=0
    mSubId=7
    mDataConnectionState=2
    mServiceState={mAccessTechnology=LTE, mCellBandwidths=[%s]}
    CellIdentityLte:{ mPci=123 mEarfcn=1650 mBands=[3] mBandwidth=20000 }
    mSignalStrength={mLte=CellSignalStrengthLte: rssi=-61 rsrp=-80 rsrq=-7 rssnr=24}
    mPhysicalChannelConfigList=[%s]
`
	const primary = "{mConnectionStatus=PrimaryServing,mNetworkType=LTE,mBand=3,mDownlinkChannelNumber=1650,mCellBandwidthDownlinkKhz=0}"
	const secondary = "{mConnectionStatus=SecondaryServing,mNetworkType=LTE,mBand=1,mDownlinkChannelNumber=300,mCellBandwidthDownlinkKhz=10000}"
	for _, tc := range []struct {
		name, service, channels string
		index                   int
	}{
		{"primary from identity", "0,10000", primary + "," + secondary, 0},
		{"primary from identity without service", "", primary + "," + secondary, 0},
		{"secondary first", "10000,20000", secondary + "," + primary, 1},
		{"partial table", "20000", primary + "," + secondary, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := parseTelephonyRegistryDump(fmt.Sprintf(raw, tc.service, tc.channels), "", 1800600000)
			if st.Band != "B3" || st.ARFCN != 1650 || st.BWMHz != 20 || st.TotalBWMHz != 30 || len(st.Carriers) != 2 ||
				st.Carriers[tc.index].BWMHz != 20 || st.Carriers[1-tc.index].BWMHz != 10 {
				t.Fatalf("LTE B3 primary must remain 20 MHz, total 30, got %q %d MHz total %d carriers %+v", st.Band, st.BWMHz, st.TotalBWMHz, st.Carriers)
			}
		})
	}
}

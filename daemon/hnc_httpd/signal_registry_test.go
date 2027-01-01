package main

import (
	"reflect"
	"testing"
)

func TestSignalRegistrySwitchWithoutLevel(t *testing.T) {
	const now = 1800600099
	const cards = `
  Phone Id=0
    mSubId=11
    mDataConnectionState=0
    mSignalStrength=CellSignalStrengthLte: rssi=-61 rsrp=-80 rsrq=-7 rssnr=24
  Phone Id=1
    mSubId=29
    mDataConnectionState=CONNECTED
    InterfaceName: v4-rmnet_data1
    mSignalStrength=CellSignalStrengthNr:{ssRsrp=2147483647 ssRsrq=-11 ssSinr=16}
`
	st := parseTelephonyRegistryDump("mActiveDataSubId=29\n"+cards, "v4-rmnet_data1", now)
	if !reflect.DeepEqual(st, hostSignalStatus{UpdatedAt: now}) {
		t.Fatalf("上网卡缺电平时不应显示副卡数据或歧义提示，得到 %+v", st)
	}
	st = parseTelephonyRegistryDump("mActiveDataSubId=11\n"+cards, "v4-rmnet_data1", now)
	if st.Available || st.Mode != "unknown" || st.QualityCN != "上网卡待确认" || st.UpstreamIface != "rmnet_data1" || st.UpdatedAt != now {
		t.Fatalf("活动订阅和链路冲突时应提示重试，得到 %+v", st)
	}
}

func TestSignalRegistryRepeatedMeasurements(t *testing.T) {
	const cached = `
    mCellInfo=[CellInfoNr:{mRegistered=YES CellSignalStrengthNr:{ssRsrp=-98 ssRsrq=-15 ssSinr=6}}]
    mCellInfo=[CellInfoNr:{mRegistered=YES CellSignalStrengthNr:{ssRsrp=-84 ssRsrq=-5 ssSinr=13}}]
`
	const live = `
    mSignalStrength={CellSignalStrengthNr:{ssRsrp=-87 ssRsrq=0 ssSinr=0}, CellSignalStrengthLte: rssi=-70 rsrp=-105 rsrq=-7 rssnr=19}
    mSignalStrength={CellSignalStrengthNr:{ssRsrp=-93 ssRsrq=2147483647 ssSinr=2147483647}, CellSignalStrengthLte: rssi=2147483647 rsrp=-99 rsrq=2147483647 rssnr=2147483647}
`
	const header = "Phone Id=0\n    accessTechnology=NR_NSA\n"
	st := parseTelephonyRegistryDump(header+cached, "", 1)
	if !st.Available || st.RSRPdBm != -98 || st.RSRQdB != -15 || st.SINRdB != 6 {
		t.Fatalf("缓存应使用第一条有效电平，得到 %+v", st)
	}
	for _, rows := range []string{live + cached, cached + live} {
		st = parseTelephonyRegistryDump(header+rows, "", 1)
		if !st.Available || st.RSRPdBm != -93 || st.RSRQdB != 0 || !st.HasRSRQ || st.SINRdB != 0 || !st.HasSINR ||
			st.RSSIdBm != -70 || st.LTERSRPdBm != -99 || st.LTERSRQdB != -7 || st.LTESINRdB != 19 || !st.HasLTESINR {
			t.Fatalf("实时电平应逐字段保留最近一次有效值，包括 0 dB，得到 %+v", st)
		}
	}
}

func TestSignalRegistryBandEvidenceOrder(t *testing.T) {
	const header = "Phone Id=0\n    mAccessTechnology=NR\n    CellSignalStrengthNr:{ssRsrp=-87 ssRsrq=-11 ssSinr=16}\n"
	const country = "    mOperatorNumeric=46011\n"
	const channel = "    mPhysicalChannelConfigList=[{mConnectionStatus=PrimaryServing,mNetworkType=NR,mDownlinkChannelNumber=640000}]\n"
	const early = "    CellIdentityNr:{mNrArfcn=640000 mBands=[41]}\n"
	const late = "    CellIdentityNr:{mNrArfcn=640000 mBands=[77]}\n"
	for _, tc := range []struct{ name, rows, band string }{
		{"频点按当行已知的运营商推算", country + channel, "n78"},
		{"后来的运营商不追改已推算的频段", channel + country, "n48"},
		{"明确频段可以修正已推算的频段", channel + late, "n77"},
		{"载波当时已有明确频段", early + channel + late, "n41"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := parseTelephonyRegistryDump(header+tc.rows, "", 1)
			if !st.Available || st.Band != tc.band || len(st.Carriers) != 1 || st.Carriers[0].Band != tc.band {
				t.Fatalf("期望 %s，得到 %+v", tc.band, st)
			}
		})
	}
}

func TestSignalRegistryLateSlotMetadata(t *testing.T) {
	const first = `
  Phone Id=0
    mDataConnectionState=2
    LinkProperties: {InterfaceName: v4-rmnet_data4}
    LinkProperties: {InterfaceName: rmnet_data2}
    CellSignalStrengthLte: rssi=-61 rsrp=-83 rsrq=-7 rssnr=24
`
	const second = `
  Phone Id=1
    mDataConnectionState=2
    CellSignalStrengthLte: rssi=-55 rsrp=-75 rsrq=-7 rssnr=25
`
	// 槽数可能出现在末尾。排除硬件不存在的卡 2 后，才知道哪个默认槽有效。
	const footer = "mDefaultSubId=42\nmDefaultPhoneId=1\nmDefaultPhoneId=0\nActive modem count: 1\n"
	st := parseTelephonyRegistryDump(first+second+footer, "", 1)
	if !st.Available || st.Slot != 1 || st.SubID != 42 || st.RSRPdBm != -83 || st.UpstreamIface != "rmnet_data2" {
		t.Fatalf("应选唯一在位卡和字典序最小的物理口，得到 %+v", st)
	}
	st = parseTelephonyRegistryDump(first+first+footer, "rmnet_data4", 1)
	if st.Available || st.Mode != "unknown" || st.RSRPdBm != 0 {
		t.Fatalf("同一槽的两段均命中上联网卡时，归属仍有歧义，得到 %+v", st)
	}
}

package main

import (
	"encoding/json/v2"
	"strings"
	"testing"
	"time"
)

func TestRadioAssessDownlinkScope(t *testing.T) {
	const header = "mActiveDataSubId=37\n  Phone Id=0\n    mSubId=37\n    mDataConnectionState=2\n"
	const line = "    mPhysicalChannelConfigs=[{mConnectionStatus=PrimaryServing,mNetworkType=NR,mPhysicalCellId=0,"
	for _, tc := range []struct {
		name, physical, band, want string
		channel                    int
	}{
		{"primary", line + "mDownlinkChannelNumber=630000,mBand=78", "n78", "compatible", 630000},
		{"conflict", line + "mDownlinkChannelNumber=630000,mBand=41", "n41", "conflict", 630000},
		{"missing", line + "mDownlinkChannelNumber=630000,mBand=511", "n511", "unverified", 630000},
		{"legacy field", line + "mChannelNumber=630000,mBand=78", "n78", "", 630000},
		{"no band", line + "mDownlinkChannelNumber=630000", "", "", 630000},
		{"overlap", line + "mDownlinkChannelNumber=630000,mBands=[77,78]", "", "", 630000},
		{"secondary", strings.Replace(line, "PrimaryServing", "SecondaryServing", 1) + "mDownlinkChannelNumber=630000,mBand=78", "n78", "", 630000},
		{"LTE zero", strings.Replace(line, "=NR", "=13", 1) + "mDownlinkChannelNumber=0,mBand=1", "B1", "compatible", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := header + tc.physical + "}]\n    mCellIdentity=CellIdentityNr:{mPci=1 mNrArfcn=630000 mBands=[78]}\n"
			a := parseRadioSample(raw, "cellular", "", nil, time.Minute)
			if !a.Available || a.UnknownCount != 0 || len(a.Carriers) != 1 || len(a.Serving) != 1 || a.Serving[0].DownlinkCheck != "" {
				t.Fatal("carrier metadata altered observation or leaked to cell identity")
			}
			c := a.Carriers[0]
			if c.DownlinkCheck != tc.want || c.Band != tc.band || c.PCI != 0 || c.ARFCN != tc.channel || c.Age != nil {
				t.Error("wrong downlink classification or mutated record")
			}
			rawJSON, err := json.Marshal(c)
			if err != nil || strings.Contains(string(rawJSON), `"downlink_check"`) != (tc.want != "") {
				t.Error("unexpected downlink field visibility")
			}
		})
	}
}

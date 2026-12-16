package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Synthetic DSDS fixture shaped like the Android 16 report. Slot 0 and slot 1
// are both connected. No identifiers or dumps from a real device are persisted.
const assessDual = `mActiveDataSubId = 149727
  Phone Id = 0
    mSubId=149727
    mDataConnectionState=2
    mPreciseDataConnectionStates={InterfaceName: rmnet_data2}
    mSignalStrength=SignalStrength:{ mLte=CellSignalStrengthLte: rssi=-59 rsrp=2147483647 rsrq=-7 rssnr=22, mNr=CellSignalStrengthNr:{ csiRsrp=2147483647 ssRsrp = -76 ssRsrq=-9 ssSinr=0 }}
    mServiceState={mOperatorAlphaLong=PRIVATE CellIdentityNr:{ mPci = 822 mAdditionalPlmns={46015} mTac=12345 mNci=123456789 mNrArfcn = 627264 mBands = [78] }, CellIdentityNr:{mPci=822 mNrArfcn=627264 mBands=[78]}}
    mCellIdentity=CellIdentityNr:{mPci=822 mAdditionalPlmns={} mNrArfcn=627264 mBands=[78]}
    mPhysicalChannelConfigList=[{mConnectionStatus=PrimaryServing,mNetworkType=NR,mDownlinkChannelNumber=0,mPhysicalCellId=0},{mConnectionStatus=SecondaryServing,mNetworkType=NR,mDownlinkChannelNumber=633984,mBand=78,mPhysicalCellId=55}]
    mCellInfo=[%s]
  Phone Id = 1
    mSubId=149728
    mDataConnectionState=2
    mPreciseDataConnectionStates={InterfaceName: rmnet_data1}
    mSignalStrength=SignalStrength:{mNr=CellSignalStrengthNr:{ssRsrp=-70}}
    mCellIdentity=CellIdentityNr:{mPci=568 mAdditionalPlmns={} mNrArfcn=504990 mBands=[41]}
  mDefaultPhoneId=1
  mDefaultSubId=149728
  local logs:
    Phone Id = 0
    mSignalStrength=SignalStrength:{mNr=CellSignalStrengthNr:{ssRsrp=-41}}
`

func assessNR(pci, stamp, power int) string {
	return fmt.Sprintf("CellInfoNr:{mRegistered=NO mTimeStamp=%dns mCellConnectionStatus=0 CellIdentityNr:{mPci=%d mAdditionalPlmns={} mNrArfcn=633984 mBands=[78]} CellSignalStrengthNr:{ssRsrp=%d ssRsrq=-10 ssSinr=15}}", int64(stamp)*1e9, pci, power)
}
func assessExample(when int, cells ...string) radioAssessment {
	return parseRadioSample(fmt.Sprintf(assessDual, strings.Join(cells, ", ")), "cellular", "rmnet_data2", nil, time.Duration(when)*time.Second)
}

func TestRadioAssessAndroid16(t *testing.T) {
	stale := strings.Replace(assessNR(784, 80, -79), "mRegistered=NO", "mRegistered=YES", 1)
	a := assessExample(100, stale)
	if a.State != "ok" || !a.Available || a.Slot != 1 || len(a.Serving) != 1 || a.Serving[0].PCI != 822 || a.Serving[0].Band != "n78" || a.Serving[0].RSRP != nil || a.Serving[0].Age != nil {
		t.Fatalf("incorrect service or stale signal attached to cell: %+v", a)
	}
	if len(a.Levels) != 1 || a.Levels[0].RAT != "NR" || a.Levels[0].RSRP == nil || *a.Levels[0].RSRP != -76 || a.Levels[0].SINR == nil || *a.Levels[0].SINR != 0 {
		t.Fatalf("incorrect slot signal/sentinel/0 dB: %+v", a.Levels)
	}
	if len(a.Carriers) != 1 || a.Carriers[0].PCI != 55 || a.Carriers[0].Role != "secondary" || a.StaleCount != 1 || a.UnknownCount != 1 || len(a.Neighbors) != 0 {
		t.Fatalf("stale or placeholder cell leaked: %+v", a)
	}
	a.TS = 1 // Avoid accidental substring matches against the wall clock.
	encoded, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"PRIVATE", "149727", "123456789", "46015", "rmnet", `"pci":784`, "-70", "sub_id", "stamp", "mNci"} {
		if strings.Contains(string(encoded), key) {
			t.Errorf("unexpected field %q: %s", key, encoded)
		}
	}
	for _, key := range []string{`"candidates":[]`, `"neighbors":[]`, `"sinr_db":0`, `"rat":"NR"`, `"pci":822`} {
		if !strings.Contains(string(encoded), key) {
			t.Errorf("missing field %q: %s", key, encoded)
		}
	}
}

func TestRadioAssessClassify(t *testing.T) {
	c := assessNR(602, 85, -83)
	a := assessExample(100, c, c, assessNR(55, 98, -75), assessNR(603, 101, -67),
		strings.Replace(c, "ns", "", 1), strings.Replace(c, "mCellConnectionStatus=0", "mCellConnectionStatus=2147483647", 1),
		strings.Replace(assessNR(710, 97, -91), "mCellConnectionStatus=0", "mCellConnectionStatus=2", 1),
		assessNR(1008, 99, -55), assessNR(892, 84, -64), strings.Replace(assessNR(824, 100, -80), "ssRsrp=-80", "ssRsrp=2147483647", 1))
	if len(a.Neighbors) != 2 || a.Neighbors[0].PCI != 602 || *a.Neighbors[0].Age != 15 || a.Neighbors[1].PCI != 824 || a.Neighbors[1].RSRP != nil || len(a.Candidates) != 0 || a.StaleCount != 1 {
		t.Fatalf("neighbors were not classified or deduplicated: %+v", a)
	}
	if got := assessExample(0, c); len(got.Neighbors) != 0 {
		t.Fatalf("missing uptime: %+v", got)
	}
}

func TestRadioAssessMTKAndAnchor(t *testing.T) {
	const raw = `Phone Id = 1
    mDataConnectionState=2
    mPreciseDataConnectionStates={InterfaceName: ccmni1}
    mCellInfo=[CellInfoLte:{mRegistered=YES mTimeStamp=95000000000ns mCellConnectionStatus=1 CellIdentityLte:{mPci=0 mEarfcn=0 mBands=[1]} CellSignalStrengthLte: rssi=-66 rsrp=-91 rsrq=-11 rssnr=151}, CellInfoLte:{mRegistered=NO mTimeStamp=99000000000ns mCellConnectionStatus=0 CellIdentityLte:{mPci=0 mEarfcn=100 mBands=[1]} CellSignalStrengthLte: rsrp=-79 rsrq=-10 rssnr=14}]
    mPhysicalChannelConfigs=[{mConnectionStatus=1,mNetworkType=13,mBand=1,mDownlinkChannelNumber=0,mPhysicalCellId=0},{mConnectionStatus=2,mNetworkType=20,mBand=41,mDownlinkChannelNumber=504990,mPhysicalCellId=568}]
mActiveDataSubId=33
`
	a := parseRadioSample(raw, "cellular", "ccmni1", map[int]int{2: 33}, 100*time.Second)
	if !a.Available || a.Slot != 2 || len(a.Serving) != 1 || a.Serving[0].RAT != "LTE" || a.Serving[0].PCI != 0 || a.Serving[0].Band != "B1" || a.Serving[0].RSRP == nil || *a.Serving[0].RSRP != -91 || a.Serving[0].SINR != nil || len(a.Carriers) != 2 || a.Carriers[1].Role != "secondary" || len(a.Neighbors) != 1 || a.Neighbors[0].ARFCN != 100 {
		t.Fatalf("LTE anchor, PCI zero or NR secondary lost: %+v", a)
	}
}

func TestRadioAssessCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	_, err := assessRadioSamples(ctx, func(context.Context) radioAssessment { n++; cancel(); return assessExample(100, assessNR(0, 100, -92)) }, time.Minute)
	if !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatal(n, err)
	}
	_, err = assessRadioSamples(ctx, func(context.Context) radioAssessment { n++; return radioAssessment{} }, 0)
	if !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatal(n, err)
	}
}

func TestRadioAssessAmbiguous(t *testing.T) {
	raw := fmt.Sprintf(assessDual, "")
	examples := []struct {
		name, input, up, state string
		cached                 map[int]int
	}{
		{"iface conflicts with active SIM", raw, "rmnet_data1", "ambiguous", nil},
		{"inactive data", strings.Replace(raw, "mDataConnectionState=2", "mDataConnectionState=0", 1), "rmnet_data2", "ambiguous", nil},
		{"active unknown", strings.Replace(raw, "149727", "-1", 1), "", "ambiguous", nil},
		{"active truncated", strings.Replace(raw, "149727", "", 1), "rmnet_data2", "ambiguous", nil},
		{"cache conflicts with active", strings.Replace(raw, "mSubId=149727", "", 1), "rmnet_data2", "ambiguous", map[int]int{1: 99}},
		{"default alone", strings.Replace(raw, "mActiveDataSubId", "mDefaultSubId", 1), "", "ambiguous", nil},
		{"two matches", strings.Replace(raw, "rmnet_data1", "rmnet_data2", 1), "rmnet_data2", "ambiguous", nil},
		{"invalid third slot", strings.Replace(raw, "Id = 1\n", "Id = 2\n", 1), "rmnet_data2", "ambiguous", nil},
		{"unavailable", "Permission Denial: telephony.registry\n" + raw, "", "unavailable", nil},
		{"truncated", raw + "\n*** SERVICE 'telephony.registry' DUMP TIMEOUT ***\n", "", "unavailable", nil},
		{"oversized", raw + strings.Repeat("x", 4<<20), "", "unavailable", nil},
		{"display only", "Phone Id=0\n  mDataConnectionState=2\n  mDisplayInfo={network=NR override=NR_ADVANCED}", "", "incomplete", nil},
		{"broken cell", "Phone Id=0\n  mDataConnectionState=2\n  mCellInfo=[" + strings.TrimSuffix(assessNR(612, 100, -76), "}"), "", "incomplete", nil},
	}
	for _, tc := range examples {
		t.Run(tc.name, func(t *testing.T) {
			got := parseRadioSample(tc.input, "unknown", tc.up, tc.cached, 100*time.Second)
			if got.State != tc.state || got.Available || len(got.Serving)+len(got.Neighbors)+len(got.Levels) > 0 {
				t.Fatalf("unexpected sample: %+v", got)
			}
		})
	}
}

func TestRadioAssessRepeated(t *testing.T) {
	snapshot := func(sec int) radioAssessment {
		return assessExample(sec, assessNR(0, sec, -92), assessNR(1, sec, -90), assessNR(2, sec, -76),
			assessNR(3, sec, -62+(sec-100)*8), assessNR(4, 100, -48), strings.Replace(assessNR(5, sec, -52), "ssRsrq=-10", "ssRsrq=2147483647", 1),
			strings.Replace(assessNR(6, sec, -57), "ssSinr=15", "ssSinr=-5", 1))
	}
	run := func(one, two radioAssessment, wantN int) radioAssessment {
		n := 0
		result, err := assessRadioSamples(context.Background(), func(context.Context) radioAssessment {
			n++
			if n == 1 {
				return one
			}
			return two
		}, 0)
		if err != nil || n != wantN {
			t.Fatalf("expected %d samples, got %d: %v", wantN, n, err)
		}
		return result
	}
	a, b := snapshot(100), snapshot(101)
	result := run(a, b, 2)
	if len(result.Candidates) != 2 || result.Candidates[0].PCI != 2 || result.Candidates[1].PCI != 1 || result.Candidates[1].Samples != 2 || result.Neighbors[4].Samples != 1 {
		t.Fatalf("poor, repeated, or unstable recommendations: %+v", result)
	}
	if got := run(a, a, 2); len(got.Candidates) > 0 {
		t.Fatal("same cached observation counted twice")
	}
	if got := run(assessExample(100), b, 1); len(got.Candidates) > 0 {
		t.Fatal("expected no candidates")
	}
	if got := run(radioEmpty("wifi", "wifi"), b, 1); len(got.Candidates) > 0 || got.State != "wifi" {
		t.Fatal("Wi-Fi relay assessed as cellular")
	}
	b.sub++
	if got := run(a, b, 2); got.State != "ambiguous" || len(got.Candidates) > 0 {
		t.Fatal("SIM swap accepted")
	}
	if got := run(a, radioEmpty("unavailable", "cellular"), 2); got.Available {
		t.Fatal("failed refresh reused previous snapshot")
	}
}

func TestRadioAssessHistory(t *testing.T) {
	a := assessExample(100)
	st := hostSignalStatus{Available: true, Mode: "cellular", Slot: a.Slot, SubID: a.sub, UpdatedAt: a.TS, History: []SignalHistoryPoint{
		{Ts: a.TS - 301, RSRPdBm: -131}, {Ts: a.TS - 110, RSRPdBm: -96, PCI: 1, HasPCI: true, Band: "n78"},
		{Ts: a.TS - 50, RSRPdBm: -100, PCI: 2, HasPCI: true, Band: "n78"}, {Ts: a.TS - 50, RSRPdBm: -139},
		{Ts: a.TS, RSRPdBm: -74, PCI: 2, HasPCI: true, Band: "n41"}, {Ts: a.TS + 10, RSRPdBm: -44},
	}}
	for i := 0; i < 4; i++ {
		b, other := a, st
		switch i {
		case 0:
			other.Slot++
		case 1:
			other.SubID++
		case 2:
			other.UpdatedAt -= 61
		case 3:
			other.Mode = "wifi_sta"
		}
		b.history(other)
		if b.HistorySamples != 0 {
			t.Fatal("accepted history from different/stale link")
		}
	}
	a.history(st)
	a.advise()
	if a.HistorySamples != 3 || a.Changes != 2 || a.SwingDB != 26 || !strings.Contains(a.Advice, "变化") {
		t.Fatalf("bad history summary: %+v", a)
	}
}

func TestRadioAssessDuringChanges(t *testing.T) {
	first := assessExample(100, assessNR(900, 99, -87))
	for _, tc := range []struct {
		name   string
		change func(*radioAssessment)
	}{
		{"serving moved", func(a *radioAssessment) { a.Serving[0].PCI++ }},
		{"unknown serving", func(a *radioAssessment) { a.Serving = nil }},
		{"different interface", func(a *radioAssessment) { a.link = "rmnet_data7" }},
		{"different band", func(a *radioAssessment) { a.Neighbors[0].Band = "n77" }},
		{"quality changed", func(a *radioAssessment) { *a.Neighbors[0].RSRQ = -4 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			second := assessExample(101, assessNR(900, 100, -87))
			tc.change(&second)
			second.compare(first)
			if len(second.Candidates) > 0 {
				t.Fatal("accepted changed link or unstable measurement")
			}
		})
	}
}

func TestRadioAssessMissingIdentityAndConnection(t *testing.T) {
	// Missing per-phone subscription IDs on some Android 16 builds.
	raw := strings.ReplaceAll(fmt.Sprintf(assessDual, assessNR(901, 98, -88)), "mSubId", "mUnknown")
	live := parseRadioSample(raw, "cellular", "rmnet_data2", map[int]int{1: 149727, 2: 149728}, 100*time.Second)
	if live.Slot != 1 || live.sub != 149727 || live.link != "rmnet_data2" {
		t.Fatalf("bearer mapping failed: %+v", live)
	}
	// The cache alone cannot be used to decide which connected slot to assess.
	uncertain := parseRadioSample(raw, "unknown", "", map[int]int{1: 149727, 2: 149728}, 100*time.Second)
	if uncertain.Available || uncertain.State != "ambiguous" {
		t.Fatalf("accepted unproven bearer: %+v", uncertain)
	}
	// IMS-only interfaces are no evidence for tethering.
	raw = strings.Replace(raw, "{InterfaceName: rmnet_data2}", "apn=ims {InterfaceName: rmnet_data2}", 1)
	noBearer := parseRadioSample(raw, "cellular", "rmnet_data2", nil, 100*time.Second)
	if noBearer.Available {
		t.Fatal("IMS-only used for data slot lookup")
	}
}

func TestRadioAssessMissingLevels(t *testing.T) {
	a := parseRadioSample("mActiveDataSubId=1\nPhone Id = 0\n  mSubId=1\n  mDataConnectionState=2\n  mPreciseDataConnectionStates={InterfaceName: ccmni1}", "cellular", "ccmni1", nil, 100*time.Second)
	st := hostSignalStatus{Available: true, Mode: "cellular", Slot: 1, SubID: 1, UpstreamIface: "ccmni0", UpdatedAt: a.TS - 5, History: []SignalHistoryPoint{{Ts: a.TS - 5, RSRPdBm: -95}}}
	a.history(st)
	if a.HistorySamples != 0 {
		t.Fatal("reused history across bearers")
	}
	st.UpstreamIface = "ccmni1"
	a.history(st)
	if a.State != "incomplete" || a.Available || len(a.Levels) != 0 || !strings.Contains(a.Detail, "-95 dBm") || !strings.Contains(a.Detail, "5 秒前") {
		t.Fatalf("history misrepresented as current: %+v", a)
	}
}

// The signal sheet dates a PCI/band change by the later observation. Its
// predecessor can fall outside the window without contributing its level.
func TestRadioAssessmentMatchesSignalChangeWindow(t *testing.T) {
	for _, tc := range []struct {
		name         string
		prev, moved  int64
		want, points int
	}{
		{"crossing", 305, 299, 1, 2},
		{"inclusive cutoff and gap", 600, 300, 1, 2},
		{"long gap", 600, 299, 0, 2},
		{"expired event", 305, 301, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := assessExample(100)
			m := newSignalMonitor(t.TempDir())
			sample := hostSignalStatus{Available: true, Mode: "cellular", Slot: a.Slot, SubID: a.sub, UpstreamIface: a.link, HasPCI: true, PCI: 0, Band: "n78", RSRPdBm: -132, UpdatedAt: a.TS - tc.prev}
			m.sampleFn = func(*server) hostSignalStatus { return sample }
			m.Refresh(nil)
			sample.PCI, sample.Band, sample.RSRPdBm, sample.UpdatedAt = 301, "n41", -80, a.TS-tc.moved
			m.Refresh(nil)
			sample.UpdatedAt = a.TS
			signal := m.Refresh(nil)
			a.history(signal)
			if signal.HandoverCount != tc.want || a.Changes != tc.want || a.SwingDB != 0 || a.HistorySamples != tc.points {
				t.Fatalf("signal=%d assessment=%d want=%d samples=%d swing=%d dB", signal.HandoverCount, a.Changes, tc.want, a.HistorySamples, a.SwingDB)
			}
		})
	}
}

// At the signal sheet's 2.5-second refresh cadence the 60-element chart can
// rotate before the 5-minute event counter expires. Compare the same stream.
func TestRadioAssessmentMatchesSignalAfterChartRollover(t *testing.T) {
	a := assessExample(100)
	m := newSignalMonitor(t.TempDir())
	sample := hostSignalStatus{Available: true, Mode: "cellular", Slot: a.Slot, SubID: a.sub, UpstreamIface: a.link, HasPCI: true, PCI: 0, Band: "n78", RSRPdBm: -80}
	m.sampleFn = func(*server) hostSignalStatus { return sample }
	for i := 0; i <= 100; i++ {
		sample.UpdatedAt = a.TS - 300 + int64(i*3)
		if i == 1 || i == 100 {
			sample.PCI++
		}
		m.Refresh(nil)
	}
	st := m.PeekCached(nil)
	a.history(st)
	if st.HandoverCount != 2 || a.Changes != 2 || a.HistorySamples != 60 {
		t.Fatalf("signal=%d assessment=%d samples=%d", st.HandoverCount, a.Changes, a.HistorySamples)
	}
	// A recent snapshot can still include an event that expired by assessment time.
	later := assessExample(101)
	later.TS = a.TS + 4
	later.history(st)
	if later.Changes != 1 {
		t.Fatalf("expired change counted in later assessment: %d", later.Changes)
	}
}

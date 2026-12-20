package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Synthetic registry records only. Neither the modem nor any network is queried.
func TestRadioAssessCurrentBearerEvidence(t *testing.T) {
	raw := fmt.Sprintf(assessDual, "")
	for _, tc := range []struct {
		name, from, to string
		cache          map[int]int
	}{
		{"stale slot binding", "", "", map[int]int{1: 149728, 2: 149727}},
		{"no connection state", "mDataConnectionState=2", "", nil},
		{"duplicate active record", "mActiveDataSubId = 149727", "mActiveDataSubId=149727\nmActiveDataSubId=149727", nil},
		{"unsupported subscription", "149727", "4294967296", nil},
		{"missing slot delimiter", "Phone Id = 1", "PhoneId = 1 (incomplete)", nil},
		{"out of service", "mOperatorAlphaLong", "mDataRegState=1(OUT_OF_SERVICE) mOperatorAlphaLong", nil},
		{"truncated link", "rmnet_data2}", "rmnet_data2", nil},
		{"disconnected precise bearer", "{InterfaceName: rmnet_data2}", "{state: DISCONNECTED LinkProperties: {InterfaceName: rmnet_data2}}", nil},
		{"mixed command failure", "local logs:", "Exception occurred while dumping:\n  java.lang.IllegalStateException: partial\nlocal logs:", nil},
		{"binary output", "local logs:", "\x00\nlocal logs:", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := raw
			if tc.from != "" {
				input = strings.ReplaceAll(raw, tc.from, tc.to)
			}
			a := parseRadioSample(input, "cellular", "rmnet_data2", tc.cache, 100*time.Second)
			if a.Available || a.Slot != 0 || a.link != "" {
				t.Errorf("accepted unconfirmed phone as slot %d", a.Slot)
			}
			if _, _, ok := qualityPhone(input, "rmnet_data2", tc.cache); ok {
				t.Error("accepted unconfirmed phone for latency sampling")
			}
		})
	}
}

func TestRadioAssessDataRegistration(t *testing.T) {
	const start = "Phone Id=1\n  mDataConnectionState=2\n  mServiceState={mDataRegState=0(IN_SERVICE), mNetworkRegistrationInfos=["
	reg := func(domain, transport, state string, pci int) string {
		return fmt.Sprintf("NetworkRegistrationInfo{ domain=%s transportType=%s registrationState=%s cellIdentity=CellIdentityLte:{ mPci=%d mEarfcn=100 mBands=[1] mAdditionalPlmns={} } }", domain, transport, state, pci)
	}
	voice := reg("CS", "WWAN", "HOME", 11)
	idle := reg("PS", "WWAN", "NOT_REG_SEARCHING", 12)
	wifi := reg("PS", "WLAN", "HOME", 13)
	data := reg("PS", "WWAN", "ROAMING", 0)
	for _, tc := range []struct {
		name    string
		entries []string
		count   int
	}{
		{"voice only", []string{voice}, 0},
		{"disconnected", []string{idle, wifi}, 0},
		{"registered mobile data", []string{voice, idle, wifi, data}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := parseRadioSample(start+strings.Join(tc.entries, ", ")+"]}", "unknown", "", nil, 100*time.Second)
			if len(a.Serving) != tc.count || tc.count == 1 && a.Serving[0].PCI != 0 {
				t.Errorf("picked non-data registration, %d serving", len(a.Serving))
			}
		})
	}
}

func TestRadioAssessIdentityAndRole(t *testing.T) {
	const prefix = "Phone Id=0\n  mDataConnectionState=2\n  "
	const lte = "CellIdentityLte:{mPci=0 mEarfcn=0 mBands=[1]}"
	const nr = "CellIdentityNr:{mPci=0 mNrArfcn=627264 mBands=[78]}"
	const placeholder = "CellIdentityLte:{mPci=0 mEarfcn=0 mBands=[] mBandwidth=0}"
	a := parseRadioSample(prefix+nr+"\n  "+lte+"\n  "+placeholder, "unknown", "", nil, 100*time.Second)
	if len(a.Serving) != 2 || a.Serving[0].Band != "B1" || a.Serving[0].ARFCN != 0 || a.Serving[1].Band != "n78" {
		t.Error("standalone LTE/NR identity overwritten by trailing placeholder")
	}
	if got := parseRadioSample(prefix+placeholder, "unknown", "", nil, 100*time.Second); got.Available {
		t.Error("all-zero LTE placeholder shown as serving")
	}
	c := assessNR(90, 100, -88)
	for _, bad := range []string{
		strings.Replace(c, "CellIdentityNr:", "CellIdentityLte:", 1),
		strings.Replace(c, "CellSignalStrengthNr:", nr+" CellSignalStrengthNr:", 1),
		strings.Replace(c, "mCellConnectionStatus=0", "mCellConnectionStatus=1", 1),
	} {
		b := parseRadioSample(prefix+"mCellInfo=["+bad+"]", "unknown", "", nil, 100*time.Second)
		if b.Available {
			t.Error("contradictory registration or identity accepted")
		}
	}
	secondary := strings.Replace(assessNR(55, 100, -80), "mCellConnectionStatus=0", "mCellConnectionStatus=2", 1)
	input := strings.Replace(fmt.Sprintf(assessDual, secondary), "SecondaryServing", "PrimaryServing", 1)
	if b := parseRadioSample(input, "cellular", "rmnet_data2", nil, 100*time.Second); len(b.Carriers) != 1 || b.Carriers[0].Role != "primary" {
		t.Error("secondary measurement displaced a primary physical carrier")
	}
}

func TestRadioAssessComparableCells(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*radioAssessment)
	}{
		{"serving band", func(b *radioAssessment) { b.Serving[0].Band = "n77" }},
		{"serving role", func(b *radioAssessment) { b.Serving[0].Role = "primary" }},
		{"secondary channel", func(b *radioAssessment) { b.Carriers[0].ARFCN++ }},
		{"secondary role", func(b *radioAssessment) { b.Carriers[0].Role = "primary" }},
		{"lost carrier", func(b *radioAssessment) { b.Carriers = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := assessExample(100, assessNR(0, 99, -86))
			second := assessExample(101, assessNR(0, 100, -86))
			tc.change(&second)
			second.compare(first)
			if len(second.Candidates) != 0 || second.Neighbors[0].Samples != 1 {
				t.Error("compared across a serving or carrier change")
			}
		})
	}
	for _, bands := range []string{"[]", "[77, 78]", "[0,78]", "[78] mBands=[77]"} {
		sample := func(sec int) radioAssessment {
			return assessExample(sec, strings.Replace(assessNR(0, sec, -88), "[78]", bands, 1))
		}
		b := sample(101)
		b.compare(sample(100))
		if len(b.Candidates) > 0 || len(b.Neighbors) > 0 && b.Neighbors[0].Band != "" {
			t.Errorf("asserted a single usable band for %q", bands)
		}
	}
}

func assessRegisteredNR(pci, sec int) string {
	s := strings.Replace(assessNR(pci, sec, -86), "mRegistered=NO", "mRegistered=YES", 1)
	return strings.Replace(s, "mCellConnectionStatus=0", "mCellConnectionStatus=1", 1)
}

// The registry's array order is not a timestamp. Only the most recent
// unambiguous registered measurement can fill a missing current identity.
func TestRadioAssessFreshRegistrationOrder(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second string
		want          int
	}{
		{"old first", assessRegisteredNR(16, 86), assessRegisteredNR(0, 100), 0},
		{"new first", assessRegisteredNR(0, 100), assessRegisteredNR(16, 86), 0},
		{"equal timestamps conflict", assessRegisteredNR(0, 99), assessRegisteredNR(16, 99), -1},
		{"same record repeated", assessRegisteredNR(0, 99), assessRegisteredNR(0, 99), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "Phone Id=0\n  mDataConnectionState=2\n  mCellInfo=[" + tc.first + ", " + tc.second + "]"
			a := parseRadioSample(raw, "unknown", "", nil, 100*time.Second)
			if tc.want < 0 && len(a.Serving) != 0 || tc.want >= 0 && (len(a.Serving) != 1 || a.Serving[0].PCI != tc.want) {
				t.Error("selected an outdated or ambiguous registered measurement")
			}
		})
	}
}

func TestRadioAssessFieldBoundaries(t *testing.T) {
	const prefix = "Phone Id=0\n  mDataConnectionState=2\n  "
	c := assessNR(0, 100, -85)
	for _, tc := range []struct{ name, field string }{
		{"missing identity channel", "mCellInfo=[" + strings.Replace(c, "mNrArfcn=633984 mBands=[78]}", "mBands=[78]} mNrArfcn=633984", 1) + "]"},
		{"mismatched signal", "mCellInfo=[" + strings.Replace(c, "CellSignalStrengthNr:", "CellSignalStrengthLte:", 1) + "]"},
		{"partial signal", "mSignalStrength=SignalStrength:{mNr=CellSignalStrengthNr:{ssRsrp=-88}"},
		{"truncated list", "mCellInfo=[" + c},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := parseRadioSample(prefix+tc.field, "unknown", "", nil, 100*time.Second)
			if a.Available || a.UnknownCount == 0 {
				t.Error("accepted fields outside the complete matching block")
			}
		})
	}
}

func TestRadioAssessLinkHistory(t *testing.T) {
	raw := fmt.Sprintf(assessDual, "")
	a := parseRadioSample(raw, "cellular", "rmnet_data7", nil, 100*time.Second)
	if !a.Available || a.link != "" {
		t.Fatal("expected passive data SIM without matching bearer")
	}
	st := hostSignalStatus{Available: true, Mode: "cellular", Slot: a.Slot, SubID: a.sub, UpdatedAt: a.TS, History: []SignalHistoryPoint{{Ts: a.TS, RSRPdBm: -75}}}
	a.history(st)
	if a.HistorySamples != 0 {
		t.Error("unverified bearer inherited history")
	}
	raw = strings.ReplaceAll(raw, "mSubId=", "mUnsupported=")
	raw = strings.Replace(raw, "{InterfaceName: rmnet_data2}", "{apn=ims state: DISCONNECTED {InterfaceName: rmnet_data8}, apn=default state: CONNECTED {InterfaceName: v4-rmnet_data2}}", 1)
	if slot, _, ok := qualityPhone(raw, "rmnet_data2", map[int]int{1: 149727, 2: 149728}); !ok || slot != 1 {
		t.Error("unrelated IMS failure blocked verified CLAT bearer")
	}
}

func TestRadioAssessUpstreamEvidence(t *testing.T) {
	const now int64 = 800
	base := ifaceDetect{Ts: now, Iface: "ap0", Upstream: "rmnet_data2", UpstreamClass: "cell", UpstreamSource: "tethering", TetherUpstream: "v4-rmnet_data2", LocalUpstream: "rmnet_data2", LocalUpstreamClass: "cell"}
	if mode, up := radioAssessmentUpstream(base, now); mode != "cellular" || up != "rmnet_data2" {
		t.Fatal("complete cellular evidence missing")
	}
	for name, change := range map[string]func(*ifaceDetect){
		"stale":             func(d *ifaceDetect) { d.Ts = now - 121 },
		"future":            func(d *ifaceDetect) { d.Ts = now + 90 },
		"VPN":               func(d *ifaceDetect) { d.VPNActive = true },
		"inferred":          func(d *ifaceDetect) { d.UpstreamSource = "route_physical"; d.TetherUpstream = "" },
		"conflicting links": func(d *ifaceDetect) { d.LocalUpstream = "ccmni1" },
		"aggregate interface": func(d *ifaceDetect) {
			d.Upstream = "rmnet_ipa0"
			d.TetherUpstream = d.Upstream
			d.LocalUpstream = d.Upstream
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := base
			change(&d)
			if mode, up := radioAssessmentUpstream(d, now); mode != "unknown" || up != "" {
				t.Error("labeled uncertain route as confirmed upstream")
			}
		})
	}
	base.Upstream, base.TetherUpstream, base.UpstreamClass = "wlan0", "wlan0", "wifi"
	if mode, up := radioAssessmentUpstream(base, now); mode != "wifi" || up != "" {
		t.Error("Wi-Fi relay did not suppress cellular assessment")
	}
	base.UpstreamSource, base.TetherUpstream, base.LocalUpstream, base.LocalUpstreamClass = "route", "", "wlan0", "wifi"
	if mode, up := radioAssessmentUpstream(base, now); mode != "wifi" || up != "" {
		t.Error("local Wi-Fi did not suppress cellular assessment")
	}
}

// A stale former registration must not hide a new neighbor. Conversely a
// fresh but contradictory measurement cannot replace a current identity.
func TestRadioAssessConflictingCaches(t *testing.T) {
	a := assessExample(100, assessRegisteredNR(0, 84), assessNR(0, 99, -84))
	if a.StaleCount != 1 || len(a.Neighbors) != 1 || a.Neighbors[0].PCI != 0 {
		t.Error("stale registration hid current neighbor")
	}
	current := func(field string) radioAssessment {
		input := "Phone Id=0\n  mDataConnectionState=2\n  " + field + "\n  mCellInfo=[" + assessRegisteredNR(0, 100) + "]"
		return parseRadioSample(input, "unknown", "", nil, 100*time.Second)
	}
	a = current("mCellIdentity=CellIdentityNr:{mPci=0 mNrArfcn=633984 mBands=[77]}")
	if len(a.Serving) != 1 || a.Serving[0].Band != "n77" || a.Serving[0].RSRP != nil || a.UnknownCount != 1 {
		t.Error("attached measurements from an overlapping band to a different serving identity")
	}
	a = current("mPhysicalChannelConfigList=[{mConnectionStatus=SecondaryServing,mNetworkType=NR,mDownlinkChannelNumber=633984,mBand=78,mPhysicalCellId=0}]")
	if len(a.Carriers) != 1 || a.Carriers[0].Role != "secondary" || len(a.Serving) != 0 || a.UnknownCount != 1 {
		t.Error("same key simultaneously confirmed as primary and secondary")
	}
}

func TestRadioAssessCachedRoleOrder(t *testing.T) {
	const prefix = "Phone Id=0\n  mDataConnectionState=2\n  mCellInfo=["
	secondary := strings.Replace(assessNR(0, 99, -81), "mCellConnectionStatus=0", "mCellConnectionStatus=2", 1)
	for _, tc := range []struct{ sec, serving, carriers, unknown int }{
		{98, 0, 1, 0}, {99, 0, 0, 1}, {100, 1, 0, 0},
	} {
		p := assessRegisteredNR(0, tc.sec)
		for _, pair := range []string{p + ", " + secondary, secondary + ", " + p} {
			a := parseRadioSample(prefix+pair+"]", "unknown", "", nil, 100*time.Second)
			if len(a.Serving) != tc.serving || len(a.Carriers) != tc.carriers || a.UnknownCount != tc.unknown {
				t.Errorf("incorrect role selection for primary timestamp %d, got serving=%d carriers=%d unknown=%d", tc.sec, len(a.Serving), len(a.Carriers), a.UnknownCount)
			}
		}
	}
}

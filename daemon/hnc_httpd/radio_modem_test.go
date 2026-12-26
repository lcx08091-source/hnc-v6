package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"hnc_httpd/internal/qmibands"
)

// Replace only the private Android/modem pipes. The real API, mutexes,
// selection validator, on-disk journal and timers remain in the test.
// Wire bytes and binding to the same NAS client are covered independently
// in qmibands including the optional offline kernel guest.
type lockRig struct {
	phone                  *cardPhone
	stock, now             qmibands.ControlSnapshot
	ranges                 [2]string
	mode, physical         string
	writes                 []string
	dropAck, ignore, deny  bool
	probes                 int
	rfReads, rfClient      int
	rfGuard                string
	servingRAT, servingWhy string
	servingReads           int
	reject                 bool
	onServing              func(int, *qmibands.ServingCell)
}

const stockRanges = "1:1,2:-;2:1,8:-;3:1,3,41:-;6:41,78:-"

func testModem(t *testing.T) *lockRig {
	p := testPhone(t)
	s := qmibands.ControlSnapshot{UIM: [2]int{2, 1}, DataRoute: qmibands.DataRoute{DDS: 2}, LTE: []int{1, 3, 41, 66}, NR: []int{20, 41, 78}, LTEKeys: [2]string{"empty", "empty"}, NRKeys: [2]string{"empty", "unknown"}, LTEFull: true, BandsWrite: true, NRWrite: true, LTEWrite: true}
	for i := range s.Profiles {
		b := &s.Profiles[i]
		b.Mode[0] = 0x50
		b.LTE = [32]byte{0: 5, 5: 1, 8: 2, 31: 0x80}
		b.HasLegacy = true
		b.Legacy = [8]byte{0: 5, 5: 1}
		b.SA = [64]byte{5: 1, 9: 32, 63: 0x40}
		if i == 0 {
			b.SA[2] = 8
		}
		b.NSA = b.SA
	}
	if !s.Valid() {
		t.Fatal("invalid test profiles")
	}
	return &lockRig{phone: p, stock: s, now: s, mode: "dsds", physical: "1 2", ranges: [2]string{stockRanges, stockRanges}}
}
func (r *lockRig) bridge(ctx context.Context, line string) string {
	f := strings.Split(line, " ")
	switch f[0] {
	case "SERVING_MAP":
		if r.rfGuard != "" {
			return r.rfGuard
		}
		rat := r.servingRAT
		if rat == "" {
			rat = "NR"
		}
		return r.bridge(ctx, "RF_MAP") + " " + rat
	case "RF_MAP":
		if r.rfGuard != "" {
			return r.rfGuard
		}
		fallthrough
	case "MAP", "RECOVER_MAP":
		return "MAP " + r.physical + " " + r.phone.run(ctx, "READ")
	case "RANGES", "CHECK_RANGES", "RANGE_SET", "RANGE_RESTORE":
		i := int(f[1][0] - '1')
		if i < 0 || i > 1 || f[2] != r.phone.ids[i] {
			return "CHANGED"
		}
		if r.phone.guard != "OK" {
			return r.phone.guard
		}
		if f[0] == "RANGES" || f[0] == "CHECK_RANGES" {
			if r.ranges[i] == "" {
				return "EMPTY"
			}
			return "RANGES " + r.ranges[i]
		}
		if len(f) != 5 || f[3] != r.ranges[i] {
			return "CHANGED"
		}
		r.writes = append(r.writes, f[0]+f[1])
		if !r.ignore {
			r.ranges[i] = f[4]
		}
		if r.dropAck {
			return "TIMEOUT"
		}
		return "ACK"
	}
	return r.phone.run(ctx, line)
}

func (r *lockRig) run(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
	before := r.now
	out := qmibands.ControlResult{State: qmibands.Observed, Snapshot: &before}
	if j.Op == "probe" {
		r.probes++
		return out
	}
	if j.Op == "serving" {
		if !j.RF.Valid() || j.Target != nil || j.Plan != nil || !j.RF.Base.Same(before) {
			out.State = qmibands.Ambiguous
			return out
		}
		r.servingReads++
		v := &qmibands.ServingCell{Basis: "split", Target: &qmibands.CellInput{Band: 78, Channel: 630048, PCI: 989, SCS: 1}}
		if r.servingRAT == "LTE" {
			v = &qmibands.ServingCell{Basis: "lte", Target: &qmibands.CellInput{Band: 3, Channel: 1789, PCI: 246, SCS: -1}}
		}
		if r.servingWhy != "" {
			v = &qmibands.ServingCell{Why: r.servingWhy}
		}
		if r.onServing != nil {
			r.onServing(r.servingReads, v)
		}
		out.Serving = v
		return out
	}
	if j.Op == "rf" {
		if !j.RF.Valid() || j.Target != nil || j.Plan != nil {
			r.phone.t.Fatal("malformed RF query")
		}
		r.rfReads++
		r.rfClient = j.RF.Client
		out.RF = &qmibands.RFBands{LTE: []int{3}, NR: []int{78}}
		if r.rfClient == 1 {
			out.RF = &qmibands.RFBands{LTE: []int{}, NR: []int{41}}
		}
		return out
	}
	p := j.Plan
	if p == nil || !p.Valid() || ctx.Err() != nil {
		r.phone.t.Fatal("invalid worker call")
	}
	if j.Op == "apply" && !p.Base.Same(before) || j.Op == "restore" && !j.Restorable(before) {
		out.NotSent = true
		out.State = qmibands.Ambiguous
		return out
	}
	i := p.Client - 1
	r.writes = append(r.writes, fmt.Sprintf("%s:%s:%d", j.Op, p.Family, p.Client))
	out.Sent = true
	if r.deny || r.reject {
		out.Rejected = r.reject
		out.State = qmibands.Busy
		return out
	}
	out.Ack = true
	if r.ignore {
		return out
	}
	if r.dropAck {
		out.State = qmibands.Timeout
		out.Ack = false
	}
	profile, base := &r.now.Profiles[i], p.Base.Profiles[i]
	switch p.Family {
	case "lte", "sa", "nsa":
		list := r.now.NR
		mask := profile.SA[:]
		switch p.Family {
		case "lte":
			profile.LTE = base.LTE
			profile.Legacy = base.Legacy
			mask = profile.LTE[:]
			list = r.now.LTE
		case "nsa":
			profile.NSA = base.NSA
			mask = profile.NSA[:]
		case "sa":
			profile.SA = base.SA
		}
		if j.Op == "apply" {
			for _, b := range list {
				if !slices.Contains(p.Keep, b) {
					k, bit := (b-1)/8, byte(1<<((b-1)%8))
					mask[k] &^= bit
					if p.Family == "lte" && b <= 43 {
						profile.Legacy[k] &^= bit
					}
				}
			}
		}
	case "lte_pci", "nr_pci", "nr_channel":
		k := p.Key
		if j.Op == "restore" {
			k = "empty"
		} else if j.Target == nil {
			r.phone.t.Fatal("missing target")
		}
		if p.Family == "lte_pci" {
			r.now.LTEKeys[i] = k
		} else {
			r.now.NRAckOnly[i] = false
			if j.Op == "restore" {
				k = p.Base.NRKeys[i]
				r.now.NRAckOnly[i] = p.Base.NRAckOnly[i]
			}
			r.now.NRKeys[i] = k
		}
	default:
		r.phone.t.Fatal("unhandled family")
	}
	return out
}
func (r *lockRig) install(s *server) {
	c := s.radioTrial
	c.bridge = r.bridge
	c.modem.run = r.run
	c.settings = true
	c.run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "getprop" || len(args) != 1 {
			return "", errRadioRead
		}
		switch args[0] {
		case "ro.soc.manufacturer":
			return "QTI", nil
		case "ro.hardware":
			return "qcom", nil
		case "persist.radio.multisim.config":
			return r.mode, nil
		}
		return "", errRadioRead
	}
}
func (r *lockRig) server() *server {
	s := notifServer621(r.phone.t)
	r.install(s)
	return s
}

const lockPath = "/api/radio/lock"

// The wire format uses independent 128-bit challenges. Their hexadecimal
// text can contain a fixture's decimal channel by coincidence. Exclude only
// well-formed challenges in the four fields that actually carry them.
var radioChallengeField = regexp.MustCompile(`"(?:token|sample|notice|external_review)":"[0-9a-f]{32}"`)

func radioPrivateResponse(raw string) bool {
	visible := radioChallengeField.ReplaceAllString(raw, "")
	for _, v := range []string{"630048", "66536", "790535", strings.Repeat("a", 64), strings.Repeat("1", 64), "Legacy", "UIM", "Profiles", "NRKeys", "RANGES "} {
		if strings.Contains(visible, v) {
			return true
		}
	}
	lower := strings.ToLower(raw)
	return strings.Contains(lower, `"pci"`) || strings.Contains(lower, `"channel"`)
}

func TestRadioResponsePrivacy(t *testing.T) {
	collision := "a66536b630048c790535" + strings.Repeat("e", 12)
	for _, name := range []string{"token", "notice", "sample", "external_review"} {
		base := fmt.Sprintf(`"%s":%q`, name, collision)
		if radioPrivateResponse("{" + base + "}") {
			t.Fatal("random challenge mistaken for radio data", name)
		}
		for _, leak := range []string{`"detail":"band 66536"`, `"other":630048`, `"PCI":0`, `"Channel":1`, `"mask":"790535"`, `"detail":"` + collision + `"`} {
			if !radioPrivateResponse("{" + base + "," + leak + "}") {
				t.Fatal("missed exposed field", name, leak)
			}
		}
	}
	if !radioPrivateResponse(`{"token":"66536"}`) {
		t.Fatal("short numeric field mistaken for an opaque challenge")
	}
}

func lockPost(t *testing.T, h http.Handler, body string, code int) radioLockStatus {
	t.Helper()
	w := featureResponse630(h, notifReq621("POST", lockPath, body))
	raw := w.Body.String()
	if code != w.Code {
		t.Fatalf("unexpected HTTP %d wanted %d: %s", w.Code, code, raw)
	}
	if radioPrivateResponse(raw) {
		t.Fatal("private pipe data in WebUI response")
	}
	var v struct {
		Lock radioLockStatus `json:"lock"`
		OK   bool            `json:"ok"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.OK != (code == 200) {
		t.Fatal(raw, err)
	}
	return v.Lock
}
func probeRig(t *testing.T, h http.Handler, slot int, backend string) radioLockStatus {
	t.Helper()
	v := lockPost(t, h, fmt.Sprintf(`{"op":"probe","slot":%d,"backend":%q}`, slot, backend), 200)
	if v.State != "ready" || v.Slot != slot || len(v.Token) != 32 {
		t.Fatalf("missing options %+v", v)
	}
	return v
}
func lockBody(v radioLockStatus, params string) string {
	return fmt.Sprintf(`{"op":"apply","slot":%d,"token":%q,%s}`, v.Slot, v.Token, params)
}
func lockAction(v radioLockStatus, op string) string {
	return fmt.Sprintf(`{"op":%q,"token":%q}`, op, v.Token)
}

// A disabled RAT must not invalidate the other RAT's editor on the wire.
func TestRadioModemModeOptions(t *testing.T) {
	for _, tc := range []struct {
		mode         byte
		lte, sa, nsa bool
	}{
		{0x10, true, false, false},
		{0x40, false, true, false},
		{0x50, true, true, true},
	} {
		r := testModem(t)
		r.now.Profiles[1].Mode[0] = tc.mode
		h := http.HandlerFunc(r.server().apiRadioLock)
		v := probeRig(t, h, 1, "qmi")
		o := v.Options
		if o == nil || o.LTE == nil || o.SA == nil || o.NSA == nil ||
			(len(o.LTE) > 0) != tc.lte || (len(o.SA) > 0) != tc.sa || (len(o.NSA) > 0) != tc.nsa ||
			o.BandLTE != tc.lte || o.LTECell != tc.lte || o.BandSA != tc.sa || o.BandNSA != tc.nsa || o.NRCell {
			t.Errorf("mode %x returned missing or inconsistent band options: %+v", tc.mode, o)
		}
	}
}

func TestRadioModemAllFamilies(t *testing.T) {
	for _, tc := range []struct {
		backend, family, params, write string
		slot                           int
	}{
		{"qmi", "lte", `"bands":[3,66]`, "apply:lte:2", 1},
		{"qmi", "sa", `"bands":[78]`, "apply:sa:2", 1},
		{"qmi", "nsa", `"bands":[20,78]`, "apply:nsa:1", 2},
		{"qmi", "nr_channel", `"band":78,"channel":630048,"scs":30`, "apply:nr_channel:1", 2},
		{"qmi", "nr_pci", `"band":78,"channel":630048,"scs":30,"pci":0`, "apply:nr_pci:1", 2},
		{"qmi", "lte_pci", `"band":66,"channel":66536,"pci":503`, "apply:lte_pci:2", 1},
		{"android", "lte", `"bands":[1,41]`, "RANGE_SET1", 1},
		{"android", "nr", `"bands":[78]`, "RANGE_SET2", 2},
		{"android", "lte_channel", `"band":1,"channel":0`, "RANGE_SET2", 2},
		{"android", "nr_channel", `"band":78,"channel":630048`, "RANGE_SET1", 1},
	} {
		t.Run(tc.backend+"_"+tc.family, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := testModem(t)
				s := r.server()
				h := http.HandlerFunc(s.apiRadioLock)
				v := probeRig(t, h, tc.slot, tc.backend)
				if tc.backend == "qmi" && (v.Options == nil || v.Options.NRCell != (tc.slot == 2)) {
					t.Fatal("mismatched lock capabilities")
				}
				body := lockBody(v, fmt.Sprintf(`"family":%q,%s`, tc.family, tc.params))
				applied := lockPost(t, h, body, 200)
				if applied.State != "trial" || !applied.CanExtend || applied.Seconds < 59 || applied.Backend != tc.backend || applied.Family != tc.family || !slices.Equal(r.writes, []string{tc.write}) {
					t.Fatalf("incorrect dispatch %+v %v", applied, r.writes)
				}
				lockPost(t, h, body, 409)
				if s.surveyIdle() {
					t.Fatal("allowed concurrent measurement")
				}
				p, err := s.radioPreference(t.Context(), "state", "")
				if err != nil || p.Lock == nil || p.Lock.Token != applied.Token || p.CanTrial {
					t.Fatal("did not resume pending lock on WebUI reopen", p)
				}
				journal := s.radioTrial.path()
				data, e := os.ReadFile(journal)
				if e != nil || strings.Contains(string(data), "630048") || strings.Contains(string(data), "66536") || strings.Contains(string(data), "\"Channel\"") {
					t.Fatal("missing or sensitive journal")
				}
				st, _ := os.Lstat(journal)
				if st.Mode().Perm() != 0600 || !s.radioTrial.ownsRecord() {
					t.Fatal("lost journal ownership")
				}
				result := lockPost(t, h, lockAction(applied, "restore"), 200)
				if result.State != "restored" || !r.now.Same(r.stock) || len(r.writes) != 2 || r.ranges != [2]string{stockRanges, stockRanges} || len(r.phone.writes) > 0 {
					t.Fatal("wrong restoration", result)
				}
				if _, e = os.Lstat(journal); !os.IsNotExist(e) {
					t.Fatal("journal remains")
				}
				lockPost(t, h, body, 409)
			})
		})
	}
}
func TestRadioModemLocalOnly(t *testing.T) {
	r := testModem(t)
	s := notifServer621(t)
	r.install(s)
	h := s.handler()
	const body = `{"op":"probe","slot":1}`
	req := notifReq621("POST", lockPath, body)
	req.RemoteAddr = "192.0.2.40:443"
	if w := featureResponse630(http.HandlerFunc(s.apiRadioLock), req); w.Code != 403 {
		t.Fatal("remote allowed", w.Code)
	}
	req = notifReq621("POST", lockPath, body)
	req.Header.Del("X-HNC-CSRF")
	if w := featureResponse630(h, req); w.Code == 200 {
		t.Fatal("missing CSRF allowed")
	}
	if !isWritePath(lockPath) {
		t.Fatal("not a mutation")
	}
	for _, raw := range []string{`{"op":"probe","slot":3}`, `{"op":"probe","slot":1,"slot":2}`, `{"op":"probe","slot":1,"cmd":"probe"}`, `{"op":"restore"}`, `{"op":"state","channel":0}`} {
		lockPost(t, h, raw, 400)
	}
	if r.probes != 0 || len(r.writes) > 0 {
		t.Fatal("invalid inputs reached modem")
	}
	if v := lockPost(t, h, body, 200); v.Options == nil || v.Options.NRCell || !slices.Equal(v.Options.SA, []int{41, 78}) {
		t.Fatal("wrong secondary baseline", v)
	}
}

func TestRadioModemRangesSingleFamily(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		mask      int
	}{
		{"LTE-only", "3:1,3,41:-", radioLTE},
		{"NR-disabled", stockRanges, 790535 &^ radioNR},
		{"NR-only", "6:41,78:-", radioNR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := testModem(t)
			r.phone.masks[0] = tc.mask
			r.ranges[0] = tc.raw
			s := r.server()
			v := probeRig(t, http.HandlerFunc(s.apiRadioLock), 1, "android")
			if v.Ranges == nil || v.Ranges.LTE == nil || v.Ranges.NR == nil {
				t.Fatal("non-array received by WebUI", v.Ranges)
			}
			if (len(v.Ranges.LTE) == 0) != (tc.name == "NR-only") || (len(v.Ranges.NR) > 0) != (tc.name == "NR-only") {
				t.Fatal("offered disallowed bands", v.Ranges)
			}
		})
	}
}

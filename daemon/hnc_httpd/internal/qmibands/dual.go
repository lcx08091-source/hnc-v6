// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"encoding/binary"
	"slices"
	"time"
)

// DualReport contains two transient NAS clients in primary/secondary order.
// They are not Android slots. No raw preference masks or cell identities go
// across the worker's stdout boundary.
type DualReport struct {
	Report
	Radio   bool          `json:"radio"`
	Clients [2]DualClient `json:"clients"`
}

type DualClient struct {
	Binding     State          `json:"binding"`
	Mode        string         `json:"mode"`
	LTEConflict bool           `json:"lte_conflict,omitempty"`
	LTE         *BandSelection `json:"lte,omitempty"`
	SA          *BandSelection `json:"sa,omitempty"`
	NSA         *BandSelection `json:"nsa,omitempty"`
	LTELock     string         `json:"lte_lock"`
	NRLock      string         `json:"nr_lock"`
	Cells       State          `json:"cells"`
	Neighbors   *int           `json:"neighbors,omitempty"`
	LTEServing  bool           `json:"lte_serving"`
	NRServing   bool           `json:"nr_serving"`
}

// BandSelection is absent if the modem did not return a comparable mask.
// An empty list means that all listed hardware bands are selected.
type BandSelection struct {
	Missing []int `json:"missing"`
}

func u16(p []byte) int   { return int(binary.LittleEndian.Uint16(p)) }
func u32(p []byte) int   { return int(binary.LittleEndian.Uint32(p)) }
func validNR(n int) bool { return n > 0 && n <= 3279165 }

// Only a strict subset of the hardware list is comparable. No common band
// could mean that a modem returned a placeholder rather than a usable mask.
func selection(hw []int, mask []byte, size int) *BandSelection {
	if len(mask) != size || len(hw) == 0 || hw[len(hw)-1] > 8*size {
		return nil
	}
	s := &BandSelection{Missing: []int{}}
	for _, n := range hw {
		if mask[(n-1)/8]&(1<<uint((n-1)%8)) == 0 {
			s.Missing = append(s.Missing, n)
		}
	}
	if len(s.Missing) == len(hw) {
		return nil
	}
	return s
}

// NAS GET 0x0034, not the DMS capability mask. libqmi 1cad4859,
// qmi-flags64-nas.h (QmiNasLteBandPreference). B15/16, B22/23 and
// bits after B43 are reserved, even on hardware with newer bands.
func legacyLTEBand(b int) bool {
	return b >= 1 && b <= 14 || b >= 17 && b <= 21 || b >= 24 && b <= 43
}

// Compare only bands defined in both encodings AND present on this modem.
// An empty intersection or two unselected projections prove no agreement.
func compareLTE(hw []int, legacy, extended []byte) (compared, different int) {
	if len(legacy) != 8 || len(extended) != 32 {
		return 0, 0
	}
	active := false
	for _, b := range hw {
		if !legacyLTEBand(b) {
			continue
		}
		i, bit := (b-1)/8, byte(1<<uint((b-1)%8))
		compared++
		if (legacy[i]^extended[i])&bit != 0 {
			different++
		}
		active = active || (legacy[i]|extended[i])&bit != 0
	}
	if !active {
		return 0, 0
	}
	return compared, different
}

func (c *DualClient) readPreferences(f map[byte][]byte, hw Report) {
	c.LTE, c.LTEConflict = nil, false
	legacy, old := f[0x15]
	if mask, extended := f[0x23]; extended {
		_, different := compareLTE(hw.LTE, legacy, mask)
		c.LTEConflict = different > 0
		if !c.LTEConflict && (!old || len(legacy) == 8) {
			c.LTE = selection(hw.LTE, mask, 32)
		}
	} else if old && !slices.ContainsFunc(hw.LTE, func(b int) bool { return !legacyLTEBand(b) }) {
		c.LTE = selection(hw.LTE, legacy, 8)
	}
	c.SA = selection(hw.NR, f[0x2c], 64)
	c.NSA = selection(hw.NR, f[0x2d], 64)
	// NAS RAT mode preference defines bits 0..6, LTE at bit 4 and NR at bit 6.
	if m := f[0x11]; len(m) == 2 && u16(m) > 0 && u16(m) <= 0x7f {
		switch u16(m) & 0x50 {
		case 0x50:
			c.Mode = "lte_nr"
		case 0x10:
			c.Mode = "lte"
		case 0x40:
			c.Mode = "nr"
		default:
			c.Mode = "other"
		}
	}
}

func unknownClient(binding State) DualClient {
	return DualClient{Binding: binding, Mode: "unknown", LTELock: "unknown", NRLock: "unknown", Cells: Unavailable}
}

// Empty LTE list and a successful but fieldless NR receipt do not imply
// that the modem is unlocked. No proprietary targets leave this decoder.
func readLock(kind uint16, f map[byte][]byte) string {
	p := f[0x10]
	if kind == getLTELock {
		if len(p) < 1 || len(p) != 1+4*int(p[0]) {
			return "unknown"
		}
		if p[0] == 0 {
			return "empty"
		}
		for p = p[1:]; len(p) > 0; p = p[4:] {
			if u16(p) > 503 {
				return "unknown"
			}
		}
		return "locked"
	}
	if kind != getNRLock || len(p) != 4 {
		return "unknown"
	}
	switch u32(p) {
	case 0:
		if m := f[0x11]; len(m) == 74 && u16(m) <= 1007 && validNR(u32(m[6:])) {
			return "locked"
		}
	case 1:
		m := f[0x12]
		if len(m) < 9 || len(m) != 1+8*int(m[0]) {
			return "unknown"
		}
		for m = m[1:]; len(m) > 0; m = m[8:] {
			if !validNR(u32(m)) {
				return "unknown"
			}
		}
		return "locked"
	case 2:
		// Only the standard result and the explicit unlock mode. Any other
		// fields can carry conflicting vendor-specific target information.
		if len(f) == 2 && len(f[2]) == 4 {
			return "unlocked"
		}
	}
	return "unknown"
}

// InspectDual runs only in the isolated helper, with the same independent
// process deadline as Inspect. The caller must gate radio on explicit local
// measurement authorization. Without it, no cell request can be dispatched.
func InspectDual(ctx context.Context, radio bool) DualReport {
	return inspectDual(ctx, openTransport, radio)
}

func inspectDual(parent context.Context, open func() (transport, error), radio bool) DualReport {
	return inspectClients(parent, open, radio, nil)
}

// Only the policy and NR lock acknowledgments needed by the local probe.
// Do not pass cell measurements to this in-process observer.
type clientObserver func(index int, id uint16, fields map[byte][]byte)

func inspectClients(parent context.Context, open func() (transport, error), radio bool, observe clientObserver) DualReport {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	r := DualReport{Radio: radio}
	r.Policy = Unavailable
	stop := func(reason State) DualReport {
		for i := range r.Clients {
			r.Clients[i] = unknownClient(reason)
		}
		return r
	}
	probe, done := context.WithTimeout(ctx, time.Second)
	hw, d, e := readService(probe, open, dms, endpoint{})
	done()
	if e == nil {
		r.LTE, r.NR, e = readHardware(hw)
	}
	r.Hardware = state(e)
	if e != nil {
		return stop(Unavailable)
	}
	// Keep the original unbound policy for older WebUIs. Never attribute it to
	// a slot. An unsupported unbound read need not rule out per-client GETs.
	probe, done = context.WithTimeout(ctx, time.Second)
	policy, n, e := readService(probe, open, nas, d)
	done()
	if e == nil {
		r.LTEPolicy, r.SAPolicy, r.NSAPolicy, e = readPolicy(policy)
	}
	r.Policy = state(e)
	if n.port == 0 {
		return stop(r.Policy)
	}
	probe, done = context.WithTimeout(ctx, time.Second)
	f, _, e := readGET(probe, open, nas, getMessages, d, n)
	done()
	if e != nil {
		return stop(state(e))
	}
	flags := f[0x10]
	if len(flags) < 3 || len(flags) != u16(flags)+2 {
		return stop(Invalid)
	}
	listed := func(id uint16) bool {
		idx := int(id/8) + 2
		return idx < len(flags) && flags[idx]&(1<<(id%8)) != 0
	}
	if !listed(bindNAS) {
		return stop(Missing)
	}
	for i := range r.Clients {
		r.Clients[i] = readClient(ctx, open, d, n, i, r.Report, listed, radio, observe)
	}
	return r
}

func readClient(parent context.Context, open func() (transport, error), d, n endpoint, sub int, hw Report, listed func(uint16) bool, radio bool, observe clientObserver) DualClient {
	ctx, done := context.WithTimeout(parent, 1500*time.Millisecond)
	defer done()
	if ctx.Err() != nil {
		return unknownClient(state(ctx.Err()))
	}
	conn, err := open()
	if err != nil {
		return unknownClient(state(err))
	}
	defer conn.close()
	peer, err := discover(ctx, conn, nas, d, n)
	if err == nil {
		_, err = exchange(ctx, conn, peer, nas, bindNAS, sub)
	}
	if err != nil {
		return unknownClient(state(err))
	}
	c := unknownClient(Observed)
	// Every request uses the same newly bound and verified QRTR client.
	for _, id := range [...]uint16{getPolicy, getCells, getNRLock, getLTELock} {
		if id == getCells {
			if !radio {
				continue
			}
		} else if !listed(id) {
			continue
		}
		f, e := exchange(ctx, conn, peer, nas, id, -1)
		if e != nil {
			if id == getCells {
				c.Cells = state(e)
			}
			// Do not reuse a socket after a timeout, transport error or mismatched
			// response. Only an explicit negative modem reply finishes a transaction.
			if e != errRejected {
				break
			}
			continue
		}
		switch id {
		case getPolicy:
			c.readPreferences(f, hw)
			if observe != nil {
				observe(sub, id, f)
			}
		case getCells:
			c.readCells(f)
		case getLTELock:
			c.LTELock = readLock(id, f)
		case getNRLock:
			c.NRLock = readLock(id, f)
			if observe != nil {
				observe(sub, id, f)
			}
		}
	}
	return c
}

func (s State) valid() bool {
	switch s {
	case Observed, Missing, Denied, Busy, Timeout, Ambiguous, Invalid, Unavailable:
		return true
	}
	return false
}
func ordered(b []int, limit int) bool {
	last := 0
	for _, v := range b {
		if v <= last || v > limit {
			return false
		}
		last = v
	}
	return true
}
func (b *BandSelection) valid(hw []int) bool {
	if b == nil {
		return true
	}
	if b.Missing == nil || len(b.Missing) >= len(hw) || !ordered(b.Missing, 512) {
		return false
	}
	for _, v := range b.Missing {
		if _, ok := slices.BinarySearch(hw, v); !ok {
			return false
		}
	}
	return true
}

// Valid checks hardware and platform policy independently of paired NAS reads.
func (r Report) Valid() bool {
	if !r.Hardware.valid() || !r.Policy.valid() || !ordered(r.LTE, 256) || !ordered(r.NR, 512) ||
		(r.Hardware == Observed) != (len(r.LTE)+len(r.NR) > 0) ||
		(r.Policy == Observed) != (r.LTEPolicy || r.SAPolicy || r.NSAPolicy) ||
		r.Hardware != Observed && r.Policy != Unavailable {
		return false
	}
	return true
}

// Valid rejects inconsistent worker output, including accidental disclosure
// of cell observations on the preference-only path.
func (r DualReport) Valid() bool {
	if !r.Report.Valid() {
		return false
	}
	for _, c := range r.Clients {
		if !c.Binding.valid() || !c.Cells.valid() || r.Hardware != Observed && c.Binding != Unavailable {
			return false
		}
		if c.Binding != Observed {
			if c != unknownClient(c.Binding) {
				return false
			}
			continue
		}
		switch c.Mode {
		case "unknown", "lte_nr", "lte", "nr", "other":
		default:
			return false
		}
		switch c.LTELock {
		case "unknown", "empty", "locked":
		default:
			return false
		}
		switch c.NRLock {
		case "unknown", "unlocked", "locked":
		default:
			return false
		}
		if c.LTEConflict && (c.LTE != nil || !slices.ContainsFunc(r.LTE, legacyLTEBand)) {
			return false
		}
		if !c.LTE.valid(r.LTE) || !c.SA.valid(r.NR) || !c.NSA.valid(r.NR) {
			return false
		}
		if !r.Radio && c.Cells != Unavailable || (c.Cells == Observed) != (c.Neighbors != nil || c.NRServing) ||
			c.LTEServing && c.Neighbors == nil || c.Neighbors != nil && (*c.Neighbors < 0 || *c.Neighbors > maxDatagram/10) {
			return false
		}
	}
	return true
}

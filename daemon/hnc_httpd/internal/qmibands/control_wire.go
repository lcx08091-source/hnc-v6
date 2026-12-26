// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"encoding/binary"
	"errors"
	"time"
)

// RFQuery is an explicit, read-only observation on a previously checked
// route. It can never carry a cell target or a write plan.
type RFQuery struct {
	Base   ControlSnapshot
	Client int
}

func (q *RFQuery) Valid() bool {
	return q != nil && q.Client >= 1 && q.Client <= 2 && q.Base.Valid() && q.Base.UIM[q.Client-1] != 0
}

// A failed serving check must never return a measurement. Preserve a
// freshly validated policy privately only when a different occupied lock
// has replaced the one being verified on the same subscription. The
// controller must still match its exact journal field before retiring it.
func (q *RFQuery) replacement(s *ControlSnapshot) *ControlSnapshot {
	if s == nil || !s.sameDevice(q.Base) {
		return nil
	}
	i := q.Client - 1
	changed := func(a, b string) bool {
		return a != b && lockSummary(a) == "occupied" && lockSummary(b) == "occupied"
	}
	if changed(s.NRKeys[i], q.Base.NRKeys[i]) ||
		s.LTEFull == q.Base.LTEFull && changed(s.LTEKeys[i], q.Base.LTEKeys[i]) {
		return s
	}
	return nil
}

// A private pipe protocol, not the WebUI protocol. No op accepts message
// numbers, TLV tags, device paths, shell text or arbitrary byte strings.
type ControlJob struct {
	// A restore is authorized against the most recent independent GET,
	// not the possibly obsolete data subscription from the start of the trial.
	RestoreRoute DataRoute `json:",omitzero"`
	Op           string
	Plan         *ControlPlan `json:",omitempty"`
	Target       *CellInput   `json:",omitempty"`
	RF           *RFQuery     `json:",omitempty"`
	// Full serving tuple, including PCI even when only the channel is set.
	// Never saved in the recovery plan.
	Source74 *CellInput `json:",omitempty"`
	Basis74  string     `json:",omitempty"`
}

type ControlResult struct {
	State    State
	Snapshot *ControlSnapshot `json:",omitempty"` // taken BEFORE any SET
	RF       *RFBands         `json:",omitempty"`
	Serving  *ServingCell     `json:",omitempty"`
	Rejected bool             `json:",omitzero"` // explicit matching NAS refusal, never a transport failure
	NotSent  bool             // definitive pre-dispatch refusal; false on an interrupted worker
	Sent     bool
	Ack      bool
}

func (r ControlResult) Valid() bool {
	if r.Rejected && (!r.Sent || r.State != Busy && r.State != Denied && r.State != Unavailable) {
		return false
	}
	if !r.State.valid() || r.NotSent && (r.Sent || r.State == Observed) || r.Ack && (!r.Sent || r.State != Observed) || r.Sent && !r.Ack && r.State == Observed {
		return false
	}
	if r.RF != nil && (r.State != Observed || r.Sent || r.Snapshot == nil || !r.RF.Valid(r.Snapshot.LTE, r.Snapshot.NR)) {
		return false
	}
	if r.Serving != nil && (r.State != Observed || r.Sent || r.RF != nil || r.Snapshot == nil || !r.Serving.valid(*r.Snapshot)) {
		return false
	}
	if r.Snapshot == nil {
		return !r.Sent && r.State != Observed
	}
	return r.Snapshot.Valid()
}

const setPolicy uint16 = 0x0033
const getRF uint16 = 0x0031

func (j ControlJob) Restorable(s ControlSnapshot) bool {
	return j.Op == "restore" && j.Plan != nil && j.Target == nil && j.RF == nil && j.Source74 == nil &&
		j.Basis74 == "" && j.RestoreRoute == s.DataRoute && j.Plan.CanRestore(s)
}

func (j ControlJob) write() (uint16, []byte, error) {
	p := j.Plan
	if j.RF != nil || p == nil || !p.Valid() || j.Op != "apply" && j.Op != "restore" || !j.validSource() {
		return 0, nil, errMalformed
	}
	if get := p.cellGET(); get != 0 {
		if j.Op == "restore" {
			if j.Target != nil {
				return 0, nil, errMalformed
			}
			return cellClear(get)
		}
		g, err := p.goal(j.Target)
		if err != nil {
			return 0, nil, err
		}
		k, err := g.expectedKey(get, p.Base.LTE)
		if err != nil || k != p.Key {
			return 0, nil, errMalformed
		}
		return g.encode(false)
	}
	if j.Target != nil {
		return 0, nil, errMalformed
	}
	snapshot := p.Base
	if j.Op == "apply" {
		snapshot, _ = p.desired()
	}
	b := snapshot.Profiles[p.Client-1]
	// libqmi NAS 0x33: change duration POWER_CYCLE, followed by exactly
	// one mask. No legacy LTE, mode, registration, PLMN or permanent SET.
	var tag byte
	var mask []byte
	switch p.Family {
	case "lte":
		tag, mask = 0x24, b.LTE[:]
	case "sa":
		tag, mask = 0x2f, b.SA[:]
	case "nsa":
		tag, mask = 0x30, b.NSA[:]
	default:
		return 0, nil, errMalformed
	}
	return setPolicy, append([]byte{0x17, 1, 0, 0, tag, byte(len(mask)), 0}, mask...), nil
}

// Control must run in a short-lived process with a parent-enforced deadline.
// A response with Ack is not verification; the controller obtains an
// independent, freshly bound probe to determine the resulting policy.
func Control(ctx context.Context, job ControlJob) ControlResult {
	return control(ctx, openTransport, job)
}

func control(parent context.Context, open func() (transport, error), j ControlJob) ControlResult {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	result := ControlResult{NotSent: j.Op != "probe" && j.Op != "rf" && j.Op != "serving"}
	result.State = state(controlRequest(ctx, open, j, &result))
	if j.Op == "serving" && result.State == Observed {
		// Close the selected socket and bind afresh on both clients. Discard
		// the entire sample if either policy, route or lock changed while
		// reading the serving cell. Both passes share the original deadline.
		var after ControlResult
		if err := controlRequest(ctx, open, ControlJob{Op: "probe"}, &after); err != nil {
			return ControlResult{State: state(err)}
		}
		if err := ctx.Err(); err != nil {
			return ControlResult{State: state(err)}
		}
		if after.Snapshot == nil || !after.Snapshot.Same(j.RF.Base) {
			return ControlResult{State: Ambiguous, Snapshot: j.RF.replacement(after.Snapshot)}
		}
	}
	return result
}

func controlRequest(ctx context.Context, open func() (transport, error), j ControlJob, out *ControlResult) error {
	if j.Op != "restore" && j.RestoreRoute != (DataRoute{}) {
		return errMalformed
	}
	client := -1
	var msg uint16
	var body []byte
	if j.Op == "probe" || j.Op == "rf" || j.Op == "serving" {
		if j.Plan != nil || j.Target != nil || j.Source74 != nil || j.Basis74 != "" {
			return errMalformed
		}
		if j.Op == "probe" {
			if j.RF != nil {
				return errMalformed
			}
		} else {
			if !j.RF.Valid() {
				return errMalformed
			}
			client = j.RF.Client - 1
		}
	} else {
		var err error
		msg, body, err = j.write()
		if err != nil {
			return errMalformed
		}
		defer clear(body)
		client = j.Plan.Client - 1
	}
	hw, d, err := readService(ctx, open, dms, endpoint{})
	if err != nil {
		return err
	}
	var s ControlSnapshot
	if s.LTE, s.NR, err = readHardware(hw); err != nil {
		return err
	}
	if len(hw[0x12]) == 0 || len(s.LTE) == 0 || len(s.NR) == 0 {
		return errMissing
	}
	f, n, err := readGET(ctx, open, nas, getMessages, d, endpoint{})
	if err != nil {
		return err
	}
	flags := f[0x10]
	if len(flags) < 3 || len(flags) != u16(flags)+2 {
		return errMalformed
	}
	has := func(id uint16) bool {
		b := 2 + int(id/8)
		return b < len(flags) && flags[b]&(1<<(id%8)) != 0
	}
	if !has(bindNAS) || !has(getPolicy) {
		return errMissing
	}
	s.LTEFull = has(getLTEFullLock)
	s.LTEWrite = has(setLTELock) && has(s.lteGET())
	s.NRWrite = has(setNRLock) && has(getNRLock)
	s.BandsWrite = has(setPolicy)
	s.UIM, err = readUIMSlots(ctx, open, d, n)
	if err != nil {
		return err
	}
	if s.UIM == [2]int{} || j.Plan != nil && s.UIM != j.Plan.Base.UIM || j.RF != nil && s.UIM != j.RF.Base.UIM {
		return errAmbiguous
	}

	// Current DDS is an independent cross-check where provided. It never
	// chooses the target or replaces UIM. DSD queries have no subscriber ID.
	dds, kind, err := readDDS(ctx, open, d, n)
	if err != nil {
		return err
	}
	s.DataRoute = DataRoute{DDS: dds, Temporary: kind == "temporary", Untyped: dds != 0 && kind == "unknown"}

	// Read the peer first, close it, then keep the selected socket bound
	// through the comparison and a single SET. Never bind a global client.
	order := [2]int{0, 1}
	if client == 0 {
		order = [2]int{1, 0}
	}
	var selected transport
	for _, i := range order {
		if s.UIM[i] == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		conn, err := open()
		if err != nil {
			return err
		}
		err = s.boundPolicy(ctx, conn, d, n, i, has)
		if err != nil || i != client {
			conn.close()
		} else {
			selected = conn
			defer conn.close()
		}
		if err != nil {
			return err
		}
	}
	// Read only on the selected, already bound socket. Never publish a
	// sample if the second UIM check fails, even after a successful GET.
	var observed RFBands
	var serving ServingCell
	// Never measure under an unexpected policy. A replacement still
	// needs the ordinary second UIM check before it is actionable.
	changed := j.Op == "serving" && j.RF.replacement(&s) != nil
	if !changed && (j.RF != nil || j.Source74 != nil) {
		q := j.RF
		if j.Source74 != nil {
			q = &RFQuery{Base: j.Plan.Base, Client: j.Plan.Client}
		}
		if selected == nil || !s.Same(q.Base) {
			return errAmbiguous
		}
		fields, err := readBoundGET(ctx, selected, n, getRF)
		if err != nil {
			return err
		}
		defer clearFields(fields)
		observed, err = decodeRFBands(fields, s.LTE, s.NR)
		if err != nil {
			return err
		}
		if j.Op == "serving" || j.Source74 != nil {
			serving, err = readServing(ctx, selected, n, *q, fields, has(getServingSystem))
			if err != nil {
				return err
			}
			if j.Source74 != nil && (serving.Target == nil || *serving.Target != *j.Source74 || serving.Basis != j.Basis74) {
				return errAmbiguous
			}
		}
	}
	// A competing writer may have installed a lock while we collected
	// the serving sample. Refresh the selected profile and both locks on
	// this very binding before the final UIM check. Manual and restore
	// jobs already read them immediately above without any extra GETs.
	if j.Source74 != nil {
		if err := s.refreshBoundPolicy(ctx, selected, n, client, has); err != nil {
			return err
		}
		if !s.Same(j.Plan.Base) {
			return errAmbiguous
		}
	}
	again, err := readUIMSlots(ctx, open, d, n)
	if err != nil {
		return err
	}
	if s.UIM != again {
		return errAmbiguous
	}
	if !s.Valid() {
		return errMalformed
	}
	out.Snapshot = &s
	if changed {
		return errAmbiguous
	}
	if j.Op == "rf" {
		out.RF = &observed
		return nil
	}
	if j.Op == "serving" {
		out.Serving = &serving
		return nil
	}
	if client < 0 {
		return nil
	}
	if selected == nil || j.Op == "apply" && !j.Plan.Base.Same(s) || j.Op == "restore" && !j.Restorable(s) {
		return errAmbiguous
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tx := newTransaction()
	frame := append([]byte{0, byte(tx), byte(tx >> 8), byte(msg), byte(msg >> 8), byte(len(body)), byte(len(body) >> 8)}, body...)
	defer clear(frame)
	out.NotSent = false
	if err := selected.send(n, frame); err != nil {
		return err
	}
	out.Sent = true
	src, raw, err := receive(ctx, selected)
	if err != nil {
		return err
	}
	defer clear(raw)
	if src != n {
		return errMalformed
	}
	if _, err = decodeReply71(raw, msg, tx, &out.Rejected); err != nil {
		return err
	}
	out.Ack = true
	return nil
}

func (s *ControlSnapshot) boundPolicy(ctx context.Context, conn transport, d, n endpoint, i int, has func(uint16) bool) error {
	if _, err := discover(ctx, conn, nas, d, n); err != nil {
		return err
	}
	if _, err := exchange(ctx, conn, n, nas, bindNAS, i); err != nil {
		return err
	}
	return s.refreshBoundPolicy(ctx, conn, n, i, has)
}

func (s *ControlSnapshot) refreshBoundPolicy(ctx context.Context, conn transport, n endpoint, i int, has func(uint16) bool) error {
	f, err := exchange(ctx, conn, n, nas, getPolicy, -1)
	if err != nil {
		return err
	}
	p, err := capturePolicy(f)
	if err != nil {
		return errMissing
	}
	s.Profiles[i] = p
	s.NRAckOnly[i] = false
	for _, id := range []uint16{s.lteGET(), getNRLock} {
		key := "unknown"
		if has(id) {
			values, err := readBoundGET(ctx, conn, n, id)
			if err == nil {
				key = cellPolicyKey(id, values)
				if id == getNRLock {
					s.NRAckOnly[i] = receiptOnly71(values)
				}
				clearFields(values)
			} else if !errors.Is(err, errRejected) {
				return err
			}
		}
		if id == getNRLock {
			s.NRKeys[i] = key
		} else {
			s.LTEKeys[i] = key
		}
	}
	return nil
}

// Restrict full-width LTE, RF, system info and registration GETs to
// the bound worker. Never fall back to a truncating lock reader.
func readBoundGET(ctx context.Context, conn transport, n endpoint, id uint16) (map[byte][]byte, error) {
	switch id {
	case getLTELock, getNRLock:
		return exchange(ctx, conn, n, nas, id, -1)
	case getLTEFullLock, getRF, getCells, getSystemInfo, getServingSystem:
	default:
		return nil, errMalformed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tx := newTransaction()
	var b [7]byte
	binary.LittleEndian.PutUint16(b[1:], tx)
	binary.LittleEndian.PutUint16(b[3:], id)
	if err := conn.send(n, b[:]); err != nil {
		return nil, err
	}
	src, raw, err := receive(ctx, conn)
	if err != nil {
		return nil, err
	}
	if src != n {
		clear(raw)
		return nil, errMalformed
	}
	fields, err := response(raw, id, tx)
	if err != nil {
		clear(raw)
	}
	return fields, err
}

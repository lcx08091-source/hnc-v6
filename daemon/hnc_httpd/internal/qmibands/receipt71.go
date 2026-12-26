// SPDX-License-Identifier: GPL-3.0-only
package qmibands

// Only a successful GET containing exactly the standard result TLV is
// receipt-only. Missing, failed, malformed, extended, and unrecognised
// reports stay unavailable. A receipt alone NEVER proves an empty list.
func receiptOnly71(fields map[byte][]byte) bool {
	return len(fields) == 1 && successfulGET(fields)
}

// PlanNR71 is restricted to an explicitly consented, local serving-cell
// trial. Ordinary Plan and Options still require an explicit empty NR lock.
// The controller must separately validate the live target, confirm a
// positive transition and track undo; an ACK-only GET is never proof of
// restoration. If the modem won't show the exact target, never send CLEAR.
func (s ControlSnapshot) PlanNR71(client int, family string, target *CellInput, allowAckOnly bool) (ControlPlan, error) {
	if family != "nr_channel" && family != "nr_pci" || client < 1 || client > 2 {
		return ControlPlan{}, ErrBandSelection
	}
	return s.plan(client, family, nil, target, allowAckOnly && s.NRAckOnly[client-1])
}

func (p ControlPlan) eligibleNR71(o ControlOptions) bool {
	if !p.AckTrial71 {
		return o.NRCell
	}
	if p.cellGET() != getNRLock || p.Client < 1 || p.Client > 2 {
		return false
	}
	s, i := p.Base, p.Client-1
	if !s.NRAckOnly[i] || s.NRKeys[i] != "unknown" || s.LTEKeys[i] != "empty" ||
		!s.NRWrite || len(o.SA) == 0 || s.Profiles[i].Mode[0]&0x40 == 0 {
		return false
	}
	r, ok := s.report()
	return ok && !r.Clients[i].LTEConflict
}

// CanTryReceiptNR reports only whether the modem baseline can support
// a separately consented serving-cell trial. It grants no manual lock.
func (s ControlSnapshot) CanTryReceiptNR(client int) bool {
	o, ok := s.Options(client)
	return ok && (ControlPlan{Base: s, Client: client, Family: "nr_pci", AckTrial71: true}).eligibleNR71(o)
}

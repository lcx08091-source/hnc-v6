// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"slices"
)

// ClientCheck is intentionally lossy. Matching policy bytes cannot prove
// identity, persistence, write access, a clear external lock, or restoration.
type ClientCheck struct {
	Masks                     State
	LegacyLTE                 bool
	ComparedLTE, DifferentLTE int
	NRReceiptOnly             bool
	LTE, NR                   string
}

// CheckConsistency is only used by the explicit, one-shot local probe.
// No cell information request, persistence, or additional daemon polling.
func CheckConsistency(ctx context.Context) [2]ClientCheck {
	return checkConsistency(ctx, openTransport)
}

func checkConsistency(ctx context.Context, open func() (transport, error)) [2]ClientCheck {
	var out [2]ClientCheck
	for i := range out {
		out[i] = ClientCheck{Masks: Missing, LTE: "unknown", NR: "unknown"}
	}
	var masks [2][2]trialPolicy
	var complete [2][2]bool
	var receipts [2][2]bool
	var frames [2]DualReport
	for pass := range frames {
		frames[pass] = inspectClients(ctx, open, false, func(index int, id uint16, f map[byte][]byte) {
			if id == getNRLock {
				receipts[pass][index] = len(f) == 1 && successfulGET(f)
				return
			}
			v, err := capturePolicy(f)
			masks[pass][index] = v
			complete[pass][index] = err == nil
		})
		f := frames[pass]
		if ctx.Err() != nil || !f.Valid() || f.Hardware != Observed {
			return out
		}
	}
	a, b := frames[0], frames[1]
	if !slices.Equal(a.LTE, b.LTE) || !slices.Equal(a.NR, b.NR) {
		return out
	}
	for i := range out {
		x, y := a.Clients[i], b.Clients[i]
		if x.Binding != Observed || y.Binding != Observed {
			continue
		}
		if x.LTELock == y.LTELock {
			out[i].LTE = x.LTELock
		}
		if x.NRLock == y.NRLock {
			out[i].NR = x.NRLock
			out[i].NRReceiptOnly = receipts[0][i] && receipts[1][i]
		}
		if !complete[0][i] || !complete[1][i] || x.Mode == "unknown" || y.Mode == "unknown" ||
			(x.LTE == nil && !x.LTEConflict) || (y.LTE == nil && !y.LTEConflict) ||
			x.SA == nil || x.NSA == nil || y.SA == nil || y.NSA == nil {
			continue
		}
		if masks[0][i] != masks[1][i] {
			out[i].Masks = Ambiguous
			continue
		}
		p := masks[0][i]
		out[i].LegacyLTE = p.HasLegacy
		if p.HasLegacy {
			out[i].ComparedLTE, out[i].DifferentLTE = compareLTE(a.LTE, p.Legacy[:], p.LTE[:])
		}
		out[i].Masks = Observed
	}
	return out
}

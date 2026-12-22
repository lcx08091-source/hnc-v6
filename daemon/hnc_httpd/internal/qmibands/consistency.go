// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"slices"
)

// ClientCheck is intentionally lossy. Matching policy bytes cannot prove
// identity, persistence, write access, a clear external lock, or restoration.
type ClientCheck struct {
	Masks     State
	LegacyLTE bool
	LTE, NR   string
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
	var frames [2]DualReport
	for pass := range frames {
		frames[pass] = inspectClients(ctx, open, false, func(index int, f map[byte][]byte) {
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
		}
		if !complete[0][i] || !complete[1][i] || x.Mode == "unknown" || y.Mode == "unknown" ||
			x.LTE == nil || x.SA == nil || x.NSA == nil || y.LTE == nil || y.SA == nil || y.NSA == nil {
			continue
		}
		if masks[0][i] != masks[1][i] {
			out[i].Masks = Ambiguous
			continue
		}
		out[i].LegacyLTE = masks[0][i].HasLegacy
		out[i].Masks = Observed
	}
	return out
}

package main

import "hnc_httpd/internal/qmibands"

// These groups contain current band numbers, not modem masks or SIM IDs.
// Client is the NAS client index. It must never be treated as a SIM slot.
type radioPreviewGroup struct {
	Client int    `json:"client"`
	Family string `json:"family"`
	Bands  []int  `json:"bands"`
}

type radioLockPreview struct {
	Mode   string              `json:"mode"`
	Reason string              `json:"reason"`
	Groups []radioPreviewGroup `json:"groups,omitempty"`
}

// Derive a local-only comparison from the same checked snapshot. No second
// modem request, access to cell records, preview inputs or mutation token.
func (r radioCapabilities) previewBands() *radioLockPreview {
	b := r.Bands
	if r.Access.State != "sampled" || r.Access.Slot < 1 || r.Access.Slot > 2 ||
		r.Platform != "qualcomm" || b == nil || b.Radio || b.Hardware != qmibands.Observed || len(b.Clients) != 2 {
		return nil
	}
	d := qmibands.DualReport{Report: b.report(), Clients: [2]qmibands.DualClient(b.Clients)}
	if !d.Valid() {
		return nil
	}
	// LTE empty lists and bare NR acknowledgements do not establish unlock.
	p := &radioLockPreview{Mode: "read_only", Reason: "state_unknown"}
	for i, c := range d.Clients {
		if c.LTELock == "locked" || c.NRLock == "locked" {
			p.Reason = "reported_lock"
		}
		for _, family := range []string{"lte", "sa", "nsa"} {
			if plan, err := qmibands.PreviewBands(d, i, family, nil); err == nil {
				p.Groups = append(p.Groups, radioPreviewGroup{Client: i, Family: family, Bands: plan.Kept})
			}
		}
	}
	return p
}

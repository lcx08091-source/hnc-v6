// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"encoding/json/v2"
	"errors"
	"slices"
	"testing"
)

func TestPreviewFromBoundReads(t *testing.T) {
	// Use the existing scripted GET exchange, including the two different
	// allowed lists on the secondary NAS client.
	r := simulateDual(t, t.Context(), false, dualScripts(t, false))
	for _, tc := range []struct {
		client int
		family string
		want   []int
	}{
		{0, "sa", []int{78, 257}},
		{1, "sa", []int{78}},
		{1, "nsa", []int{257}},
	} {
		p, err := PreviewBands(r, tc.client, tc.family, nil)
		if err != nil || p.Before != len(tc.want) || !slices.Equal(p.Kept, tc.want) || p.Removed == nil || len(p.Removed) != 0 {
			t.Fatal("wrong per-client preview", tc, p, err)
		}
	}
	p, err := PreviewBands(r, 0, "sa", []int{257})
	out, e := json.Marshal(p)
	if err != nil || e != nil || string(out) != `{"before":2,"kept":[257],"removed":[78]}` {
		t.Fatal("unexpected preview or leaked fields", p, err, e)
	}
	input := []int{257, 78}
	p, err = PreviewBands(r, 0, "sa", input)
	if err != nil || !slices.Equal(p.Kept, []int{78, 257}) || input[0] != 257 {
		t.Fatal("failed to normalize without changing input")
	}
	p.Kept[0] = 1
	if input[1] != 78 || r.NR[0] != 78 {
		t.Fatal("preview aliases input")
	}
	for _, bad := range [][]int{{}, {78, 78}, {257, 257}, {-1}, {0}, {1}, {513}, {78, 257, 513}} {
		if _, err := PreviewBands(r, 0, "sa", bad); !errors.Is(err, ErrBandSelection) {
			t.Fatal("accepted invalid selection", bad, err)
		}
	}
	if _, err := PreviewBands(r, 1, "sa", []int{257}); !errors.Is(err, ErrBandSelection) {
		t.Fatal("enabled a band excluded by the original preference")
	}
}

func TestPreviewMissingModeOrSource(t *testing.T) {
	r := simulateDual(t, t.Context(), false, dualScripts(t, false))
	for _, tc := range []struct {
		client int
		family string
	}{{-1, "lte"}, {2, "lte"}, {0, "nr"}, {0, "LTE"}, {0, ""}} {
		if _, err := PreviewBands(r, tc.client, tc.family, nil); !errors.Is(err, ErrBandUnavailable) {
			t.Fatal("accepted invalid client or family", tc, err)
		}
	}
	for _, mode := range []string{"lte", "nr", "lte_nr", "other", "unknown"} {
		r.Clients[0].Mode = mode
		for _, family := range []string{"lte", "sa", "nsa"} {
			want := mode == "lte_nr" || mode == "lte" && family == "lte" || mode == "nr" && family == "sa"
			if _, err := PreviewBands(r, 0, family, nil); (err == nil) != want {
				t.Fatal("mode", mode, "family", family, err)
			}
		}
	}
	r.Clients[0].Mode = "lte_nr"
	r.Clients[0].SA = nil
	if _, err := PreviewBands(r, 0, "sa", nil); err == nil {
		t.Fatal("missing SA field")
	}
	r.Clients[0] = unknownClient(Denied)
	if _, err := PreviewBands(r, 0, "lte", nil); err == nil {
		t.Fatal("unbound client")
	}
	if _, err := PreviewBands(r, 1, "lte", nil); err != nil {
		t.Fatal("other bound client unavailable")
	}
	r.LTE = []int{1, 1}
	if _, err := PreviewBands(r, 1, "lte", nil); err == nil {
		t.Fatal("malformed hardware")
	}
}

package main

import (
	"context"
	"encoding/json/v2"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRadioQualityOutputBoundaries(t *testing.T) {
	const tether = "Tether state:\n  Upstream wanted: true\n  Current upstream interface(s): [ccmni0]"
	for _, raw := range []string{
		tether + "\nException occurred while dumping:\n  java.lang.IllegalStateException",
		tether + "\x00",
		strings.Replace(tether, "[ccmni0]", "[ccmni0, ccmni0]", 1),
	} {
		if qualityTetherMatch(raw, qualityCard{tethered: true, physical: "ccmni0"}) {
			t.Error("ambiguous or failed tether dump accepted")
		}
	}
	const route = "223.5.5.5 dev ccmni0 src 10.0.0.1 uid 0"
	for _, raw := range []string{
		route + "\n223.5.5.5 dev wlan0 src 10.0.0.2",
		route + "\nRTNETLINK answers: Network is unreachable",
		route + "\n    cache\nError: interrupted",
		route + "\x00",
	} {
		if _, ok := qualityRoute(raw, "ccmni0"); ok {
			t.Error("ambiguous or failed route accepted")
		}
	}
}

// A card can keep its subscription and physical name while CLAT, address,
// interface instance or hotspot state changes between two manual requests.
func TestRadioQualitySamePath(t *testing.T) {
	for _, mode := range []string{"instance", "address", "CLAT", "tethering", "aborted switch", "unknown route"} {
		t.Run(mode, func(t *testing.T) {
			p, h := qualityFixture(t)
			run := func(want bool) radioQualityResult {
				t.Helper()
				r, err := p.sample(t.Context(), h)
				if err != nil || r.Available != want {
					t.Fatalf("sample available=%v, error=%v", r.Available, err)
				}
				return r
			}
			_ = run(true)
			initial := p
			p.connect = func(context.Context, qualityLink) (time.Duration, error) { return 24 * time.Millisecond, nil }
			p.link = func(ctx context.Context, c qualityCard) (qualityLink, bool) {
				l, _ := initial.link(ctx, c)
				switch mode {
				case "instance":
					l.index++
				case "address":
					l.source = netip.MustParseAddr("10.1.1.2")
				case "CLAT":
					l.device = "v4-" + l.device
				case "unknown route":
					return qualityLink{}, false
				}
				return l, true
			}
			calls := 0
			p.card = func(ctx context.Context) (qualityCard, bool) {
				c, _ := initial.card(ctx)
				calls++
				if mode == "tethering" {
					c.tethered = false
				}
				if mode == "aborted switch" && calls == 2 {
					c.sub++
				}
				return c, true
			}
			if mode == "aborted switch" || mode == "unknown route" {
				_ = run(false)
				p = initial
			}
			second := run(true)
			if strings.Contains(second.Comparison, "55.0 ms") {
				t.Error("compared over an unconfirmed or changed path")
			}
			if mode == "tethering" && (!strings.Contains(second.Comparison, "出口已变化") || strings.Contains(second.Detail, "热点")) {
				t.Error("did not explain the change from tethering to a local route")
			}
			second.TS = 1 // Prevent a coincidental subscription match in the wall clock.
			b, err := json.Marshal(second)
			if err != nil || strings.Contains(string(b), "10.1.1.") || strings.Contains(string(b), "rmnet") || strings.Contains(string(b), "884732") || strings.Contains(string(b), "path") {
				t.Error("included private link data")
			}
			third := run(true)
			if !strings.Contains(third.Comparison, "上次 P50") {
				t.Error("lost same-path baseline")
			}
		})
	}
}

// Five successes is the minimum for reporting latency. A different card with
// too few successes must not leave the original card's baseline in place.
func TestRadioQualityMinimumAndInterveningCard(t *testing.T) {
	p, h := qualityFixture(t)
	values := []time.Duration{time.Microsecond, time.Millisecond, 11 * time.Millisecond, 200 * time.Millisecond, qualityTimeout}
	p.connect = func(context.Context, qualityLink) (time.Duration, error) {
		if len(values) == 0 {
			return 0, context.DeadlineExceeded
		}
		v := values[0]
		values = values[1:]
		return v, nil
	}
	r, err := p.sample(t.Context(), h)
	if err != nil || !r.Available || r.Attempts != 10 || r.Failed != 5 || r.P50MS != 11 || r.P90MS != 700 || !strings.Contains(r.Detail, "热点") {
		t.Error("five successes on a verified tethered link did not yield expected percentiles")
	}
	card := p.card
	p.card = func(ctx context.Context) (qualityCard, bool) {
		c, ok := card(ctx)
		c.sub++
		return c, ok
	}
	values = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	r, err = p.sample(t.Context(), h)
	last, timer := snapshotQualityFixture(h)
	if err != nil || r.Available || r.Failed != 6 || r.Comparison != "" || last != nil || timer {
		t.Error("kept a measurement or baseline over an intervening subscription change")
	}
}

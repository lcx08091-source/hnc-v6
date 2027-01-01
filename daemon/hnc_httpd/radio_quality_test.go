package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// 纯合成数据。测试从不调用系统命令、创建网络连接或读取真实电话信息。
func TestRadioQualityEvidence(t *testing.T) {
	if qualityTarget.String() != "223.5.5.5:443" || qualityTarget.String() != defaultAutorateReflectors[0] {
		t.Fatalf("unexpected built-in endpoint %v", qualityTarget)
	}
	d := ifaceDetect{Ts: 800, Upstream: "rmnet_data3", UpstreamClass: "cell", UpstreamSource: "tethering", TetherUpstream: "rmnet_data3", LocalUpstream: "v4-rmnet_data3", LocalUpstreamClass: "cell"}
	if up, ok := qualityUpstream(d, 920); !ok || up != "rmnet_data3" {
		t.Fatal("dual-stack upstream rejected")
	}
	for name, edit := range map[string]func(*ifaceDetect){
		"stale":      func(d *ifaceDetect) { d.Ts-- },
		"future":     func(d *ifaceDetect) { d.Ts = 921 },
		"vpn":        func(d *ifaceDetect) { d.VPNActive = true },
		"unknown":    func(d *ifaceDetect) { d.UpstreamClass = "" },
		"wifi":       func(d *ifaceDetect) { d.TetherUpstream = "wlan0" },
		"local WiFi": func(d *ifaceDetect) { d.LocalUpstream = "wlan0" },
		"conflict":   func(d *ifaceDetect) { d.LocalUpstream = "rmnet_data2" },
		"inferred":   func(d *ifaceDetect) { d.UpstreamSource = "route_physical" },
	} {
		bad := d
		edit(&bad)
		if _, ok := qualityUpstream(bad, 920); ok {
			t.Errorf("accepted %s", name)
		}
	}
	d.UpstreamSource, d.TetherUpstream = "route", ""
	if _, ok := qualityUpstream(d, 920); !ok {
		t.Error("cellular local route rejected")
	}
	card := qualityCard{physical: "rmnet_data3", tethered: true}
	const header = "Tether state:\n    Upstream wanted: true\n    Current upstream interface(s): "
	if !qualityTetherMatch(header+"[rmnet_data3, v4-rmnet_data3]\nHardware offload:\nLog:", card) {
		t.Error("active tethering rejected")
	}
	for _, raw := range []string{header + "null", header + "[rmnet_data3, wlan0]", header + "[rmnet_data3, v4-rmnet_data2]", header + "[rmnet_data3]\n" + header + "[wlan0]", header + "[rmnet_data3]\nDUMP TIMEOUT", "Log:\n" + header + "[rmnet_data3]"} {
		if qualityTetherMatch(raw, card) {
			t.Errorf("accepted ambiguous tethering %q", raw)
		}
	}
	card.tethered = false
	localHeader := strings.Replace(header, "true", "false", 1)
	if !qualityTetherMatch(localHeader+"null", card) || qualityTetherMatch(localHeader+"[wlan0]", card) || qualityTetherMatch(header+"null", card) {
		t.Error("local route and tethered path mixed")
	}
	const raw = "Phone Id=0\n mDataConnectionState=2\n mPreciseDataConnectionStates={InterfaceName: rmnet_data3}\nPhone Id=1\n mDataConnectionState=2\n mPreciseDataConnectionStates={InterfaceName: rmnet_data4}\nmActiveDataSubId=884732\n"
	cards := map[int]int{1: 884732, 2: 884733}
	if slot, sub, ok := qualityPhone(raw, card.physical, cards); !ok || slot != 1 || sub != 884732 {
		t.Fatalf("DSDS attribution %d %d %v", slot, sub, ok)
	}
	for _, bad := range []string{
		strings.Replace(raw, "884732", "884733", 1),
		strings.Replace(raw, "rmnet_data4", "rmnet_data3", 1),
		strings.Replace(raw, "rmnet_data3", "rmnet_data2", 1),
		strings.Replace(raw, "mDataConnectionState=2", "mDataConnectionState=0", 1),
		strings.Replace(raw, "mActiveDataSubId=", "local logs:\nmActiveDataSubId=", 1),
		"Permission Denial\n" + raw,
	} {
		if _, _, ok := qualityPhone(bad, card.physical, cards); ok {
			t.Errorf("ambiguous data phone %q", bad)
		}
	}
}

func TestRadioQualityRoute(t *testing.T) {
	const raw = "223.5.5.5 via 10.1.0.1 dev ccmni0 table ccmni0 src 10.1.0.2 uid 0\n    cache"
	if link, ok := qualityRoute(raw, "ccmni0"); !ok || link.device != "ccmni0" || link.source.String() != "10.1.0.2" {
		t.Fatalf("invalid MTK route %v", link)
	}
	if _, ok := qualityRoute("223.5.5.5 dev v4-ccmni0 src 192.0.0.4 uid 0", "ccmni0"); !ok {
		t.Error("CLAT route rejected")
	}
	for _, bad := range []string{
		"223.5.5.5 dev tun0 src 10.0.0.1",
		"223.5.5.5 dev wlan0 src 10.0.0.1",
		"223.5.5.5 dev ccmni1 src 10.0.0.1",
		"223.5.5.5 dev ccmni0 src 0.0.0.0",
		"223.5.5.5 dev ccmni0 src 127.0.0.1",
		"223.5.5.5 dev ccmni0 uid 0",
		"223.5.5.5 dev ccmni0 dev wlan0 src 10.0.0.1",
		"223.5.5.5 dev ccmni0 src 10.0.0.1 src 10.0.0.2",
		"1.1.1.1 dev ccmni0 src 10.0.0.1",
	} {
		if _, ok := qualityRoute(bad, "ccmni0"); ok {
			t.Errorf("unsafe route %q", bad)
		}
	}
}

func qualityFixture(t *testing.T) (qualityProbe, *radioQualityHistory) {
	t.Helper()
	h := &radioQualityHistory{}
	t.Cleanup(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.expiry != nil {
			h.expiry.Stop()
		}
	})
	link := qualityLink{"rmnet_data1", 23, netip.MustParseAddr("10.1.1.1")}
	n := 0
	return qualityProbe{
		card: func(context.Context) (qualityCard, bool) { return qualityCard{"rmnet_data1", true, 2, 884732}, true },
		link: func(context.Context, qualityCard) (qualityLink, bool) { return link, true },
		connect: func(ctx context.Context, l qualityLink) (time.Duration, error) {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 700*time.Millisecond || l != link {
				t.Fatal("unexpected connection metadata")
			}
			n++
			return time.Duration(n*10) * time.Millisecond, nil
		},
	}, h
}

func snapshotQualityFixture(h *radioQualityHistory) (*qualityBaseline, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.last, h.expiry != nil
}

func TestRadioQualityResults(t *testing.T) {
	p, h := qualityFixture(t)
	first, err := p.sample(t.Context(), h)
	if err != nil || !first.Available || first.Slot != 2 || first.Attempts != 10 || first.Failed != 0 || first.P50MS != 55 || first.P90MS != 90 || first.TS <= 0 || !strings.Contains(first.Comparison, "5 分钟") {
		t.Fatalf("first %v %v", first, err)
	}
	i := 0
	p.connect = func(context.Context, qualityLink) (time.Duration, error) {
		i++
		if i <= 3 {
			return 0, errors.New("10.1.1.1 refusal")
		}
		return time.Duration(i) * time.Millisecond, nil
	}
	second, err := p.sample(t.Context(), h)
	if err != nil || !second.Available || second.Failed != 3 || second.P50MS != 7 || second.P90MS != 10 || !strings.Contains(second.Comparison, "55.0 ms") || !strings.Contains(second.Comparison, "未控制后台负载") {
		t.Fatalf("second %v %v", second, err)
	}
	b, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"884732", "10.1.1.1", "rmnet_data1", "refusal", "丢包率", "更快", "更好"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("unexpected API text %s", b)
		}
	}
	p.connect = func(context.Context, qualityLink) (time.Duration, error) { return 0, context.DeadlineExceeded }
	r, err := p.sample(t.Context(), h)
	last, _ := snapshotQualityFixture(h)
	if err != nil || r.Available || r.Failed != 10 || r.Attempts != 10 || r.Comparison != "" || last == nil || last.p50 != 7 {
		t.Fatalf("timeouts %v %v", r, err)
	}
	b, err = json.Marshal(r)
	if err != nil || strings.Contains(string(b), "_ms") {
		t.Fatalf("partial metrics %s %v", b, err)
	}
}

func TestRadioQualityAbort(t *testing.T) {
	for _, mode := range []string{"no card", "no route", "binding denied", "link recreated", "new source", "route changed at end", "new SIM", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			p, h := qualityFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			card, link, connect := p.card, p.link, p.connect
			cards, routes, conns := 0, 0, 0
			p.card = func(ctx context.Context) (qualityCard, bool) {
				cards++
				c, _ := card(ctx)
				if mode == "new SIM" && cards == 2 {
					c.sub++
				}
				return c, mode != "no card"
			}
			p.link = func(ctx context.Context, c qualityCard) (qualityLink, bool) {
				routes++
				l, _ := link(ctx, c)
				if routes == 4 && mode == "link recreated" {
					l.index++
				}
				if routes == 4 && mode == "new source" {
					l.source = netip.MustParseAddr("10.1.1.2")
				}
				return l, mode != "no route" && !(mode == "route changed at end" && routes == 11)
			}
			p.connect = func(ctx context.Context, l qualityLink) (time.Duration, error) {
				conns++
				if mode == "binding denied" {
					return 0, errQualityBinding
				}
				if mode == "cancel" {
					cancel()
					return 0, context.Canceled
				}
				return connect(ctx, l)
			}
			r, err := p.sample(ctx, h)
			last, _ := snapshotQualityFixture(h)
			if r.Available || r.P50MS != 0 || r.P90MS != 0 || last != nil || (err != nil) != (mode == "cancel") {
				t.Fatalf("unverified result %v %v", r, err)
			}
			want := map[string]int{"no card": 0, "no route": 0, "binding denied": 1, "link recreated": 3, "new source": 3, "route changed at end": 10, "new SIM": 10, "cancel": 1}
			if conns != want[mode] {
				t.Fatalf("connects %d want %d", conns, want[mode])
			}
		})
	}
}

func TestRadioQualityHistoryLifetime(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	for _, tc := range []struct {
		slot, sub int
		gap       time.Duration
		compare   bool
	}{
		{2, 884732, 299 * time.Second, true},
		{2, 884732, 300 * time.Second, false},
		{2, 884732, -time.Second, false},
		{2, 884733, time.Second, false},
		{1, 884732, time.Second, false},
	} {
		_, h := qualityFixture(t)
		h.compare(radioQualityResult{Slot: 2, P50MS: 14, P90MS: 88}, 884732, start)
		msg := h.compare(radioQualityResult{Slot: tc.slot}, tc.sub, start.Add(tc.gap))
		if strings.Contains(msg, "14.0 ms") != tc.compare {
			t.Errorf("case %v: %s", tc, msg)
		}
	}
}

func TestRadioQualityPurge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &radioQualityHistory{}
		h.compare(radioQualityResult{Slot: 1}, 17, time.Now())
		time.Sleep(4 * time.Minute)
		h.compare(radioQualityResult{Slot: 2}, 18, time.Now())
		time.Sleep(time.Minute)
		synctest.Wait()
		if last, _ := snapshotQualityFixture(h); last == nil || last.sub != 18 {
			t.Fatal("prior timer discarded the new sample")
		}
		time.Sleep(4 * time.Minute)
		synctest.Wait()
		if last, timer := snapshotQualityFixture(h); last != nil || timer {
			t.Fatal("subscription or timer retained past five minutes")
		}
	})
}

func TestRadioQualityHostDisabled(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("host guard only")
	}
	s := &server{}
	r, err := s.radioQuality(t.Context())
	if err != nil || r.Available || r.Attempts != 0 || r.Detail == "" {
		t.Fatalf("host probe was not blocked %v %v", r, err)
	}
}

func TestRadioQualityCanceledAfterSwitch(t *testing.T) {
	for _, mode := range []string{"connect", "gap", "same-slot"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, h := qualityFixture(t)
				if first, err := p.sample(t.Context(), h); err != nil || !first.Available || first.P50MS != 55 {
					t.Fatal(first, err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				other := p
				other.card = func(ctx context.Context) (qualityCard, bool) {
					card, ok := p.card(ctx)
					card.sub++
					if mode != "same-slot" {
						card.slot = 1
					}
					return card, ok
				}
				if mode == "gap" {
					other.gap = 150 * time.Millisecond
					time.AfterFunc(100*time.Millisecond, cancel)
				} else {
					other.connect = func(context.Context, qualityLink) (time.Duration, error) { cancel(); return 0, context.Canceled }
				}
				if r, err := other.sample(ctx, h); !errors.Is(err, context.Canceled) || r.Available {
					t.Fatal(r, err)
				}
				again, err := p.sample(t.Context(), h)
				if err != nil || !again.Available || strings.Contains(again.Comparison, "上次 P50") {
					t.Fatal(again, err)
				}
			})
		})
	}
}

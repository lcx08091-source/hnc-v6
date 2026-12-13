package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/capture"
	"hnc.io/dpid/leakguard"
	"hnc.io/dpid/output"
	"hnc.io/dpid/probe"
)

func fakeLiveAP(t *testing.T) Config {
	t.Helper()
	oldAct, oldTick, oldBy, oldNets, oldOpen, oldRebind := actReader, rebindCheckTickEvery, ifaceByNameFn, ifaceNetsFn, openCaptureFn, rebindHandleFn
	t.Cleanup(func() {
		actReader, rebindCheckTickEvery, ifaceByNameFn, ifaceNetsFn, openCaptureFn, rebindHandleFn = oldAct, oldTick, oldBy, oldNets, oldOpen, oldRebind
		capture.SetHotspotNets(nil)
		capture.SetLocalMACs(nil)
	})
	cfg := Config{RunDir: t.TempDir(), Iface: "wlan2", Snaplen: 1024}
	actReader = activity.NewReader(cfg.RunDir)
	rebindCheckTickEvery = 10 * time.Millisecond
	ifaceByNameFn = func(name string) (*net.Interface, error) {
		if name != "wlan2" {
			return nil, syscall.ENODEV
		}
		return &net.Interface{Name: name, Index: 9, Flags: net.FlagUp}, nil
	}
	ifaceNetsFn = func(string) []*net.IPNet { return nil }
	return cfg
}

func writeAPOff(t *testing.T, cfg Config) {
	t.Helper()
	body := fmt.Sprintf(`{"ts":%d,"level":"hotspot_off","hotspot_active":false,"clients_online":0}`, time.Now().Unix())
	if err := os.WriteFile(filepath.Join(cfg.RunDir, activity.FileName), []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	actReader.Invalidate()
}

func TestCaptureRecoveryOffRejectsLiveIface(t *testing.T) {
	cfg := fakeLiveAP(t)
	writeAPOff(t, cfg)
	var opens atomic.Int32
	openCaptureFn = func(capture.Options) (captureRunner, error) { opens.Add(1); return nil, syscall.ENODEV }
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	sw := output.NewWriter(filepath.Join(cfg.RunDir, "dpi_state.json"), "test")
	lg := leakguard.NewEngine(cfg.RunDir)
	defer lg.Close()
	if err := runCapture(ctx, cfg, probe.Result{AFPacketAvailable: true, APIface: cfg.Iface}, sw, output.NewDeviceIdentifier(), output.NewIPNameTable(), lg, newSHMRuntimeTracker(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if opens.Load() != 0 {
		t.Fatal("explicitly inactive AP still opened the live interface")
	}
}

func TestCaptureRecoveryEvictsInactiveOrFailedRebind(t *testing.T) {
	for _, off := range []bool{true, false} {
		t.Run(fmt.Sprintf("off=%t", off), func(t *testing.T) {
			cfg := fakeLiveAP(t)
			h := &fakeCaptureHandle{iface: cfg.Iface, ifindex: 9}
			if off {
				writeAPOff(t, cfg)
			} else {
				h.ifindex = 8
				rebindHandleFn = func(captureRunner, string) error { return syscall.EPERM }
			}
			sw := output.NewWriter(filepath.Join(cfg.RunDir, "dpi_state.json"), "test")
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			evicted := false
			rebindCheckLoop(ctx, h, cfg, probe.Result{AFPacketAvailable: true}, sw, nil, func() { evicted = true; cancel() })
			if !evicted {
				t.Fatal("stale capture handle not stopped")
			}
		})
	}
}

func TestCaptureRecoveryCapabilityAndRunFailure(t *testing.T) {
	cfg := fakeLiveAP(t)
	sw := output.NewWriter(filepath.Join(cfg.RunDir, "dpi_state.json"), "test")
	sw.SetMode(string(ModeBlind), "AF_PACKET unavailable", "", true, false, false)
	var checks, runs int
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	check := func() error {
		checks++
		if checks == 1 {
			return syscall.EPERM
		}
		return nil
	}
	run := func(pr probe.Result) error {
		if !canCapture(cfg, pr) || pr.APIface != "wlan2" || pr.AFPacketError != "" {
			t.Fatalf("invalid capability after recovery: %+v", pr)
		}
		runs++
		if runs == 1 {
			return syscall.EACCES
		}
		return nil
	}
	superviseCapture(ctx, cfg, probe.Result{}, sw, 10*time.Millisecond, check, run)
	if checks != 3 || runs != 2 || ctx.Err() != nil {
		t.Fatalf("unexpected recovery: checks=%d runs=%d ctx=%v", checks, runs, ctx.Err())
	}
	b, err := os.ReadFile(filepath.Join(cfg.RunDir, probeFileName))
	var saved probe.Result
	if err != nil || json.Unmarshal(b, &saved) != nil || !saved.AFPacketAvailable || saved.APIface != "wlan2" {
		t.Fatalf("recovery not published: %s, %v", b, err)
	}
	cfg.DisableCapture = true
	superviseCapture(ctx, cfg, saved, sw, 10*time.Millisecond, check, run)
	cfg.DisableCapture = false
	writeAPOff(t, cfg)
	inactive, stop := context.WithTimeout(ctx, 45*time.Millisecond)
	defer stop()
	superviseCapture(inactive, cfg, probe.Result{}, sw, 10*time.Millisecond, check, run)
	if checks != 3 || runs != 2 {
		t.Fatal("disabled or inactive AP must not attempt capability recovery")
	}
}

func TestCaptureRecoveryStallAfterTraffic(t *testing.T) {
	now := time.Unix(1750000000, 0)
	var p captureProgress
	packets := uint64(9)
	for i := 0; i <= 20; i++ {
		got := p.stalled(now.Add(time.Duration(i)*15*time.Second), packets, uint64(100+i), true)
		if got != (i == 13) {
			t.Fatalf("unexpected rebind at step %d: %v", i, got)
		}
	}
	for i := 0; i < 80; i++ {
		if i%5 == 0 {
			packets++
		}
		if p.stalled(now.Add(time.Duration(21+i)*15*time.Second), packets, uint64(200+i), true) {
			t.Fatal("healthy parsing triggered rebind")
		}
	}
	if p.stalled(now.Add(time.Hour), packets, 1, true) || p.stalled(now.Add(2*time.Hour), packets, 2, false) || p.stalled(now.Add(3*time.Hour), packets, 3, true) || p.stalled(now.Add(4*time.Hour), packets, 3, true) {
		t.Fatal("counter reset, no clients or idle triggered rebind")
	}
}

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

// A flag may disappear outside the WebUI (for instance during removal).
// The old session must also retire if no new insertion arrives.
func TestUSBAutoRevokedWhileIdle(t *testing.T) {
	for _, mode := range []string{"detached", "verified", "unknown", "readback"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				f := &usbFixture{probe: "READY", idle: true, cable: usbDetached, link: 5, result: "REQUESTED"}
				s := usbFake(t, dir, f)
				if err := s.setUSBAutoContext(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				defer runFakeUSB(s)()
				advanceUSB(usbSampleInterval)
				if mode == "verified" {
					f.plug(usbConnected)
					advanceUSB(usbSampleInterval + time.Second)
					if st := s.usbAutoStatus(); !st.Active {
						t.Fatal(st)
					}
				} else if mode == "unknown" {
					f.plug(usbUnknown)
				}
				if err := os.Remove(filepath.Join(dir, "data", "usb_enabled")); err != nil {
					t.Fatal(err)
				}
				if mode == "readback" {
					if st := s.usbAutoStatus(); st.Enabled || st.Active {
						t.Fatal(st)
					}
					synctest.Wait()
				} else {
					advanceUSB(time.Minute)
				}
				before := f.counts()
				// A file appearing later is not a fresh opt-in for this watcher.
				if err := saveFeatureFlag(dir, "usb", true); err != nil {
					t.Fatal(err)
				}
				f.plug(usbConnected)
				advanceUSB(time.Minute)
				if after := f.counts(); after != before || s.usbAutoStatus().Enabled {
					t.Fatalf("revoked listener still running, before=%+v after=%+v", before, after)
				}
			})
		})
	}
}

func TestUSBAutoRevokedColdStart(t *testing.T) {
	for _, mode := range []string{"before-probe", "between-probes", "already-stopped"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				f := &usbFixture{probe: "FAILED", cable: usbDetached}
				usbFake(t, dir, f)
				if err := saveFeatureFlag(dir, "usb", true); err != nil {
					t.Fatal(err)
				}
				s := usbFake(t, dir, f)
				var want int
				if mode == "already-stopped" {
					stop := make(chan struct{})
					close(stop)
					s.usbAutoLoop(stop)
				} else {
					if mode == "between-probes" {
						defer runFakeUSB(s)()
						want = 1
					}
					if err := saveFeatureFlag(dir, "usb", false); err != nil {
						t.Fatal(err)
					}
					if mode == "before-probe" {
						defer runFakeUSB(s)()
					}
					advanceUSB(time.Minute)
				}
				if got := f.counts(); got.probes != want || got.attempts != 0 || got.samples != 0 {
					t.Fatalf("unexpected work after revocation or stop, got=%+v want probes=%d", got, want)
				}
			})
		})
	}
}

func TestUSBAutoRecheckAfterTetherQuery(t *testing.T) {
	for _, mode := range []string{"user-selected-mtp", "draining"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				f := &usbFixture{probe: "READY", idle: true, cable: usbDetached, result: "REQUESTED"}
				s := usbFake(t, dir, f)
				if err := s.setUSBAutoContext(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				// A requested new USB function may not be the live bitmask yet.
				s.usbAuto.hw.tether = func(context.Context) (string, bool) {
					if mode == "draining" {
						s.beginShutdown()
					} else {
						f.idle = false
					}
					return "", true
				}
				defer runFakeUSB(s)()
				advanceUSB(usbSampleInterval)
				f.plug(usbConnected)
				advanceUSB(time.Minute)
				if f.counts().attempts != 0 {
					t.Fatalf("started after %s: %+v", mode, f.counts())
				}
			})
		})
	}
}

func TestUSBAutoTetherRows(t *testing.T) {
	const active = "  rndis0 - TetheredState - lastError = 0\n"
	const available = "  usb0 - AvailableState - lastError = 0\n"
	for _, rows := range []string{active + available, available + active} {
		if iface, ok := usbTetherState("Tether state:\n" + rows + "  Upstream wanted: true"); !ok || iface != "rndis0" {
			t.Fatalf("USB state depends on row order: %q, %t", iface, ok)
		}
	}
	for _, rows := range []string{available + available, "  rndis0 - AvailableState - lastError = 0\n" + active} {
		if iface, ok := usbTetherState("Tether state:\n" + rows + "  Upstream wanted: true"); ok || iface != "" {
			t.Fatalf("duplicate USB rows accepted: %q, %t", iface, ok)
		}
	}
}

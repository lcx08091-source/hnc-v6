//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestore620PreflightBeforeTopology(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:11"
	for _, scenario := range []string{"bad-app", "bad-rate", "bad-device-list", "vpn-only", "lan", "bad-index", "duplicate", "ok"} {
		t.Run(scenario, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "ap0")
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"aa:bb:cc:dd:ee:11":{"mark_id":2,"limit_enabled":true,"down_mbps":20,"up_mbps":8}}}`)
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"aa:bb:cc:dd:ee:11":{"ip":"192.168.43.21","online":true}}`)
			switch scenario {
			case "bad-app":
				writeFileT(t, filepath.Join(dir, "data", "app_limits.json"), "{")
			case "bad-rate":
				if err := rulesStore.SetDeviceField(dir, mac, "down_mbps", "wrong"); err != nil {
					t.Fatal(err)
				}
			case "bad-device-list":
				writeFileT(t, filepath.Join(dir, "data", "devices.json"), "{")
			}
			newMockPoliceKernel(t)
			s := &server{hncDir: dir}
			k := installLimitRestoreKernel(t, s)
			touched := false
			v6ReconcileRestoreFn = func(*server) (V6MultiIfaceSnapshot, error) {
				touched = true
				snap := AnalyzeMultiInterfaces([]V6IfaceProbeInput{{Name: "ap0", Ifindex: 99, OperUp: true, IPv4CIDRs: []string{"192.168.43.1/24"}}}, "ap0", nil)
				switch scenario {
				case "vpn-only":
					return snap, errors.Join(errTun0Partial, errors.New("VPN-only failure"))
				case "lan":
					return snap, errors.New("LAN error")
				case "bad-index":
					snap.ManagedDownstreams[0].Ifindex = 41
				case "duplicate":
					snap.ManagedDownstreams = append(snap.ManagedDownstreams, snap.ManagedDownstreams[0])
				}
				return snap, nil
			}
			r, err := s.NativeFullRestoreV6()
			if scenario == "ok" {
				if err != nil || !r.Complete || !r.FirewallUpdated || r.DevicesRestored != 1 {
					t.Fatalf("control failed %+v %v", r, err)
				}
				return
			}
			if err == nil || r.Complete || len(r.Warnings) == 0 {
				t.Errorf("missing partial indication %+v %v", r, err)
			}
			if scenario == "vpn-only" {
				if !errors.Is(err, errTun0Partial) || !r.FirewallUpdated || r.DevicesRestored != 1 || len(k.upserts) == 0 || !strings.Contains(strings.Join(r.Warnings, ","), "VPN-only failure") {
					t.Fatalf("unrelated TC path suppressed or partial hidden %+v %v", r, err)
				}
				return
			}
			if strings.HasPrefix(scenario, "bad-") && scenario != "bad-index" && touched {
				t.Error("started applying topology before checking inputs")
			}
			if r.FirewallUpdated || len(k.upserts) > 0 || r.DevicesRestored != 0 {
				t.Errorf("applied after invalid input or failing topology: %+v", r)
			}
			if _, e := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); e != nil {
				t.Errorf("no repair marker: %v", e)
			}
		})
	}
}

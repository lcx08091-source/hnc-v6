package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A cached snapshot predates the user's carrier reading. CheckedAt only
// records the start of a check, even if the times happen to share a second.
func TestCalibrationCachedAnchor630(t *testing.T) {
	for _, lag := range []time.Duration{15 * time.Minute, 0} {
		t.Run(lag.String(), func(t *testing.T) {
			dir := t.TempDir()
			defer clockForget(dir)
			if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
				t.Fatal(err)
			}
			at := calNow.Add(-time.Hour)
			day := newPuDay(at.Format("20060102"))
			day.Cell["1|Carrier"] = [2]uint64{100 * mib, 0}
			if err := puSaveDay(dir, day); err != nil {
				t.Fatal(err)
			}
			c := calInstall(dir, calEnv{})
			defer func() { calReg.mu.Lock(); delete(calReg.m, dir); calReg.mu.Unlock() }()
			c.last = &calResult{
				NetstatsOK: true, CheckedAt: at.Add(-lag).Unix(), CycleStart: calCycle.Unix(),
				NetstatsCellBySim: []calCellSim{{Slot: 1, Rx: puGiB, Total: puGiB}},
			}
			if r := actionPhoneUsageSetAt(dir, map[string]string{
				"use_netstats": "prefer", "anchor_sim1_gb": "3.5", "plan_sim1_gb": "4", "warn_percent": "80",
			}, at); !r.OK {
				t.Fatal(r)
			}
			cfg := puLoadConfig(dir) // read back the on-disk state as a restarted service would
			// Another GiB was already in the carrier reading, only 128 MiB is new.
			c.last = &calResult{
				NetstatsOK: true, CheckedAt: calNow.Unix(), CycleStart: calCycle.Unix(),
				NetstatsCellBySim: []calCellSim{{
					Slot: 1, Rx: 2*puGiB + 128*mib, Total: 2*puGiB + 128*mib, AnchorAt: at.Unix(), PostAnchorTotal: 128 * mib,
				}},
			}
			const anchor = uint64(3.5 * puGiB)
			for _, mode := range []string{"prefer", "off", "auto"} {
				cfg.UseNetstats = mode
				want := anchor + 128*mib
				if mode == "off" {
					want = anchor + 10*mib
				}
				rows := []map[string]any{{"slot": 1, "cycle_used": uint64(110 * mib)}}
				puCalAttach(dir, cfg, calCycle, calNow, map[string]any{}, rows)
				used := puCalPreferUsed(dir, cfg, calCycle, calNow, map[int]*puSimAgg{1: {Rx: 110 * mib}})
				alarms := puAlertDecision(calCycle, used, cfg, nil)
				if rows[0]["cycle_used"] != want || used[1].Rx+used[1].Tx != want || len(alarms) != 1 || alarms[0].Level != "warn" {
					t.Errorf("mode=%s want=%d panel=%v alert=%v", mode, want, rows[0]["cycle_used"], alarms)
				}
			}
		})
	}
}

func TestCalibrationLegacyAnchor630(t *testing.T) {
	cfg := puConfig{
		AnchorCycle: calCycle.Format("20060102"), AnchorGB: map[string]float64{"1": 1},
		AnchorNsBase: map[string]uint64{"1": 2 * puGiB}, AnchorBase: map[string]uint64{"1": 4 * mib},
	}
	got, ok := calApplyCarrierAnchor(cfg, calCycle, 1, 6*mib, true, &calCellSim{Total: 2*puGiB + 10*mib})
	if !ok || got != puGiB+10*mib {
		t.Fatalf("legacy same-source delta lost: %d %v", got, ok)
	}
}

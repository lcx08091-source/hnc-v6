package main

import (
	"path/filepath"
	"testing"
)

type mergeSyncObserver struct {
	*fakeMergeOps
	mutate    string
	appOnSync []bool
}

func (o *mergeSyncObserver) syncConnBlocks() error {
	o.appOnSync = append(o.appOnSync, hasAppCtlFor(loadAppControls(o.dir), mmNew))
	return o.fakeMergeOps.syncConnBlocks()
}
func (o *mergeSyncObserver) syncAppLimits() error {
	if o.mutate != "" {
		filterWrite(o.t, filepath.Join(o.dir, "data", o.mutate), "{")
		o.mutate = ""
	}
	return o.fakeMergeOps.syncAppLimits()
}

func TestMAC620RollbackRebuildsDerivedRulesFromRestoredInputs(t *testing.T) {
	_, s, ops := mmFixture(t)
	ob := &mergeSyncObserver{fakeMergeOps: ops}
	macMergeOpsFor = func(*server) mergeOps { return ob }
	macMergeFailStep = "mac_aliases"
	if r := merge620(s); r.OK {
		t.Fatal("injection ignored")
	}
	if n := len(ob.appOnSync); n < 2 || !ob.appOnSync[0] || ob.appOnSync[n-1] {
		t.Fatal("rolled back config but left target app block", ob.appOnSync)
	}
}

func TestMAC620PreservesDamagedConcurrentInputs(t *testing.T) {
	for _, file := range []string{"app_controls.json", "conn_blocks.json"} {
		t.Run(file, func(t *testing.T) {
			dir, s, ops := mmFixture(t)
			ob := &mergeSyncObserver{fakeMergeOps: ops, mutate: file}
			macMergeOpsFor = func(*server) mergeOps { return ob }
			r := merge620(s)
			if r.OK || filterRead(t, filepath.Join(dir, "data", file)) != "{" || loadMACAliases(dir)[mmOld] != "" {
				t.Fatal("overwrote concurrent changes or published invalid alias", r)
			}
		})
	}
}

func TestMAC620TransferSaturatesWithoutLosingCurrentPeriod(t *testing.T) {
	const maxUint = ^uint64(0)
	src := &ctlDevState{Usage: usageAcc{DayKey: "2026-12-31", DayBytes: 9, MonthKey: "2026-12", MonthBytes: 10, MonthRx: 2, MonthTx: 8}, AlertedDay: "2026-12-31", AlertedMonth: "2026-12"}
	dst := &ctlDevState{Usage: usageAcc{DayKey: src.Usage.DayKey, DayBytes: maxUint - 4, MonthKey: src.Usage.MonthKey, MonthBytes: maxUint - 6, MonthRx: maxUint - 1, MonthTx: maxUint - 5}}
	original := dst.Usage
	tr := mergeCtlUsageWithTransfer(dst, src)
	if dst.Usage.DayBytes != maxUint || dst.Usage.MonthBytes != maxUint || dst.Usage.MonthRx != maxUint || dst.Usage.MonthTx != maxUint {
		t.Fatal("wrapped counters", dst.Usage)
	}
	dst.AlertedDay = "2027-01-01"
	dst.AlertedMonth = "2027-01"
	revertCtlUsageTransfer(dst, tr)
	if dst.Usage != original || dst.AlertedDay != "2027-01-01" || dst.AlertedMonth != "2027-01" {
		t.Fatal("lost later status or usage", dst)
	}
}

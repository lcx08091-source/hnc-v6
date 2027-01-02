//go:build linux

package main

import (
	"os"
	"testing"
	"time"
)

func TestBackupLegacyAliasRepeatedHandoff(t *testing.T) {
	r, s := mergeQuotaLab(t)
	legacy := filterBundle(t, map[string]string{"mac_aliases.json": `{"` + identityA + `":"` + identityB + `"}`})
	legacy.SchemaVersion = "6.1"
	if _, err := RestoreBackupBundle(r.dir, legacy); err != nil {
		t.Fatal(err)
	}
	r.quota(identityB, "monthly_gb", "1")
	const used = 700 << 20
	mergeQuotaHistory(r, r.now.Add(-time.Minute), identityA, used)
	r.c.tick(r.now)
	check := func(owner string) {
		t.Helper()
		out := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
		rows, _ := out["devices"].(map[string]rxTxPair)
		for _, mac := range []string{identityA, identityB, identityC, identityD} {
			var want rxTxPair
			if mac == owner {
				want.RX = used
			}
			if rows[mac] != want {
				t.Fatalf("legacy usage should belong only to %s, got %v", owner, rows)
			}
		}
	}
	check(identityB)
	mergeAt(t, s, identityB, identityC, r.now)
	check(identityC)
	mergeAt(t, s, identityC, identityD, r.now)
	if _, err := RestoreBackupBundle(r.dir, policyBundle(t, r.dir)); err != nil {
		t.Fatal(err)
	}
	r.newCtl()
	s.limitCtl = r.c
	check(identityD)
	for _, pair := range [][2]string{{identityC, identityD}, {identityB, identityC}, {identityA, identityB}} {
		s.actionMu.Lock()
		_, err := s.deviceUnmerge(pair[0], pair[1], false, r.now)
		s.actionMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		r.newCtl()
		s.limitCtl = r.c
		check(pair[0])
	}
}

func TestBackupMergeCounterBaseline(t *testing.T) {
	for _, mode := range []string{"control", "restore"} {
		t.Run(mode, func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			mergeQuotaSample(r, 0, "same", true)
			mergeAt(t, s, identityB, identityA, r.now)
			if mode == "restore" {
				if _, err := RestoreBackupBundle(r.dir, policyBundle(t, r.dir)); err != nil {
					t.Fatal(err)
				}
			}
			r.newCtl()
			r.checkpoint()
			r.newCtl()
			s.limitCtl = r.c
			mergeQuotaSample(r, 7, "same", true)
			checkMergeMonth(r, s, "移交后首笔增量", 7<<20, 0)
		})
	}
}

func TestBackupLegacyAliasHistoryAfterSplit(t *testing.T) {
	r, s := mergeQuotaLab(t)
	if err := saveMACAliasesAt(r.dir, map[string]string{identityA: identityB}, r.now.Unix(), nil); err != nil {
		t.Fatal(err)
	}
	r.quota(identityB, "monthly_gb", "1")
	const old, own = 700 << 20, 31 << 20
	path := mergeQuotaHistory(r, r.now.Add(-time.Minute), identityA, old)
	appendMergeHistory(t, path, usageRow620(r.now.Add(-time.Minute), identityB, own, 0))
	r.c.tick(r.now)
	mergeAt(t, s, identityB, identityC, r.now)
	s.actionMu.Lock()
	_, err := s.deviceUnmerge(identityB, identityC, false, r.now)
	s.actionMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	aliases := filterRead(t, macAliasesPath(r.dir))
	if err := os.Rename(macAliasesPath(r.dir), macAliasesPath(r.dir)+".saved"); err != nil {
		t.Fatal(err)
	}
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "别名文件丢失不能视为显式解绑", 0, old+own)
	mmWrite(t, r.dir, macAliasesRelPath, "{")
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "别名暂不可读时保留已核实的合计", 0, old+own)
	mmWrite(t, r.dir, macAliasesRelPath, aliases)
	s.actionMu.Lock()
	_, err = s.deviceUnmerge(identityA, identityB, false, r.now)
	s.actionMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "旧别名拆分后分别归还", old, own)
	r.c.tick(r.now)
	checkMergeMonth(r, s, "拆分后重新结算", old, own)
}

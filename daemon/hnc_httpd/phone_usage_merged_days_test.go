package main

import "testing"

func TestPhoneBillingLegacyMergedAndUnknownDays(t *testing.T) {
	b := newBillingTest(t, "off", "33", map[string]string{"plan_sim2_gb": "0.5"})
	old := newPuDay(calNow.AddDate(0, 0, -1).Format("20060102"))
	old.Version = 0
	old.MergedSlot, old.MergedBytes = 2, puGiB
	old.Cell["2|Beta"] = [2]uint64{puGiB, 32 * mib}
	today := newPuDay(calNow.Format("20060102"))
	today.Cell["0|"+puUnknownSIM] = [2]uint64{7 * mib, mib}
	for _, d := range []*puDay{old, today} {
		if err := puSaveDay(b.hncDir, d); err != nil {
			t.Fatal(err)
		}
	}
	b.sample(t, calNow)
	p := b.panel(t, calNow)
	if p.raw != puGiB+40*mib || p.unknown != puGiB+8*mib || p.one != 0 || p.two != 32*mib || b.checkAlerts(calNow) != 0 {
		t.Fatalf("旧版归并记录和新未知量未分别保留 %+v", p)
	}
}

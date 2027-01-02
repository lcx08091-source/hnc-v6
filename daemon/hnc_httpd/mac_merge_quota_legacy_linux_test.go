package main

import (
	"os"
	"testing"
	"time"
)

func TestMergeQuotaLegacyAliasRotation(t *testing.T) {
	for _, mode := range []string{"before_tick", "after_tick", "chain", "retry_and_split"} {
		t.Run(mode, func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			legacy := filterBundle(t, map[string]string{"mac_aliases.json": `{"` + identityA + `":"` + identityB + `"}`})
			legacy.SchemaVersion = "6.1"
			if _, err := RestoreBackupBundle(r.dir, legacy); err != nil {
				t.Fatal(err)
			}
			const old, own = 80 << 20, 7 << 20
			at := r.now.Add(-time.Minute)
			path := mergeQuotaHistory(r, at, identityA, old)
			appendMergeHistory(t, path, usageRow620(at, identityB, own, 0))
			if mode == "after_tick" {
				r.quota(identityB, "monthly_gb", "1")
				r.c.tick(r.now)
			}
			mergeAt(t, s, identityB, identityC, r.now)
			owner := identityC
			if mode == "chain" || mode == "retry_and_split" {
				mergeAt(t, s, identityC, identityD, r.now)
				owner = identityD
				if _, err := RestoreBackupBundle(r.dir, policyBundle(t, r.dir)); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Rename(path, path+".rotated"); err != nil {
				t.Fatal(err)
			}
			check := func(owner string, other uint64) {
				t.Helper()
				r.newCtl()
				s.limitCtl = r.c
				out := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
				rows, _ := out["devices"].(map[string]rxTxPair)
				for _, mac := range []string{identityA, identityB, identityC, identityD} {
					var want rxTxPair
					if mac == owner {
						want.RX = old + own - other
					} else if mac == identityA {
						want.RX = other
					}
					if rows[mac] != want {
						t.Errorf("重启后 %s 应计 %d，月账 %v", mac, want.RX, rows)
					}
				}
			}
			check(owner, 0)
			if mode == "retry_and_split" {
				split := func(from, to string, fail bool) {
					t.Helper()
					s.actionMu.Lock()
					defer s.actionMu.Unlock()
					step := macMergeFailStep
					defer func() { macMergeFailStep = step }()
					if fail {
						macMergeFailStep = "unmerge_alias"
					}
					_, err := s.deviceUnmerge(from, to, false, r.now)
					if (err != nil) != fail {
						t.Fatalf("拆分 %s 到 %s 失败预期 %t，实际 %v", from, to, fail, err)
					}
				}
				split(identityC, identityD, true)
				check(identityD, 0)
				split(identityC, identityD, false)
				check(identityC, 0)
				split(identityB, identityC, false)
				check(identityB, 0)
				if err := os.Rename(path+".rotated", path); err != nil {
					t.Fatal(err)
				}
				split(identityA, identityB, false)
				check(identityB, old)
				mergeAt(t, s, identityB, identityD, r.now)
				check(identityD, old)
			}
			r.quota(owner, "monthly_gb", "0.0625")
			r.c.tick(r.now)
			r.c.tick(r.now)
			wantAlerts := 1
			if mode == "retry_and_split" {
				wantAlerts = 0
			}
			if r.rules[owner].Blocked != (wantAlerts > 0) || r.alerts() != wantAlerts {
				t.Errorf("预期 %d 次告警，实际断网 %t，告警 %d", wantAlerts, r.rules[owner].Blocked, r.alerts())
			}
		})
	}
}

func TestQuotaLegacySourcesDuringHistoryFailure(t *testing.T) {
	for _, mode := range []string{"regular", "handoff", "expanded", "replaced", "no_floor"} {
		t.Run(mode, func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			aliases := func(raw string) {
				t.Helper()
				legacy := filterBundle(t, map[string]string{"mac_aliases.json": raw})
				legacy.SchemaVersion = "6.1"
				if _, err := RestoreBackupBundle(r.dir, legacy); err != nil {
					t.Fatal(err)
				}
				r.c.ReloadPoliciesFromDisk(false)
			}
			first := `{"` + identityA + `":"` + identityB + `"}`
			second := `{"` + identityD + `":"` + identityB + `"}`
			source := identityB
			if mode == "expanded" || mode == "replaced" {
				aliases(first)
				source = identityA
			}
			r.quota(identityB, "monthly_gb", "1")
			const amount = 80 << 20
			path := mergeQuotaHistory(r, r.now.Add(-time.Minute), source, amount)
			if mode != "no_floor" {
				r.c.tick(r.now)
				r.checkpoint()
				checkMergeMonth(r, s, "增加别名前", 0, amount)
			}
			if err := os.Rename(path, path+".saved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "expanded":
				aliases(`{"` + identityA + `":"` + identityB + `","` + identityD + `":"` + identityB + `"}`)
			case "replaced":
				aliases(second)
			default:
				aliases(first)
			}
			owner := identityB
			if mode == "handoff" {
				mergeAt(t, s, identityB, identityC, r.now)
				owner = identityC
			}
			r.newCtl()
			s.limitCtl = r.c
			r.quota(owner, "monthly_gb", "0.0625")
			want, status, alerts := uint64(amount), "partial", 1
			if mode == "replaced" || mode == "no_floor" {
				want, status, alerts = 0, "unavailable", 0
			}
			for i := range 2 {
				if i == 1 {
					r.c.tick(r.now)
				}
				out := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
				rows, _ := out["devices"].(map[string]rxTxPair)
				if rows[owner].RX != want || out["data_status"] != status || out["history_reason"] != "read_failed" {
					t.Errorf("第 %d 轮，期望 %d 和 %s，实际 %v", i, want, status, out)
				}
			}
			_, q := hnc04View(t, r.c, owner)
			if q["used_month"] != want || q["history_status"] != status || r.rules[owner].Blocked != (alerts > 0) || r.alerts() != alerts {
				t.Errorf("配额 %v，断网 %t，告警 %d", q, r.rules[owner].Blocked, r.alerts())
			}
		})
	}
}

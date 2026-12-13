package main

import (
	"hnc.io/dpid/alert"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMAC620DamagedKnownLedgerDoesNotPublishChanges(t *testing.T) {
	dir, s, ops := mmFixture(t)
	p := alert.NewConfig(dir).KnownDevicesPath
	filterWrite(t, p, "{")
	if r := actionRMACTrust(s, map[string]string{"mac": mmNew}); r.OK {
		t.Error("trust suppressed error", r)
	}
	if r := merge620(s); r.OK || len(ops.calls) != 0 || filterRead(t, p) != "{" {
		t.Fatal("migration overwrote invalid ledger", r)
	}
}

func TestMAC620FailedKnownRestorePreservesAliasAndCanRetry(t *testing.T) {
	dir, s, _ := mmFixture(t)
	if r := merge620(s); !r.OK {
		t.Fatal(r)
	}
	lock := filepath.Join(dir, "data", ".known_devices.lock")
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	if r := unmerge620(s, mmNew); r.OK || loadMACAliases(dir)[mmOld] != mmNew || findMacMergeArchive(dir, mmOld, mmNew, time.Now().Unix()) == nil {
		t.Fatal("lost retry state", r)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if r := unmerge620(s, mmNew); !r.OK {
		t.Fatal("retry failed", r)
	}
	if e, _, marked := readKnownDeviceSnap(dir, mmOld); !e || marked != 2 {
		t.Fatal("old known mark missing", e, marked)
	}
}

func TestMAC620AutoUnmergePreservesNewTrustAndOldArchives(t *testing.T) {
	for _, which := range []string{"trust", "legacy"} {
		t.Run(which, func(t *testing.T) {
			dir, s, _ := mmFixture(t)
			cfg := alert.NewConfig(dir)
			if err := os.Remove(cfg.KnownDevicesPath); err != nil {
				t.Fatal(err)
			}
			if r := merge620(s); !r.OK {
				t.Fatal(r)
			}
			now := time.Now().Add(time.Second)
			if which == "trust" {
				if err := alert.MarkKnown(cfg, mmNew); err != nil {
					t.Fatal(err)
				}
			} else {
				a := findMacMergeArchive(dir, mmOld, mmNew, now.Unix())
				a.AutoTarget = ""
				if err := upsertMacMergeArchive(dir, a, now.Unix()); err != nil {
					t.Fatal(err)
				}
			}
			mmWrite(t, dir, "data/devices.json", map[string]any{mmOld: map[string]any{"ip": "192.168.43.20", "last_seen": now.Unix(), "online": true}})
			s.rmacReconcile(now)
			if loadMACAliases(dir)[mmOld] != mmNew {
				t.Fatal("overwrote new known status or trusted legacy archive blindly")
			}
			if which == "trust" {
				_, _, marked := readKnownDeviceSnap(dir, mmNew)
				if marked == 0 {
					t.Fatal("known flag lost")
				}
			}
			if r := unmerge620(s, mmNew); !r.OK {
				t.Fatal("manual fallback refused", r)
			}
		})
	}
}

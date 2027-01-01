package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestGuardianPowerCacheTracksOwners(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		synctest.Sleep(time.Until(coreBootEpoch.Add(time.Second)))
		h := newGuardianUsageFixture(t)
		charge := 12
		h.e.batterystatsStreamFn = func(context.Context) (io.ReadCloser, error) {
			h.reads.Add(1)
			data := fmt.Sprintf("Statistics since last charge:\n  Estimated power use (mAh):\n    UID u0a123: %d.0 fg: 0.0 bg: %d.0\n", charge, charge)
			return io.NopCloser(strings.NewReader(data)), nil
		}
		check := func(pkg string, mah float64, reads int32) {
			t.Helper()
			rec := httptest.NewRecorder()
			h.s.apiLocalAppsPower(rec, httptest.NewRequest("GET", "/api/local_apps/power", nil))
			var doc struct{ Apps []LocalAppPowerRow }
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || len(doc.Apps) != 1 || doc.Apps[0].Package != pkg || doc.Apps[0].TotalMah != mah || h.reads.Load() != reads {
				t.Fatalf("期望 %s %.1f mAh 读取 %d 次，实际读取 %d 次，返回 %s", pkg, mah, reads, h.reads.Load(), rec.Body)
			}
		}
		check("sample.mobile", 12, 1)
		charge = 3
		writeFileT(t, h.e.packagesListPath, "sample.mobile 10123 0\nsample.unrelated 10124 0\n")
		synctest.Sleep(16 * time.Second)
		check("sample.mobile", 12, 1)
		writeFileT(t, h.e.packagesListPath, "sample.new 10123 0\nsample.unrelated 10124 0\n")
		synctest.Sleep(16 * time.Second)
		check("sample.new", 3, 2)
	})
}

func TestGuardianTrafficFreshFrameOldOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		synctest.Sleep(time.Until(coreBootEpoch.Add(time.Second)))
		h := newGuardianUsageFixture(t)
		h.archive("", 12000)
		if r := h.get(t, "boot"); r.Summary.Total != 12000 {
			t.Fatal(r)
		}
		synctest.Sleep(14 * time.Second)
		h.frame(12000, 0, 0, false)
		if r := h.get(t, "boot"); !r.Warm || r.Summary.Total != 12000 {
			t.Fatal(r)
		}
		writeFileT(t, h.e.packagesListPath, "sample.new 10123 0\n")
		h.archive("", 80)
		h.frame(80, 0, 0, false)
		synctest.Sleep(1500 * time.Millisecond)
		if r := h.get(t, "boot"); len(r.Apps) != 1 || r.Apps[0].Package != "sample.new" || r.Summary.Total != 80 {
			t.Fatalf("换包后叠加上一包采样 %+v", r)
		}
	})
}

func TestGuardianPrivacyRejectsExpiredRates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		synctest.Sleep(time.Until(coreBootEpoch.Add(time.Second)))
		h := newGuardianUsageFixture(t)
		h.e.fgUIDsFallbackFn = func() (map[int]bool, bool) { return map[int]bool{10123: true}, true }
		writeFileT(t, h.e.procNetDir+"/tcp", fmt.Sprintf("header\n  1: %s %s 01 00000000:00000000 00:00000000 00000000 10123 0 101\n", encodeProcIPv4AddrPort("10.0.0.2", 43210), encodeProcIPv4AddrPort("203.0.113.9", 80)))
		h.frame(100, 100, 0, false)
		h.get(t, "boot")
		h.frame(100, 2148, 0, false)
		synctest.Sleep(2500 * time.Millisecond)
		check := func(state string, uplink int) {
			t.Helper()
			rec := httptest.NewRecorder()
			h.s.apiLocalAppsPrivacyAudit(rec, httptest.NewRequest("GET", "/api/local_apps/privacy_audit", nil))
			var doc struct {
				Summary  LocalAppPrivacySummary
				Findings []LocalAppPrivacyFinding
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.Summary.BgActiveConns != uplink || len(doc.Findings) != 1+uplink || doc.Findings[0].AppState != state {
				t.Fatalf("期望 %s，后台外发 %d 条，实际 %s", state, uplink, rec.Body)
			}
		}
		check("background", 1)
		h.suspended = 5 * time.Second
		check("foreground", 0)
	})
}

func TestGuardianPowerCacheTracksOwnersDuringRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		synctest.Sleep(time.Until(coreBootEpoch.Add(time.Second)))
		h := newGuardianUsageFixture(t)
		h.archive("", 80)
		if r := h.get(t, "boot"); len(r.Apps) != 1 || r.Apps[0].Package != "sample.mobile" {
			t.Fatalf("换包前归属异常 %+v", r)
		}
		synctest.Sleep(14 * time.Second)
		writeFileT(t, h.e.packagesListPath, "sample.new 10123 0\n")
		h.reads.Store(0)
		h.e.batterystatsStreamFn = func(context.Context) (io.ReadCloser, error) {
			mah := "3.0"
			if h.reads.Add(1) == 1 {
				mah = "12.0"
				synctest.Sleep(1500 * time.Millisecond)
			}
			return io.NopCloser(strings.NewReader("Statistics since last charge:\n  Estimated power use (mAh):\n    UID u0a123: " + mah + " fg: 0.0 bg: " + mah + "\n")), nil
		}
		rec := httptest.NewRecorder()
		h.s.apiLocalAppsPower(rec, httptest.NewRequest("GET", "/api/local_apps/power", nil))
		var doc struct{ Apps []LocalAppPowerRow }
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || len(doc.Apps) != 1 ||
			doc.Apps[0].Package != "sample.new" || doc.Apps[0].TotalMah != 3 || h.reads.Load() != 2 {
			t.Fatalf("换包期间耗电应重读一次，合计读取 %d 次，返回 %s", h.reads.Load(), rec.Body)
		}
	})
}

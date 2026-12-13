package main

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func tierActivityFixture(t *testing.T) string {
	t.Helper()
	WaitDataplaneTierRefreshIdle()
	clearDataplaneTierCache("")
	previous := activityNow()
	activityPublish(Activity{Known: true, HotspotActive: true, ClientsOnline: 1, ScreenKnown: true, ScreenOn: true})
	t.Cleanup(func() {
		WaitDataplaneTierRefreshIdle()
		clearDataplaneTierCache("")
		_ = DefaultDataplaneActor().Do("reset_test_probe", func(a *DataplaneActor) error {
			a.probeState = dataplaneProbeSnapshot{tier: DataplaneTierNativeNetlink}
			a.publishSnapshotLocked()
			return nil
		})
		activityPublish(previous)
	})
	return setupNativeTierTestEnv(t, "wlan2")
}

func TestTierCapabilityIsNotEDT(t *testing.T) {
	dir := tierActivityFixture(t)
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(string) (int, error) { return 11, nil }
		h.probeKernel = func(int) (bool, bool, bool) { return true, true, true }
		h.offloadValidUntil = func(string, string) time.Time { return time.Now().Add(offloadSampleTTL) }
		h.clsactPinnedReady = func(string, string) bool { return true }
	})
	if tier := RefreshDataplaneTierSync(dir, "wlan2"); tier != DataplaneTierNativeNetlink {
		t.Errorf("clsact marking and FQ capability falsely promoted EDT: %s", tier)
	}
	if s := CurrentDataplaneTierStatus(); s.ProbeStale || s.EDTReady || !s.OffloadControlled || !s.SchFQAvailable || !s.RTNetlinkReady || !s.ClsactBPFReady {
		t.Errorf("lost independently verified prerequisites: %+v", s)
	}
}

func TestTierSilentGenerationChangeAndIdle(t *testing.T) {
	dir := tierActivityFixture(t)
	var index, probes atomic.Int32
	index.Store(11)
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(string) (int, error) { return int(index.Load()), nil }
		h.probeKernel = func(int) (bool, bool, bool) { probes.Add(1); return true, true, true }
		h.offloadValidUntil = func(string, string) time.Time { return time.Now().Add(offloadSampleTTL) }
		h.clsactPinnedReady = func(string, string) bool { return true }
	})
	for i := 0; i < 50; i++ {
		RefreshDataplaneTierIfNeeded(dir, "wlan2")
	}
	WaitDataplaneTierRefreshIdle()
	if n := probes.Load(); n != 1 {
		t.Errorf("unchanged state gave %d probes", n)
	}
	index.Store(12)
	RefreshDataplaneTierSync(dir, "wlan2")
	if n := probes.Load(); n != 2 {
		t.Errorf("same-name generation change ignored (%d)", n)
	}
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "PENDING")
	RefreshDataplaneTierIfNeeded(dir, "")
	WaitDataplaneTierRefreshIdle()
	if s := CurrentDataplaneTierStatus(); s.OffloadControlled || s.ClsactBPFReady {
		t.Errorf("retained old hotspot proof: %+v", s)
	}
	activityPublish(Activity{Known: true, HotspotActive: true, ClientsOnline: 0, ScreenKnown: true, ScreenOn: false})
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2")
	prior := probes.Load()
	for i := 0; i < 10; i++ {
		writeFileT(t, offloadGuardPath(dir), "{}")
		RefreshDataplaneTierIfNeeded(dir, "wlan2")
		WaitDataplaneTierRefreshIdle()
	}
	if n := probes.Load(); n != prior {
		t.Errorf("idle probes on file churn: %d", n-prior)
	}
	_ = os.Remove(offloadGuardPath(dir))
}

func TestTierStoppedDuringProbe(t *testing.T) {
	dir := tierActivityFixture(t)
	enter := make(chan struct{})
	release := make(chan struct{})
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(string) (int, error) { return 11, nil }
		h.probeKernel = func(int) (bool, bool, bool) { close(enter); <-release; return true, true, true }
		h.offloadValidUntil = func(string, string) time.Time { return time.Now().Add(offloadSampleTTL) }
		h.clsactPinnedReady = func(string, string) bool { return true }
	})
	RefreshDataplaneTierIfNeeded(dir, "wlan2")
	select {
	case <-enter:
		writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "PENDING")
		RefreshDataplaneTierIfNeeded(dir, "")
		close(release)
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("tier probe not started")
	}
	WaitDataplaneTierRefreshIdle()
	if s := CurrentDataplaneTierStatus(); s.ClsactBPFReady || s.OffloadControlled {
		t.Errorf("outdated completion revived closed hotspot: %+v", s)
	}
}

func tierQdiscFixture(t *testing.T, available ...string) string {
	t.Helper()
	boot := verifiedGuardFixture(t, "wlan2", 11, time.Now())["boot_id"]
	return clsactReportText(map[string]any{"schema": 1, "boot_id": boot, "chosen": "fq_codel", "available": available})
}

func TestTierSchFQRequiresCurrentKernel(t *testing.T) {
	if !qdiscProbeSupportsFQ([]byte(tierQdiscFixture(t, "fq_codel", "fq"))) {
		t.Fatal("real fq availability ignored")
	}
	boot := verifiedGuardFixture(t, "wlan2", 11, time.Now())["boot_id"]
	for _, in := range []map[string]any{
		{"schema": 1, "boot_id": boot, "available": []string{"fq_codel", "sfq"}, "chosen": "fq", "fq": true},
		{"schema": 1, "boot_id": "00000000-0000-0000-0000-000000000000", "available": []string{"fq"}},
		{"schema": 1, "available": []string{"fq"}},
		{"schema": 2, "boot_id": boot, "available": []string{"fq"}},
	} {
		if qdiscProbeSupportsFQ([]byte(clsactReportText(in))) {
			t.Fatalf("unverified qdisc cache accepted: %v", in)
		}
	}
}

func TestTierRenewalDemotionAndRecovery(t *testing.T) {
	dir := tierActivityFixture(t)
	deadline := time.Now().Add(30 * time.Second).Truncate(time.Second)
	rtnl, proof, probes := true, true, 0
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(string) (int, error) { return 11, nil }
		h.probeKernel = func(int) (bool, bool, bool) { probes++; return rtnl, true, true }
		h.offloadValidUntil = func(string, string) time.Time {
			if proof {
				return deadline
			}
			return time.Time{}
		}
		h.clsactPinnedReady = func(string, string) bool { return true }
		h.edtReady = func(string, string) bool { return true }
	})
	probe := func() DataplaneTierStatus {
		RefreshDataplaneTierSync(dir, "wlan2")
		return CurrentDataplaneTierStatus()
	}
	first := probe()
	if first.ProbeStale || first.ActiveTier != DataplaneTierEDT || !first.EDTReady || first.ProbedIfindex != 11 || first.ValidUntil != deadline.Unix() {
		t.Fatalf("not bound to sample expiry: %+v", first)
	}
	if s := probe(); s.ValidUntil != first.ValidUntil || probes != 1 {
		t.Fatal("cache hit renewed the reading")
	}
	actor := DefaultDataplaneActor()
	if err := actor.Do("unrelated_snapshot", func(a *DataplaneActor) error { a.publishSnapshotLocked(); return nil }); err != nil {
		t.Fatal(err)
	}
	s := actor.Status()
	s.expireProbe(actor.probeSerial.Load(), deadline)
	if !s.ProbeStale || s.OffloadControlled || s.ClsactBPFReady || s.EDTReady || s.RTNetlinkReady || s.ActiveTier == DataplaneTierEDT {
		t.Fatalf("expired capabilities survived actor write: %+v", s)
	}
	// Drive the next request past its cache deadline without sleeping.
	forceDue := func() { dpTierRefreshMu.Lock(); dpTierCache.next = time.Time{}; dpTierRefreshMu.Unlock() }
	proof = false
	forceDue()
	if s := probe(); s.ActiveTier != DataplaneTierNativeNetlink || s.EDTReady || s.OffloadControlled || s.ProbeStale || probes != 2 {
		t.Fatalf("missing guard proof: %+v", s)
	}
	rtnl = false
	forceDue()
	if s := probe(); s.ActiveTier != DataplaneTierAtomicBatch || s.ProbeStale || s.RTNetlinkReady || s.ValidUntil-s.ProbedAt != 15 || probes != 3 {
		t.Fatalf("no RTNL: %+v", s)
	}
	if err := actor.Do("verify_native_backoff", func(a *DataplaneActor) error {
		if a.nativeProbeAllowsRTNL("wlan2", 11) || !a.nativeProbeAllowsRTNL("wlan3", 11) || !a.nativeProbeAllowsRTNL("wlan2", 12) {
			t.Error("RTNL backoff escaped its generation")
		}
		a.probeState.validUntil = time.Now().Add(-time.Minute)
		a.publishSnapshotLocked()
		if !a.nativeProbeAllowsRTNL("wlan2", 11) {
			t.Error("expired failure suppressed native retry")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if s := actor.Status(); !s.ProbeStale || s.ActiveTier == DataplaneTierAtomicBatch {
		t.Fatalf("expired failure retained: %+v", s)
	}
	rtnl, proof = true, true
	forceDue()
	if s := probe(); s.ActiveTier != DataplaneTierEDT || !s.EDTReady || s.ProbeStale || probes != 4 {
		t.Fatalf("capabilities did not recover: %+v", s)
	}
}

func TestTierPendingLatestGeneration(t *testing.T) {
	dir := tierActivityFixture(t)
	var index, probes atomic.Int32
	index.Store(11)
	enter, release := make(chan struct{}), make(chan struct{})
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(string) (int, error) { return int(index.Load()), nil }
		h.probeKernel = func(index int) (bool, bool, bool) {
			if probes.Add(1) == 1 {
				close(enter)
				<-release
			}
			return index == 31, false, false
		}
	})
	RefreshDataplaneTierIfNeeded(dir, "wlan2")
	select {
	case <-enter:
		for i := int32(12); i <= 31; i++ {
			index.Store(i)
			RefreshDataplaneTierIfNeeded(dir, "wlan2")
		}
		close(release)
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("tier probe did not start")
	}
	WaitDataplaneTierRefreshIdle()
	if s := CurrentDataplaneTierStatus(); s.ProbeStale || !s.RTNetlinkReady || s.ProbedIfindex != 31 || probes.Load() != 2 {
		t.Fatalf("latest generation lost or duplicated: calls=%d status=%+v", probes.Load(), s)
	}
}

func TestTierLateIdleSuppressesController(t *testing.T) {
	dir := tierActivityFixture(t)
	var hooks atomic.Int32
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(string) (int, error) { return 11, nil }
		h.probeKernel = func(int) (bool, bool, bool) { return true, true, true }
		h.offloadValidUntil = func(string, string) time.Time {
			activityPublish(Activity{Known: true, HotspotActive: true, ClientsOnline: 0, ScreenKnown: true, ScreenOn: false})
			return time.Now().Add(offloadSampleTTL)
		}
		h.clsactPinnedReady = func(string, string) bool { hooks.Add(1); return true }
	})
	RefreshDataplaneTierIfNeeded(dir, "wlan2")
	WaitDataplaneTierRefreshIdle()
	if s := CurrentDataplaneTierStatus(); !s.ProbeStale || s.OffloadControlled || hooks.Load() != 0 {
		t.Fatalf("continued probing after idle: hooks=%d status=%+v", hooks.Load(), s)
	}
}

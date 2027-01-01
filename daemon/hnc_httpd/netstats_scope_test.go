package main

import (
	"context"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/bytestats"
)

func TestPhoneBillingDisjointHistory(t *testing.T) {
	b := newBillingTest(t, "prefer", "11", map[string]string{"plan_sim1_gb": "1"})
	b.sample(t, calNow.Add(-time.Minute))
	b.fake.ctr["rmnet_data0"] = [2]uint64{1 + 640*mib, 1}
	b.sample(t, calNow)
	row := billingBucket(calNow.Add(-time.Hour), 11, "rb=671088640 tb=0")
	b.reconcile(t, calNow, row+"  History since boot:\n"+row)
	panel := b.panel(t, calNow)
	if alerts := b.checkAlerts(calNow); panel.one != 640*mib || panel.source != "netstats" || alerts != 0 {
		t.Fatalf("卡1 实际 640 MiB，账期面板 %+v，预警 %d 次", panel, alerts)
	}
}

func TestGuardianHistoryQuotedWifiName(t *testing.T) {
	h := newGuardianUsageFixture(t)
	row := guardianTestBucket(10123, h.e.now().Unix()-1200, 8192)
	h.e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) {
		raw := "UID stats:\n  Complete history:\n" + strings.Replace(row, "type=MOBILE", `type=WIFI, wifiNetworkKey="Cafe{North}"`, 1)
		return io.NopCloser(strings.NewReader(raw)), nil
	}
	for _, net := range []string{"all", "mobile", "wifi"} {
		want := uint64(8192)
		if net == "mobile" {
			want = 0
		}
		if got := h.get(t, "7d&net="+net); !got.Available || got.Summary.Total != want {
			t.Errorf("%s 总量应为 %d，实际 %+v", net, want, got)
		}
	}
}

func TestGuardianBootFloorExcludesUnresolvedIface(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		synctest.Sleep(time.Until(coreBootEpoch.Add(time.Second)))
		h := newGuardianUsageFixture(t)
		h.archive("", 8000)
		h.frame(8000, 0, 0, true)
		counts := bytestats.ByteCounts{RxBytes: 4000}
		h.b.snap.ByUID[10123] = bytestats.NetdUIDDetail{Total: bytestats.ByteCounts{RxBytes: 8000}, BgAll: counts, UnresolvedBg: counts}
		h.b.snap.HasUnresolvedIface = true
		if r := h.get(t, "boot"); r.Summary.Total != 12000 {
			t.Fatalf("应保留当前帧未识别接口的字节 %+v", r)
		}
		h.frame(8000, 0, 0, true)
		synctest.Sleep(2500 * time.Millisecond)
		if r := h.get(t, "boot"); r.Summary.Total != 8000 {
			t.Fatalf("已排除的虚拟网卡副本仍计入开机下限 %+v", r)
		}
	})
}

func TestGuardianHistorySectionBoundaries(t *testing.T) {
	h := newGuardianUsageFixture(t)
	stamp := h.e.now().Unix() - 1200
	row := func(uid int, n uint64) string { return guardianTestBucket(uid, stamp, n) }
	// 大小写混合的 UID 标题合法。无标题、标签与下一节的记录不属于开机和完整段。
	raw := "uId sTaTs:\n" + row(10123, 1000) +
		"  History since boot:\n" + row(10123, 17) + row(10124, 23) +
		"  Complete history:\n" + row(10123, 34) + row(10124, 57) +
		"UIDTAG stats:\n  Complete history:\n" + row(10123, 1000) +
		"UID stats:\n  History since boot:\nStats Providers:\n" + row(10123, 1000)
	h.e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(raw)), nil
	}
	for _, tc := range []struct {
		period, source string
		first, second  uint64
	}{
		{"boot", "netstats_boot", 17, 23},
		{"7d", "netstats_full", 34, 57},
	} {
		r := h.get(t, tc.period)
		byUID := map[int]uint64{}
		for _, app := range r.Apps {
			byUID[app.UID] = app.TotalBytes
		}
		if !r.Available || r.History != tc.source || len(r.Apps) != 2 || byUID[10123] != tc.first || byUID[10124] != tc.second || r.Summary.Total != tc.first+tc.second {
			t.Errorf("%s 归属或选段错误 %+v", tc.period, r)
		}
	}
}

func TestGuardianHistoryRequiresKnownTitle(t *testing.T) {
	h := newGuardianUsageFixture(t)
	h.archive("complete history:", 500)
	if r := h.get(t, "7d"); r.Available || r.Reason != "netstats_history_missing" {
		t.Fatalf("未确认的历史标题被当作完整段 %+v", r)
	}
}

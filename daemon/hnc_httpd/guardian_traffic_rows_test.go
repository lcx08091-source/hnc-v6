package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/bytestats"
)

func TestGuardianTrafficRowsAndSummary(t *testing.T) {
	for _, tc := range []struct {
		name                string
		archive, vpn        bool
		wantRx, wantTx      int64
		wantTotal, wantBg   uint64
		wantApp, wantTunnel uint64
	}{
		{"仅总量", false, false, 900, 400, 1000, 0, 1000, 2000},
		{"仅总量且有隧道", false, true, 300, 100, 1000, 0, 1000, 2000},
		{"有归档", true, false, 900, 400, 1600, 1100, 1000, 600},
		{"有归档且有隧道", true, true, 300, 100, 500, 500, 500, 600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				synctest.Sleep(time.Until(coreBootEpoch.Add(time.Second)))
				h := newGuardianUsageFixture(t)
				h.e.vpnActiveFn = func() bool { return tc.vpn }
				writeFileT(t, h.e.packagesListPath, "test.shared 10123 0\ntest.app 10123 0\ncom.follow.clash 10124 0\n")
				writeFileT(t, filepath.Join(h.e.procNetDir, "tcp"), "header\n  1: 0200000A:A001 057100CB:0035 01 0:0 00:0 0 10125 0 101\n")
				if tc.archive {
					at := h.e.now().Unix() - 1800
					doc := "UID stats:\n  History since boot:\n" + guardianTestBucket(10123, at, 500) + guardianTestBucket(10124, at, 600)
					h.e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) {
						return io.NopCloser(strings.NewReader(doc)), nil
					}
				}
				h.e.bpfSamplerFactory = func() (guardianBPFSampler, error) { return h.b, nil }
				sample := func(rx, tx, tunnelRx, tunnelTx uint64) {
					h.b.setSnap(&bytestats.NetdDetailSnapshot{ByUID: map[int]bytestats.NetdUIDDetail{
						10123: {Total: bytestats.ByteCounts{RxBytes: rx, TxBytes: tx}},
						10124: {Total: bytestats.ByteCounts{RxBytes: tunnelRx, TxBytes: tunnelTx}},
						1000:  {Total: bytestats.ByteCounts{RxBytes: 9000}},
					}})
				}
				sample(100, 100, 100, 100)
				h.get(t, "boot")
				sample(700, 300, 1300, 700)
				synctest.Sleep(2500 * time.Millisecond)

				r := h.get(t, "boot")
				if !r.Available || len(r.Apps) != 3 || r.Warm {
					t.Fatalf("共享 UID、导管和只有连接的 UID 应各占一行 %+v", r)
				}
				tunnel, app, conn := r.Apps[0], r.Apps[1], r.Apps[2]
				if tunnel.UID != 10124 || tunnel.TotalBps != 900 || tunnel.TotalBytes != tc.wantTunnel ||
					app.UID != 10123 || app.TotalBps != 400 || app.TotalBytes != tc.wantApp ||
					!app.SharedUID || !slices.Equal(app.Packages, []string{"test.app", "test.shared"}) ||
					conn.UID != 10125 || conn.ActiveConns != 1 || conn.TotalBytes != 0 || conn.CurrentState != "unknown" ||
					!slices.Equal(conn.CleartextFlags, []string{"dns_direct"}) || app.TopDomains == nil || app.CleartextFlags == nil {
					t.Fatalf("行内容或速率排序错误 %+v", r.Apps)
				}

				rec := httptest.NewRecorder()
				h.s.apiLocalAppsTraffic(rec, httptest.NewRequest("GET", "/api/local_apps/traffic?limit=1", nil))
				var doc struct {
					Split   *bool `json:"bg_split_available"`
					Apps    []LocalAppTrafficRow
					Summary struct {
						Count  int    `json:"app_count"`
						Active int    `json:"active_conn_apps"`
						Rx     int64  `json:"total_rx_bps"`
						Tx     int64  `json:"total_tx_bps"`
						Total  uint64 `json:"total_bytes"`
						Bg     uint64 `json:"bg_total_bytes"`
					}
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				s := doc.Summary
				if rec.Code != 200 || doc.Split == nil || *doc.Split != tc.archive || len(doc.Apps) != 1 || doc.Apps[0].UID != 10124 ||
					s.Count != 3 || s.Active != 1 || s.Rx != tc.wantRx || s.Tx != tc.wantTx || s.Total != tc.wantTotal || s.Bg != tc.wantBg {
					t.Fatalf("分页或导管去重影响汇总 %s", rec.Body)
				}
			})
		})
	}
}

func TestGuardianTrafficUnarchivedWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newGuardianUsageFixture(t)
		h.frame(9000, 0, 0, false)
		if r := h.get(t, "boot&net=mobile"); r.Available || r.Reason != "netstats_unavailable_for_iface_filter" || r.Apps == nil || len(r.Apps) != 0 {
			t.Fatalf("全网总量不能当作蜂窝用量 %+v", r)
		}

		h.frame(9000, 0, 600, true)
		synctest.Sleep(2500 * time.Millisecond)
		if r := h.get(t, "today"); r.Available || r.Reason != "netstats_full_unavailable" || r.History != "none" || r.HistoryReason == "" {
			t.Fatalf("未归档增量不能当作今日历史 %+v", r)
		}
		if r := h.get(t, "boot&net=mobile"); !r.Available || !r.Limited || r.History != "ebpf_unarchived_only" || r.HistoryReason == "" || r.Summary.Total != 600 {
			t.Fatalf("应标明只有未归档增量 %+v", r)
		}
		h.archive("", 80)
		h.frame(9000, 0, 0, true)
		synctest.Sleep(2500 * time.Millisecond)
		if r := h.get(t, "boot&net=mobile"); !r.Available || r.Limited || r.History != "netstats_ebpf_hybrid" || r.HistoryReason != "" || r.Summary.Total != 80 {
			t.Fatalf("已恢复的归档沿用了单帧增量下限 %+v", r)
		}
	})
}

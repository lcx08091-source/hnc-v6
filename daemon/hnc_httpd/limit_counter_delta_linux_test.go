//go:build linux

package main

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"

	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
)

// 同一族有多个地址时某列减少后仍有存量，不能把其余设备地址的存量当新流量。
func TestQuotaUnverifiedDrop(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
		want                uint64
		gap                 bool
	}{
		{"same_carry", "[0,0,0,0]", "[0,0,0,0]", 9, true},
		{"lost_carry", "[0,0,0,0]", "", 9, true},
		{"insufficient", "[0,0,0,0]", "[0,0,1,0]", 9, true},
		{"exact", "[0,0,0,0]", "[0,0,2097152,0]", 9, false},
		{"retired_and_new", "[0,0,0,0]", "[0,0,4194304,0]", 11, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2027, 1, 10, 13, 27, 1, 0, time.UTC))
			r.quota(tMAC, "daily_gb", "0.01")
			feed := func(a, b int, carry string) {
				if carry != "" {
					carry = `,"stats_carry":` + carry
				}
				r.snapshot(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.5","iface":"wlan2","last_seen":%d,"stats_binding":"same","stats_at_ms":%d,"rx_bytes":%d,"tx_bytes":%d,"stats_families":[0,%d,%d,0]%s}}`, tMAC, r.now.Unix(), r.now.UnixMilli(), a<<20, b<<20, b<<20, a<<20, carry), true)
			}
			feed(0, 0, tc.before)
			feed(8, 0, tc.before)
			r.checkpoint()
			r.newCtl()
			feed(6, 1, tc.after)
			feed(6, 1, tc.after)
			got, status := r.month(1)
			_, q := hnc04View(t, r.c, tMAC)
			if got.RX != (tc.want-1)<<20 || got.TX != 1<<20 || q["used_today"] != tc.want<<20 || (status == "partial") != tc.gap || (q["history_status"] == "partial") != tc.gap || r.rules[tMAC].Blocked != (tc.want >= 11) {
				t.Fatalf("应为 %dMiB，缺口 %v，实际 %+v/%s %+v 拦截=%t", tc.want, tc.gap, got, status, q, r.rules[tMAC].Blocked)
			}
		})
	}
}

func TestCheckedCounterParts(t *testing.T) {
	const top = 1<<63 - 1
	var prev, cur counterParts
	prev.Split, cur.Split = true, true
	prev.Values[0], cur.Values[0], cur.Carry[0] = top, top, top
	prev.Values[1], cur.Values[1] = 4271, 4272
	if r, d, g, o := cur.checkedDelta(prev, 0, 0, false); r != top || d != 1 || g || o {
		t.Fatal(r, d, g, o)
	}
	for _, j := range []int{0, 2} {
		if j == 2 {
			cur.Values[2] = 1
		} else {
			prev.Values[0]--
		}
		if _, d, g, o := cur.checkedDelta(prev, 0, 0, false); d != 1 || g || !o {
			t.Fatal(d, g, o)
		}
		prev.Values[0] = top
	}
}

// 从实际看门狗设备快照到计费控制器。两轮扣量间不同地址分别复位，
// 部分复位时整族合计甚至可以更大。未执行扣量的中间样本也必须结转。
func TestQuotaDualStackPath(t *testing.T) {
	const ip = "192.0.2.44"
	r := quotaLabStart(t, time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC))
	r.quota(tMAC, "daily_gb", "0.01")
	table := devscan.NewTable("wlan2", 7)
	feed := func(a, b, v4up int64, process bool) {
		t.Helper()
		table.FullSync([]neigh.Entry{{IfIndex: 7, IP: net.ParseIP(ip), MAC: tMAC, State: neigh.NUDReachable, HasCacheInfo: true}}, r.now)
		stats := map[string][2]int64{ip: {(a + b) << 20, v4up << 20}}
		owner := table.SnapshotStatsOwners()
		owner.AttachStats(map[string]devscan.FamilyStats{ip: {Bytes: [4]int64{0, v4up << 20, (a + b) << 20, 0}, IPv6RX: map[string]int64{"2001:db8::1": a << 20, "2001:db8::2": b << 20}}}, stats, nil, nil)
		owner.MarkCached(r.now)
		data := table.RenderObservedJSON(stats, nil, owner)
		if !bytes.Contains(data, []byte(`"stats_carry":`)) {
			t.Fatalf("缺少结转凭据 %s", data)
		}
		r.snapshotWithStep(data, process, 10*time.Second)
	}
	feed(0, 0, 0, true)
	feed(4, 2, 1, true)
	r.checkpoint()
	r.newCtl()
	feed(0, 3, 1, false)
	feed(1, 0, 1, false)
	feed(1, 1, 1, true)
	feed(1, 1, 1, true)
	got, status := r.month(1)
	if got != (rxTxPair{RX: 9 << 20, TX: 1 << 20}) || status != "ok" || r.rules[tMAC].Blocked {
		t.Fatalf("第二次复位后应共计10MiB %+v %s", got, status)
	}
	feed(0, 3, 0, true)
	got, status = r.month(1)
	if got != (rxTxPair{RX: 11 << 20, TX: 1 << 20}) || status != "ok" || !r.rules[tMAC].Blocked {
		t.Fatalf("合计上升时应共计12MiB %+v %s", got, status)
	}
}

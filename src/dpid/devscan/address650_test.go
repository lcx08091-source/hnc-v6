package devscan

import (
	"encoding/json"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
)

// 离线计时、名称和地址各有自己的依据。只有成功的完整 IPv4 补扫
// 能把邻居回收确认为地址撤回，无需等待下一个设备事件才能发布。
func TestAddress650ConfirmedRemoval(t *testing.T) {
	const ip = "192.168.43.101"
	for _, how := range []string{"漏收删除", "带地址的删除", "仅有IP的删除", "接口重建"} {
		t.Run(how, func(t *testing.T) {
			tb := newTestTable()
			start := t0.Add(900 * time.Millisecond)
			e := ev(7, macA, ip, nudReachable, false)
			tb.Apply(e, start)
			tb.ApplyResolution(macA, "客厅电视", "dhcp", start.Add(time.Second))
			owners := tb.SnapshotStatsOwners()
			stats := map[string][2]int64{ip: {100, 200}}
			if len(owners) != 1 || len(tb.RenderFlat()) == 0 {
				t.Fatal("未建立初始地址或统计归属")
			}
			switch how {
			case "带地址的删除", "仅有IP的删除":
				mac := macA
				if how == "仅有IP的删除" {
					mac = ""
				}
				tb.Apply(ev(7, mac, ip, nudStale, true), start.Add(2*time.Second))
			case "接口重建":
				tb.SetIface("wlan2", 8)
				e.IfIndex = 8
			}
			if how != "漏收删除" {
				if len(tb.SnapshotStatsOwners()) != 0 || tb.HasPending() {
					t.Fatal("失去候选后仍记账或查询")
				}
				var rows map[string]Device
				if err := json.Unmarshal(tb.RenderJSON(stats, nil), &rows); err != nil {
					t.Fatal(err)
				}
				if d := rows[macA]; d.RXBytes != 0 || d.TXBytes != 0 {
					t.Errorf("待确认地址仍关联流量 %+v", d)
				}
			}
			if !tb.FullSync(nil, start.Add(3*time.Second)) || tb.FullSync(nil, start.Add(4*time.Second)) {
				t.Error("完整空快照应触发一次且仅一次发布")
			}
			if got := jsonRender(t, tb)[macA]; tb.Count() != 1 || got.MAC != macA || got.IP != "" ||
				got.Hostname != "客厅电视" || got.HostnameSrc != "dhcp" || got.LastSeen != start.Unix() {
				t.Errorf("应原样保留身份与名称，撤回地址且不刷新活跃时间 %+v", got)
			}
			if len(tb.RenderFlat()) != 0 || len(tb.SnapshotMACIP()) != 0 || len(tb.SnapshotStatsOwners()) != 0 {
				t.Errorf("已撤回的地址仍在派生表或统计快照中 %q", tb.RenderFlat())
			}
			if !tb.Apply(e, start.Add(5*time.Second)) || tb.SnapshotMACIP()[macA] != ip || tb.HasPending() {
				t.Fatal("同址重连未恢复地址或提前重查")
			}
			var current map[string]struct {
				Hostname string
				RX       *int64 `json:"rx_bytes"`
				TX       *int64 `json:"tx_bytes"`
			}
			if err := json.Unmarshal(tb.RenderObservedJSON(stats, nil, owners), &current); err != nil {
				t.Fatal(err)
			}
			if d := current[macA]; d.Hostname != "客厅电视" || d.RX != nil || d.TX != nil {
				t.Fatalf("重连后名称丢失或旧缓存串账 %+v", d)
			}
		})
	}
}

func TestAddress650DualStackAndTimeout(t *testing.T) {
	const ip = "192.168.43.105"
	tb := newTestTable()
	start := t0.Add(time.Second - time.Nanosecond)
	stale := ev(7, macB, ip, nudStale, false)
	tb.Apply(stale, start)
	v6 := ev(7, macB, "2001:db8::5", nudReachable, false)
	v6.HasCacheInfo = true
	for _, rows := range [][]neigh.Entry{{stale}, {v6}, {ev(9, macB, ip, nudStale, false)}} {
		tb.FullSync(rows, start.Add(time.Second))
		if tb.SnapshotMACIP()[macB] != ip || len(tb.SnapshotStatsOwners()) != 1 {
			t.Fatalf("普通老化、单独 IPv6 或其他接口不能撤回 IPv4 %+v", rows)
		}
	}
	tb.FullSync(nil, start.Add(2*time.Second))
	live := start.Add(time.Minute)
	if !tb.Apply(v6, live) || tb.SnapshotLastSeen()[macB] != live.Unix() ||
		len(tb.SnapshotMACIP()) != 0 || len(tb.RenderFlat()) != 0 || len(tb.SnapshotStatsOwners()) != 0 {
		t.Fatalf("IPv6 只能续期已知设备，不能恢复 IPv4 归属 %s", tb.RenderJSON(nil, nil))
	}
	if tb.EvictOffline(live.Add(OfflineThreshold)) != 0 || tb.EvictOffline(live.Add(OfflineThreshold+time.Nanosecond)) != 1 {
		t.Fatal("撤址后仍应按上次活动的精确时刻离线")
	}
	if tb.Apply(v6, live.Add(2*OfflineThreshold)) || tb.Count() != 0 {
		t.Fatal("单独的 IPv6 观测不应新建设备")
	}
}

func TestAddress650ReturnAndDelayedFailure(t *testing.T) {
	const ip = "192.168.43.105"
	tb := newTestTable()
	e := ev(7, macB, ip, nudReachable, false)
	tb.Apply(e, t0)
	tb.Apply(ev(7, "", ip, 0, true), t0.Add(time.Second))
	if !tb.FullSync([]neigh.Entry{e}, t0.Add(2*time.Second)) || tb.SnapshotMACIP()[macB] != ip || len(tb.SnapshotStatsOwners()) != 1 {
		t.Fatal("补扫找到同址设备时应恢复归属")
	}
	tb.FullSync(nil, t0.Add(3*time.Second))
	if tb.Apply(ev(7, macB, ip, nudFailed, false), t0.Add(4*time.Second)) || tb.Count() != 1 {
		t.Fatal("已撤销地址的迟到 FAILED 不能移除暂留设备")
	}
	if !tb.Apply(ev(7, macB, "192.168.43.111", nudReachable, false), t0.Add(5*time.Second)) {
		t.Fatal("新址重连未被接纳")
	}
	if d := jsonRender(t, tb)[macB]; d.Hostname != "我的手机" || d.IP != "192.168.43.111" {
		t.Fatalf("重连未保留备注或恢复地址 %+v", d)
	}
}

func TestAddress650RecheckOnlyLast(t *testing.T) {
	tb := newTestTable()
	first := ev(7, macA, "192.168.43.101", nudReachable, false)
	second := ev(7, macA, "192.168.43.102", nudReachable, false)
	tb.Apply(first, t0)
	tb.Apply(second, t0.Add(time.Second))
	removed := second
	removed.Deleted = true
	if changed, check := tb.ApplyEvent(removed, t0.Add(2*time.Second)); !changed || check || tb.NeedsIPv4Check() ||
		tb.SnapshotStatsMACIP()[macA] != first.IP.String() {
		t.Fatal("主地址撤回后应立即切换到备用地址")
	}
	removed = first
	removed.Deleted = true
	if changed, check := tb.ApplyEvent(removed, t0.Add(3*time.Second)); changed || !check || !tb.NeedsIPv4Check() ||
		len(tb.SnapshotStatsMACIP()) != 0 || tb.SnapshotMACIP()[macA] != first.IP.String() {
		t.Fatal("最后一个候选回收后应先停记账，等待确认")
	}
	if changed, check := tb.ApplyEvent(removed, t0.Add(4*time.Second)); changed || check {
		t.Fatal("重复通知不应发起新检查")
	}
	if !tb.Apply(first, t0.Add(5*time.Second)) || tb.NeedsIPv4Check() ||
		tb.SnapshotStatsMACIP()[macA] != first.IP.String() {
		t.Fatal("重连后应取消本次额外扫描，恢复统计")
	}
}

func TestAddress650ResolveBudget(t *testing.T) {
	tb := newTestTable()
	e := ev(7, macA, "192.168.43.101", nudReachable, false)
	tb.Apply(e, t0)
	at := t0.Add(time.Second)
	for i := 0; i <= MaxAsyncResolveRetries; i++ {
		job, ok := tb.PendingResolution(at)
		if !ok {
			t.Fatalf("缺第 %d 次查询", i)
		}
		if _, ok := tb.CommitResolution(job, "平板", "oui", at); !ok {
			t.Fatal("有效应答未接纳")
		}
		tb.FullSync(nil, at.Add(time.Second))
		tb.Apply(e, at.Add(ReResolveWindow-time.Nanosecond))
		if tb.HasPending() {
			t.Fatal("同址重连绕过了冷却期")
		}
		at = at.Add(ReResolveWindow)
		tb.Apply(e, at)
		at = at.Add(PendingBreathingRoom)
	}
	if tb.HasPending() {
		t.Fatal("同址重连反复重置查询额度")
	}
	tb.FullSync(nil, at.Add(time.Second))
	tb.Apply(ev(7, macA, "192.168.43.102", nudReachable, false), at.Add(ReResolveWindow))
	if !tb.HasPending() {
		t.Fatal("新地址没有获得新的重查额度")
	}
}

func TestStaleNeighborExpiresAfterClockRollback(t *testing.T) {
	for _, back := range []time.Duration{0, 89 * time.Second, 90 * time.Second, 91 * time.Second, time.Hour} {
		tb := newTestTable()
		e := ev(7, macA, "192.168.43.109", nudStale, false)
		e.HasCacheInfo = true
		e.ConfirmedAgo = time.Minute
		if !tb.Apply(e, t0) {
			t.Fatal("首次发现没有登记")
		}
		for i := 1; i <= 6; i++ {
			age := time.Duration(i) * 30 * time.Second
			e.UpdatedAgo = age
			e.ConfirmedAgo = time.Minute + age
			wall := t0.Add(age - back)
			tb.FullSync([]neigh.Entry{e}, wall)
			tb.EvictOffline(wall)
			want := 0
			if age <= OfflineThreshold {
				want = 1
			}
			if tb.Count() != want || len(tb.SnapshotStatsMACIP()) != want || (len(tb.RenderFlat()) > 0) != (want == 1) {
				t.Fatalf("回拨 %v，静默 %v 后仍有错误的归属 %q", back, age, tb.RenderFlat())
			}
		}
		e.State = nudReachable
		e.ConfirmedAgo = 0
		if !tb.FullSync([]neigh.Entry{e}, t0.Add(181*time.Second-back)) || tb.Count() != 1 {
			t.Fatal("新确认未恢复在线")
		}
	}
}

func TestWithdrawnAddressAgesAfterClockRollback(t *testing.T) {
	tb := newTestTable()
	e := ev(7, macA, "192.168.43.109", nudStale, false)
	tb.Apply(e, t0)
	wall := t0.Add(-time.Hour)
	tb.FullSync(nil, wall)
	if len(tb.RenderFlat()) != 0 || len(tb.SnapshotStatsMACIP()) != 0 {
		t.Fatal("完整空表应立即取消地址归属")
	}
	if tb.EvictOffline(wall.Add(OfflineThreshold)) != 0 {
		t.Fatal("离线边界不能提前驱逐")
	}
	if tb.EvictOffline(wall.Add(OfflineThreshold+time.Second)) != 1 || tb.Count() != 0 {
		t.Fatal("没有地址的旧行也应随静默周期退表")
	}
}

package devscan

import (
	"fmt"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
)

const (
	primary620 = "192.168.43.101"
	other620   = "192.168.43.112"
)

func timedNeighbor620(ip string, state uint16, confirmed, updated time.Duration) neigh.Entry {
	e := ev(7, macA, ip, state, false)
	e.HasCacheInfo = true
	e.ConfirmedAgo = confirmed
	e.UpdatedAgo = updated
	return e
}

func TestRepeatedDump620(t *testing.T) {
	// 看门狗每轮先补漏，随后检查离线。用同一代内核连续 130 次快照验证跨小时写入的来源。
	for _, tc := range []struct {
		name  string
		state uint16
		cache bool
	}{
		{"长期静默", nudStale, true}, {"持续确认", nudReachable, true}, {"旧内核", nudStale, false}, {"ARP回退", nudReachable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tb := newTestTable()
			tb.Apply(ev(7, macA, primary620, nudReachable, false), t0)
			evicted := 0
			for step := 1; step <= 130; step++ {
				age := time.Duration(step) * 30 * time.Second
				now := t0.Add(age)
				e := ev(7, macA, primary620, tc.state, false)
				renewed := tc.state == nudReachable && tc.cache
				if renewed {
					e = timedNeighbor620(primary620, tc.state, time.Second, time.Second)
				} else if tc.cache {
					e = timedNeighbor620(primary620, tc.state, age, age-30*time.Second)
				}
				changed := tb.FullSync([]neigh.Entry{e}, now)
				evicted += tb.EvictOffline(now)
				observed := tb.SnapshotLastSeen()[macA]
				if renewed {
					if observed != now.Unix()-1 || evicted != 0 {
						t.Fatalf("第 %d 轮有新确认，观测 %d，离线 %d 次", step, observed, evicted)
					}
				} else if age >= 180*time.Second && (changed || observed != 0 || tb.Count() != 0 || evicted != 1) {
					t.Fatalf("第 %d 轮无新活动，误复活或事件重放，观测 %d，离线 %d 次", step, observed, evicted)
				}
			}
		})
	}
}

func TestExpiredDumpRecovery620(t *testing.T) {
	for _, via := range []string{"订阅事件", "新确认", "状态变化", "条目消失重建", "接口重建", "换地址"} {
		t.Run(via, func(t *testing.T) {
			tb := newTestTable()
			silent := ev(7, macA, primary620, nudStale, false)
			tb.FullSync([]neigh.Entry{silent}, t0)
			now := t0.Add(2 * time.Minute)
			if tb.EvictOffline(now) != 1 {
				t.Fatal("静默设备应离线")
			}
			now = now.Add(time.Second)
			if tb.FullSync([]neigh.Entry{silent}, now) || tb.Count() != 0 {
				t.Fatal("原条目不应被重新接纳")
			}
			now = now.Add(time.Second)
			target := primary620
			switch via {
			case "订阅事件":
				tb.Apply(silent, now)
			case "新确认":
				tb.FullSync([]neigh.Entry{timedNeighbor620(primary620, nudReachable, 0, 0)}, now)
			case "状态变化":
				tb.FullSync([]neigh.Entry{ev(7, macA, primary620, nudReachable, false)}, now)
			case "条目消失重建":
				tb.FullSync(nil, now)
				tb.FullSync([]neigh.Entry{silent}, now)
			case "接口重建":
				tb.SetIface("wlan2", 19)
				silent.IfIndex = 19
				tb.FullSync([]neigh.Entry{silent}, now)
			case "换地址":
				target = other620
				tb.FullSync([]neigh.Entry{silent, ev(7, macA, target, nudStale, false)}, now)
			}
			if got := jsonRender(t, tb)[macA]; got.IP != target || got.LastSeen != now.Unix() {
				t.Fatalf("没有恢复到新观测 %s，得到 %+v", target, got)
			}
		})
	}
}

func TestConfirmedTimeBounds620(t *testing.T) {
	now := t0.Add(920 * time.Millisecond)
	for _, tc := range []struct {
		name                    string
		state                   uint16
		confirmed, updated, age time.Duration
		valid                   bool
	}{
		{"确认临界值", nudReachable, OfflineThreshold, 0, OfflineThreshold, true},
		{"确认过期", nudReachable, OfflineThreshold + time.Millisecond, 0, 0, false},
		{"确认在未来", nudReachable, -time.Second, 0, 0, false},
		{"静默太久", nudStale, 5 * time.Minute, 2 * time.Minute, 0, false},
		{"更新在未来", nudStale, 60 * time.Second, -time.Second, 0, false},
		{"新建免费ARP", nudStale, 60 * time.Second, 2 * time.Second, 2 * time.Second, true},
		{"旧探测", nudProbe, 3 * time.Minute, 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tb := newTestTable()
			e := timedNeighbor620(primary620, tc.state, tc.confirmed, tc.updated)
			changed := tb.FullSync([]neigh.Entry{e}, now)
			if !tc.valid {
				if changed || tb.Count() != 0 {
					t.Fatalf("无可信时间仍然上线，%+v", tb.SnapshotLastSeen())
				}
				return
			}
			if at := now.Add(-tc.age); !changed || tb.SnapshotLastSeen()[macA] != at.Unix() || tb.EvictOffline(at.Add(OfflineThreshold)) != 0 || tb.EvictOffline(at.Add(OfflineThreshold+time.Millisecond)) != 1 {
				t.Fatalf("应使用实际观测时间，且严格超过 %v 才离线", OfflineThreshold)
			}
		})
	}
}

func TestSameStateMultiAddress620(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("倒序%v", reverse), func(t *testing.T) {
			tb := newTestTable()
			dump := func(now time.Time, first, second time.Duration) bool {
				rows := []neigh.Entry{timedNeighbor620(primary620, nudReachable, first, first), timedNeighbor620(other620, nudReachable, second, second)}
				if reverse {
					rows[0], rows[1] = rows[1], rows[0]
				}
				return tb.FullSync(rows, now)
			}
			dump(t0, time.Second, 5*time.Second)
			if got := jsonRender(t, tb)[macA]; got.IP != primary620 || got.LastSeen != t0.Unix()-1 {
				t.Fatalf("初始地址或时间错误 %+v", got)
			}
			now := t0.Add(30 * time.Second)
			if !dump(now, 31*time.Second, 2*time.Second) {
				t.Fatal("未发现同状态的第二地址有更新确认")
			}
			if got := jsonRender(t, tb)[macA]; got.IP != other620 || got.LastSeen != now.Unix()-2 {
				t.Fatalf("未切换新确认地址 %+v", got)
			}
			if dump(now.Add(30*time.Second), 61*time.Second, 32*time.Second) {
				t.Fatal("同一确认被重复计为事件")
			}
			if dump(now.Add(31*time.Second), 62*time.Second, 40*time.Second) {
				t.Fatal("旧证据不得覆盖更新的确认")
			}
			if got := tb.SnapshotLastSeen()[macA]; got != now.Unix()-2 {
				t.Fatalf("确认时间被重复计数或回退，得到 %d", got)
			}
		})
	}
}

func TestExpiredAddressRemoval620(t *testing.T) {
	for _, removed := range []neigh.Entry{ev(7, macA, primary620, nudStale, true), evFailed(primary620)} {
		tb := newTestTable()
		e := ev(7, macA, primary620, nudStale, false)
		tb.FullSync([]neigh.Entry{e}, t0)
		tb.EvictOffline(t0.Add(100 * time.Second))
		tb.Apply(removed, t0.Add(101*time.Second))
		if !tb.FullSync([]neigh.Entry{e}, t0.Add(102*time.Second)) || tb.Count() != 1 {
			t.Errorf("内核已通知旧表项失效，新建地址应被接纳 %+v", removed)
		}
	}
}

func TestSeenClockRecovery620(t *testing.T) {
	tb := newTestTable()
	current := timedNeighbor620(primary620, nudReachable, time.Second, 0)
	tb.FullSync([]neigh.Entry{current}, t0.Add(time.Hour))
	if !tb.FullSync([]neigh.Entry{current}, t0) || tb.SnapshotLastSeen()[macA] != t0.Unix()-1 {
		t.Error("回拨后应由新鲜的内核确认纠正未来观测时间")
	}
	if tb.EvictOffline(t0.Add(100*time.Second)) != 1 {
		t.Error("回拨不应使过期设备长期在线")
	}
}

func TestExpiredCacheBound620(t *testing.T) {
	// 没有年龄信息，持续出现的旧表项不能循环挤掉在线行。
	tb := newTestTable()
	rows := make([]neigh.Entry, 0, maxExpiredNeighbors+MaxDevices)
	for round := 0; round <= maxExpiredNeighbors/MaxDevices; round++ {
		now := t0.Add(time.Duration(round) * 3 * time.Minute)
		for i := 0; i < MaxDevices; i++ {
			n := round*MaxDevices + i
			rows = append(rows, ev(7, padMAC(n), fmt.Sprintf("192.168.%d.%d", round, i+1), nudStale, false))
		}
		tb.FullSync(rows, now)
		tb.EvictOffline(now.Add(2 * time.Minute))
		if len(tb.expired) > maxExpiredNeighbors || tb.Count() != 0 {
			t.Fatalf("离线记录未受控 %d 在线 %d", len(tb.expired), tb.Count())
		}
	}
	now := t0.Add(time.Hour)
	if tb.FullSync(rows, now) || tb.Count() != 0 {
		t.Error("过量旧条目被重复接受")
	}
	live := timedNeighbor620(primary620, nudReachable, 0, 0)
	if !tb.FullSync([]neigh.Entry{live}, now) || tb.Count() != 1 || len(tb.expired) != 0 {
		t.Fatal("旧表满时新确认受阻，或完整快照未回收离线记录")
	}
}

func TestDualStackDumpEvidence620(t *testing.T) {
	for _, mode := range []string{"无时间", "同一次确认", "持续确认"} {
		t.Run(mode, func(t *testing.T) {
			tb := newTestTable()
			tb.Apply(ev(7, macA, primary620, nudReachable, false), t0)
			for step := 1; step <= 8; step++ {
				age := time.Duration(step) * 30 * time.Second
				now := t0.Add(age)
				entry := ev(7, macA, "fe80::1", nudReachable, false)
				if mode != "无时间" {
					entry.HasCacheInfo = true
					entry.ConfirmedAgo = age
				}
				if mode == "持续确认" {
					entry.ConfirmedAgo = time.Second
				}
				tb.FullSync([]neigh.Entry{entry}, now)
				tb.EvictOffline(now)
				if mode == "持续确认" {
					if tb.SnapshotLastSeen()[macA] != now.Unix()-1 {
						t.Fatalf("第 %d 轮真实 NDP 确认未更新", step)
					}
				} else if step >= 6 && tb.Count() != 0 {
					t.Fatalf("第 %d 轮无新 NDP 证据仍续命，观测 %v", step, tb.SnapshotLastSeen())
				}
			}
		})
	}
}

func TestLateConfirmationAfterEviction620(t *testing.T) {
	tb := newTestTable()
	tb.FullSync([]neigh.Entry{ev(7, macA, primary620, nudReachable, false)}, t0)
	tb.EvictOffline(t0.Add(100 * time.Second))
	// 确认比淘汰早一秒，但快照延后才读到。不能等下一次流量再上线。
	row := timedNeighbor620(primary620, nudReachable, 11*time.Second, 0)
	if !tb.FullSync([]neigh.Entry{row}, t0.Add(110*time.Second)) || tb.SnapshotLastSeen()[macA] != t0.Unix()+99 {
		t.Error("丢失仍有效的最近确认")
	}
}

func TestCapacityEvictionDoesNotRefresh620(t *testing.T) {
	tb := newTestTable()
	rows := make([]neigh.Entry, MaxDevices+1)
	for i := range rows {
		rows[i] = ev(7, padMAC(i), fmt.Sprintf("192.168.5.%d", i+1), nudStale, false)
	}
	tb.FullSync(rows, t0)
	if tb.Count() != MaxDevices {
		t.Fatal("设备数上限丢失")
	}
	for step := 1; step <= 6; step++ {
		now := t0.Add(time.Duration(step) * 30 * time.Second)
		tb.FullSync(rows, now)
		tb.EvictOffline(now)
	}
	if tb.Count() != 0 {
		t.Fatalf("未有新证据，容量淘汰导致 %d 个静默设备重现", tb.Count())
	}
}

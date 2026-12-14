package devscan

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
)

func TestResolution620FullDelay(t *testing.T) {
	const ip = "192.168.43.101"
	start := t0.Add(999 * time.Millisecond)
	for _, retry := range []bool{false, true} {
		tb := newTestTable()
		entry := ev(7, macA, ip, nudReachable, false)
		tb.Apply(entry, start)
		if retry {
			startRetry := start.Add(2 * time.Second)
			tb.ApplyResolution(macA, "00000001", "mac", startRetry)
			tb.Apply(entry, startRetry.Add(ReResolveWindow-time.Nanosecond))
			if tb.HasPending() {
				t.Error("60 秒未满已进入重查")
			}
			tb.Apply(entry, startRetry.Add(ReResolveWindow))
			if !tb.HasPending() {
				t.Fatal("满 60 秒后的新确认没有进入重查")
			}
		}
		at := start
		if retry {
			at = at.Add(2*time.Second + ReResolveWindow)
		}
		for _, delta := range []time.Duration{time.Millisecond, PendingBreathingRoom - time.Nanosecond} {
			if _, _, ok := tb.PendingDue(at.Add(delta)); ok {
				t.Errorf("retry=%v 只等 %v 就开始查询", retry, delta)
			}
		}
		if mac, addr, ok := tb.PendingDue(at.Add(PendingBreathingRoom)); !ok || mac != macA || addr != ip {
			t.Fatalf("retry=%v 等满后未派发 %q %q", retry, mac, addr)
		}
	}
}

// 所有变更都发生在取任务和交结果之间。相同 MAC、相同 IP、同名接口都不能代替实例检查。
func TestResolution620RejectLateResults(t *testing.T) {
	const a, b = "192.168.43.101", "192.168.43.111"
	for _, scenario := range []string{"address", "roundtrip", "reconnect", "iface", "manual", "gone", "unchanged"} {
		t.Run(scenario, func(t *testing.T) {
			tb := newTestTable()
			observe := func(ip string, state uint16, at time.Duration) {
				t.Helper()
				if !tb.Apply(ev(7, macA, ip, state, false), t0.Add(at)) {
					t.Fatalf("未处理 %s 状态 %v", ip, state)
				}
			}
			observe(a, nudReachable, 0)
			job, ok := tb.PendingResolution(t0.Add(time.Second))
			if !ok || job.IP != a || job.MAC != macA {
				t.Fatal("无首次请求")
			}
			wantIP := a
			finish := t0.Add(4 * time.Second)
			switch scenario {
			case "address", "roundtrip":
				observe(b, nudReachable, 2*time.Second)
				if _, ok := tb.PendingResolution(t0.Add(3*time.Second - time.Nanosecond)); ok {
					t.Fatal("新地址尚未等满一秒")
				}
				wantIP = b
				if scenario == "roundtrip" {
					observe(a, nudReachable, 3*time.Second)
					wantIP = a
				}
			case "gone", "reconnect":
				observe(a, nudFailed, 2*time.Second)
				if scenario == "reconnect" {
					observe(a, nudReachable, 3*time.Second)
				}
			case "iface":
				tb.SetIface("wlan2", 8)
				tb.SetIface("wlan2", 7)
				observe(a, nudReachable, 3*time.Second)
			case "manual":
				tb.Fast = func(string) (string, string) { return "手动名", "manual" }
				observe(a, nudReachable, ReResolveWindow)
				finish = t0.Add(ReResolveWindow + time.Second)
			case "unchanged":
				tb.SetIface("wlan2", 7)
				observe(a, nudReachable, 2*time.Second)
			}
			changed, accepted := tb.CommitResolution(job, "Old-Endpoint", "mdns", finish)
			d := jsonRender(t, tb)[macA]
			if scenario == "unchanged" {
				if !changed || !accepted || d.Hostname != "Old-Endpoint" || tb.HasPending() {
					t.Fatal("普通邻居刷新不应丢弃有效应答")
				}
				if _, accepted := tb.CommitResolution(job, "Replay", "mdns", finish); accepted {
					t.Fatal("同一请求被二次接纳")
				}
				return
			}
			if changed || accepted || d.Hostname == "Old-Endpoint" {
				t.Fatalf("迟到应答被接受 %+v", d)
			}
			switch scenario {
			case "manual":
				if d.Hostname != "手动名" || d.HostnameSrc != "manual" || tb.HasPending() {
					t.Fatalf("手动名失效 %+v", d)
				}
			case "gone":
				if tb.Count() != 0 || tb.HasPending() {
					t.Fatal("离线设备被恢复")
				}
			default:
				fresh, ok := tb.PendingResolution(finish)
				if !ok || fresh.IP != wantIP || fresh.MAC != macA {
					t.Fatalf("后续任务丢失，当前设备 %+v", d)
				}
				if changed, ok := tb.CommitResolution(fresh, "Fresh-Tablet", "dhcp", finish); !changed || !ok || tb.HasPending() {
					t.Fatal("新任务未被接受")
				}
			}
		})
	}
}

func TestResolution620RetryAfterLeaseArrives(t *testing.T) {
	tb := newTestTable()
	const ip = "192.168.43.101"
	e := ev(7, macA, ip, nudReachable, false)
	tb.Apply(e, t0)
	initial, ok := tb.PendingResolution(t0.Add(time.Second))
	if !ok {
		t.Fatal("首次解析未派发")
	}
	at := t0.Add(2 * time.Second)
	if _, ok = tb.CommitResolution(initial, "00000001", "mac", at); !ok {
		t.Fatal("MAC 兜底结果没有生效")
	}
	due := at.Add(ReResolveWindow)
	tb.Apply(e, at.Add(30*time.Second))
	if tb.HasPending() {
		t.Fatal("冷却期内不应频繁查询")
	}
	tb.Apply(e, due)
	retry, ok := tb.PendingResolution(due.Add(time.Second))
	if !ok {
		t.Fatal("冷却后新观测未触发重查")
	}
	if changed, ok := tb.CommitResolution(retry, "00000001", "mac", due.Add(2*time.Second)); changed || !ok {
		t.Fatal("合法但相同的结果被当作变化或丢弃")
	}
	due = due.Add(2*time.Second + ReResolveWindow)
	tb.Apply(e, due)
	retry, ok = tb.PendingResolution(due.Add(time.Second))
	if !ok {
		t.Fatal("第二次重查未派发")
	}
	if changed, ok := tb.CommitResolution(retry, "Redmi-TV", "dhcp", due.Add(2*time.Second)); !changed || !ok {
		t.Fatal("已到达的租约未升级设备显示名")
	}
	if d := jsonRender(t, tb)[macA]; d.Hostname != "Redmi-TV" || d.HostnameSrc != "dhcp" {
		t.Fatalf("落地的设备状态错误 %+v", d)
	}
}

func TestResolution620LostNeighbor(t *testing.T) {
	const ip = "192.168.43.101"
	for _, why := range []string{"deleted", "dump", "iface"} {
		t.Run(why, func(t *testing.T) {
			tb := newTestTable()
			e := ev(7, macA, ip, nudReachable, false)
			tb.Apply(e, t0)
			job, ok := tb.PendingResolution(t0.Add(time.Second))
			if !ok {
				t.Fatal("未派发")
			}
			switch why {
			case "deleted":
				tb.Apply(ev(7, "", ip, 0, true), t0.Add(2*time.Second))
			case "dump":
				tb.FullSync(nil, t0.Add(2*time.Second))
			case "iface":
				tb.SetIface("wlan2", 8)
				e.IfIndex = 8
			}
			if tb.Count() != 1 {
				t.Fatal("回收邻居不应提前删除设备行")
			}
			if _, ok := tb.PendingResolution(t0.Add(3 * time.Second)); ok || tb.HasPending() {
				t.Error("没有地址证据仍维持查询或快拍")
			}
			// 同一个地址、同一个 MAC 回来，不能借用前一次的查询。
			start := t0.Add(4 * time.Second)
			tb.Apply(e, start)
			if _, ok := tb.PendingResolution(start.Add(time.Millisecond)); ok {
				t.Error("新观测未等满一秒")
			}
			if changed, ok := tb.CommitResolution(job, "Late-Reply", "mdns", start); changed || ok {
				t.Error("回收前的应答仍有效")
			}
			next, ok := tb.PendingResolution(start.Add(time.Second))
			if !ok || next.IP != ip {
				t.Fatal("地址重新出现后没有恢复重查")
			}
			if _, ok := tb.CommitResolution(next, "Fresh-Reply", "mdns", start.Add(2*time.Second)); !ok {
				t.Fatal("新应答被丢弃")
			}
		})
	}
}

func TestResolution620Transfer(t *testing.T) {
	const ip, alt = "192.168.43.101", "192.168.43.108"
	for _, variant := range []string{"direct", "afterDelete", "snapshot", "alternate"} {
		t.Run(variant, func(t *testing.T) {
			tb := newTestTable()
			a := ev(7, macA, ip, nudReachable, false)
			b := ev(7, macB, ip, nudReachable, false)
			if variant == "alternate" {
				tb.Apply(ev(7, macA, alt, nudReachable, false), t0.Add(-time.Second))
			}
			tb.Apply(a, t0)
			job, ok := tb.PendingResolution(t0.Add(time.Second))
			if !ok || job.IP != ip {
				t.Fatal("没有原始请求")
			}
			if variant == "afterDelete" {
				tb.Apply(ev(7, macA, ip, 0, true), t0.Add(2*time.Second))
			}
			if variant == "snapshot" {
				tb.FullSync([]neigh.Entry{b}, t0.Add(3*time.Second))
			} else {
				tb.Apply(b, t0.Add(3*time.Second))
			}
			if changed, ok := tb.CommitResolution(job, "Old-Endpoint", "mdns", t0.Add(4*time.Second)); ok || changed {
				t.Error("IP 已转给另一台设备却接纳了旧应答")
			}
			got := tb.SnapshotMACIP()
			if got[macB] != ip || got[macA] == ip {
				t.Errorf("同一地址不能同时归给两台设备 %v", got)
			}
			if variant == "alternate" && got[macA] != alt {
				t.Fatalf("原设备其余有效地址被误删 %v", got)
			}
			const traffic = 12345
			if d := func() map[string]Device {
				var devs map[string]Device
				if err := json.Unmarshal(tb.RenderJSON(map[string][2]int64{ip: {traffic, 0}}, nil), &devs); err != nil {
					t.Fatal(err)
				}
				return devs
			}(); d[macA].RXBytes != 0 || d[macB].RXBytes != traffic {
				t.Errorf("同一地址流量重复记账 %+v", d)
			}
		})
	}
}

func TestResolution620ConflictingSnapshot(t *testing.T) {
	const addr = "192.168.43.105"
	a := ev(7, macA, addr, nudReachable, false)
	b := ev(7, macB, addr, nudReachable, false)
	for _, rows := range [][]neigh.Entry{{a, b}, {b, a}} {
		tb := newTestTable()
		tb.FullSync(rows, t0)
		if len(tb.SnapshotMACIP()) != 0 || tb.HasPending() {
			t.Fatalf("同轮快照给同一地址两份归属，不可按先后顺序选 %v", tb.SnapshotMACIP())
		}
		tb.FullSync([]neigh.Entry{a}, t0.Add(time.Second))
		if tb.SnapshotMACIP()[macA] != addr || !tb.HasPending() {
			t.Fatal("消歧后的新快照应恢复")
		}
		old := b
		old.HasCacheInfo = true
		old.ConfirmedAgo = 3 * time.Second
		if tb.Apply(old, t0.Add(2*time.Second)) {
			t.Fatal("旧的确认覆盖了当前归属")
		}
		old.State = nudProbe
		if tb.Apply(old, t0.Add(6*time.Second)) {
			t.Fatal("探测事件不能当作新确认")
		}
		if got := tb.SnapshotMACIP(); got[macA] != addr || got[macB] != "" {
			t.Fatalf("地址被迟到事件抢回 %v", got)
		}
	}
}

func TestResolution620PreviouslyKnownAddress(t *testing.T) {
	const ip = "192.168.43.101"
	a := ev(7, macA, ip, nudReachable, false)
	b := ev(7, macB, ip, nudReachable, false)
	for _, recycled := range []bool{false, true} {
		tb := newTestTable()
		tb.Apply(a, t0)
		if recycled {
			tb.FullSync(nil, t0.Add(time.Second))
		}
		changed := tb.FullSync([]neigh.Entry{b, a}, t0.Add(2*time.Second))
		if !changed || tb.Count() != 1 || tb.HasPending() || len(tb.SnapshotMACIP()) != 0 || len(tb.RenderFlat()) != 0 || jsonRender(t, tb)[macA].IP != "" {
			t.Errorf("已有行遇到歧义应保留设备、撤销地址并触发重新发布 recycled=%v changed=%v addresses=%v", recycled, changed, tb.SnapshotMACIP())
		}
		if !tb.FullSync([]neigh.Entry{b}, t0.Add(3*time.Second)) || tb.SnapshotMACIP()[macB] != ip {
			t.Fatal("后续有效快照没有恢复")
		}
	}
	for _, state := range []uint16{nudProbe, nudDelay, nudStale, nudReachable} {
		tb := newTestTable()
		tb.Apply(a, t0)
		old := b
		old.State = state
		old.HasCacheInfo = true
		for i := 1; i <= 3; i++ {
			at := time.Duration(i) * time.Second
			old.ConfirmedAgo = at + time.Second
			tb.FullSync([]neigh.Entry{old}, t0.Add(at))
			if tb.SnapshotMACIP()[macB] != "" {
				t.Errorf("旧快照重复 %d 次后抢回地址 state=%d", i, state)
				break
			}
		}
		if !tb.FullSync([]neigh.Entry{b}, t0.Add(4*time.Second)) || tb.SnapshotMACIP()[macB] != ip {
			t.Fatal("确认的地址转让没有生效")
		}
	}
}

func TestResolution620ExpiresWhileWaiting(t *testing.T) {
	tb := newTestTable()
	e := ev(7, macA, "192.168.43.111", nudReachable, false)
	e.HasCacheInfo = true
	e.ConfirmedAgo = OfflineThreshold - time.Second
	e.UpdatedAgo = e.ConfirmedAgo
	if !tb.Apply(e, t0) {
		t.Fatal("有效的旧确认被拒绝")
	}
	job, ok := tb.PendingResolution(t0.Add(time.Second))
	if !ok {
		t.Fatal("离线阈值边界应仍可派发")
	}
	late := t0.Add(2 * time.Second)
	if !tb.HasPendingAt(t0.Add(time.Second)) || tb.HasPendingAt(late) {
		t.Error("快拍判断和离线窗口不一致")
	}
	if _, ok := tb.PendingResolution(late); ok {
		t.Error("下一次清扫前仍向离线设备派发查询")
	}
	if changed, accepted := tb.CommitResolution(job, "Old-Tablet", "mdns", late); changed || accepted {
		t.Error("已离线设备接收了迟到的名字")
	}
}

func TestResolution620DualStackTransfer(t *testing.T) {
	const ip = "192.168.43.101"
	a := ev(7, macA, ip, nudReachable, false)
	b := ev(7, macB, ip, nudReachable, false)
	b.HasCacheInfo = true
	b.ConfirmedAgo = 2 * time.Second
	a6 := ev(7, macA, "2001:db8::1", nudReachable, false)
	a6.HasCacheInfo = true
	a6.ConfirmedAgo = time.Second
	for _, rows := range [][]neigh.Entry{{a6, b}, {b, a6}} {
		tb := newTestTable()
		tb.Apply(a, t0)
		tb.FullSync(nil, t0.Add(time.Second))
		tb.FullSync(rows, t0.Add(4*time.Second))
		if got := tb.SnapshotMACIP(); got[macB] != ip || got[macA] != "" {
			t.Errorf("IPv6 活动不能改变 IPv4 的归属判断，首个地址 %s，实际 %v", rows[0].IP, got)
		}
	}
}

func TestResolution620ConflictThenProbe(t *testing.T) {
	const ip = "192.168.43.101"
	a := ev(7, macA, ip, nudReachable, false)
	b := ev(7, macB, ip, nudReachable, false)
	for _, state := range []uint16{nudProbe, nudDelay, nudStale, nudReachable} {
		for _, old := range []neigh.Entry{a, b} {
			tb := newTestTable()
			tb.Apply(a, t0)
			tb.FullSync([]neigh.Entry{a, b}, t0.Add(time.Second))
			old.State = state
			old.HasCacheInfo = true
			old.ConfirmedAgo = 3 * time.Second
			tb.FullSync([]neigh.Entry{old}, t0.Add(2*time.Second))
			if got := tb.SnapshotMACIP(); len(got) != 0 {
				t.Errorf("冲突消失后使用了更旧的确认 state=%d got=%v", state, got)
			}
			tb.FullSync([]neigh.Entry{b}, t0.Add(3*time.Second))
			if got := tb.SnapshotMACIP(); got[macB] != ip || got[macA] != "" {
				t.Errorf("没有接纳后续确认 %v", got)
			}
		}
	}
}

func TestResolution620WithdrawnLifetime(t *testing.T) {
	const ip = "192.168.43.101"
	for _, mode := range []string{"event", "expiry", "rebuild", "clock"} {
		t.Run(mode, func(t *testing.T) {
			tb := newTestTable()
			tb.Apply(ev(7, macA, ip, nudReachable, false), t0)
			tb.Apply(ev(7, macA, ip, 0, true), t0.Add(time.Second))
			addr := ev(7, macB, ip, nudProbe, false)
			addr.HasCacheInfo = true
			at := t0.Add(2 * time.Second)
			switch mode {
			case "event":
				addr.ConfirmedAgo = 3 * time.Second
				if tb.Apply(addr, at) || tb.SnapshotMACIP()[macA] != ip {
					t.Fatal("回收候选后旧事件抢回地址")
				}
				addr.State = nudReachable
				addr.ConfirmedAgo = time.Second
			case "expiry":
				at = t0.Add(OfflineThreshold + time.Second)
				tb.EvictOffline(at)
			case "rebuild":
				tb.SetIface("wlan2", 9)
				addr.IfIndex = 9
			case "clock":
				at = t0.Add(-time.Minute)
			}
			if !tb.Apply(addr, at) || tb.SnapshotMACIP()[macB] != ip || tb.SnapshotMACIP()[macA] != "" {
				t.Fatalf("短期历史阻止了重新发现 %v", tb.SnapshotMACIP())
			}
		})
	}
	tb := newTestTable()
	for i := 0; i < maxExpiredNeighbors+20; i++ {
		addr := fmt.Sprintf("192.168.%d.%d", i/250, i%250+1)
		at := t0.Add(time.Duration(i) * time.Millisecond)
		tb.Apply(ev(7, macA, addr, nudReachable, false), at)
		tb.Apply(ev(7, macA, addr, 0, true), at)
	}
	if len(tb.withdrawn) > maxExpiredNeighbors || tb.Count() != 1 || tb.HasPending() {
		t.Fatalf("连续换址后历史或查询失控 %d", len(tb.withdrawn))
	}
	tb.FullSync(nil, t0.Add(2*OfflineThreshold))
	if len(tb.withdrawn) != 0 {
		t.Fatal("过期归属未回收")
	}
}

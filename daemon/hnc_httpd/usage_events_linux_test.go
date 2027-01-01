//go:build linux

package main

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testFlowDNS(dir string) bool {
	return strings.Contains(readFileStr(connBlocksDNS(dir)), period620Dev+" douyin.com\n")
}
func testFlowLimit(t *testing.T, s *server) map[string]any {
	t.Helper()
	return period620Get(t, s, "app_time?days=1&mac="+period620Dev)["app_time_limits"].([]any)[0].(map[string]any)
}
func testFlowEvent(t *testing.T, sport uint16, up uint64) ctDestroy {
	t.Helper()
	ev, ok := parseCtDestroy(ctDeleteType, synthDestroy(usageIP, usageTarget, 6, sport, 443, up, 0, true), time.Now())
	if !ok || !ev.HasCnt || ev.UpB != up {
		t.Fatal("样本无效")
	}
	return ev
}
func testFlowSeed(t *testing.T, dir string, s *server, at time.Time, ticks int) {
	t.Helper()
	for i := 1; i <= ticks; i++ {
		if n := usageFeed620(t, dir, s, at.Add(time.Duration(i)*10*time.Second), usageCT620(usageTarget, 1000, 1000+i*appActiveMinBytes)); n != appActiveMinBytes {
			t.Fatalf("tick %d = %d", i, n)
		}
	}
}
func TestFlowDestroy(t *testing.T) {
	// 在取队前后投递同一条销毁事件。保留独立短流和上下阈值作对照。
	for _, tc := range []struct {
		name  string
		late  bool
		sport uint16
		tail  int
		sec   int
	}{
		{"before_8191", false, 1000, 8191, 50},
		{"after_8191", true, 1000, 8191, 50},
		{"before_8192", false, 1000, 8192, 60},
		{"after_8192", true, 1000, 8192, 60},
		{"new_short_8191", true, 1111, 8191, 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			testFlowSeed(t, dir, s, at, 5)
			last := tc.tail
			if tc.sport == 1000 {
				last += 1000 + 5*appActiveMinBytes
			}
			event := testFlowEvent(t, tc.sport, uint64(last))
			feed := currentCTFeed()
			if !tc.late {
				feed.pushDestroy(event)
			}
			n1 := usageFeed620(t, dir, s, at.Add(60*time.Second), "")
			if tc.late {
				feed.pushDestroy(event)
			}
			n2 := usageFeed620(t, dir, s, at.Add(70*time.Second), "")
			s.appTimeEnforce(time.Now())
			s.connBlockRefresh()
			s.appUsageFlush(at.Add(70 * time.Second))
			v := testFlowLimit(t, s)
			dns := testFlowDNS(dir)
			alert := strings.Contains(readFileStr(filepath.Join(dir, "run/alerts.jsonl")), "app_time_exhausted")
			d, err := readAppUsageDay(dir, at.Format("20060102"))
			if err != nil || d == nil {
				t.Fatal("未保存日表")
			}
			var disk uint64
			for _, h := range d.Hours {
				disk += h[period620Dev+"|douyin"][0]
			}
			total := uint64(5*8192 + tc.tail)
			t.Logf("023 case=%s drain1=%d drain2=%d conserved=%d disk=%d sec=%.0f exhausted=%v dns=%v alert=%v", tc.name, n1, n2, total, disk, v["used_sec"], v["exhausted"], dns, alert)
			if disk != total || v["used_sec"] != float64(tc.sec) || v["exhausted"] != (tc.sec >= 60) || dns != (tc.sec >= 60) || alert != dns {
				t.Fatal("应用用量与预期不符")
			}
		})
	}
}

func TestFlowDropVisibility(t *testing.T) {
	for _, gap := range []int{1, 0} {
		t.Run(fmt.Sprintf("free_%d", gap), func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			// 预填不可记账的占位事件，实际测试 1 条入队。
			ctEvents.mu.Lock()
			active, err0, received, lost, n, buf := ctEvents.active, ctEvents.lastErr, ctEvents.received, ctEvents.lost, ctEvents.lostN, ctEvents.buf
			savedLosses := ctEvents.losses
			ctEvents.losses = nil
			ctEvents.buf = make([]ctDestroy, ctEventMaxBuffered-gap, ctEventMaxBuffered)
			ctEvents.lost = false
			ctEvents.mu.Unlock()
			t.Cleanup(func() {
				ctEvents.mu.Lock()
				ctEvents.losses = savedLosses
				ctEvents.active, ctEvents.lastErr, ctEvents.received, ctEvents.lost, ctEvents.lostN, ctEvents.buf = active, err0, received, lost, n, buf
				ctEvents.mu.Unlock()
			})
			ctEventsSetState(true, "")
			currentCTFeed().pushDestroy(testFlowEvent(t, 1200, 16384))
			ctEvents.mu.Lock()
			dropped, signal := ctEvents.lostN-n, ctEvents.lost
			ctEvents.mu.Unlock()
			usageFeed620(t, dir, s, at.Add(10*time.Second), usageCT620(usageTarget, 1000, 1500))
			s.appUsageFlush(at.Add(11 * time.Second))
			// 换实例，确认线上能力仍可用，已发生的缺口在日表中保留。
			appUsage.mu.Lock()
			appUsage.day = nil
			appUsage.mu.Unlock()
			a := period620Get(t, newServer(dir), "app_usage?days=1")
			if gap == 0 {
				gaps, ok := a["event_loss"].([]any)
				if !ok || len(gaps) != 1 || a["history_reason"] != "events_lost" {
					t.Fatalf("未记录丢失区间 %+v", gaps)
				}
				first := gaps[0].(map[string]any)
				if first["start"] != float64(at.Unix()) || first["end"] != float64(at.Unix()+10) || first["reason"] != "queue_full" || first["count"] != float64(1) {
					t.Fatalf("丢失区间或原因错误 %+v", first)
				}
			}
			ctEvents.mu.Lock()
			after := ctEvents.lost
			ctEvents.mu.Unlock()
			t.Logf("059 free=%d dropped=%d before=%v after=%v up=%.0f history=%v precise=%v events_lost=%v", gap, dropped, signal, after, a["total_up"], a["history_status"], a["precise"], a["events_lost"])
			if int(dropped) != 1-gap || signal != (gap == 0) || after || a["total_up"] != float64(500+gap*16384) || a["precise"] != true || a["history_status"] != map[int]string{0: "partial", 1: "available"}[gap] || a["events_lost"] != (gap == 0) {
				t.Fatal("应用用量与预期不符")
			}
		})
	}
}

// 同源同目的的两条 ICMP 回显只改变行序和超时，字节数不变。
func TestFlowEchoKeys(t *testing.T) {
	line := func(dst string, id, packets int) string {
		return fmt.Sprintf("ipv4 2 icmp 1 28 src=%s dst=%s type=8 code=0 id=%d packets=%d bytes=%d src=%s dst=%s type=0 code=0 id=%d packets=%d bytes=%d mark=0 use=1\n", usageIP, dst, id, packets, packets*84, dst, usageIP, id, packets, packets*84)
	}
	for _, mode := range []string{"large_first", "small_first", "different_dst"} {
		t.Run(mode, func(t *testing.T) {
			dir, s := period620Setup(t)
			at := time.Now().Truncate(time.Hour)
			writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","last_seen":%d}}`, period620Dev, usageIP, time.Now().Unix()))
			holdUsageLease(t, dir)("ready", usageSessionA)
			dst := "192.168.43.1"
			big := line(dst, 101, 10)
			if mode == "different_dst" {
				dst = "192.168.43.2"
			}
			small := line(dst, 102, 2)
			x, ok := parseConntrackLine(big)
			y, ok2 := parseConntrackLine(small)
			if !ok || !ok2 || !x.Acct || !y.Acct || x.UpB != 840 || y.UpB != 168 {
				t.Fatal("计数错误")
			}
			body := big + small
			if mode == "small_first" {
				body = small + big
			}
			if n := usageFeed620(t, dir, s, at, body); n != 0 {
				t.Fatal("基线不应入账", n)
			}

			d1 := usageFeed620(t, dir, s, at.Add(10*time.Second), strings.ReplaceAll(body, "icmp 1 28 ", "icmp 1 18 "))
			d2 := usageFeed620(t, dir, s, at.Add(20*time.Second), strings.ReplaceAll(body, "icmp 1 28 ", "icmp 1 8 "))
			s.appUsageFlush(at.Add(20 * time.Second))
			disk := testFlowStoredBytes(t, dir, at.Format("20060102"), period620Dev)
			v := period620Get(t, s, "app_usage?days=1&mac="+period620Dev)
			t.Logf("N009 mode=%s same_key=%v ids=101,102 constant_counters=840,168 expected=0 added=%d,%d disk=%d up=%.0f down=%.0f", mode, x.key() == y.key(), d1, d2, disk, v["total_up"], v["total_down"])
			if x.key() == y.key() || d1 != 0 || d2 != 0 || disk != 0 || v["total_up"] != float64(0) || v["total_down"] != float64(0) {
				t.Fatal("应用用量与预期不符")
			}
			grown := line(dst, 102, 3)
			if got := usageFeed620(t, dir, s, at.Add(30*time.Second), grown+big); got != 168 {
				t.Errorf("增长应只计一次，实际为 %d", got)
			}
			if got := usageFeed620(t, dir, s, at.Add(40*time.Second), big+grown); got != 0 {
				t.Errorf("调换行序后多计 %d", got)
			}
		})
	}
}

// 两种地址族的文本、更新、销毁消息须能命中同一连接。零值 ID、代码也是合法值。
func TestFlowEchoProtocol(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		src, dst, ver, proto, typ, ip, base := "192.168.43.12", "192.168.43.1", "ipv4 2 icmp 1", uint8(1), uint8(8), uint16(1), uint16(4)
		addr := func(s string) []byte { return net.ParseIP(s).To4() }
		if v6 {
			src, dst, ver, proto, typ, ip, base = "fd12::5", "fd12::1", "ipv6 10 ipv6-icmp 58", 58, 128, 3, 7
			addr = func(s string) []byte { return net.ParseIP(s).To16() }
		}
		line := fmt.Sprintf("%s 30 src=%s dst=%s type=%d code=0 id=0 packets=1 bytes=64 src=%s dst=%s type=0 code=0 id=11 packets=1 bytes=64\n", ver, src, dst, typ, dst, src)
		payload := func(attrs ...[]byte) []byte {
			p := append([]byte{map[bool]byte{false: 2, true: 10}[v6], 0, 0, 0}, nest(ctaTupleOrig, nest(ctaTupleIP, nla(ip, addr(src)), nla(ip+1, addr(dst))), nest(ctaTupleProto, append(attrs, nla(1, []byte{proto}))...))...)
			for _, k := range []uint16{ctaCountersOrig, ctaCountersReply} {
				p = append(p, nest(k, nla(ctaCountersBytes, be64(64)))...)
			}
			return p
		}
		id, tp, code := nla(base, be16(0)), nla(base+1, []byte{typ}), nla(base+2, []byte{0})
		body := payload(id, tp, code)
		text, a := parseConntrackLine(line)
		dump, b := parseCtNetlinkEntry(ctNewType620, body, nil)
		start, c := parseCtNew(ctNewType620, body, time.Now())
		end, d := parseCtDestroy(ctDeleteType, body, time.Now())
		if !a || !b || !c || !d || !end.HasCnt || text.key() != dump.key() || text.key() != start.Key || text.key() != end.Key {
			t.Errorf("%s 文本和事件标识不同 %q %q %q %q", ver, text.key(), dump.key(), start.Key, end.Key)
		}
		for _, k := range []string{"type=" + fmt.Sprint(typ), "code=0", "id=0"} {
			if x, ok := parseConntrackLine(strings.Replace(line, k, strings.Split(k, "=")[0]+"=1", 1)); !ok || x.key() == text.key() {
				t.Errorf("%s 缺少区分字段 %s", ver, k)
			}
			if _, ok := parseConntrackLine(strings.Replace(line, k, "", 1)); ok {
				t.Errorf("%s 缺少 %s 时必须报告不完整", ver, k)
			}
		}
		for _, bad := range [][]byte{payload(id, tp), payload(tp, code), payload(id, code), payload(id, id, tp, code), payload(nla(base, []byte{0}), tp, code)} {
			if _, ok := parseCtDestroy(ctDeleteType, bad, time.Now()); ok {
				t.Error("损坏的回显元组不应参与计量")
			}
		}
	}
}

func TestFlowDestroyReused(t *testing.T) {
	for _, mode := range []string{"short", "earlier_new", "reappeared", "owner_changed", "expired", "same_drain", "both_destroys"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			tail := testFlowEvent(t, 1000, 1037)
			if mode == "same_drain" || mode == "both_destroys" {
				want := uint64(27)
				if mode == "both_destroys" {
					feed.pushDestroy(tail)
					want += 37
				}
				feed.pushNew(tail.Key, time.Now())
				feed.pushDestroy(testFlowEvent(t, 1000, 27))
				if n := usageFeed620(t, dir, s, at.Add(10*time.Second), ""); n != want {
					t.Errorf("同一轮复用元组 %d，期望 %d", n, want)
				}
				return
			}
			usageFeed620(t, dir, s, at.Add(10*time.Second), "")
			want := uint64(37)
			n := 20
			switch mode {
			case "short":
				feed.pushNew(tail.Key, time.Now())
				tail = testFlowEvent(t, 1000, 28)
				want = 28
			case "earlier_new":
				feed.pushNew(tail.Key, time.Now())
				usageFeed620(t, dir, s, at.Add(20*time.Second), "")
				n = 30
				tail = testFlowEvent(t, 1000, 19)
				want = 19
			case "reappeared":
				feed.pushNew(tail.Key, time.Now())
				if got := usageFeed620(t, dir, s, at.Add(20*time.Second), usageCT620(usageTarget, 1000, 73)); got != 73 {
					t.Fatalf("新连接未独立结算 %d", got)
				}
				n = 30
			case "owner_changed":
				usageDeviceFile(t, dir, period620Old)
			case "expired":
				n = 200
				tail = testFlowEvent(t, 1000, 1321)
				want = 1321
			}
			line := ""
			if mode == "reappeared" {
				line = usageCT620(usageTarget, 1000, 78)
				want += 5
			}
			feed.pushDestroy(tail)
			ts := at.Add(time.Duration(n) * time.Second)
			if got := usageFeed620(t, dir, s, ts, line); got != want {
				t.Errorf("尾段与新连接实际 %d，预期 %d", got, want)
			}
			if mode == "owner_changed" {
				s.appUsageFlush(ts)
				if testFlowStoredBytes(t, dir, at.Format("20060102"), period620Old) != 0 || testFlowStoredBytes(t, dir, at.Format("20060102"), period620Dev) != 37 {
					t.Error("旧连接尾段串账")
				}
			}
		})
	}
}

func TestFlowDropBound(t *testing.T) {
	now := time.Now()
	d := newDay(now.Format("20060102"))
	start := localDayStart(now)
	for i := 0; i < 200; i++ {
		at := start.Add(time.Duration(i) * 20 * time.Second)
		d.noteLoss(at, at.Add(5*time.Second), "queue_full", 1)
	}
	d.noteLoss(now, now, "invalid_event", 1)
	d.noteLoss(now, now, "enobufs", 2)
	var total uint64
	for _, gap := range d.EventLoss {
		total += gap.Count
	}
	if len(d.EventLoss) > maxUsageLossWindows || total != 203 || !validAppCells(d) {
		t.Fatalf("丢失次数或窗口上限错误 %d/%d", len(d.EventLoss), total)
	}
	d.EventLoss[0].End = d.EventLoss[0].Start - 1
	if validAppCells(d) {
		t.Fatal("错误时段应报告日表异常")
	}
}

// 回显缺少 ID 时整批差分暂缓，保留完整首帧。恢复后只算新增的 100 字节。
func TestFlowEchoPartial(t *testing.T) {
	dir, s, at, _ := usageSessionFixture(t)
	line := usageCT620(usageTarget, 1000, 1100)
	const broken = "ipv4 2 icmp 1 30 src=192.168.43.12 dst=192.168.43.1 type=8 code=0 packets=1 bytes=64 src=192.168.43.1 dst=192.168.43.12 type=0 code=0 id=1 packets=1 bytes=64\n"
	if n := usageFeed620(t, dir, s, at.Add(10*time.Second), line+broken); n != 0 {
		t.Fatalf("未暂停残缺快照 %d", n)
	}
	snap := conntrackSnapshot()
	if !snap.partial || snap.err == "" || len(snap.entries) != 1 {
		t.Fatalf("快照未标注不完整 %+v", snap)
	}
	if n := usageFeed620(t, dir, s, at.Add(20*time.Second), line); n != 100 {
		t.Fatalf("恢复后差分错误 %d", n)
	}
}

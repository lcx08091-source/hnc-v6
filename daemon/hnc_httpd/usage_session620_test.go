//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	usageSessionA = "1767225600000000101"
	usageSessionB = "1767225600000000102"
	usageIP       = "192.168.43.12"
	usageTarget   = "203.0.113.88"
	usageOther    = "203.0.113.89"
)

func holdUsageLease(t *testing.T, dir string) func(string, string) {
	t.Helper()
	p := filepath.Join(dir, "run", "dpid.lock")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	return func(state, id string) {
		t.Helper()
		if _, err := f.WriteAt([]byte("HNC1 "+state+" "+id+"\n"), 0); err != nil {
			t.Fatal(err)
		}
	}
}

func usageState620(id string, t int64, dscp, turns int) string {
	return fmt.Sprintf(`{"hotspot_session_ns":"%s","mode":"ok","generated_at":%d,"clients":{"a":{"client_mac":"%s","flow_dscp_class":{"T|203.0.113.88:443":%d},"app_micro_bursts":{"douyin":{"causal_turns":%d}}}}}`, id, t, period620Dev, dscp, turns)
}

func TestUsageSessionSidechan620(t *testing.T) {
	for _, mode := range []string{"replace", "session", "wrong", "corrupt", "reset", "legacy", "directory", "stale", "symlink", "link"} {
		t.Run(mode, func(t *testing.T) {
			saved := globalSideSt
			globalSideSt = &dpiSideState{prevMB: map[string]dpiBurstRaw{}}
			t.Cleanup(func() { globalSideSt = saved })
			dir, _ := period620Setup(t)
			path := filepath.Join(dir, "run/dpi_state.json")
			change := holdUsageLease(t, dir)
			id := usageSessionA
			change("ready", id)
			if mode == "legacy" {
				if err := os.Remove(filepath.Join(dir, "run/dpid.lock")); err != nil {
					t.Fatal(err)
				}
				id = ""
			}
			now := time.Now()
			put := func(p, body string) {
				t.Helper()
				if mode == "legacy" {
					body = strings.Replace(body, fmt.Sprintf(`"hotspot_session_ns":"","mode":"ok","generated_at":%d,`, now.Unix()), "", 1)
				}
				writeFileT(t, p+".tmp", body)
				if err := os.Chtimes(p+".tmp", now, now); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(p+".tmp", p); err != nil {
					t.Fatal(err)
				}
			}
			old := usageState620(id, now.Unix(), 1, 1)
			put(path, old)
			check := func(want, turns int) {
				t.Helper()
				d, m, h := loadSidechanSnapshot(dir)
				if want == 0 && (d != nil || m != nil || h != nil) {
					t.Errorf("无效快照泄露旧侧信道 %+v %+v %+v", d, m, h)
				}
				if int(dscpClassForDelta(d[period620Dev], "tcp", usageTarget, 443)) != want || m[period620Dev]["douyin"].CausalTurns != turns {
					t.Errorf("侧信道 DSCP 和回合应为 %d/%d，实际 %+v %+v", want, turns, d, m)
				}
			}
			check(1, 1)
			switch mode {
			case "session", "wrong":
				change("ready", usageSessionB)
				if mode == "wrong" {
					check(0, 0)
					return
				}
				id = usageSessionB
			case "corrupt":
				put(path, "{")
				check(0, 0)
			case "reset":
				change("reset", usageSessionA)
				check(0, 0)
				change("ready", usageSessionA)
			case "directory":
				dir, _ = period620Setup(t)
				change = holdUsageLease(t, dir)
				change("ready", id)
				path = filepath.Join(dir, "run/dpi_state.json")
			case "stale":
				put(path, usageState620(id, now.Unix()-3600, 2, 5))
				check(0, 0)
				return
			case "symlink", "link":
				alias := path + ".other"
				if err := os.Rename(path, alias); err != nil {
					t.Fatal(err)
				}
				link := os.Symlink
				if mode == "link" {
					link = os.Link
				}
				if err := link(alias, path); err != nil {
					t.Fatal(err)
				}
				check(0, 0)
				return
			}
			put(path, usageState620(id, now.Unix(), 2, 5))
			if mode == "replace" || mode == "legacy" {
				check(2, 4)
			} else {
				check(2, 1)
			}
		})
	}
}

func usageCT620(dst string, sport, up int) string {
	return fmt.Sprintf("ipv4 2 tcp 6 300 ESTABLISHED src=%s dst=%s sport=%d dport=443 packets=1 bytes=%d src=%s dst=10.0.0.1 sport=443 dport=%d packets=1 bytes=0 mark=0 use=1\n", usageIP, dst, sport, up, dst, sport)
}

func usageFeed620(t *testing.T, dir string, s *server, now time.Time, lines string) uint64 {
	t.Helper()
	writeFileT(t, filepath.Join(dir, "ct"), lines)
	ctState.mu.Lock()
	ctState.snap = nil
	ctState.mu.Unlock()
	return s.appUsageTick(now)
}

func usageSessionFixture(t *testing.T) (string, *server, time.Time, func(string, string)) {
	t.Helper()
	return usageSessionFixtureAt(t, time.Now().Truncate(time.Hour))
}

// 只调整计量采样时间。会话租约和识别证据仍与进程时钟一致。
func usageSessionFixtureAt(t *testing.T, clock time.Time) (string, *server, time.Time, func(string, string)) {
	t.Helper()
	dir, s := period620Setup(t)
	n := time.Now()
	lease := holdUsageLease(t, dir)
	identReset()
	t.Cleanup(identReset)
	t.Cleanup(dpiUserRulesReset)
	writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","online":true,"last_seen":%d}}`, period620Dev, usageIP, n.Unix()))
	set := func(id, app string) {
		t.Helper()
		other := "203.0.113.57"
		if id == usageSessionB {
			other = usageOther
		}
		lease("ready", id)
		writeFileT(t, filepath.Join(dir, "run/dpi_state.json"), usageState620(id, n.Unix(), 1, 1))
		writeFileT(t, filepath.Join(dir, "run/ip_app_map.json"), fmt.Sprintf(`{"generated_ts":%d,"entries":[{"ip":"%s","app_id":"%s","category":"video","client":"%s","last_seen":%d},{"ip":"%s","app_id":"%s","category":"video","client":"%s","last_seen":%d}]}`, n.Unix(), usageTarget, app, period620Dev, n.Unix(), other, app, period620Dev, n.Unix()))
	}
	set(usageSessionA, "douyin")
	if got := usageFeed620(t, dir, s, clock, usageCT620(usageTarget, 1000, 1000)); got != 0 {
		t.Fatalf("旧基线计入了 %d", got)
	}
	return dir, s, clock, func(id, app string) {
		if app == "" {
			lease("reset", id)
			return
		}
		set(id, app)
	}
}

func usageSum620(t *testing.T, app string) uint64 {
	t.Helper()
	appUsage.mu.Lock()
	defer appUsage.mu.Unlock()
	var total uint64
	for _, h := range appUsage.day.Hours {
		total += h[period620Dev+"|"+app][0]
	}
	return total
}

func TestUsageSessionTransition620(t *testing.T) {
	for _, mode := range []string{"same_tuple", "cached", "pending", "events", "late_event", "current_event"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, now, set := usageSessionFixture(t)
			lines := usageCT620(usageTarget, 1000, 1100)
			if mode == "pending" {
				lines += usageCT620(usageOther, 1001, 70)
			}
			if got := usageFeed620(t, dir, s, now.Add(10*time.Second), lines); got != 100 || usageSum620(t, "douyin") != 100 {
				t.Fatalf("旧会话应计 100，实际 %d", got)
			}
			if mode == "events" {
				k := "tcp|" + usageIP + "|1000|" + usageTarget + "|443"
				ctEventsPush(ctDestroy{Src: usageIP, Dst: usageTarget, UpB: 5000, HasCnt: true, At: now, Key: k})
				ctNewPush(k, now)
			}
			received := time.Now()
			set(usageSessionB, "kuaishou")
			if mode == "cached" {
				s.appUsageTick(now.Add(15 * time.Second))
			}
			usageFeed620(t, dir, s, now.Add(20*time.Second), usageCT620(usageTarget, 1000, 10000))
			if got := usageSum620(t, "kuaishou"); got != 0 {
				t.Errorf("旧差分归给新应用 %d", got)
			}
			if mode == "pending" && usageSum620(t, appUnknownID) != 70 {
				t.Errorf("旧暂缓字节没有保留在原设备的未识别项")
			}
			want := uint64(28)
			if mode == "current_event" {
				key := "tcp|" + usageIP + "|2001|" + usageTarget + "|443"
				ctEventsPush(ctDestroy{Src: usageIP, Dst: usageTarget, UpB: 17, HasCnt: true, At: time.Now(), Key: key})
				ctNewPush(key, time.Now())
				want += 17
			}
			if mode == "late_event" {
				// 接收线程已读完旧消息，在换代和清空缓冲后才解码并入队。
				k := "tcp|" + usageIP + "|1000|" + usageTarget + "|443"
				ctEventsPush(ctDestroy{Src: usageIP, Dst: usageTarget, UpB: 15000, HasCnt: true, At: received, Key: k})
				ctNewPush(k, received)
			}
			usageFeed620(t, dir, s, now.Add(30*time.Second), usageCT620(usageTarget, 1000, 10028))
			if got := usageSum620(t, "kuaishou"); got != want || usageSum620(t, "douyin") != 100 {
				t.Errorf("总账错算，旧应用 %d，新应用 %d", usageSum620(t, "douyin"), got)
			}
			if mode == "late_event" && len(identSt.starts[period620Dev]) != 0 {
				t.Errorf("上一会话的建连事件混入共现窗口 %+v", identSt.starts[period620Dev])
			}
			if mode == "pending" {
				s.appUsageFlush(now.Add(time.Minute))
				saved, err := readAppUsageDay(dir, now.Format("20060102"))
				if err != nil {
					t.Fatal(err)
				}
				at := appHourKey(saved.Hours, now.Hour())
				for app, want := range map[string]uint64{"douyin": 100, "kuaishou": 28, appUnknownID: 70} {
					if got := saved.Hours[at][period620Dev+"|"+app][0]; got != want {
						t.Errorf("已落盘的 %s 应为 %d，实际 %d", app, want, got)
					}
				}
			}
		})
	}
}

func TestUsageSessionUnavailable620(t *testing.T) {
	dir, s, now, set := usageSessionFixture(t)
	set(usageSessionB, "")
	usageFeed620(t, dir, s, now.Add(10*time.Second), usageCT620(usageTarget, 1000, 1030))
	if a, b := usageSum620(t, "douyin"), usageSum620(t, appUnknownID); a != 0 || b != 30 {
		t.Errorf("无可用动态证据时，旧应用 %d 未识别 %d，应为 0 与 30", a, b)
	}
	writeFileT(t, dpiUserRulesPath(dir), fmt.Sprintf(`{"schema":1,"rules":[{"kind":"ip","value":"%s","port":443,"app_id":"manual","category":"video"}]}`, usageTarget))
	usageFeed620(t, dir, s, now.Add(20*time.Second), usageCT620(usageTarget, 1000, 1070))
	if got := usageSum620(t, "manual"); got != 40 {
		t.Errorf("独立的 IP 与端口规则应保留 40 字节，实际 %d", got)
	}
}

func TestUsageSessionPartialCounters620(t *testing.T) {
	dir, s, now, _ := usageSessionFixture(t)
	ctState.mu.Lock()
	ctState.snap = &ctSnapshot{at: time.Now(), readable: true, partial: true}
	ctState.mu.Unlock()
	s.appUsageTick(now.Add(10 * time.Second))
	usageFeed620(t, dir, s, now.Add(20*time.Second), usageCT620(usageTarget, 1000, 1050))
	if got := usageSum620(t, "douyin"); got != 50 {
		t.Fatalf("不完整的连接表清掉了旧基线，应为 50，实际 %d", got)
	}
}

func TestUsageSessionCounterGaps620(t *testing.T) {
	for _, mode := range []string{"missingCounter", "missingOwner", "newOwner"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, now, _ := usageSessionFixture(t)
			if mode == "missingCounter" {
				ctState.mu.Lock()
				ctState.snap = &ctSnapshot{at: time.Now(), readable: true, acct: true, entries: []ctEntry{
					{Src: usageIP, Dst: usageTarget, Proto: "tcp", Sport: 1000, Dport: 443},
					{Src: usageIP, Dst: usageOther, Proto: "tcp", Sport: 1001, Dport: 443, Acct: true},
				}}
				ctState.mu.Unlock()
				s.appUsageTick(now.Add(10 * time.Second))
			} else {
				devices := filepath.Join(dir, "data/devices.json")
				writeFileT(t, devices, "{}")
				if got := usageFeed620(t, dir, s, now.Add(10*time.Second), usageCT620(usageTarget, 1000, 1030)); got != 0 {
					t.Errorf("归属不明时不应提前记入 %d", got)
				}
				mac := period620Dev
				if mode == "newOwner" {
					mac = period620Old
				}
				writeFileT(t, devices, fmt.Sprintf(`{"%s":{"ip":"%s","online":true,"last_seen":%d}}`, mac, usageIP, time.Now().Unix()))
			}
			got := usageFeed620(t, dir, s, now.Add(20*time.Second), usageCT620(usageTarget, 1000, 1050))
			if mode == "newOwner" {
				if next := usageFeed620(t, dir, s, now.Add(30*time.Second), usageCT620(usageTarget, 1000, 1070)); got != 0 || next != 20 {
					t.Errorf("换主跨段应舍弃，仅计后续确认的增量，实际为 %d/%d", got, next)
				}
			} else if got != 50 || usageSum620(t, "douyin") != 50 {
				t.Errorf("部分采样失败后应恢复 50，实际 %d", got)
			}
		})
	}
}

func TestUsageSessionInference620(t *testing.T) {
	dir, s, now, set := usageSessionFixture(t)
	const ip = "203.0.113.90"
	appUsage.mu.Lock()
	identSt.infer[period620Dev+"|"+ip] = identInfer{app: ipApp{ID: "douyin", Category: "video"}, exp: now.Add(time.Minute)}
	appUsage.mu.Unlock()
	set(usageSessionB, "kuaishou")
	usageFeed620(t, dir, s, now.Add(10*time.Second), usageCT620(ip, 1003, 5000))
	usageFeed620(t, dir, s, now.Add(20*time.Second), usageCT620(ip, 1003, 5012))
	if got := usageSum620(t, "douyin"); got != 0 || usageSum620(t, appUnknownID) != 12 {
		t.Errorf("上个热点的推断仍影响新连接，旧应用 %d，未识别 %d", got, usageSum620(t, appUnknownID))
	}
}

func TestUsageSessionChangedOwnerCounterGap620(t *testing.T) {
	for _, c := range []struct {
		dst           string
		first, second uint64
	}{
		{"192.168.100.12", 13, 25}, // 新局域网连接直接计量。
		{usageTarget, 0, 38},       // 新公网连接按原语义暂缓一轮，随后补记 13。
	} {
		t.Run(c.dst, func(t *testing.T) {
			dir, s, now, _ := usageSessionFixture(t)
			writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","online":true,"last_seen":%d}}`, period620Old, usageIP, time.Now().Unix()))
			for i := 1; i <= 2; i++ {
				ctState.mu.Lock()
				ctState.snap = &ctSnapshot{at: time.Now(), readable: true, acct: true, entries: []ctEntry{
					{Src: usageIP, Dst: usageTarget, Proto: "tcp", Sport: 1000, Dport: 443},
					{Src: usageIP, Dst: usageOther, Proto: "tcp", Sport: 1001, Dport: 443, Acct: true},
				}}
				ctState.mu.Unlock()
				if got := s.appUsageTick(now.Add(time.Duration(i) * 10 * time.Second)); got != 0 {
					t.Errorf("换主缺计数时提前记入 %d", got)
				}
			}
			// 老连接只重建基线，不影响新端口的 13 字节。
			got := usageFeed620(t, dir, s, now.Add(30*time.Second), usageCT620(usageTarget, 1000, 1050)+usageCT620(c.dst, 1002, 13))
			next := usageFeed620(t, dir, s, now.Add(40*time.Second), usageCT620(usageTarget, 1000, 1070)+usageCT620(c.dst, 1002, 18))
			if got != c.first || next != c.second {
				t.Errorf("换主与缺计数重叠时不应全额重计，期望 %d/%d，实际 %d/%d", c.first, c.second, got, next)
			}
		})
	}
}

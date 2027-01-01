package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQuotaRebillGlobalThreshold(t *testing.T) {
	r := quotaLabStart(t, time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC))
	writeFileT(t, filepath.Join(r.dir, "data/alerts_config.json"), `{"enabled":true,"monthly_quota":{"enabled":true,"limit_bytes":1073741824,"warn_at_pct":80}}`)
	r.sample(0, 0)
	// 1 GiB 的 80% 是 858993459.2 字节。前一个整字节仍未达预警线。
	r.sample(858993459, 0)
	if got := gqAlerts(r.ctlFixture); len(got) != 0 {
		t.Errorf("未到 80%% 就发出预警 %v", got)
	}
	r.sample(858993460, 0)
	r.newCtl()
	r.sample(bytesPerGB-1, 0)
	r.sample(bytesPerGB, 0)
	r.newCtl()
	r.sample(bytesPerGB, 0)
	got := gqAlerts(r.ctlFixture)
	if len(got) != 2 || !strings.Contains(got[0], `"used_bytes":858993460`) || !strings.Contains(got[1], `"used_bytes":1073741824`) {
		t.Fatalf("预警和超额应在各自临界值仅发一次 %v", got)
	}
}

func TestQuotaRebillSampleOrder(t *testing.T) {
	r := quotaLabStart(t, time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC))
	r.quota(tMAC, "daily_gb", "1")
	feed := func(at time.Time, rx int64) {
		r.snapshotWithStep(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.10","last_seen":%d,"rx_bytes":%d,"tx_bytes":0,"stats_at_ms":%d,"stats_families":[%d,0,0,0]}}`, tMAC, r.now.Unix(), rx, at.UnixMilli(), rx), true, time.Second)
	}
	feed(r.now, bytesPerGB)
	at := r.now
	r.jump(800 * time.Millisecond)
	feed(r.now, bytesPerGB+20)
	r.checkpoint()
	r.newCtl()
	// 重发的是同一秒中更早的读数。将其误判为复位会多收整个基线。
	feed(at.Add(200*time.Millisecond), bytesPerGB+10)
	feed(r.now, bytesPerGB+30)
	_, q := hnc04View(t, r.c, tMAC)
	if q["used_today"] != uint64(30) || q["used_month"] != uint64(30) || r.rules[tMAC].Blocked || r.alerts() != 0 {
		t.Fatalf("同秒旧样本重放后只应计 30 字节，实际 %v，封锁 %t", q, r.rules[tMAC].Blocked)
	}
	feed(r.now, 100)
	_, q = hnc04View(t, r.c, tMAC)
	if q["used_today"] != uint64(130) {
		t.Fatalf("新样本的真实复位应计入 %v", q)
	}
}

func TestQuotaRebillMidnightRestart(t *testing.T) {
	for _, date := range []int{29, 30} {
		t.Run(fmt.Sprint(date), func(t *testing.T) {
			start := time.Date(2026, 11, date, 23, 59, 1, 0, time.UTC)
			r := quotaLabStart(t, start)
			r.quota(tMAC, "daily_gb", "0.006")
			r.sample(6<<20, 0)
			// 午夜后首次取到的是 23:59:58 的旧样本。上一份落盘距今只有一分钟。
			countAt630(t, r.ctlFixture, start.Add(57*time.Second), 11<<20, 0)
			r.c.tick(r.now)
			r.jump(time.Minute)
			r.newCtl()
			r.sample(14<<20, 0)
			_, q := hnc04View(t, r.c, tMAC)
			month := uint64(8 << 20)
			if date == 30 {
				month = 3 << 20
			}
			if q["used_today"] != uint64(3<<20) || q["used_month"] != month || r.rules[tMAC].Blocked || r.alerts() != 0 {
				t.Fatalf("午夜前的 5 MiB 不应转入新日，预期月用量 %d，实际 %v", month, q)
			}
		})
	}
}

func TestQuotaRebillRestartAfterReset(t *testing.T) {
	for _, mode := range []string{"rx_reset", "v6_reset", "owner_change"} {
		t.Run(mode, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC))
			r.quota(tMAC, "daily_gb", "0.013")
			feed := func(owner string, rx4, tx4, rx6 int64) {
				r.snapshot(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.10","last_seen":%d,"rx_bytes":%d,"tx_bytes":%d,"stats_binding":"%s","stats_families":[%d,%d,%d,0]}}`, tMAC, r.now.Unix(), (rx4+rx6)<<20, tx4<<20, owner, rx4<<20, tx4<<20, rx6<<20), true)
			}
			feed("a", 0, 0, 0)
			feed("a", 6, 2, 2)
			var owner string
			var x, y, z int64
			switch mode {
			case "rx_reset":
				owner, x, y, z = "a", 1, 3, 2
			case "v6_reset":
				// IPv6 单独复位，合计恰好没有下降。
				owner, x, y, z = "a", 8, 2, 0
			case "owner_change":
				owner, x, y, z = "b", 40, 5, 3
			}
			feed(owner, x, y, z)
			r.newCtl()
			feed(owner, x+1, y+1, z)
			feed(owner, x+1, y+1, z)
			_, q := hnc04View(t, r.c, tMAC)
			month, _ := r.month(1)
			want := uint64(14 << 20)
			if mode == "owner_change" {
				want = 12 << 20
			}
			if q["used_today"] != want || q["used_month"] != want || month.RX+month.TX != want || r.rules[tMAC].Blocked != (want == 14<<20) {
				t.Fatalf("重启后应保留 %d 字节，实际 %v，月账 %+v，封锁 %t", want, q, month, r.rules[tMAC].Blocked)
			}
		})
	}
}

func TestQuotaRebillClockJump(t *testing.T) {
	for _, mode := range []string{"stale", "stale_restart", "config", "config_restart", "fresh"} {
		t.Run(mode, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC))
			r.quota(tMAC, "daily_gb", "0.006")
			r.sample(0, 0)
			r.sample(1<<20, 0)
			r.checkpoint()
			r.now = r.now.Add(2 * time.Hour)
			switch {
			case strings.HasPrefix(mode, "config"):
				writeFileT(t, puConfigPath(r.dir), `{"billing_day":null}`)
				r.sample(8<<20, 0)
				writeFileT(t, puConfigPath(r.dir), `{"billing_day":1}`)
			case mode == "fresh":
				r.sample(8<<20, 0)
			default:
				// 当前时间前跳，设备文件仍是跳时前的最后一帧。
				r.c.tick(r.now)
				r.jump(time.Minute)
			}
			if strings.HasSuffix(mode, "restart") {
				r.newCtl()
			}
			r.sample(9<<20, 0)
			r.sample(10<<20, 0)
			_, q := hnc04View(t, r.c, tMAC)
			want := uint64(2 << 20)
			if mode == "fresh" {
				want = 3 << 20
			}
			if q["used_today"] != want || q["used_month"] != want || r.rules[tMAC].Blocked || r.alerts() != 0 {
				t.Fatalf("跳时后首个可信样本只建基线，应计 %d 字节，实际 %v", want, q)
			}
		})
	}
}

// 换区改变当地日期和计费月标签，实际起点仍在已观测增量之前。
func TestQuotaRebillZoneDate(t *testing.T) {
	east := time.FixedZone("east", 8*3600)
	for _, tc := range []struct {
		name   string
		start  time.Time
		next   *time.Location
		inside bool
	}{
		{"west", time.Date(2026, 11, 15, 2, 0, 0, 0, east), time.UTC, true},
		{"east", time.Date(2026, 11, 14, 18, 0, 0, 0, time.UTC), east, true},
		{"outside", time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC), east, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := quotaLabStart(t, tc.start)
			if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": "15"}, r.now); !v.OK {
				t.Fatal(v)
			}
			if v := r.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "0.006", "monthly_gb": "0.006", "action": "block"}); !v.OK {
				t.Fatal(v)
			}
			r.sample(0, 0)
			r.sample(6<<20, 2<<20)
			if !r.rules[tMAC].Blocked {
				t.Fatal("原窗口应已超限")
			}
			if !tc.inside {
				r.jump(8 * time.Hour)
			}
			r.now = r.now.In(tc.next)
			r.newCtl()
			cold, _ := r.month(15)
			r.sample(6<<20, 2<<20)
			warm, _ := r.month(15)
			_, q := hnc04View(t, r.c, tMAC)
			want := rxTxPair{}
			if tc.inside {
				want = rxTxPair{6 << 20, 2 << 20}
			}
			if cold != want || warm != want || q["used_today"] != want.RX+want.TX || q["used_month"] != want.RX+want.TX || r.rules[tMAC].Blocked != tc.inside {
				t.Fatalf("换区应保留窗口内已确认用量 %+v，冷读 %+v，热读 %+v，配额 %+v", want, cold, warm, q)
			}
			r.newCtl()
			r.sample(7<<20, 2<<20)
			_, q = hnc04View(t, r.c, tMAC)
			if q["used_today"] != want.RX+want.TX+1<<20 || q["used_month"] != want.RX+want.TX+1<<20 {
				t.Fatalf("重启后只计新样本的 1 MiB，实际 %v", q)
			}
		})
	}
}

// 自动校时把曾经错误的日期拨回上一期，原时间戳在未来，不能作为换区重叠凭据。
func TestQuotaRebillClockCorrection(t *testing.T) {
	r := quotaLabStart(t, time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC))
	old := clockAutoTime
	clockAutoTime = func() (bool, bool) { return true, true }
	t.Cleanup(func() { clockAutoTime = old })
	if v := r.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "0.006", "monthly_gb": "0.006", "action": "block"}); !v.OK {
		t.Fatal(v)
	}
	r.sample(0, 0)
	r.sample(6<<20, 2<<20)
	r.now = r.now.Add(-24 * time.Hour)
	r.sample(6<<20, 2<<20)
	_, q := hnc04View(t, r.c, tMAC)
	if q["used_today"] != uint64(0) || q["used_month"] != uint64(0) || r.rules[tMAC].Blocked {
		t.Fatalf("未来凭据不得带入校正前一期 %+v", q)
	}
}

func TestQuotaRebillZoneOverlap(t *testing.T) {
	r := quotaLabStart(t, time.Date(2026, 11, 13, 18, 0, 0, 0, time.UTC))
	if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": "15"}, r.now); !v.OK {
		t.Fatal(v)
	}
	r.quota(tMAC, "monthly_gb", "0.006")
	r.sample(0, 0)
	r.sample(8<<20, 0)
	r.jump(24 * time.Hour)
	r.sample(8<<20, 0)
	r.sample(13<<20, 3<<20)
	r.checkpoint()
	r.now = r.now.In(time.FixedZone("east", 8*3600))
	r.newCtl()
	cold, _ := r.month(15)
	r.sample(13<<20, 3<<20)
	hot, _ := r.month(15)
	_, q := hnc04View(t, r.c, tMAC)
	want := rxTxPair{5 << 20, 3 << 20}
	if cold != want || hot != want || q["used_month"] != uint64(8<<20) || q["used_today"] != q["used_month"] || !r.rules[tMAC].Blocked {
		t.Fatalf("新窗口应只含 14 日晚已分段的 8 MiB，冷读 %+v，热读 %+v，配额 %+v", cold, hot, q)
	}
}

func TestQuotaRebillGlobalRestart(t *testing.T) {
	r := quotaLabStart(t, time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC))
	writeFileT(t, filepath.Join(r.dir, "data/alerts_config.json"), `{"enabled":true,"monthly_quota":{"enabled":true,"limit_bytes":1073741824,"warn_at_pct":80}}`)
	r.sample(0, 0)
	r.sample(1<<20, 0)
	r.newCtl()
	r.sample(bytesPerGB, 0)
	month, _ := r.month(1)
	if got := gqAlerts(r.ctlFixture); len(got) != 1 || !strings.Contains(got[0], `"warn_level":"over"`) || month.RX != bytesPerGB {
		t.Fatalf("已启用全局月度配额，重启后应计满 1 GiB 并告警一次，实际 %+v，告警 %v", month, got)
	}
}

func TestQuotaRebillLegacyDST(t *testing.T) {
	for _, zone := range []string{"America/Santiago", "UTC"} {
		t.Run(zone, func(t *testing.T) {
			loc, err := time.LoadLocation(zone)
			if err != nil {
				t.Fatal(err)
			}
			// 圣地亚哥当地 9 月 6 日从 01 点开始。旧版账本仅保存日期标签。
			r := quotaLabStart(t, time.Date(2026, 9, 6, 12, 0, 0, 0, loc))
			r.quota(tMAC, "monthly_gb", "0.006")
			writeFileT(t, r.c.statePath(), fmt.Sprintf(`{"version":1,"billing_day":6,"devices":{"%s":{"usage":{"day_key":"2026-09-06","month_key":"2026-09-06","month_bytes":8388608,"month_rx":6291456,"month_tx":2097152}}}}`, tMAC))
			for _, day := range []int{5, 6} {
				r.newCtl()
				if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": fmt.Sprint(day)}, r.now); !v.OK {
					t.Fatal(v)
				}
				cold, _ := r.month(day)
				r.sample(0, 0)
				hot, _ := r.month(day)
				_, q := hnc04View(t, r.c, tMAC)
				if cold != (rxTxPair{6 << 20, 2 << 20}) || hot != cold || q["used_month"] != uint64(8<<20) || !r.rules[tMAC].Blocked {
					t.Fatalf("改为 %d 日结算后旧版月账应保留 8 MiB，冷读 %+v，热读 %+v，配额 %+v", day, cold, hot, q)
				}
			}
		})
	}
}

// 同一轮改为较早的结算日，旧地址又被另一台设备接手。扩大账期的缺口
// 不能覆盖之后发现的计数归属问题，重启后也应保留更具体的原因。
func TestQuotaRebillAddressTransfer(t *testing.T) {
	r := quotaLabStart(t, time.Date(2028, 3, 16, 12, 0, 0, 0, time.UTC))
	writeFileT(t, puConfigPath(r.dir), `{"billing_day":15}`)
	r.quota(tMAC, "monthly_gb", "1")
	r.sample(0, 0)
	r.sample(37, 0)
	writeFileT(t, puConfigPath(r.dir), `{"billing_day":1}`)
	for i := 0; i < 2; i++ {
		if i == 1 {
			r.newCtl()
		}
		r.snapshot(fmt.Appendf(nil, `{"aa:bb:cc:dd:ee:02":{"ip":"192.168.43.10","last_seen":%d,"rx_bytes":0,"tx_bytes":0}}`, r.now.Unix()), true)
		_, q := hnc04View(t, r.c, tMAC)
		if q["used_month"] != uint64(37) || q["history_reason"] != "counter_unverified" || q["history_status"] != "partial" {
			t.Fatalf("重启前后须保留原用量与地址换主的缺口原因，第 %d 轮 %+v", i+1, q)
		}
	}
}

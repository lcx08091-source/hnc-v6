package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type policyWait struct{ onLock func() }

func (g policyWait) Lock() { g.onLock() }
func (policyWait) Unlock() {}

// 23:59:59 开始调度，等待用户操作时跨到下月。另模拟在取时后才收到下一天的快照。
// 同一笔数据只能记入次日一次，含旧版表、带采样时刻的新版表和中间重启。
func TestPolicyWaitAtMidnight(t *testing.T) {
	for _, mode := range []string{"lock", "read", "same_day"} {
		for _, stamped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stamped=%v", mode, stamped), func(t *testing.T) {
				hour := 23
				if mode == "same_day" {
					hour = 13
				}
				r := quotaLabStart(t, time.Date(2028, time.February, 29, hour, 59, 55, 0, time.FixedZone("NPT", 20700)))
				r.quota(tMAC, "daily_gb", "0.006")
				sample := func(rx int64) {
					if !stamped {
						countAt630(t, r.ctlFixture, r.now, rx, 0)
						return
					}
					p := filepath.Join(r.dir, "data", "devices.json")
					writeFileT(t, p, fmt.Sprintf(`{"%s":{"ip":"192.168.43.10","online":true,"last_seen":%d,"rx_bytes":%d,"tx_bytes":0,"stats_binding":"fixture","stats_at_ms":%d,"stats_families":[%d,0,0,0]}}`, tMAC, r.now.Unix(), rx, r.now.UnixMilli(), rx))
					if err := os.Chtimes(p, r.now, r.now); err != nil {
						t.Fatal(err)
					}
				}
				read := func() time.Time { return r.now }
				sample(0)
				r.c.runTick(read)
				r.jump(4 * time.Second)
				entry := r.now
				const amount = 8 << 20
				r.c.actionMu = policyWait{func() { r.jump(2 * time.Second); sample(amount) }}
				if mode == "lock" {
					r.c.runTick(read)
				} else {
					r.c.tick(entry)
				}
				check := func(want uint64) {
					t.Helper()
					_, q := hnc04View(t, r.c, tMAC)
					if q["used_today"] != want || q["used_month"] != want || r.rules[tMAC].Blocked != (want >= amount) {
						t.Fatalf("at %v want %d, quota=%v block=%v", r.now, want, q, r.rules[tMAC].Blocked)
					}
				}
				if mode == "read" {
					check(0)
				} else {
					check(amount)
				}
				r.newCtl()
				r.jump(time.Minute)
				sample(amount)
				r.c.runTick(read)
				check(amount)
			})
		}
	}
}

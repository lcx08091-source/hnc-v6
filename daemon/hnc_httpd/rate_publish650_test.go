package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

// 看门狗每五秒发布一份计数，HTTP 每两秒读取。两次读取间隔交替为六秒和四秒。
// 内容和文件时间均写入临时目录，调度时间由 synctest 控制。
func TestRatePublished650Steady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const mac = "02:5a:00:00:00:01"
		s := &server{hncDir: t.TempDir(), jsonCache: newJSONFileCache()}
		path := filepath.Join(s.hncDir, "data", "devices.json")
		base := time.Now()
		for tick := 0; tick <= 20; tick += 2 {
			if tick > 0 {
				time.Sleep(2 * time.Second)
			}
			frame := tick / 5
			if tick == 0 || frame != (tick-2)/5 {
				stamp := base.Add(time.Duration(5*frame) * time.Second)
				writeFileT(t, path, fmt.Sprintf(`{"%s":{"iface":"wlan2","ip":"192.0.2.8","rx_bytes":%d,"tx_bytes":%d}}`, mac, frame*12500000, frame*150000))
				if err := os.Chtimes(path, stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			s.sampleRatesOnce()
			var want rateOut
			if frame > 0 {
				want = rateOut{rxBps: 2500000, txBps: 30000}
			}
			if got := s.rates[mac]; got != want {
				t.Errorf("第 %d 秒，期望 %+v，实际 %+v", tick, want, got)
			}
		}
		time.Sleep(rateIdleZeroSec * time.Second)
		s.sampleRatesOnce()
		if got := s.rates[mac]; got != (rateOut{}) {
			t.Fatalf("停流后未回零 %+v", got)
		}
	})
}

func TestRatePublished650ClockFallback(t *testing.T) {
	for _, c := range []struct {
		name       string
		ageA, ageB time.Duration
	}{
		{"过期", 5 * time.Second, 0},
		{"待机返回", time.Second, 10 * time.Second},
		{"时间超前", -time.Second, time.Second},
		{"时间相同", 0, 2 * time.Second},
		{"时间回退", 0, 2200 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const mac = "02:5a:00:00:00:01"
				s := &server{hncDir: t.TempDir(), jsonCache: newJSONFileCache()}
				path := filepath.Join(s.hncDir, "data", "devices.json")
				for i, age := range []time.Duration{c.ageA, c.ageB} {
					stamp := time.Now().Add(-age)
					writeFileT(t, path, fmt.Sprintf(`{"%s":{"rx_bytes":%d,"tx_bytes":%d}}`, mac, 100+i*400, 100+i*80))
					if err := os.Chtimes(path, stamp, stamp); err != nil {
						t.Fatal(err)
					}
					s.sampleRatesOnce()
					if i == 0 {
						time.Sleep(2 * time.Second)
					}
				}
				if got := s.rates[mac]; got != (rateOut{rxBps: 200, txBps: 40}) {
					t.Fatalf("应退回单调时钟，实际 %+v", got)
				}
			})
		})
	}
}

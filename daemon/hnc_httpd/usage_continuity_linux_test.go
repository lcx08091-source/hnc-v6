//go:build linux

package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 同一 MAC 在两次采样间经过 A → B → A。缺计数、临时失去租约和收到
// DESTROY 时都不能跨代差分。另一个新端口始终独立计量。
func TestUsageReissuedWithoutCounters(t *testing.T) {
	for _, mode := range []string{"missing_count", "missing_both", "legacy_owner", "destroy"} {
		for _, generation := range []int{1, 3} {
			t.Run(fmt.Sprintf("%s/%d", mode, generation), func(t *testing.T) {
				dir, s := period620Setup(t)
				holdUsageLease(t, dir)("ready", usageSessionA)
				now := time.Now()
				at := now.Truncate(time.Hour)
				set := func(gen int) {
					writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","last_seen":%d,"ipv4_session":"%s","ipv4_generation":%d,"ipv4_confirmed":%d}}`, period620Dev, usageIP, now.Unix(), usageSessionA, gen, now.Unix()))
				}
				const dst = "192.168.43.1"
				row := func(n int) string { return usageCT620(dst, 1234, n) }
				set(1)
				usageFeed620(t, dir, s, at, row(500))
				gap := strings.ReplaceAll(row(0), " bytes=0", "") + usageCT620(dst, 1235, 17)
				first := uint64(17)
				switch mode {
				case "missing_count":
					set(generation)
				case "missing_both":
					usageDeviceFile(t, dir, "")
					first = 0
				case "legacy_owner":
					usageDeviceFile(t, dir, period620Dev)
					gap = row(500) + usageCT620(dst, 1235, 17)
				case "destroy":
					gap = row(500) + usageCT620(dst, 1235, 17)
				}
				if got := usageFeed620(t, dir, s, at.Add(10*time.Second), gap); got != first {
					t.Fatalf("新端口应计 %d 字节，实际 %d", first, got)
				}
				set(generation)
				want := uint64(0)
				if generation == 1 {
					want = 100
				}
				lines := row(600)
				if mode == "destroy" {
					lines = ""
					currentCTFeed().pushDestroy(ctDestroy{Src: usageIP, Dst: dst, Key: "tcp|" + usageIP + "|1234|" + dst + "|443", At: time.Now(), HasCnt: true, UpB: 600})
				}
				if got := usageFeed620(t, dir, s, at.Add(20*time.Second), lines); got != want {
					t.Errorf("恢复计数时应计 %d 字节，实际 %d", want, got)
				}
				if mode != "destroy" {
					if got := usageFeed620(t, dir, s, at.Add(30*time.Second), row(615)); got != 15 {
						t.Errorf("稳定后应计 15 字节，实际 %d", got)
					}
				}
			})
		}
	}
}

package main

import (
	"strings"
	"testing"
	"time"
)

func TestBlackboxDirection620(t *testing.T) {
	const a, b = "02:5a:00:00:00:05", "02:5a:00:00:00:06"
	const mb = 1_000_000
	now := time.Now()
	for _, tc := range []struct {
		label                                string
		rxA, txA, rxB, txB                   int64
		downCap, upCap, actualDown, actualUp int64
		mac, app                             string
		peak                                 int64
		share                                float64
	}{
		{"下行占满与反向心跳", 10_000, 9 * mb, mb, 10_000, mb, 20 * mb, 0, 0, b, "B下载", mb, 99},
		{"上行占满与反向心跳", 9 * mb, 10_000, 10_000, mb, 20 * mb, mb, 0, 0, b, "B上传", mb, 99},
		{"下行未归属流量占多数", mb, 9 * mb, 0, 0, 3 * mb, 20 * mb, 3 * mb, 0, a, "", mb, 33.3},
		{"上行未归属流量占多数", 9 * mb, mb, 0, 0, 20 * mb, 3 * mb, 0, 3 * mb, a, "", mb, 33.3},
		{"下行速率低于门槛", 400_000, 9 * mb, 0, 0, 400_000, 20 * mb, 0, 0, a, "", 400_000, 100},
		{"上行速率低于门槛", 9 * mb, 400_000, 0, 0, 20 * mb, 400_000, 0, 0, a, "", 400_000, 100},
		{"双向饱和沿用上行优先", 9 * mb, 10_000, 10_000, mb, 9 * mb, mb, 0, 0, b, "B上传", mb, 99},
		{"整口下行满但只看到上传", 0, 9 * mb, 0, 0, mb, 20 * mb, mb, 0, "", "", 0, 0},
		{"未饱和保留双向总量", mb, 9 * mb, 2 * mb, 0, 20 * mb, 20 * mb, 0, 0, a, "A上传", 10 * mb, 83.3},
	} {
		t.Run(tc.label, func(t *testing.T) {
			leaders := func(prefix string, rx, tx int64) blackboxLeaders {
				return blackboxLeaders{
					up:   blackboxApp{id: prefix + "上传", name: prefix + "上传", up: float64(tx) * 8, until: now.Unix() + 60},
					down: blackboxApp{id: prefix + "下载", name: prefix + "下载", down: float64(rx) * 8, until: now.Unix() + 60},
				}
			}
			input := BlackboxTickInput{Now: now, CapacityBps: tc.downCap, UpCapacityBps: tc.upCap, ActualDownBps: tc.actualDown, ActualUpBps: tc.actualUp,
				rateSamples: map[string]rateSample{a: {ts: now}, b: {ts: now}},
				appEvidence: &blackboxAppSnapshot{start: now.Add(-time.Second), apps: map[string]blackboxLeaders{a: leaders("A", tc.rxA, tc.txA), b: leaders("B", tc.rxB, tc.txB)}},
				Devices:     []BlackboxDeviceSample{{MAC: a, Name: "设备A", RxBps: tc.rxA, TxBps: tc.txA}, {MAC: b, Name: "设备B", RxBps: tc.rxB, TxBps: tc.txB}},
			}
			frame, inc := NewJitterBlackbox(4, 2).RecordSample(input)
			if frame.CulpritMAC != tc.mac || frame.CulpritPeakBps != tc.peak || frame.CulpritSharePct != tc.share || frame.ActiveAppID != tc.app {
				t.Errorf("实际设备 %q 峰值 %d、占比 %.1f%%、应用 %q。预期 %q %d %.1f%% %q。%s", frame.CulpritMAC, frame.CulpritPeakBps, frame.CulpritSharePct, frame.ActiveAppID, tc.mac, tc.peak, tc.share, tc.app, frame.VerdictZh)
			}
			if tc.label == "未饱和保留双向总量" {
				if inc != nil || frame.CulpritIsHog {
					t.Fatal("未饱和不应触发事件")
				}
				return
			}
			if inc == nil || inc.CulpritMAC != tc.mac || inc.CulpritSharePct != tc.share || inc.CulpritPeakBps != tc.peak || inc.CulpritIsHog != (tc.app != "") ||
				inc.ActiveAppID != tc.app || (tc.app != "" && !strings.Contains(inc.VerdictZh, tc.app)) || (tc.app == "" && strings.Contains(inc.VerdictZh, "设备A")) {
				t.Fatalf("事件与拥塞方向不符 %+v", inc)
			}
			if tc.app == "" && (strings.Contains(inc.VerdictZh, "多台设备") || strings.Contains(inc.RootCauseZh, "多台设备")) {
				t.Errorf("证据不足时不能推断多台设备共同造成拥塞：%s", inc.RootCauseZh)
			}
		})
	}
}

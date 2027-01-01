package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 现有真实低覆盖用例中的设备字节与两个队列读数属于同一时钟。
func dpUseSynchronousCounters(env *dpVerifyEnv) {
	run := env.RunCmd
	env.RunCmd = func(ctx context.Context, cmd string, args ...string) (string, error) {
		if cmd == "sh" && len(args) == 2 && args[1] == "stats_all" {
			var rows strings.Builder
			for _, raw := range dpReadJSONMap(env, filepath.Join(env.HNCDir, "data", "devices.json")) {
				d := raw.(map[string]any)
				if d["rx_bytes"] != nil && d["tx_bytes"] != nil {
					fmt.Fprintf(&rows, "%s %s %s\n", d["ip"], dpJSONString(d["rx_bytes"]), dpJSONString(d["tx_bytes"]))
				}
			}
			return rows.String(), nil
		}
		return run(ctx, cmd, args...)
	}
}

func TestEvidenceAlignedCoverage(t *testing.T) {
	for _, tc := range []struct {
		name               string
		rx, tx, qDown, qUp int
		stale, missing     bool
		verdict, dir       string
	}{
		{"late-down", 0, 1000000, 0, 1000000, true, false, "hit", ""},
		{"late-up", 1000000, 0, 1000000, 0, true, false, "hit", ""},
		{"late-only", 0, 0, 0, 1000000, true, true, "hit", ""},
		{"below-min", 65535, 0, 2048, 0, false, false, "hit", ""},
		{"min", 65536, 0, 2048, 0, false, false, "bypass", "下行"},
		{"exact30", 0, 100000, 0, 30000, false, false, "hit", ""},
		{"below30", 0, 100000, 0, 29999, false, false, "bypass", "上行"},
		{"real-low", 0, 524288, 0, 4096, false, false, "bypass", "上行"},
		{"opposite-large", 2000000, 524288, 2000000, 4096, false, false, "bypass", "上行"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEvidenceFixture()
			f.rules = strings.Replace(f.rules, "\"down_mbps\":5", "\"down_mbps\":5,\"up_mbps\":2", 1)
			f.up["1:16"] = TCClassStats{ClassID: "1:16", ParentID: "1:1", SentBytes: 3000, CeilKbps: 2000}
			run := f.env.RunCmd
			rx, tx := 1000000, 1000000
			f.env.RunCmd = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "sh" && len(args) == 2 && args[1] == "stats_all" {
					if tc.missing {
						return "", os.ErrPermission
					}
					return fmt.Sprintf("192.168.43.5 %d %d\n", rx, tx), nil
				}
				return run(ctx, name, args...)
			}
			f.sample(t, "idle", "baseline")
			rx += tc.rx
			tx += tc.tx
			if tc.stale {
				// 前一方向刚完成，异步设备表这时才发布那一段累计。
				if tc.qDown > 0 {
					f.setBytes(rx, tx+48000000)
				} else {
					f.setBytes(rx+48000000, tx)
				}
			} else {
				f.setBytes(rx, tx)
			}
			d, u := f.down["1:16"], f.up["1:16"]
			d.SentBytes += uint64(tc.qDown)
			u.SentBytes += uint64(tc.qUp)
			f.down["1:16"], f.up["1:16"] = d, u
			code := ""
			if tc.verdict == "bypass" {
				code = "hw_offload_bypass"
			}
			got := f.sample(t, tc.verdict, code)
			if got.CoveragePending != tc.missing || got.CoverageDirection != tc.dir || got.DownDeltaBytes != uint64(tc.qDown) || got.UpDeltaBytes != uint64(tc.qUp) || got.DevDeltaBytes != uint64(tc.rx+tc.tx) {
				t.Fatalf("错误覆盖率证据 %+v", got)
			}
		})
	}
}

func TestEvidenceCounterGenerationAndBounds(t *testing.T) {
	now := time.Unix(1763600200, 0)
	store := newDPVerifySnapshotStore()
	sample := func(device, before, after uint64) dpCoverage {
		t.Helper()
		now = now.Add(time.Second)
		frame := store.startFrame(now, false)
		defer store.commitFrame(frame)
		data := &dpCoverageFrame{started: now, finished: now.Add(time.Millisecond), byIP: map[string][2]uint64{"192.168.43.5": {device, 0}}, down: map[string]TCClassStats{"1:16": {SentBytes: after}}}
		return data.observe(frame, "wlan2/5", "192.168.43.5", "1:16", false, TCClassStats{SentBytes: before}, true)
	}
	if sample(1000000, 30000, 30010).ready || sample(1100000, 59999, 60001).ready {
		t.Fatal("跨越阈值只能显示待定")
	}
	if d := sample(1200000, 60999, 61000); !d.ready || !d.low {
		t.Fatalf("低覆盖未识别 %+v", d)
	}
	if sample(0, 61001, 61001).ready || sample(1000000, 0, 0).ready {
		t.Fatal("设备或队列回退必须更换基线")
	}
	if d := sample(2000000, 1000, 2000); !d.ready || !d.low {
		t.Fatalf("重置后未恢复 %+v", d)
	}
	for _, raw := range []string{"192.168.43.1 1 2\n192.168.43.1 2 3", "192.168.43.1 3 -1", "bad 4 8"} {
		if dpCounterRows(raw) != nil {
			t.Fatalf("错误计数行 %q 被采信", raw)
		}
	}
}

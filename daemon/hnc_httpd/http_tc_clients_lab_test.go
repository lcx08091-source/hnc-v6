//go:build linux && hnc_kernel_vm

package main

import (
	"context"
	"testing"
	"time"
)

// 两个客户端共用 wlan2 和 ifb0。上游到客户端是下载，反向是上传。
func labTwoClients(t *testing.T, ctx context.Context, act func(string, ...string) actionResp) {
	const otherMAC = "02:5a:00:00:00:06"
	clients := [2]struct{ name, class string }{{"peer", "1:5"}, {"peer2", "1:6"}}
	// 每项依次为两个设备的实际 HTB 字节速率，MB 采用十进制。
	sides := []struct {
		kind, dev string
		want      [2]uint64
	}{
		{"down", "wlan2", [2]uint64{1_000_000, 250_000}},
		{"up", "ifb0", [2]uint64{1_500_000, 125_000}},
	}
	unlimited := func(i int) {
		t.Helper()
		for _, side := range sides {
			got, _ := labWANFor(t, ctx, clients[i].name, side.kind)
			if got < max(4, 1.2*float64(side.want[i])*8/1e6) {
				t.Fatalf("%s %s 无限速带宽不足 %.3f Mbps", clients[i].name, side.kind, got)
			}
		}
	}
	unlimited(0)
	unlimited(1)
	act("rule_set", "mac", labMAC, "rate_down", "8mbit", "rate_up", "12mbit")
	act("rule_set", "mac", otherMAC, "rate_down", "2mbit", "rate_up", "1mbit")
	for _, side := range sides {
		var before [2]uint64
		var span [2]time.Duration
		for i, client := range clients {
			before[i] = labHTBBytes(t, side.dev, client.class, side.want[i])
		}
		start := time.Now()
		ok := t.Run(side.kind, func(t *testing.T) {
			for i, client := range clients {
				t.Run(client.name, func(t *testing.T) {
					t.Parallel()
					got, elapsed := labWANFor(t, ctx, client.name, side.kind+"-steady")
					span[i] = elapsed
					want := float64(side.want[i]) * 8 / 1e6
					t.Logf("CLIENT %s %s %.3f/%.3f Mbps error=%+.2f%%", client.name, side.kind, got, want, (got/want-1)*100)
					if got < .9*want || got > 1.1*want {
						t.Fatal("实测速率偏差超过 10%")
					}
				})
			}
		})
		if !ok {
			t.FailNow()
		}
		// 两个测量窗口都在这一总区间内。减去含启动、预热的总时长可得重叠下限。
		overlap := span[0] + span[1] - time.Since(start)
		t.Logf("CLIENTS %s receiver overlap >= %s", side.kind, overlap)
		if overlap < 30*time.Second {
			t.Fatal("稳态并发区间不足 30 秒")
		}
		for i, client := range clients {
			after := labHTBBytes(t, side.dev, client.class, side.want[i])
			payload := 44 * side.want[i] // 4 秒预热与 40 秒测量的有效载荷。
			if after < before[i]+payload || after > before[i]+payload*11/10 {
				t.Fatalf("%s %s 目标类计数与有效载荷不匹配 before=%d after=%d payload=%d", client.name, side.kind, before[i], after, payload)
			}
			count := after - before[i]
			t.Logf("COUNT %s %s payload=%d htb=%d overhead=%.2f%%", client.name, side.kind, payload, count, 100*float64(count-payload)/float64(payload))
		}
	}

	act("delay_set", "mac", otherMAC, "delay_ms", "0", "jitter_ms", "0", "loss_pct", "100")
	drops := labLossDrops(t, ctx, "1:6")
	labWANFor(t, ctx, "peer2", "loss")
	labWANFor(t, ctx, "peer", "rtt")
	after := labLossDrops(t, ctx, "1:6")
	t.Logf("NETEM 1:6 100%% loss drops=%d -> %d", drops, after)
	if after < drops+9 {
		t.Fatal("第二台设备未证实九次丢弃")
	}
	act("delay_clear", "mac", otherMAC)
	labWANFor(t, ctx, "peer2", "rtt")

	act("rule_clear", "mac", labMAC)
	unlimited(0)
	for _, side := range sides {
		labHTBBytes(t, side.dev, "1:5", 0)
		before := labHTBBytes(t, side.dev, "1:6", side.want[1])
		got, _ := labWANFor(t, ctx, "peer2", side.kind)
		want := float64(side.want[1]) * 8 / 1e6
		if got < .7*want || got > 1.15*want || labHTBBytes(t, side.dev, "1:6", side.want[1]) <= before {
			t.Fatalf("撤销第一台后第二台 %s 限速异常 %.3f Mbps", side.kind, got)
		}
	}
	act("rule_clear", "mac", otherMAC)
	for _, side := range sides {
		labHTBBytes(t, side.dev, "1:6", 0)
	}
	unlimited(1)
}

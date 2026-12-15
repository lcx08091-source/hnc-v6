//go:build linux && hnc_kernel_vm

package main

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 只从 TestHTTPTCKernel 的专用来宾进入。分别核对下行、上行计数，
// 一次 ping 必须往返两次，不能拿 ping 的丢包率充当单向概率。
func labNetemDistribution620(t *testing.T, ctx context.Context, act func(string, ...string) actionResp) {
	requireHTTPLab(t)
	command := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
		return string(out)
	}
	measure := func(phase string, count int) []float64 {
		t.Helper()
		raw := command("ip", "netns", "exec", "upstream", "ping", "-n", "-c", strconv.Itoa(count), "-i", "0.02", "-W", "2", "192.168.43.5")
		var times []float64
		for _, line := range strings.Split(raw, "\n") {
			if s, ok := strings.CutPrefix(line, "64 bytes from 192.168.43.5:"); ok {
				_, value, found := strings.Cut(s, "time=")
				var ms float64
				if n, err := fmt.Sscanf(value, "%f ms", &ms); !found || n != 1 || err != nil || ms < 0 {
					t.Fatalf("unexpected ping: %s", line)
				}
				times = append(times, ms)
			}
		}
		if len(times) == 0 || !strings.Contains(raw, fmt.Sprintf("%d packets transmitted, %d received", count, len(times))) {
			t.Fatalf("incomplete ping summary %s", raw)
		}
		sort.Float64s(times)
		n := len(times)
		t.Logf("%s replies=%d/%d RTT ms p10=%.2f median=%.2f p90=%.2f", phase, n, count, times[n/10], times[n/2], times[9*n/10])
		return times
	}
	drops := func(dev string) int {
		t.Helper()
		raw := command("tc", "-s", "qdisc", "show", "dev", dev)
		found := false
		for _, line := range strings.Split(raw, "\n") {
			if strings.HasPrefix(line, "qdisc ") {
				found = strings.HasPrefix(line, "qdisc netem ") && strings.Contains(line, "parent 1:5 ") && strings.Contains(line, "12.5%")
				if found {
					t.Logf("%s %s", dev, line)
				}
			} else if found {
				if _, value, ok := strings.Cut(line, "(dropped "); ok {
					var d int
					if n, err := fmt.Sscanf(value, "%d", &d); n == 1 && err == nil {
						return d
					}
				}
			}
		}
		t.Fatalf("no netem loss counter on %s: %s", dev, raw)
		return -1
	}
	act("rule_set", "rate_down", "2mbit", "rate_up", "1mbit")
	fixed := func(label string, count int) []float64 {
		t.Helper()
		samples := measure(label, count)
		if len(samples) != count {
			t.Fatalf("%s unexpected loss", label)
		}
		return samples
	}
	base := fixed("baseline", 40)[20]
	act("delay_set", "delay_ms", "120", "jitter_ms", "20", "loss_pct", "0")
	for _, dev := range []string{"wlan2", "ifb0"} {
		raw := command("tc", "qdisc", "show", "dev", dev)
		var handle string
		for _, line := range strings.Split(raw, "\n") {
			if strings.HasPrefix(line, "qdisc netem ") && strings.Contains(line, "parent 1:5 ") {
				t.Logf("%s %s", dev, line)
				handle = strings.Fields(line)[2]
			}
		}
		if handle == "" || !labDelayMatched(raw, handle, 20*time.Millisecond) {
			t.Fatalf("unexpected 60ms/20ms leaf: %s", raw)
		}
	}
	j := fixed("jitter", 150)
	// 看中位数和低分位。只有正向调度噪声不能使 120ms 固定延迟提前到达。
	if m := j[75] - base; m < 90 || m > 155 || j[15] >= 115 || j[135]-j[15] < 20 {
		t.Fatalf("no evidence for 120ms RTT with per-direction jitter: %v", j)
	}
	act("delay_set", "delay_ms", "0", "jitter_ms", "0", "loss_pct", "12.5")
	d0, u0 := drops("wlan2"), drops("ifb0")
	const count = 1200
	n := len(measure("loss", count))
	d, u := drops("wlan2")-d0, drops("ifb0")-u0
	t.Logf("loss down=%d/%d up=%d/%d roundtrip=%d/%d", d, count, u, count-d, count-n, count)
	// 内核随机，单向期望 12.5%，往返期望 23.4375%。先核对丢弃总数，再核对两侧比例。
	inRange := func(k, total int) bool { return total > 0 && 1000*k >= 75*total && 1000*k <= 175*total }
	if d+u != count-n || !inRange(d, count) || !inRange(u, count-d) || n < 840 || n > 996 {
		t.Fatal("loss or direction mismatch")
	}
	act("delay_clear")
	if fixed("cleared", 40)[20] > base+30 {
		t.Fatal("delay remains after clear")
	}
	act("rule_clear")
}

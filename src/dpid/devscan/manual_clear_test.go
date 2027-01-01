package devscan

import (
	"testing"
	"time"
)

// IPv6 续期可以保持在线。没有 IPv4 时只能按 MAC 解析，不能复用已收回的旧地址。
func TestResolveClearedManualName(t *testing.T) {
	const ip = "192.168.43.101"
	for _, addr := range []string{ip, "fd98::20"} {
		t.Run(addr, func(t *testing.T) {
			tb := newTestTable()
			tb.Quiet = func() bool { return true }
			tb.Apply(ev(7, macB, ip, nudReachable, false), t0)
			if addr != ip {
				tb.FullSync(nil, t0.Add(5*time.Second))
			}
			tb.Fast = func(string) (string, string) { return "00000002", "mac" }
			for i := 1; i <= 5; i++ {
				at := t0.Add(time.Duration(40*i) * time.Second)
				tb.Apply(ev(7, macB, addr, nudReachable, false), at)
				tb.EvictOffline(at)
			}
			now := t0.Add(202 * time.Second)
			if d := jsonRender(t, tb)[macB]; d.Hostname != "00000002" || d.HostnameSrc == "manual" {
				t.Errorf("旧备注尚未撤下 %v", d)
			}
			job, ok := tb.PendingResolution(now)
			wantIP := ip
			if addr != ip {
				wantIP = ""
			}
			if !ok || job.MAC != macB || job.IP != wantIP {
				t.Fatalf("没有安全的重解析任务 %v %v", job, ok)
			}
			if _, ok := tb.CommitResolution(job, "Tablet", "dhcp", now); !ok {
				t.Fatal("重解析未被接纳")
			}
			if d := jsonRender(t, tb)[macB]; d.Hostname != "Tablet" || d.HostnameSrc != "dhcp" || tb.HasPending() {
				t.Fatal(d)
			}
		})
	}
}

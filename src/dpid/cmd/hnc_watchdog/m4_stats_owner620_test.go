package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
)

func TestM4Stats620AddressOwnership(t *testing.T) {
	const a, b, ip = "02:5a:00:00:00:01", "02:5a:00:00:00:02", "192.168.43.101"
	for _, scenario := range []string{"transfer", "reconnect", "same", "refreshFailed"} {
		t.Run(scenario, func(t *testing.T) {
			m4TestEnv(t)
			r := newStubM4Runner("wlan2")
			base := time.Now()
			put := func(mac string, state uint16, dt time.Duration) {
				t.Helper()
				if !r.table.Apply(neigh.Entry{MAC: mac, IP: net.ParseIP(ip), IfIndex: 7, State: state}, base.Add(dt)) {
					t.Fatal("意外丢弃观测")
				}
			}
			put(a, neigh.NUDReachable, 0)
			n := 0
			r.statsFn = func() (map[string][2]int64, error) {
				n++
				if n == 2 && scenario == "refreshFailed" {
					return nil, os.ErrPermission
				}
				return map[string][2]int64{ip: {int64(700 * n), int64(900 * n)}}, nil
			}
			var at time.Time
			var stats map[string][2]int64
			var last []byte
			write := func(force bool) map[string]devscan.Device {
				t.Helper()
				var err error
				last, err = r.writeOutErr(last, &at, &stats, force)
				if err != nil {
					t.Fatal(err)
				}
				var devices map[string]devscan.Device
				if err = json.Unmarshal(last, &devices); err != nil {
					t.Fatal(err)
				}
				return devices
			}
			if d := write(true)[a]; d.RXBytes != 700 || d.TXBytes != 900 {
				t.Fatalf("首次统计不匹配 %+v", d)
			}
			owner := b
			switch scenario {
			case "reconnect":
				put(a, neigh.NUDFailed, time.Second)
				owner = a
			case "same":
				owner = a
			}
			put(owner, neigh.NUDReachable, 2*time.Second)
			d := write(scenario == "refreshFailed")[owner]
			if scenario == "same" {
				if n != 1 || d.RXBytes != 700 || d.TXBytes != 900 {
					t.Fatalf("同一归属的重复事件破坏了统计缓存 %+v 调用=%d", d, n)
				}
				return
			}
			if d.IP != ip || d.RXBytes == 700 || d.TXBytes == 900 {
				t.Errorf("旧设备统计被带给新归属 %+v", d)
			}
			if n > 1 && scenario != "refreshFailed" {
				t.Error("切换导致五秒缓存期内额外调用")
			}
			d = write(true)[owner]
			if d.RXBytes != int64(700*n) || d.TXBytes != int64(900*n) {
				t.Errorf("下一次成功采样未恢复 %+v", d)
			}
		})
	}
}

func TestM4Stats620NoStaleDiskFallback(t *testing.T) {
	m4TestEnv(t)
	const a, b, ip = "02:5a:00:00:00:01", "02:5a:00:00:00:02", "192.168.43.101"
	r := newM4GoRunner("wlan2")
	r.table.Apply(neigh.Entry{IfIndex: 7, MAC: b, IP: net.ParseIP(ip), State: neigh.NUDReachable}, time.Now())
	if err := os.WriteFile(m4DevicesJSON, []byte(`{"`+a+`":{"ip":"`+ip+`"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m4StatsV6Retired, []byte(a+" 700 900\n"+b+" 80 90\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m4IptablesExecFn = func(_ context.Context, bin string, args ...string) (string, string, int, error) {
		if strings.HasSuffix(bin, "ip6tables") {
			return "3 15 RETURN all -- * * ::/0 ::/0 MAC " + a + "\n4 17 RETURN all -- * * ::/0 ::/0 MAC " + b + "\n", "", 0, nil
		}
		return "Chain HNC_STATS (1 references)\n pkts bytes target prot opt in out source destination\n", "", 0, nil
	}
	got, err := r.collectStats()
	if err != nil {
		t.Fatal(err)
	}
	if got[ip] != [2]int64{80, 107} {
		t.Fatalf("磁盘旧设备的 IPv6 流量混入当前设备 %v", got)
	}
}

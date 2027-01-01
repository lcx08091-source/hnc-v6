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

func TestM4StatsFallbackLeaseChange(t *testing.T) {
	const a, b, ip = "02:5a:00:00:00:01", "02:5a:00:00:00:02", "192.168.43.101"
	for _, source := range []string{"flat", "json"} {
		t.Run(source, func(t *testing.T) {
			dir := m4TestEnv(t)
			t.Setenv("STATS_ALL_CMD", "")
			r := newStubM4Runner("wlan2")
			r.statsCmdFn = r.collectStats
			var w m4DeviceWrites
			apply := func(mac string, at time.Time) {
				r.table.Apply(neigh.Entry{IfIndex: 7, MAC: mac, IP: net.ParseIP(ip), State: neigh.NUDReachable}, at)
			}
			now := time.Now()
			apply(a, now)
			if !w.publish(r, true) {
				t.Fatal("未发布旧归属")
			}
			if source == "json" {
				if err := os.Remove(m4DevicesFlat); err != nil {
					t.Fatal(err)
				}
			}
			// 与管理脚本相同，按已落盘的名册把 MAC 对应的 IPv6 字节归到 IPv4。
			iptablesMgrPath = dir + "/fallback"
			script := `file="` + m4DevicesFlat + `"
[ -s "$file" ] || file="` + m4DevicesJSON + `"
if grep -q "` + a + `" "$file"; then
  echo "` + ip + ` 810 920 10 20 800 900 0 0"
else
  echo "` + ip + ` 13 24 10 20 3 4 0 0"
fi
`
			if err := os.WriteFile(iptablesMgrPath, []byte(script), 0600); err != nil {
				t.Fatal(err)
			}
			apply(b, now.Add(time.Second))
			for i := range 2 {
				if !w.publish(r, true) {
					t.Fatal("未发布新归属")
				}
				var rows map[string]struct {
					IP    string `json:"ip"`
					RX    *int   `json:"rx_bytes"`
					TX    *int   `json:"tx_bytes"`
					Carry [4]int `json:"stats_carry"`
				}
				if err := json.Unmarshal(w.lastWritten, &rows); err != nil {
					t.Fatal(err)
				}
				d := rows[b]
				if d.IP != ip || i == 0 && (d.RX != nil || d.TX != nil) || i == 1 && (d.RX == nil || *d.RX != 13 || d.TX == nil || *d.TX != 24 || d.Carry != [4]int{}) {
					t.Errorf("换主后第 %d 次读数归属错误 %s", i+1, w.lastWritten)
				}
			}
		})
	}
}

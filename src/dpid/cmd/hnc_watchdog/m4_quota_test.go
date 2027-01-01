package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/neigh"
)

// 看门狗的轮询比计费快。验证先见到复位、恢复到旧值后才被控制器读到的情形。
func TestM4FamilyCounters(t *testing.T) {
	m4TestEnv(t)
	t.Setenv("STATS_ALL_CMD", "")
	const ip, mac = "192.168.43.101", "02:5a:00:00:00:01"
	r := newStubM4Runner("wlan2")
	r.statsCmdFn = r.collectStats
	r.table.Apply(neigh.Entry{IfIndex: 7, IP: net.ParseIP(ip), MAC: mac, State: neigh.NUDReachable}, time.Now())
	if err := os.WriteFile(m4StatsV6Map, []byte("2001:db8::1 "+mac+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m4StatsV6Retired, []byte(mac+" 5 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var v4, v6 int
	m4IptablesExecFn = func(_ context.Context, name string, args ...string) (string, string, int, error) {
		if name == "iptables" {
			return fmt.Sprintf("1 20 RETURN all -- * * %s 0.0.0.0/0\n1 %d RETURN all -- * * 0.0.0.0/0 %s\n", ip, v4, ip), "", 0, nil
		}
		return fmt.Sprintf("1 12 RETURN all -- * * ::/0 ::/0 MAC %s\n1 %d RETURN all -- * * ::/0 2001:db8::1/128\n", mac, v6), "", 0, nil
	}
	var at time.Time
	var last []byte
	var stats map[string][2]int64
	var binding string
	for _, pair := range [][3]int{{600, 200, 0}, {600, 0, 200}, {600, 250, 200}, {600, 250, 200}} {
		v4, v6 = pair[0], pair[1]
		var err error
		if last, err = r.writeOutErr(last, &at, &stats, true); err != nil {
			t.Fatal(err)
		}
		var devices map[string]struct {
			Binding string `json:"stats_binding"`
			Counts  [4]int `json:"stats_families"`
			Carry   [4]int `json:"stats_carry"`
			RX      int    `json:"rx_bytes"`
			TX      int    `json:"tx_bytes"`
		}
		if err = json.Unmarshal(last, &devices); err != nil {
			t.Fatal(err)
		}
		d := devices[mac]
		if d.Binding == "" || binding != "" && binding != d.Binding || d.Counts != [4]int{v4, 20, v6 + 5, 12} || d.Carry != [4]int{0, 0, pair[2], 0} || d.RX != v4+v6+5 || d.TX != 32 {
			t.Fatalf("分族计数或复位结转错误 %+v，快照 %s", pair, last)
		}
		binding = d.Binding
	}
}

func TestM4QuotaCachedObservation(t *testing.T) {
	m4TestEnv(t)
	r := newStubM4Runner("wlan2")
	const ip, mac = "192.168.43.101", "aa:bb:cc:dd:ee:01"
	entry := neigh.Entry{IfIndex: 7, IP: net.ParseIP(ip), MAC: mac, State: neigh.NUDReachable}
	start := time.Date(2026, 11, 30, 23, 46, 1, 0, time.UTC)
	var at time.Time
	var last []byte
	var stats map[string][2]int64
	for i, sample := range []struct {
		since time.Duration
		rx    int64
		fail  bool
	}{
		{0, 2 << 20, false},
		{13 * time.Minute, 2 << 20, true},
		{14 * time.Minute, 11 << 20, false},
	} {
		when := start.Add(sample.since)
		r.table.Apply(entry, when)
		r.statsFn = func() (map[string][2]int64, error) {
			if sample.fail {
				return nil, os.ErrPermission
			}
			return map[string][2]int64{ip: {sample.rx, 0}}, nil
		}
		var err error
		last, err = r.writeOutErr(last, &at, &stats, true)
		if err != nil {
			t.Fatal(err)
		}
		var devices map[string]struct {
			RX     int64 `json:"rx_bytes"`
			Seen   int64 `json:"last_seen"`
			Cached bool  `json:"stats_cached"`
		}
		if err := json.Unmarshal(last, &devices); err != nil {
			t.Fatal(err)
		}
		d := devices[mac]
		t.Logf("采样 %d %s", i, last)
		if d.RX != sample.rx || d.Seen != when.Unix() || d.Cached != sample.fail {
			t.Errorf("采样 %d 设备活动与计数有效性不符 %+v", i, d)
		}
	}

	// 停机时不会再启动外部读取，末次写盘也不能让过期累计变成新读数。
	var cancel context.CancelFunc
	r.stopCtx, cancel = context.WithCancel(context.Background())
	cancel()
	at = at.Add(-m4StatsTTL)
	r.statsFn = func() (map[string][2]int64, error) {
		t.Fatal("停机期间重新采样")
		return nil, nil
	}
	b, err := r.writeOutErr(last, &at, &stats, false)
	var saved map[string]map[string]any
	if err != nil || json.Unmarshal(b, &saved) != nil || saved[mac]["stats_cached"] != true || saved[mac]["rx_bytes"] != float64(11<<20) {
		t.Fatalf("停机写盘未标出缓存计数 %s %v", b, err)
	}
}

func TestM4QuotaRepublishedMidnight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m4TestEnv(t)
		r := newStubM4Runner("wlan2")
		const ip, mac = "192.168.43.101", "aa:bb:cc:dd:ee:01"
		entry := neigh.Entry{IfIndex: 7, IP: net.ParseIP(ip), MAC: mac, State: neigh.NUDReachable}
		var at time.Time
		var last []byte
		var stats map[string][2]int64
		n := 0
		r.statsFn = func() (map[string][2]int64, error) {
			rx := []int64{2, 11, 14}[n]
			n++
			return map[string][2]int64{ip: {rx << 20, 0}}, nil
		}
		time.Sleep(time.Date(2026, 11, 30, 23, 59, 1, 0, time.UTC).Sub(time.Now()))
		for i, delay := range []time.Duration{0, 57 * time.Second, 3 * time.Second, 5 * time.Second} {
			time.Sleep(delay)
			r.table.Apply(entry, time.Now())
			var err error
			last, err = r.writeOutErr(last, &at, &stats, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("重发 %d %s", i, last)
			var rows map[string]struct {
				Seen int64 `json:"last_seen"`
				At   int64 `json:"stats_at_ms"`
				RX   int64 `json:"rx_bytes"`
			}
			if err := json.Unmarshal(last, &rows); err != nil {
				t.Fatal(err)
			}
			row := rows[mac]
			if n != []int{1, 2, 2, 3}[i] || row.Seen != time.Now().Unix() || row.RX != []int64{2, 11, 11, 14}[i]<<20 ||
				i == 2 && row.At != at.UnixMilli() || i != 2 && row.At != 0 {
				t.Errorf("第 %d 帧读取 %d 次，采样 %d，设备 %+v", i, n, at.UnixMilli(), row)
			}
		}
	})
}

// 同一设备可有多个活动 /128。清零、结转和继续增长可发生在同一轮。
func TestM4StatsIndependentIPv6Counters(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		a, b, retired, retiredTX int
		carry                    [4]int
	}{
		{"设备总数回落", 20, 2100, 300, 100, [4]int{0, 0, 1000, 0}},
		{"设备总数增长", 20, 3500, 300, 100, [4]int{0, 0, 1000, 0}},
		{"首地址退役且另一地址复位", -1, 100, 1300, 100, [4]int{0, 0, 2000, 0}},
		{"首地址正常退役", -1, 2200, 1400, 100, [4]int{}},
		{"仅退役表归零", 1010, 2020, 0, 0, [4]int{0, 0, 300, 100}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m4TestEnv(t)
			t.Setenv("STATS_ALL_CMD", "")
			const ip, mac = "192.168.43.101", "02:5a:00:00:00:01"
			r := newStubM4Runner("wlan2")
			r.statsCmdFn = r.collectStats
			r.table.Apply(neigh.Entry{IfIndex: 7, IP: net.ParseIP(ip), MAC: mac, State: neigh.NUDReachable}, time.Now())
			var chain string
			m4IptablesExecFn = func(_ context.Context, name string, _ ...string) (string, string, int, error) {
				if name == "iptables" {
					return "1 25 RETURN all -- * * 0.0.0.0/0 " + ip + "\n1 50 RETURN all -- * * " + ip + " 0.0.0.0/0\n", "", 0, nil
				}
				return chain, "", 0, nil
			}
			var w m4DeviceWrites
			check := func(a, b, ret, retTX int, want [4]int) {
				t.Helper()
				mapping := "2001:db8::2 " + mac + "\n"
				chain = fmt.Sprintf("1 800 RETURN all -- * * ::/0 ::/0 MAC %s\n1 %d RETURN all -- * * ::/0 2001:db8::2/128\n", mac, b)
				if a >= 0 {
					mapping += "2001:db8::1 " + mac + "\n"
					chain += fmt.Sprintf("1 %d RETURN all -- * * ::/0 2001:db8::1/128\n", a)
				}
				if err := os.WriteFile(m4StatsV6Map, []byte(mapping), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(m4StatsV6Retired, fmt.Appendf(nil, "%s %d %d\n", mac, ret, retTX), 0600); err != nil {
					t.Fatal(err)
				}
				if !w.publish(r, true) {
					t.Fatal("写盘失败")
				}
				var rows map[string]struct {
					RX    int    `json:"rx_bytes"`
					TX    int    `json:"tx_bytes"`
					Carry [4]int `json:"stats_carry"`
				}
				if err := json.Unmarshal(w.lastWritten, &rows); err != nil {
					t.Fatal(err)
				}
				if row := rows[mac]; row.Carry != want || row.RX != 25+max(a, 0)+b+ret || row.TX != 50+800+retTX {
					t.Fatalf("结转应为 %v，实际收发和结转 %+v", want, row)
				}
			}
			check(1000, 2000, 300, 100, [4]int{})
			for range 2 {
				check(tc.a, tc.b, tc.retired, tc.retiredTX, tc.carry)
			}
		})
	}
}

func TestM4StatsMissingRuleThenRecovery(t *testing.T) {
	const a, b = "02:5a:00:00:00:01", "02:5a:00:00:00:02"
	const ipA, ipB = "192.168.43.101", "192.168.43.102"
	const header = "Chain HNC_STATS (1 references)\n pkts bytes target prot opt in out source destination\n"
	for _, missing := range []string{"v4rx", "v4tx", "v6rx", "v6tx", "v4", "v6", "all"} {
		t.Run(missing, func(t *testing.T) {
			m4TestEnv(t)
			t.Setenv("STATS_ALL_CMD", "")
			r := newStubM4Runner("wlan2")
			r.statsCmdFn = r.collectStats
			for mac, ip := range map[string]string{a: ipA, b: ipB} {
				r.table.Apply(neigh.Entry{IfIndex: 7, IP: net.ParseIP(ip), MAC: mac, State: neigh.NUDReachable}, time.Now())
			}
			if err := os.WriteFile(m4StatsV6Map, []byte("2001:db8::1 "+a+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(m4StatsV6Retired, nil, 0600); err != nil {
				t.Fatal(err)
			}
			var w m4DeviceWrites
			for i := range 3 {
				keep := func(kind, rule string) string {
					if i == 1 && (missing == "all" || missing == kind || missing == kind[:2]) {
						return ""
					}
					return rule + "\n"
				}
				m4IptablesExecFn = func(_ context.Context, name string, _ ...string) (string, string, int, error) {
					if name == "iptables" {
						return header + keep("v4rx", "1 11 RETURN all -- * * 0.0.0.0/0 "+ipA) + keep("v4tx", "1 22 RETURN all -- * * "+ipA+" 0.0.0.0/0") +
							fmt.Sprintf("1 %d RETURN all -- * * 0.0.0.0/0 %s\n1 80 RETURN all -- * * %s 0.0.0.0/0\n", 70+i, ipB, ipB), "", 0, nil
					}
					return header + keep("v6rx", "1 33 RETURN all -- * * ::/0 2001:db8::1/128") + keep("v6tx", "1 44 RETURN all -- * * ::/0 ::/0 MAC "+a) +
						"1 90 RETURN all -- * * ::/0 ::/0 MAC " + b + "\n", "", 0, nil
				}
				if !w.publish(r, true) {
					t.Fatal("写盘失败")
				}
				var rows map[string]struct {
					RX     int    `json:"rx_bytes"`
					TX     int    `json:"tx_bytes"`
					Cached bool   `json:"stats_cached"`
					Carry  [4]int `json:"stats_carry"`
				}
				if err := json.Unmarshal(w.lastWritten, &rows); err != nil {
					t.Fatal(err)
				}
				if d := rows[a]; d.RX != 44 || d.TX != 66 || d.Cached != (i == 1) || d.Carry != [4]int{} {
					t.Errorf("第%d次读取将规则缺口当成真实复位 %+v", i+1, d)
				}
				if d := rows[b]; d.RX != 70+i || d.TX != 170 || d.Cached {
					t.Errorf("第%d次读取误丢完整设备 %+v", i+1, d)
				}
			}
		})
	}
}

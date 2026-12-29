package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
)

// 使用真实的订阅循环、写者和两份磁盘快照，邻居和采样来自内存。
func TestM4Address650Republish(t *testing.T) {
	t.Run("完整复核", func(t *testing.T) { verifyAddressPublication650(t, nil) })
	t.Run("复核失败后手动刷新", func(t *testing.T) { verifyAddressPublication650(t, os.ErrPermission) })
}

func verifyAddressPublication650(t *testing.T, checkErr error) {
	t.Helper()
	const mac, ip = "02:5a:00:00:00:01", "192.168.43.101"
	e := neigh.Entry{IfIndex: 7, MAC: mac, IP: net.ParseIP(ip), State: neigh.NUDReachable}
	src := newScriptedNeighSource(4)
	var scans atomic.Int32
	r := newBeta1TestRunner(t, 7, func() (m4NeighSource, error) { return src, nil }, func(int) ([]neigh.Entry, error) {
		switch scans.Add(1) {
		case 1:
			return []neigh.Entry{e}, nil
		case 2:
			return nil, checkErr
		}
		return nil, nil
	})
	var samples atomic.Int32
	r.statsFn = func() (map[string][2]int64, error) {
		if samples.Add(1) != 1 {
			return nil, os.ErrPermission
		}
		return map[string][2]int64{ip: {700, 900}}, nil
	}
	r.start()
	defer stopRunner(t, r)
	wait := func(addr string, measured bool) int64 {
		t.Helper()
		var rows map[string]struct {
			MAC, IP, Hostname string
			LastSeen          int64  `json:"last_seen"`
			RX                *int64 `json:"rx_bytes"`
			TX                *int64 `json:"tx_bytes"`
		}
		flat := ""
		if addr != "" {
			flat = mac + "\t" + addr + "\twlan2\n"
		}
		got, ok := waitDevices(t, 4*time.Second, func(s string) bool {
			if json.Unmarshal([]byte(s), &rows) != nil {
				return false
			}
			d := rows[mac]
			b, err := os.ReadFile(m4DevicesFlat)
			if d.MAC != mac || d.IP != addr || d.Hostname != "client" || d.LastSeen <= 0 || err != nil || string(b) != flat {
				return false
			}
			if measured {
				return d.RX != nil && *d.RX == 700 && d.TX != nil && *d.TX == 900
			}
			return d.RX == nil && d.TX == nil
		})
		if !ok {
			t.Fatalf("设备表与派生地址未同步，目标地址 %q 统计可用 %v 扫描 %d 次，实际 %s", addr, measured, scans.Load(), got)
		}
		return rows[mac].LastSeen
	}
	lastSeen := wait(ip, true)
	del := neigh.Entry{IfIndex: 7, IP: e.IP, Deleted: true, State: neigh.NUDStale}
	src.stepsCh <- scriptedStep{entries: []neigh.Entry{del, del}}
	wantScans := int32(2)
	if checkErr != nil {
		if _, ok := m4WaitCount(&scans, 1, 4*time.Second); !ok {
			t.Fatal("未触发删除复核")
		}
		if wait(ip, false) != lastSeen || len(r.table.SnapshotStatsOwners()) != 0 {
			t.Fatal("复核失败应保留展示地址，同时停止统计")
		}
		wantScans++
		if err := os.WriteFile(m4RefreshFile, []byte("address-check\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if wait("", false) != lastSeen || scans.Load() != wantScans || len(r.table.SnapshotStatsOwners()) != 0 {
		t.Fatalf("应合并复核且不刷新设备时刻，实际扫描 %d 次", scans.Load())
	}
	src.stepsCh <- scriptedStep{entries: []neigh.Entry{e}}
	wait(ip, false)
	if scans.Load() != wantScans || len(r.table.SnapshotStatsOwners()) != 1 {
		t.Fatal("重连后没有恢复归属，或多做了补扫")
	}
}

func TestM4Address650IncompleteRead(t *testing.T) {
	m4TestEnv(t)
	r := newStubM4Runner("wlan2")
	r.ifIndexFn = func(string) (int, error) { return 7, nil }
	r.syncIfaceIndex()
	const mac, ip = "02:5a:00:00:00:01", "192.168.43.101"
	now := time.Now()
	e := neigh.Entry{IfIndex: 7, MAC: mac, IP: net.ParseIP(ip), State: neigh.NUDReachable}
	r.table.Apply(e, now)
	check := func() {
		t.Helper()
		if idx, changed, err := r.syncNeighbors(now); err == nil || changed || idx != 0 || r.table.SnapshotMACIP()[mac] != ip {
			t.Fatalf("读取失败或接口换代误撤地址 idx=%d changed=%v err=%v", idx, changed, err)
		}
	}
	r.dumpIfFn = func(int) ([]neigh.Entry, error) {
		return []neigh.Entry{{IfIndex: 7, IP: e.IP, State: neigh.NUDFailed}}, os.ErrPermission
	}
	check()
	if len(r.table.SnapshotStatsOwners()) != 1 {
		t.Fatal("读取失败不应取消仍然有效的统计")
	}
	r.table.Apply(neigh.Entry{IfIndex: 7, IP: e.IP, Deleted: true}, now)
	check()
	if len(r.table.SnapshotStatsOwners()) != 0 || len(r.table.SnapshotStatsMACIP()) != 0 {
		t.Fatal("复核失败后恢复了旧地址统计")
	}
	r.ifIndexFn = func(string) (int, error) { return 0, os.ErrPermission }
	r.dumpIfFn = func(int) ([]neigh.Entry, error) { return nil, nil }
	check()
	r.ifIndexFn = func(string) (int, error) { return 7, nil }
	r.dumpIfFn = func(int) ([]neigh.Entry, error) {
		r.table.SetIface("wlan2", 8)
		e.IfIndex = 8
		r.table.Apply(e, now.Add(time.Second))
		return nil, nil
	}
	check()
}

func TestM4Address650DualStackAccounting(t *testing.T) {
	m4TestEnv(t)
	t.Setenv("STATS_ALL_CMD", "")
	const mac, ip = "02:5a:00:00:00:01", "192.168.43.101"
	const header = "Chain HNC_STATS (1 references)\n pkts bytes target prot opt in out source destination\n"
	m4IptablesExecFn = func(_ context.Context, name string, _ ...string) (string, string, int, error) {
		if name == "ip6tables" {
			return header + "1 77 RETURN all -- * * ::/0 ::/0 MAC " + mac + "\n", "", 0, nil
		}
		return header, "", 0, nil
	}
	r := newStubM4Runner("wlan2")
	now := time.Now()
	e := neigh.Entry{IfIndex: 7, MAC: mac, IP: net.ParseIP(ip), State: neigh.NUDReachable}
	for i, connected := range []bool{true, false, true} {
		e.Deleted = !connected
		r.table.Apply(e, now.Add(time.Duration(i)*time.Second))
		stats, err := r.collectStats()
		if err != nil || (connected && stats[ip][1] != 77) || (!connected && len(stats) != 0) {
			t.Fatalf("地址候选存在=%v，IPv6 归属异常 %v %v", connected, stats, err)
		}
	}
}

func TestM4Address650ARP(t *testing.T) {
	m4TestEnv(t)
	const header = "IP address HW type Flags HW address Mask Device\n"
	for _, data := range []string{
		"", "IP address\n", header + "192.168.43.101 0x1",
		header + "192.168.43.101 0x1 ? 02:5a:00:00:00:01 * wlan2\n",
		header + "192.168.43.101 0x1 0x2 ? * wlan2\n",
		header + "? 0x1 0x2 02:5a:00:00:00:01 * wlan2\n",
		header,
	} {
		if err := os.WriteFile(m4ProcNetARP, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if es, err := readProcNetARP(m4ProcNetARP, "wlan2", 7); len(es) != 0 || (err == nil) != (data == header) {
			t.Fatalf("ARP 读取不完整却被当作空表，或完整空表被拒绝 %q %v", data, err)
		}
	}
}

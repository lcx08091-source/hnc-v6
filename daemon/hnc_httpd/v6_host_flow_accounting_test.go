package main

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// 同一条反向连接以本机套接字或热点客户端为参照，计数器和速率必须一起换向。
// 套接字用文档网段地址，避免私网目标过滤掩盖反向匹配后的重复计数。
// 没有在线客户端时，按地址单查仍可使用已知热点网段的明细。
func TestScalpelFlowAccounting(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:88"
	for _, tc := range []struct {
		name, state         string
		online              bool
		wantCount, wantRows int
		wantMAC             string
		wantFreeze          int64
	}{
		{"online", "ACTIVE:wlan2", true, 1, 1, mac, 77},
		{"idle", "ACTIVE:wlan2", false, 0, 1, "", 0},
		{"off", "INACTIVE", false, 0, 0, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			proc, pkg := hostConnSetupFakeHostEnv(t, dir)
			writeFile(t, pkg, "com.tencent.mm 10245 0 /data/user/0/com.tencent.mm default 3003 0 1\n")
			writeFile(t, filepath.Join(proc, "tcp"), "0: 0C6433C6:C739 08080808:0035 01 00000003:00000004 00:00000000 00000000 10245 0 90002\n")
			writeFile(t, filepath.Join(dir, "run/hnc_state"), tc.state+"\n")
			writeFile(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"192.168.43.88","online":%t,"last_seen":%d}}`, mac, tc.online, time.Now().Unix()))
			t.Cleanup(func() {
				simStores.Delete(dir)
				clearSampleStores(dir)
			})
			s := &server{hncDir: dir, jsonCache: newJSONFileCache()}

			t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "ct"))
			t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "acct"))
			snap := &ctSnapshot{
				readable: true,
				entries: []ctEntry{
					{Proto: "tcp", Src: "8.8.8.8", Sport: 53, Dst: "198.51.100.12", Dport: 51001, UpB: 18000, DnB: 9000, TTL: 300, State: "SYN_SENT", Unrepl: true},
					{Proto: "tcp", Src: "1.1.1.1", Sport: 443, Dst: "192.168.43.88", Dport: 55124, UpB: 4096, DnB: 1024},
					{Proto: "tcp", Src: "198.51.100.12", Sport: 51002, Dst: "198.51.100.13", Dport: 32100, UpB: 31, DnB: 47, State: "TIME_WAIT"},
				},
				upBps: map[string]float64{"tcp|8.8.8.8|53|198.51.100.12|51001": 128, "tcp|1.1.1.1|443|192.168.43.88|55124": 256},
				dnBps: map[string]float64{"tcp|8.8.8.8|53|198.51.100.12|51001": 64, "tcp|1.1.1.1|443|192.168.43.88|55124": 32},
			}
			ctState.mu.Lock()
			prev, counters, tried := ctState.snap, ctState.prev, ctState.acctTried
			snap.at = time.Now()
			ctState.snap, ctState.prev, ctState.acctTried = snap, nil, true
			ctState.mu.Unlock()
			t.Cleanup(func() {
				ctState.mu.Lock()
				ctState.snap, ctState.prev, ctState.acctTried = prev, counters, tried
				ctState.mu.Unlock()
			})

			hotspot := []ScalpelActiveRule{{Mode: "freeze_15m", ClientMAC: mac, Tuple: ScalpelTuple{Proto: "tcp", DstIP: "1.1.1.1", Dport: 443}, ExpiresUnix: 77}}
			host := []ScalpelActiveRule{{Mode: "freeze_15m", UID: 20245, Tuple: ScalpelTuple{Proto: "tcp", DstIP: "8.8.8.8", Dport: 53}, ExpiresUnix: 99}}
			got := scalpelCollectDualDomainFlows(s, hotspot, host)
			if !got.Readable || got.observation.source != "conntrack_proc" || got.observation.sampledAt != snap.at.Unix() {
				t.Fatalf("采样来源或时间有误 %+v", got.observation)
			}
			if got.HostFlows != 2 || len(got.HostList) != 2 || got.HotspotFlows != tc.wantCount || len(got.HotspotList) != tc.wantRows {
				t.Fatalf("本机或热点连接重复、漏计或串域 %+v", got)
			}
			socket, orphan := got.HostList[0], got.HostList[1]
			if socket.FlowKey != "tcp|198.51.100.12|51001|8.8.8.8|53" || socket.UID != 10245 || socket.UpBytes != 9000 || socket.DownBytes != 18000 ||
				socket.UpBps != 8 || socket.DownBps != 16 || socket.State != "ESTABLISHED" || !socket.Unreplied || socket.TTL != 300 ||
				socket.TxQueue != 3 || socket.RxQueue != 4 || socket.Inode != 90002 || socket.FrozenUntil != 99 {
				t.Errorf("反向匹配的本机连接有误 %+v", socket)
			}
			if orphan.UID != -1 || orphan.Sport != 51002 || orphan.State != "TIME_WAIT" || orphan.UpBytes != 31 || orphan.DownBytes != 47 || orphan.AppName != "" {
				t.Errorf("无套接字的连接有误 %+v", orphan)
			}
			if tc.wantRows > 0 {
				f := got.HotspotList[0]
				if f.FlowKey != "tcp|1.1.1.1|443|192.168.43.88|55124" || f.SrcIP != "192.168.43.88" || f.Sport != 55124 || f.DstIP != "1.1.1.1" || f.Dport != 443 ||
					f.UpBytes != 1024 || f.DownBytes != 4096 || f.UpBps != 4 || f.DownBps != 32 {
					t.Errorf("反向匹配的热点连接有误 %+v", f)
				}
				if f.MAC != tc.wantMAC || f.FrozenUntil != tc.wantFreeze {
					t.Errorf("热点设备与冻结状态不符 %+v", f)
				}
			}
		})
	}
}

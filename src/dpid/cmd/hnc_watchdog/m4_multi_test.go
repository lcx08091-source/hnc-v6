package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
)

const (
	primaryM4   = "02:5a:00:00:00:01"
	secondaryM4 = "02:5a:00:00:00:02"
	firstIP     = "192.168.43.5"
	secondIP    = "192.168.44.5"
)

// 使用真实的写者和两份磁盘快照。模拟受管两口和一个无关接口，所有邻居与计数均来自内存。
func multiM4Env(t *testing.T) (*m4GoRunner, []neigh.Entry, func(string, string)) {
	t.Helper()
	dir := m4TestEnv(t)
	priorRun, priorLatest, priorWake := natRunDir, alertLatest, alertWake
	natRunDir, alertLatest, alertWake = filepath.Join(dir, "run"), alertPublication{}, make(chan bool, 1)
	t.Cleanup(func() { natRunDir, alertLatest, alertWake = priorRun, priorLatest, priorWake })
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("run/hnc_state", "ACTIVE:wlan2\n")
	write("run/tc_ifindex_wlan2", "2\n")
	write("run/tc_root_owned_wlan2", "wlan2\n")
	write("run/tc_ifindex_wlan3", "13\n")
	write("run/tc_root_owned_wlan3", "wlan3\n")
	write("run/tc_ifindex_rndis0", "20\n")
	write("run/tc_root_owned_rndis0", "rndis0\n")
	write("bin/hnc_iface.sh", `[ "$1" = targets ] || exit 12
echo checked >> "$HNC_DIR/run/checks"
printf 'wlan2 2\nwlan3 13\n'
`)
	r := newStubM4Runner("wlan2")
	t.Cleanup(r.stopCancel)
	indexes := map[string]int{"wlan2": 2, "wlan3": 13, "rndis0": 20}
	r.ifIndexFn = func(name string) (int, error) { return indexes[name], nil }
	r.hooks.Fast = func(mac string) (string, string) { return "client", "manual" }
	r.applyHooks()
	entries := []neigh.Entry{
		{IfIndex: 2, IP: net.ParseIP(firstIP), MAC: primaryM4, State: neigh.NUDReachable},
		{IfIndex: 13, IP: net.ParseIP(secondIP), MAC: secondaryM4, State: neigh.NUDReachable},
		{IfIndex: 20, IP: net.ParseIP("192.168.45.5"), MAC: "02:5a:00:00:00:03", State: neigh.NUDReachable},
	}
	r.dumpIfFn = func(idx int) ([]neigh.Entry, error) { return neigh.KeepIfIndex(entries, idx), nil }
	r.statsFn = func() (map[string][2]int64, error) {
		return map[string][2]int64{firstIP: {100, 200}, secondIP: {700, 900}}, nil
	}
	return r, entries, write
}

func TestM4ManagedWiFiClients(t *testing.T) {
	r, _, write := multiM4Env(t)
	t.Setenv("STATS_ALL_CMD", "")
	write("run/stats_v6_map", "2001:db8:1::5 "+primaryM4+"\n2001:db8:3::5 "+secondaryM4+"\n")
	write("run/stats_v6_retired", "")
	m4IptablesExecFn = func(_ context.Context, bin string, args ...string) (string, string, int, error) {
		if strings.HasSuffix(bin, "ip6tables") {
			return "1 10 RETURN all -- * * ::/0 2001:db8:1::5/128\n2 20 RETURN all -- * * ::/0 ::/0 MAC " + primaryM4 + "\n3 70 RETURN all -- * * ::/0 2001:db8:3::5/128\n4 90 RETURN all -- * * ::/0 ::/0 MAC " + secondaryM4 + "\n", "", 0, nil
		}
		return "1 100 RETURN all -- * * 0.0.0.0/0 " + firstIP + "\n2 200 RETURN all -- * * " + firstIP + " 0.0.0.0/0\n3 700 RETURN all -- * * 0.0.0.0/0 " + secondIP + "\n4 900 RETURN all -- * * " + secondIP + " 0.0.0.0/0\n", "", 0, nil
	}
	r.statsFn = r.collectStats
	now := time.Now()
	r.syncIfaceIndex()
	idx, _, err := r.syncNeighbors(now)
	if err != nil || idx != 2 {
		t.Fatal(idx, err)
	}
	r.alertSyncIndex.Store(int32(idx))
	for i := 1; i <= 5; i++ {
		if _, _, err := r.syncNeighbors(now.Add(time.Duration(i) * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
	}
	if runs, err := os.ReadFile(filepath.Join(natRunDir, "checks")); err != nil || string(runs) != "checked\n" {
		t.Fatalf("拓扑不变时重复探测 %q %v", runs, err)
	}
	var at time.Time
	var stats map[string][2]int64
	b, err := r.writeOutErr(nil, &at, &stats, true)
	if err != nil {
		t.Fatal(err)
	}
	var rows map[string]devscan.Device
	if err = json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	flat, err := os.ReadFile(m4DevicesFlat)
	want := primaryM4 + "\t" + firstIP + "\twlan2\n" + secondaryM4 + "\t" + secondIP + "\twlan3\n"
	a, d := rows[primaryM4], rows[secondaryM4]
	if err != nil || len(rows) != 2 || a.Iface != "wlan2" || a.IPv4IfIndex != 2 || a.RXBytes != 110 || a.TXBytes != 220 || d.Iface != "wlan3" || d.IPv4IfIndex != 13 || d.IP != secondIP || d.RXBytes != 770 || d.TXBytes != 990 || !strings.Contains(string(b), `"stats_families":[700,900,70,90]`) || string(flat) != want {
		t.Fatalf("双口快照漏项或归属错误 json=%s flat=%q %v", b, flat, err)
	}
	if clients := readAlertDevices(now); len(clients) != 2 {
		t.Fatalf("通知未确认本轮设备 %+v", clients)
	}
}

// 热点已开后新增次口。订阅只负责唤醒复核，不能把陌生接口事件直接变成客户端。
func TestM4ManagedWiFiEvents(t *testing.T) {
	r, entries, write := multiM4Env(t)
	remove := func(n string) {
		t.Helper()
		if err := os.Remove(filepath.Join(natRunDir, "tc_ifindex_"+n)); err != nil {
			t.Fatal(err)
		}
	}
	remove("rndis0")
	remove("wlan3")
	src := newScriptedNeighSource(8)
	r.subscribeFn = func() (m4NeighSource, error) { return src, nil }
	var snapshot atomic.Value
	snapshot.Store(entries)
	r.dumpIfFn = func(idx int) ([]neigh.Entry, error) {
		return neigh.KeepIfIndex(snapshot.Load().([]neigh.Entry), idx), nil
	}
	r.start()
	defer stopRunner(t, r)
	wait := func(ip string) {
		t.Helper()
		b, ok := waitDevices(t, 3*time.Second, func(s string) bool {
			var rows map[string]devscan.Device
			if json.Unmarshal([]byte(s), &rows) != nil || rows[primaryM4].IP != firstIP {
				return false
			}
			d, present := rows[secondaryM4]
			if ip == "" {
				return !present
			}
			return d.IP == ip && d.Iface == "wlan3" && d.IPv4IfIndex == 13
		})
		if !ok {
			t.Fatalf("次口应更新至 %q，实际 %s", ip, b)
		}
	}
	wait("")
	if _, err := os.Stat(filepath.Join(natRunDir, "checks")); !os.IsNotExist(err) {
		t.Fatal("单口不应启动探测脚本")
	}
	write("run/tc_ifindex_wlan3", "13\n")
	src.stepsCh <- scriptedStep{entries: []neigh.Entry{entries[1]}}
	wait(secondIP)
	moved := entries[1]
	moved.IP = net.ParseIP("192.168.44.8")
	snapshot.Store([]neigh.Entry{entries[0], moved})
	src.stepsCh <- scriptedStep{entries: []neigh.Entry{moved}}
	wait(moved.IP.String())
	remove("wlan3")
	r.triggerResync()
	wait("")
}

func TestM4ManagedWiFiOwnership(t *testing.T) {
	for _, mode := range []string{"duplicate-ip", "duplicate-mac", "wrong-ndp", "move", "renumber", "incomplete", "during-dump", "inactive", "arp"} {
		t.Run(mode, func(t *testing.T) {
			r, entries, write := multiM4Env(t)
			now := time.Now()
			if _, _, err := r.syncNeighbors(now); err != nil {
				t.Fatal(err)
			}
			if got := r.table.SnapshotStatsMACIP(); len(got) != 2 || got[secondaryM4] != secondIP {
				t.Fatalf("准备双口时未绑定 %v", got)
			}
			owners := r.table.SnapshotStatsOwners()
			read := func() devscan.Device {
				t.Helper()
				var rows map[string]devscan.Device
				b := r.table.RenderObservedJSON(map[string][2]int64{secondIP: {500, 900}}, nil, owners)
				if err := json.Unmarshal(b, &rows); err != nil {
					t.Fatal(err)
				}
				return rows[secondaryM4]
			}
			prior := read()
			switch mode {
			case "duplicate-ip":
				entries[0].IP = entries[1].IP
				entries[2].IfIndex = 2
				entries[2].IP = entries[1].IP
			case "duplicate-mac":
				entries[0].MAC = secondaryM4
			case "wrong-ndp":
				e := entries[1]
				e.IP = net.ParseIP("2001:db8::5")
				e.IfIndex = 2
				if r.table.Apply(e, now.Add(time.Second)) || read().LastSeen != prior.LastSeen {
					t.Fatal("主口 NDP 覆盖次口归属")
				}
				e.IfIndex = 13
				if !r.table.Apply(e, now.Add(2*time.Second)) || read().Iface != "wlan3" || read().IPv4Confirmed != prior.IPv4Confirmed {
					t.Fatal("同口 NDP 应仅更新活动")
				}
				return
			case "move":
				entries[1].IfIndex = 2
			case "renumber":
				entries[1].IfIndex = 16
				write("run/tc_ifindex_wlan3", "16\n")
				write("bin/hnc_iface.sh", "printf 'wlan2 2\\nwlan3 16\\n'\n")
				r.ifIndexFn = func(n string) (int, error) {
					if n == "wlan3" {
						return 16, nil
					}
					return 2, nil
				}
			case "incomplete", "during-dump":
				r.dumpIfFn = func(idx int) ([]neigh.Entry, error) {
					if idx == 13 {
						if mode == "incomplete" {
							return nil, os.ErrPermission
						}
						write("run/tc_ifindex_wlan3", "16\n")
					}
					return nil, nil
				}
			case "inactive":
				write("run/iface_detect.json", "{}")
				write("bin/hnc_iface.sh", "echo wlan2 2\n")
			case "arp":
				r.dumpIfFn = r.defaultDumpIf
				m4NetlinkDumpIfFn = func(int) ([]neigh.Entry, error) { return nil, syscall.EACCES }
				write("run/proc_net_arp", "IP address HW type Flags HW address Mask Device\n"+firstIP+" 0x1 0x2 "+primaryM4+" * wlan2\n192.168.44.9 0x1 0x2 "+secondaryM4+" * wlan3\n")
			}
			_, _, err := r.syncNeighbors(now.Add(time.Second))
			got := r.table.SnapshotStatsMACIP()
			if mode == "incomplete" || mode == "during-dump" {
				if err == nil || len(got) != 2 || got[secondaryM4] != secondIP || got[primaryM4] != firstIP {
					t.Fatalf("不完整扫描覆盖了已知绑定 %v %v", got, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			d := read()
			switch mode {
			case "duplicate-ip", "duplicate-mac":
				if len(got) != 0 || d.IP != "" || !d.IPv4Withdrawn || len(r.table.RenderFlat()) != 0 {
					t.Fatalf("冲突仍计入设备 %v %+v", got, d)
				}
			case "move", "renumber":
				name, idx := "wlan2", 2
				if mode == "renumber" {
					name, idx = "wlan3", 16
				}
				if d.IP != secondIP || d.Iface != name || d.IPv4IfIndex != idx || d.RXBytes != 0 || d.TXBytes != 0 {
					t.Fatalf("换代沿用旧计数或接口 %+v", d)
				}
			case "inactive":
				if len(got) != 1 || got[primaryM4] != firstIP || strings.Contains(string(r.table.RenderFlat()), "wlan3") {
					t.Fatalf("已失活次口未撤回 %v", got)
				}
			case "arp":
				if len(got) != 2 || got[secondaryM4] != "192.168.44.9" || d.IPv4IfIndex != 13 {
					t.Fatalf("ARP 未按接口筛选 %v %+v", got, d)
				}
			}
		})
	}
}

func TestM4ManagedWiFiPublishRechecksOwner(t *testing.T) {
	r, _, write := multiM4Env(t)
	if _, _, err := r.syncNeighbors(time.Now()); err != nil {
		t.Fatal(err)
	}
	r.statsFn = func() (map[string][2]int64, error) {
		write("run/tc_ifindex_wlan3", "14\n")
		return map[string][2]int64{secondIP: {500, 800}}, nil
	}
	var at time.Time
	var stats map[string][2]int64
	if _, err := r.writeOutErr(nil, &at, &stats, true); err == nil {
		t.Error("采样期间换代仍报告发布成功")
	}
	for _, path := range []string{m4DevicesJSON, m4DevicesFlat, m4DevicesFlat + ".source"} {
		if b, err := os.ReadFile(path); !os.IsNotExist(err) {
			t.Errorf("换代后仍发布旧口地址 %q %v", b, err)
		}
	}
}

// 次口的地址被回收后，完整复核暂时失败不能继续给旧地址计费。
func TestM4ManagedWiFiDelete(t *testing.T) {
	r, entries, _ := multiM4Env(t)
	src := newScriptedNeighSource(8)
	r.subscribeFn = func() (m4NeighSource, error) { return src, nil }
	var fail atomic.Bool
	r.dumpIfFn = func(idx int) ([]neigh.Entry, error) {
		if fail.Load() && idx == 13 {
			return nil, os.ErrPermission
		}
		return neigh.KeepIfIndex(entries, idx), nil
	}
	r.start()
	defer stopRunner(t, r)
	if _, ok := waitDevices(t, 2*time.Second, func(s string) bool { return strings.Contains(s, secondIP) }); !ok {
		t.Fatal("未发布初始设备")
	}
	fail.Store(true)
	e := entries[1]
	e.Deleted = true
	src.stepsCh <- scriptedStep{entries: []neigh.Entry{e}}
	b, ok := waitDevices(t, 2*time.Second, func(s string) bool {
		var rows map[string]map[string]any
		return json.Unmarshal([]byte(s), &rows) == nil && rows[primaryM4]["rx_bytes"] != nil && rows[secondaryM4]["ip"] == secondIP && rows[secondaryM4]["rx_bytes"] == nil
	})
	if !ok || len(r.table.SnapshotStatsOwners()) != 1 {
		t.Fatalf("回收后仍按旧址计费 %s", b)
	}
}

func TestM4ManagedWiFiHandoff(t *testing.T) {
	t.Run("queued-before-scan", func(t *testing.T) {
		r, entries, _ := multiM4Env(t)
		now := time.Now()
		if _, _, err := r.syncNeighbors(now); err != nil {
			t.Fatal(err)
		}
		queued := entries[1]
		queued.IfIndex = 2
		if changed, recheck := r.table.ApplyEvent(queued, now.Add(time.Second)); changed || !recheck || !strings.Contains(string(r.table.RenderFlat()), secondaryM4+"\t"+secondIP+"\twlan3") {
			t.Fatalf("排队的单口通知改写了双口完整快照 %s", r.table.RenderFlat())
		}
	})
	t.Run("alert-after-renumber", func(t *testing.T) {
		r, _, write := multiM4Env(t)
		now := time.Now()
		idx, _, err := r.syncNeighbors(now)
		if err != nil {
			t.Fatal(err)
		}
		r.alertSyncIndex.Store(int32(idx))
		var at time.Time
		var stats map[string][2]int64
		if _, err := r.writeOutErr(nil, &at, &stats, true); err != nil {
			t.Fatal(err)
		}
		if len(readAlertDevices(now)) != 2 {
			t.Fatal("未确认初次通知")
		}
		write("run/tc_ifindex_wlan3", "17\n")
		if got := readAlertDevices(now); got != nil {
			t.Fatalf("旧次口仍触发通知 %+v", got)
		}
	})
	t.Run("probe-backoff", func(t *testing.T) {
		r, _, write := multiM4Env(t)
		now := time.Now()
		write("bin/hnc_iface.sh", "echo probe >> \"$HNC_DIR/run/checks\"\nexit 75\n")
		for i := 0; i < 5; i++ {
			if _, _, err := r.syncNeighbors(now.Add(time.Duration(i) * time.Second)); err == nil {
				t.Fatal("探测失败不能当成成功空表")
			}
		}
		if runs, err := os.ReadFile(filepath.Join(natRunDir, "checks")); err != nil || string(runs) != "probe\n" {
			t.Fatalf("探测失败时重复启动脚本 %q %v", runs, err)
		}
		write("bin/hnc_iface.sh", "printf 'wlan2 2\\nwlan3 13\\n'\n")
		if _, _, err := r.syncNeighbors(now.Add(5 * time.Second)); err != nil {
			t.Fatal("重新探测没有恢复", err)
		}
	})
}

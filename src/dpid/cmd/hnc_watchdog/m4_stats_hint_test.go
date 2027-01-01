package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
)

func TestM4StatsHintManagedRoster(t *testing.T) {
	r, _, write := multiM4Env(t)
	run := filepath.Dir(m4DevicesFlat)
	trace := filepath.Join(run, "stats.trace")
	write("bin/no_iptables_manager.sh", fmt.Sprintf(`[ "$1" = ensure_stats_online ] && [ "$2" = add_only ] || exit 11
[ -s %q ] && [ -s %q ] && [ -s %q ] || exit 12
cat %q >> %q
`, m4DevicesJSON, m4DevicesFlat, m4DevicesFlat+".source", m4DevicesFlat, trace))
	src := newScriptedNeighSource(8)
	r.subscribeFn = func() (m4NeighSource, error) { return src, nil }
	r.start()
	defer stopRunner(t, r)
	want := primaryM4 + "\t" + firstIP + "\twlan2\n" + secondaryM4 + "\t" + secondIP + "\twlan3\n"
	wait := func(n int) {
		t.Helper()
		until := time.Now().Add(3 * time.Second)
		for time.Now().Before(until) {
			if b, err := os.ReadFile(trace); err == nil && string(b) == strings.Repeat(want, n) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		flat, _ := os.ReadFile(m4DevicesFlat)
		got, _ := os.ReadFile(trace)
		t.Fatalf("已发布名册 %q，期望统计规则补齐 %d 次，实际读取 %q", flat, n, got)
	}
	wait(1)
	v6 := neigh.Entry{IfIndex: 13, MAC: secondaryM4, IP: net.ParseIP("2001:db8:3::13"), State: neigh.NUDReachable}
	src.stepsCh <- scriptedStep{entries: []neigh.Entry{v6, v6}}
	wait(2)
	v6.IP = net.ParseIP("2001:db8:3::14")
	src.stepsCh <- scriptedStep{entries: []neigh.Entry{v6}}
	wait(3)
}

func TestM4StatsHintRetryAndDedup(t *testing.T) {
	r, entries, write := multiM4Env(t)
	trace := filepath.Join(filepath.Dir(m4DevicesFlat), "stats.trace")
	write("bin/no_iptables_manager.sh", fmt.Sprintf(`printf 'x' >> %q
exit 1
`, trace))
	now := time.Now()
	drive := func(offset time.Duration, expected int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			r.statsHint.tick(r, now.Add(offset))
			if r.statsHint.done == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("补装超时")
			}
			time.Sleep(time.Millisecond)
		}
		got, _ := os.ReadFile(trace)
		if string(got) != strings.Repeat("x", expected) {
			t.Fatalf("%v 已执行 %q，期望 %d 次", offset, got, expected)
		}
	}
	var at time.Time
	var stats map[string][2]int64
	publish := func() {
		t.Helper()
		if _, err := r.writeOutErr(nil, &at, &stats, true); err != nil {
			t.Fatal(err)
		}
	}
	scan := func() {
		t.Helper()
		idx, _, err := r.syncNeighbors(now)
		if err != nil {
			t.Fatal(err)
		}
		r.alertSyncIndex.Store(int32(idx))
	}
	original := r.dumpIfFn
	r.dumpIfFn = func(int) ([]neigh.Entry, error) { return nil, nil }
	scan()
	publish()
	drive(0, 0)
	r.dumpIfFn = original
	scan()
	tmp := m4DevicesTmpGo
	m4DevicesTmpGo = filepath.Join(m4DevicesFlat, "invalid")
	_, err := r.writeOutErr(nil, &at, &stats, true)
	m4DevicesTmpGo = tmp
	if err == nil {
		t.Fatal("未触发写入失败")
	}
	drive(0, 0)
	publish()
	drive(0, 1)
	drive(999*time.Millisecond, 1)
	drive(time.Second, 2)
	drive(2*time.Second, 2)
	drive(3*time.Second, 3)
	r.statsFn = func() (map[string][2]int64, error) {
		return map[string][2]int64{firstIP: {1000, 2000}, secondIP: {3000, 4000}}, nil
	}
	publish()
	drive(20*time.Second, 3)
	leave := entries[1]
	leave.State = neigh.NUDFailed
	if removed, _ := r.table.ApplyEvent(leave, now); !removed {
		t.Fatal("离线事件未生效")
	}
	publish()
	drive(30*time.Second, 3)
	v6 := neigh.Entry{MAC: primaryM4, IfIndex: 13, IP: net.ParseIP("2001:db8:1::2"), State: neigh.NUDReachable}
	r.statsHint.neighbor(v6)
	drive(40*time.Second, 3)
	v6.IfIndex = 2
	r.statsHint.neighbor(v6)
	r.statsHint.neighbor(v6)
	drive(50*time.Second, 4)
	r.statsHint.neighbor(v6)
	drive(50*time.Second, 4)
	replacement := newStubM4Runner("wlan2")
	defer replacement.Stop()
	drive(time.Minute, 4)
}

func TestM4StatsHintCancel(t *testing.T) {
	r, _, write := multiM4Env(t)
	trace := filepath.Join(filepath.Dir(m4DevicesFlat), "stats.pid")
	write("bin/no_iptables_manager.sh", fmt.Sprintf(`sleep 20 &
printf '%%s\n' "$!" > %q
wait
`, trace))
	r.start()
	defer func() { r.Stop(); <-r.doneCh }()
	wait := func(msg string, f func() bool) {
		t.Helper()
		until := time.Now().Add(3 * time.Second)
		for !f() {
			if time.Now().After(until) {
				t.Fatal(msg)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait("脚本未启动", func() bool { return readNonce(trace) != "" })
	pid := readNonce(trace)
	write("run/devices.refresh", "while-busy\n")
	wait("脚本阻塞手动刷新", func() bool { return readNonce(m4RefreshAckFile) == "while-busy" })
	r.Stop()
	select {
	case <-r.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("停机未回收补装任务")
	}
	wait("脚本后代仍在运行", func() bool {
		b, err := os.ReadFile("/proc/" + pid + "/stat")
		return os.IsNotExist(err) || strings.Contains(string(b), ") Z ")
	})
}

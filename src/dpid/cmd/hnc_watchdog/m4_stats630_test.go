package main

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
)

func TestM4StatsHoldCompleteSample630(t *testing.T) {
	m4TestEnv(t)
	t.Setenv("STATS_ALL_CMD", "")
	const ip, mac = "192.168.43.101", "02:5a:00:00:00:01"
	const mapping = "2001:db8::1 " + mac + "\n"
	const retired = mac + " 500 300\n"
	const up = "1 3000 RETURN all -- * * ::/0 ::/0 MAC " + mac + "\n"
	const down = "2 4000 RETURN all -- * * ::/0 2001:db8::1/128\n"
	const ipv4 = "1 100 RETURN all -- * * " + ip + " 0.0.0.0/0\n1 200 RETURN all -- * * 0.0.0.0/0 " + ip + "\n"
	r := newStubM4Runner("wlan2")
	r.statsCmdFn = r.collectStats
	r.table.Apply(neigh.Entry{IfIndex: 7, IP: net.ParseIP(ip), MAC: mac, State: neigh.NUDReachable}, time.Now())
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(m4StatsV6Map, mapping)
	write(m4StatsV6Retired, retired)
	mode := ""
	m4IptablesExecFn = func(_ context.Context, name string, args ...string) (string, string, int, error) {
		if name == "iptables" {
			if mode == "v4_partial" {
				return ipv4 + "3 400 RETURN", "", 0, nil
			}
			return ipv4, "", 0, nil
		}
		switch mode {
		case "cleared":
			return "Chain HNC_STATS (1 references)\n pkts bytes target prot opt in out source destination\n", "", 0, nil
		case "busy":
			return "", "xtables lock busy", 4, os.ErrPermission
		case "missing":
			return "", "No chain/target/match", 1, os.ErrNotExist
		case "no_binary":
			return "", "binary not found", -1, os.ErrNotExist
		case "denied":
			return "", "permission denied", 1, os.ErrPermission
		case "empty":
			return "", "", 0, nil
		case "v6_partial":
			return up + "2 4000 RETURN all -- * * ::/0\n", "", 0, nil
		case "swap":
			write(m4StatsV6Map+".new", mapping)
			if err := os.Rename(m4StatsV6Map+".new", m4StatsV6Map); err != nil {
				t.Fatal(err)
			}
		case "recover":
			return strings.Replace(up+down, "4000", "4101", 1), "", 0, nil
		}
		return up + down, "", 0, nil
	}
	var at time.Time
	var last []byte
	var stats map[string][2]int64
	check := func(step string, rx int64) {
		t.Helper()
		mode = step
		before := at
		var err error
		last, err = r.writeOutErr(last, &at, &stats, true)
		if err != nil {
			t.Fatal(err)
		}
		var devices map[string]devscan.Device
		if err = json.Unmarshal(last, &devices); err != nil {
			t.Fatal(err)
		}
		if d := devices[mac]; d.RXBytes != rx || d.TXBytes != 3400 {
			t.Fatalf("%s 上下行累计失真 %+v", step, d)
		}
		if step != "first" && step != "recover" && !at.Equal(before) {
			t.Fatalf("%s 错误前移可信快照", step)
		}
	}
	check("first", 4700)
	for _, step := range []string{"busy", "missing", "no_binary", "denied", "empty", "v4_partial", "v6_partial", "swap"} {
		check(step, 4700)
	}
	for _, path := range []string{m4StatsV6Map, m4StatsV6Retired} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		check("missing_sidecar", 4700)
		write(m4StatsV6Map, mapping)
		write(m4StatsV6Retired, retired)
	}
	write(m4StatsV6Map, mapping+"2001:db8::1 02:5a:00:00:00:02\n")
	check("conflict", 4700)
	write(m4StatsV6Map, mapping)
	write(m4StatsV6Retired, retired+retired)
	check("duplicate", 4700)
	write(m4StatsV6Retired, retired)
	lock := filepath.Join(filepath.Dir(m4StatsV6Map), "stats_v6.lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	check("locked", 4700)
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	check("recover", 4801)
	// 同时删除两份表时仍有活动下行，不能降级。空链则允许正常重建。
	for _, path := range []string{m4StatsV6Map, m4StatsV6Retired} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	mode = "normal"
	if _, err := r.collectStats(); err == nil {
		t.Fatal("下行非零却丢失了归属表")
	}
	mode = "cleared"
	if got, err := r.collectStats(); err != nil || got[ip] != [2]int64{200, 100} {
		t.Fatalf("重建后未恢复 %v %v", got, err)
	}
}

func TestM4StatsFirstRead630(t *testing.T) {
	dir := m4TestEnv(t)
	t.Setenv("STATS_ALL_CMD", "")
	r := newStubM4Runner("wlan2")
	const ip = "192.0.2.1"
	const header = "Chain HNC_STATS (1 references)\n pkts bytes target prot opt in out source destination\n"
	mode := ""
	m4IptablesExecFn = func(_ context.Context, name string, args ...string) (string, string, int, error) {
		if name == "iptables" {
			return header + "1 10 RETURN all -- * * " + ip + " 0.0.0.0/0\n", "", 0, nil
		}
		switch mode {
		case "none":
			return "", "binary not found", -1, os.ErrNotExist
		case "unsupported":
			return "", "Table does not exist", 3, os.ErrInvalid
		case "chain":
			return "", "No chain/target/match", 1, os.ErrNotExist
		case "ready":
			return header, "", 0, nil
		default:
			return "", "permission denied", 1, os.ErrPermission
		}
	}
	check := func(step string, tx int64) {
		t.Helper()
		mode = step
		got, err := r.collectStats()
		if tx < 0 {
			if err == nil || got != nil {
				t.Fatalf("%s 误收单栈 %v", step, got)
			}
		} else if err != nil || got[ip] != [2]int64{0, tx} {
			t.Fatalf("%s 读回异常 %v %v", step, got, err)
		}
	}
	check("denied", -1)
	check("none", 10)
	check("unsupported", 10)
	check("chain", -1)
	// 旧系统未建链时只有整表核验成功才采用脚本读回。
	iptablesMgrPath = filepath.Join(dir, "fake_iptables_manager.sh")
	if err := os.WriteFile(iptablesMgrPath, []byte("[ \"$1\" = stats_all ] && echo '192.0.2.1 0 20'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check("chain", 20)
	check("ready", 10)
	// 清场后允许重新启用纯 IPv4，不把之前存在的空链当成持续依赖。
	check("none", 10)
	check("chain", 20)
	// 看门狗重启后，曾发布过的空结转文件也是 IPv6 能力证据。
	r = newStubM4Runner("wlan2")
	if err := os.WriteFile(m4StatsV6Map, nil, 0600); err != nil {
		t.Fatal(err)
	}
	check("none", -1)
	check("ready", 10)
}

func TestM4StatsParse630(t *testing.T) {
	for _, s := range []string{"9223372036854775807", "9223372036854775808", "18446744073709551615"} {
		if n, ok := parseStatsCountInt64(s); !ok || n != math.MaxInt64 {
			t.Fatalf("大值 %s 溢出 %d", s, n)
		}
	}
	for _, s := range []string{"", "-1", "+1", "3.5", "2e5", "999999999999999999999"} {
		if _, ok := parseStatsCountInt64(s); ok {
			t.Fatalf("接受非法计数 %q", s)
		}
	}
	for _, tail := range []string{"192.0.2.1 50 60", "192.0.2.2 10", "invalid 11 12", "192.0.2.2 2e3 7", strings.Repeat(" ", 65536)} {
		if got, err := parseStatsAllLines("192.0.2.1 30 40\n" + tail); err == nil || got != nil {
			t.Fatal("回退脚本的残缺输出导致部分提交")
		}
	}
}

func TestM4StatsColdStart630(t *testing.T) {
	m4TestEnv(t)
	const ip, mac = "192.0.2.7", "02:5a:00:00:00:01"
	r := newStubM4Runner("wlan2")
	r.table.Apply(neigh.Entry{IfIndex: 7, IP: net.ParseIP(ip), MAC: mac, State: neigh.NUDReachable}, time.Now())
	var at time.Time
	var last []byte
	var stats map[string][2]int64
	read := func() []byte {
		t.Helper()
		var err error
		last, err = r.writeOutErr(last, &at, &stats, true)
		if err != nil {
			t.Fatal(err)
		}
		return last
	}
	check := func(raw []byte, counted bool) {
		t.Helper()
		var data map[string]map[string]any
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		if data[mac]["ip"] != ip || data[mac]["iface"] != "wlan2" {
			t.Fatalf("设备信息丢失 %s", raw)
		}
		for _, field := range []string{"rx_bytes", "tx_bytes"} {
			if n, ok := data[mac][field]; ok != counted || ok && n != float64(0) {
				t.Fatalf("计数可用性应为 %v，实际 %s", counted, raw)
			}
		}
	}
	// 重启后首轮统计失败，不能用零去覆盖上一进程留下的可信基线。
	check(read(), false)
	check(r.table.RenderJSON(nil, nil), true)
	check(r.table.RenderBoundJSON(nil, nil, nil), true)
	r.statsCmdFn = func() (map[string][2]int64, error) { return map[string][2]int64{ip: {0, 0}}, nil }
	check(read(), true)
	r.statsCmdFn = func() (map[string][2]int64, error) { return nil, os.ErrPermission }
	check(read(), true)
}

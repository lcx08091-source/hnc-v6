package main

import (
	"bytes"
	"net"
	"os"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
)

// 保留真实写者、异步派发、设备表和两层缓存。只用内存邻居与可控的解析应答。
func TestM4Resolution620SwitchWhileWaiting(t *testing.T) {
	m4TestEnv(t)
	const mac, oldIP, newIP = "02:5a:00:00:01:01", "192.168.43.101", "192.168.43.111"
	const late, current = "Old-Endpoint", "Fresh-Tablet"
	r := newStubM4Runner("wlan2")
	r.table.Quiet = func() bool { return false }
	r.hooks.Full = nil
	r.resolver.RunDumpsys = func() ([]byte, error) { return nil, nil }
	called := make(chan string, 2)
	resume := make(chan struct{}, 2)
	abort := make(chan struct{})
	r.resolver.RunMDNS = func(ip string) ([]byte, error) {
		select {
		case called <- ip:
		case <-abort:
			return nil, nil
		}
		select {
		case <-resume:
		case <-abort:
			return nil, nil
		}
		if ip == oldIP {
			return []byte(late), nil
		}
		return []byte(current), nil
	}
	r.applyHooks()
	r.start()
	defer stopRunner(t, r)
	defer close(abort)
	put := func(ip string) {
		t.Helper()
		if !r.table.Apply(neigh.Entry{MAC: mac, IP: net.ParseIP(ip), IfIndex: 7, State: 2}, time.Now()) {
			t.Fatalf("未观察到 %s", ip)
		}
	}
	checkCall := func(want string) {
		t.Helper()
		select {
		case ip := <-called:
			if ip != want {
				t.Fatalf("查询 %q，期望 %q", ip, want)
			}
		case <-time.After(7 * time.Second):
			cache, _ := os.ReadFile(m4CachePath)
			t.Fatalf("未发起 %s 查询，表=%s 缓存=%s", want, r.table.RenderJSON(nil, nil), cache)
		}
	}
	put(oldIP)
	checkCall(oldIP)
	put(newIP)
	resume <- struct{}{}
	checkCall(newIP)
	if !r.table.HasPending() || bytes.Contains(r.table.RenderJSON(nil, nil), []byte(late)) {
		t.Fatal("旧结果覆盖了新地址或清空待解析状态")
	}
	if b, err := os.ReadFile(m4CachePath); !os.IsNotExist(err) && (err != nil || bytes.Contains(b, []byte(late))) {
		t.Fatalf("旧结果污染缓存 %q %v", b, err)
	}
	resume <- struct{}{}
	until := time.Now().Add(5 * time.Second)
	for {
		b, err := os.ReadFile(m4CachePath)
		if err == nil && bytes.Contains(b, []byte(current)) && !bytes.Contains(b, []byte(late)) && bytes.Contains(r.table.RenderJSON(nil, nil), []byte(current)) && !r.table.HasPending() {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("新地址解析或落盘失败，表=%s 缓存=%s %v", r.table.RenderJSON(nil, nil), b, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestM4Resolution620ManualWinsDuringLookup(t *testing.T) {
	m4TestEnv(t)
	const mac, ip = "02:5a:00:00:01:02", "192.168.43.102"
	const user, auto = "主人的平板", "Slow-Tablet"
	r := newStubM4Runner("wlan2")
	r.table.Quiet = func() bool { return false }
	r.hooks.Fast, r.hooks.Full = nil, nil
	// 模拟用户在慢速 DHCP 查询进行中保存备注名。
	r.resolver.RunDumpsys = func() ([]byte, error) {
		if err := os.WriteFile(m4NamesPath, []byte(`{"`+mac+`":"`+user+`"}`), 0600); err != nil {
			t.Error(err)
		}
		return []byte("x " + mac + " hostname: " + auto + "\n"), nil
	}
	r.resolver.RunMDNS = func(string) ([]byte, error) { return nil, nil }
	r.applyHooks()
	r.start()
	defer stopRunner(t, r)
	if !r.table.Apply(neigh.Entry{MAC: mac, IP: net.ParseIP(ip), IfIndex: 7, State: 2}, time.Now()) {
		t.Fatal("未添加设备")
	}
	until := time.Now().Add(8 * time.Second)
	for r.table.HasPending() && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	table := r.table.RenderJSON(nil, nil)
	if r.table.HasPending() || !bytes.Contains(table, []byte(user)) || bytes.Contains(table, []byte(auto)) {
		t.Errorf("延迟结果覆盖手动命名 %s", table)
	}
	if b, err := os.ReadFile(m4CachePath); !os.IsNotExist(err) && (err != nil || bytes.Contains(b, []byte(auto))) {
		t.Errorf("过时的名字写入缓存 %s %v", b, err)
	}
}

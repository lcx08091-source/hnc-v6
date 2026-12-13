//go:build linux && hnc_kernel_vm

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// 即使绕过 ./test/sim/run_conntrack_lab.sh 直接运行测试，也不能访问宿主连接表。
func requireConntrackVM620(t *testing.T) {
	t.Helper()
	if os.Getenv("HNC_CONNTRACK_LAB") == "" {
		t.Skip("仅在专用的 HNC QEMU 来宾运行")
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	args := strings.Fields(string(cmdline))
	if err != nil || os.Getenv("HNC_CONNTRACK_LAB") != "udp" || !slices.Contains(args, "rdinit=/init") ||
		!slices.Contains(args, "hnc_tc_lab=1") || os.Geteuid() != 0 {
		t.Fatal("拒绝访问非专用来宾的连接表")
	}
	outer, err := os.Readlink("/proc/1/ns/net")
	if err != nil || outer == "" {
		t.Fatal("无法确认初始网络命名空间")
	}
	inner, err := os.Readlink("/proc/self/ns/net")
	if err != nil || inner == "" || inner == outer {
		t.Fatal("需要独立的来宾网络命名空间")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && (iface.Name != "lo" || iface.Flags&net.FlagLoopback == 0) {
			t.Fatalf("隔离网络中出现其他活动接口 %q", iface.Name)
		}
	}
}

type ctVMFlow620 struct {
	src, dst *net.UDPConn
	want     ctEntry
	header   int
}

func newCTVMFlow620(t *testing.T, v6, acct bool) *ctVMFlow620 {
	t.Helper()
	network, family, src, dst, header := "udp4", "ipv4", "192.0.2.11", "192.0.2.22", 20+8
	if v6 {
		network, family, src, dst, header = "udp6", "ipv6", "2001:db8:620::11", "2001:db8:620::22", 40+8
	}
	bind := func(addr string) *net.UDPConn {
		c, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(addr)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	a, b := bind(src), bind(dst)
	return &ctVMFlow620{src: a, dst: b, header: header, want: ctEntry{
		Family: family, Proto: "udp", Src: src, Dst: dst, Acct: acct, Unrepl: true,
		Sport: a.LocalAddr().(*net.UDPAddr).Port, Dport: b.LocalAddr().(*net.UDPAddr).Port,
	}}
}

// 只有对端完整收到数据才计入预期值。连接跟踪的字节数包含 IP 和 UDP 头。
func (f *ctVMFlow620) send(t *testing.T, reply bool, size int) {
	t.Helper()
	src, dst := f.src, f.dst
	if reply {
		src, dst = dst, src
	}
	packet := bytes.Repeat([]byte{byte(size)}, size)
	if err := src.SetWriteDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := src.WriteToUDP(packet, dst.LocalAddr().(*net.UDPAddr)); err != nil || n != size {
		t.Fatalf("发送 %s 长度 %d，错误 %v", f.want.key(), n, err)
	}
	if err := dst.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, size+1)
	n, peer, err := dst.ReadFromUDP(buf)
	if err != nil || peer.String() != src.LocalAddr().String() || !bytes.Equal(buf[:n], packet) {
		t.Fatalf("接收 %s 对端 %v 长度 %d，错误 %v", f.want.key(), peer, n, err)
	}
	if reply {
		f.want.Unrepl = false
	}
	if !f.want.Acct {
		return
	}
	if reply {
		f.want.DnPkts++
		f.want.DnB += uint64(n + f.header)
	} else {
		f.want.UpPkts++
		f.want.UpB += uint64(n + f.header)
	}
}

func readCTVMProc620(t *testing.T) []ctEntry {
	t.Helper()
	f, err := os.Open("/proc/net/nf_conntrack")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var all []ctEntry
	s := bufio.NewScanner(f)
	for s.Scan() {
		e, ok := parseConntrackLine(s.Text())
		if !ok {
			t.Fatalf("无法解析来宾连接表行 %q", s.Text())
		}
		all = append(all, e)
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return all
}

func checkCTVMSnapshot620(t *testing.T, stage string, flows []*ctVMFlow620, proc bool) {
	t.Helper()
	entries, acct, err := dumpConntrackNetlinkOS()
	if err != nil {
		t.Fatalf("%s CTNETLINK 读取失败 %v", stage, err)
	}
	if acct != slices.ContainsFunc(entries, func(e ctEntry) bool { return e.Acct }) {
		t.Fatalf("%s CTNETLINK 总计数标志错误", stage)
	}
	check := func(source string, rows []ctEntry) {
		t.Helper()
		byKey := make(map[string]ctEntry)
		for _, e := range rows {
			if e.Proto != "udp" {
				continue
			}
			if _, dup := byKey[e.key()]; dup {
				t.Fatalf("%s %s 重复元组 %s", stage, source, e.key())
			}
			byKey[e.key()] = e
		}
		if len(byKey) != len(flows) {
			t.Fatalf("%s %s 预期 %d 条 UDP 流，实际 %+v", stage, source, len(flows), byKey)
		}
		for _, f := range flows {
			want := f.want
			got := byKey[want.key()]
			// 超时秒数与 ASSURED 的置位时机随内核版本和调度变化。
			got.TTL, got.Assured = 0, false
			if got != want {
				t.Fatalf("%s %s 实际 %+v，预期 %+v", stage, source, got, want)
			}
			t.Logf("%s %s %s acct=%t unreplied=%t packets=%d/%d bytes=%d/%d", stage, source, got.key(), got.Acct, got.Unrepl, got.UpPkts, got.DnPkts, got.UpB, got.DnB)
		}
	}
	check("CTNETLINK", entries)
	if proc {
		check("procfs", readCTVMProc620(t))
	}
}

func checkCTVMEvents620(t *testing.T, sub *netlinkSubConn, flows []*ctVMFlow620, destroy bool) {
	t.Helper()
	label, parse := "NEW", parseCtNew
	if destroy {
		label, parse = "DESTROY", parseCtDestroy
	}
	pending := make(map[string]ctEntry)
	for _, f := range flows {
		pending[f.want.key()] = f.want
	}
	if err := sub.f.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64<<10)
	for len(pending) != 0 {
		n, err := sub.f.Read(buf)
		if err != nil {
			t.Fatalf("%s 缺失 %v，错误 %v", label, pending, err)
		}
		messages, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range messages {
			ev, ok := parse(m.Header.Type, m.Data, time.Now())
			if !ok {
				t.Fatalf("%s 无法解析消息类型 %d", label, m.Header.Type)
			}
			if !strings.HasPrefix(ev.Key, "udp|") {
				continue
			}
			want, found := pending[ev.Key]
			if !found || ev.Src != want.Src || ev.Dst != want.Dst ||
				destroy && (ev.HasCnt != want.Acct || ev.UpB != want.UpB || ev.DnB != want.DnB) {
				t.Fatalf("%s 事件 %+v，预期 %+v", label, ev, want)
			}
			// 在内存里截去本条真实销毁事件的最后一字节，不向内核回送。
			// 即使还能读到元组和部分字节，也不能把截断数据用于最终结算。
			if destroy && ev.HasCnt {
				short := m.Data[:len(m.Data)-1]
				if tail, ok := parse(m.Header.Type, short, ev.At); ok && (tail.HasCnt || tail.UpB|tail.DnB != 0) {
					t.Fatalf("截断的 DESTROY 仍返回可用计数 %+v", tail)
				}
			}
			delete(pending, ev.Key)
			t.Logf("%s %s acct=%t bytes=%d/%d", label, ev.Key, ev.HasCnt, ev.UpB, ev.DnB)
		}
	}
}

func TestConntrackKernel620(t *testing.T) {
	requireConntrackVM620(t)
	_, err := os.Stat("/proc/net/nf_conntrack")
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	proc := err == nil
	t.Logf("procfs=%t", proc)
	setAcct := func(value int) {
		const path = "/proc/sys/net/netfilter/nf_conntrack_acct"
		data := fmt.Appendf(nil, "%d\n", value)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, data) {
			t.Fatalf("计数开关回读 %q，错误 %v", b, err)
		}
	}
	created, err := ctOpenNewSubFn()
	if err != nil {
		t.Fatal(err)
	}
	defer created.Close()
	deleted, err := ctOpenDestroySubFn()
	if err != nil {
		t.Fatal(err)
	}
	defer deleted.Close()

	// 计数扩展在建流时分配。先建立没有计数的流，再与新流同时读取。
	setAcct(0)
	var flows []*ctVMFlow620
	for _, v6 := range []bool{false, true} {
		f := newCTVMFlow620(t, v6, false)
		f.send(t, false, 15)
		f.send(t, true, 31)
		flows = append(flows, f)
	}
	checkCTVMSnapshot620(t, "未启用计数", flows, proc)
	setAcct(1)
	var active []*ctVMFlow620
	for _, v6 := range []bool{false, true} {
		a, b := newCTVMFlow620(t, v6, true), newCTVMFlow620(t, v6, true)
		a.send(t, false, 17)
		b.send(t, false, 59)
		flows = append(flows, a, b)
		active = append(active, a)
	}
	checkCTVMSnapshot620(t, "未回复", flows, proc)
	checkCTVMEvents620(t, created, flows, false)
	for _, f := range active {
		f.send(t, true, 113)
	}
	checkCTVMSnapshot620(t, "首个回复", flows, proc)
	for _, f := range active {
		f.send(t, false, 71)
		f.send(t, false, 157)
		f.send(t, true, 239)
	}
	checkCTVMSnapshot620(t, "双向增长", flows, proc)
	for _, f := range flows {
		if err := f.src.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.dst.Close(); err != nil {
			t.Fatal(err)
		}
	}
	// UDP 关闭套接字不立即移除连接。等待内核自然过期，不清空连接表。
	checkCTVMSnapshot620(t, "关闭套接字", flows, proc)
	deadline := time.Now().Add(35 * time.Second)
	for {
		rows, _, err := dumpConntrackNetlinkOS()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(rows, func(e ctEntry) bool { return e.Proto == "udp" }) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("来宾 UDP 流未过期 %+v", rows)
		}
		time.Sleep(400 * time.Millisecond)
	}
	checkCTVMSnapshot620(t, "过期", nil, proc)
	checkCTVMEvents620(t, deleted, flows, true)
	t.Logf("CT_KERNEL_VERIFIED families=ipv4,ipv6 flows=%d procfs=%t", len(flows), proc)
}

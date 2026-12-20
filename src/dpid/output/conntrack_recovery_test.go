package output

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestConntrackRejectsIncompleteSample(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nf_conntrack")
	oldPaths, oldDump := ConntrackPaths, dumpCTNetlinkFamilyFn
	t.Cleanup(func() { ConntrackPaths, dumpCTNetlinkFamilyFn = oldPaths, oldDump })
	ConntrackPaths = []string{path}
	const row = "ipv4 2 tcp 6 120 ESTABLISHED src=192.168.43.10 dst=192.0.2.7 sport=41000 dport=443"
	if err := os.WriteFile(path, []byte(row+"\n"+strings.Repeat("x", 1<<20)), 0600); err != nil {
		t.Fatal(err)
	}
	if r := ReadConntrackLines(nil); !r.Available || r.Readable || r.Flows != 0 {
		t.Errorf("连接表中途失败不能发布部分总数 %+v", r)
	}
	dumpCTNetlinkFamilyFn = func(family uint8, seq uint32, maxLines int, onLine func(string)) (int, error) {
		switch family {
		case syscall.AF_UNSPEC:
			onLine(row)
			return 1, syscall.ENOBUFS
		case syscall.AF_INET:
			onLine(row)
			return 1, nil
		default:
			return 0, nil
		}
	}
	seen := 0
	count, err := readConntrackNetlink(32, func(string) { seen++ })
	if err == nil && (count != 1 || seen != 1) {
		t.Errorf("中断后回退导致重复发布，报告 %d，收到 %d", count, seen)
	}
}

func TestConntrackNetlinkInterruptedDump(t *testing.T) {
	for _, tc := range []struct {
		name        string
		kind, flags uint16
		status      int32
	}{
		{"dump-interrupted", syscall.NLMSG_DONE, 0x10, 0},
		{"buffer-overrun", syscall.NLMSG_OVERRUN, 0, 0},
		{"done-error", syscall.NLMSG_DONE, 0, -int32(syscall.EINTR)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := make([]byte, ctNlHdrLen+4)
			binary.LittleEndian.PutUint32(msg, uint32(len(msg)))
			binary.LittleEndian.PutUint16(msg[4:], tc.kind)
			binary.LittleEndian.PutUint16(msg[6:], tc.flags)
			binary.LittleEndian.PutUint32(msg[ctNlHdrLen:], uint32(tc.status))
			if _, err := parseCTNetlinkMsgs(msg, nil); err == nil {
				t.Fatal("内核报告中断，仍把本轮视为完整")
			}
		})
	}
}

func TestDPIConntrackHotspotSession(t *testing.T) {
	w := NewWriter(filepath.Join(t.TempDir(), "dpi_state.json"), "test")
	key := map[string]struct{}{"tcp|192.168.43.10|40000|192.0.2.53": {}}
	w.UpdateConntrack(true, true, "ct", 1)
	w.ObserveDoTFlows(key)
	w.UpdateConntrack(true, false, "ct", 0)
	if w.encdns.dotFlows != 0 || w.encdns.dotAttempts != 1 {
		t.Errorf("失效期间未撤销实时数或丢失累计数 %+v", w.encdns)
	}
	w.UpdateConntrack(true, true, "ct", 1)
	w.ObserveDoTFlows(key)
	if w.encdns.dotAttempts != 1 || w.encdns.dotFlows != 1 {
		t.Errorf("重试重复计算仍存在的连接 %+v", w.encdns)
	}
	if err := w.ResetHotspotEvidence(time.Now()); err != nil {
		t.Fatal(err)
	}
	if w.state.ConntrackReadable || w.state.ConntrackFlows != 0 || w.encdns.dotFlows != 0 || w.encdns.dotAttempts != 1 {
		t.Errorf("重新绑定后沿用了旧连接表，可读 %v，热点 %d，加密 DNS %+v", w.state.ConntrackReadable, w.state.ConntrackFlows, w.encdns)
	}
	w.ObserveDoTFlows(key)
	if w.encdns.dotAttempts != 2 {
		t.Fatalf("新会话的同地址连接仍属于上一会话 %+v", w.encdns)
	}
}

func TestConntrackNetlinkMissingFamilyIsNotZero(t *testing.T) {
	oldPaths, oldDump := ConntrackPaths, dumpCTNetlinkFamilyFn
	t.Cleanup(func() { ConntrackPaths, dumpCTNetlinkFamilyFn = oldPaths, oldDump })
	ConntrackPaths = []string{filepath.Join(t.TempDir(), "missing")}
	for _, denied := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		dumpCTNetlinkFamilyFn = func(family uint8, seq uint32, maxLines int, onLine func(string)) (int, error) {
			if family == syscall.AF_UNSPEC || family == denied {
				return 0, syscall.EPERM
			}
			return 0, nil
		}
		if _, err := readConntrackNetlink(32, nil); err == nil {
			t.Errorf("缺失协议族 %d 的连接被当作真实零值", denied)
		}
	}
}

func TestConntrackDoTHotspotOnly(t *testing.T) {
	w := NewWriter(filepath.Join(t.TempDir(), "dpi_state.json"), "test")
	const mac = "aa:bb:cc:dd:ee:01"
	path := filepath.Join(t.TempDir(), "nf_conntrack")
	oldPaths := ConntrackPaths
	t.Cleanup(func() { ConntrackPaths = oldPaths })
	ConntrackPaths = []string{path}
	scan := func(ok bool, lines ...string) ConntrackFlowSplit {
		t.Helper()
		text := strings.Join(lines, "\n")
		if !ok {
			text += "\n" + strings.Repeat("x", 1<<20)
		}
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return w.ObserveConntrack(ConntrackFlowOptions{
			HotspotActive: true,
			Clients:       []ConntrackClient{{MAC: mac, IPs: []string{"192.168.43.10", "2001:db8::10"}}},
		}, nil, time.Now())
	}
	rows := []string{
		"tcp 6 90 ESTABLISHED src=192.168.43.10 dst=192.0.2.53 sport=41000 dport=853",
		"ipv6 10 udp 17 20 src=2001:db8::10 dst=2001:db8::53 sport=42001 dport=853",
		"ipv4 2 udp 17 30 src=192.0.2.55 dst=192.0.2.53 sport=42002 dport=853",
		"ipv4 2 tcp 6 120 ESTABLISHED src=192.0.2.10 dst=192.168.43.10 sport=42003 dport=853",
	}
	first := scan(true, rows...)
	if first.HotspotFlows != 3 || first.PerClientFlows[mac] != 3 || first.HostFlows != 1 || w.encdns.dotAttempts != 2 || w.encdns.dotFlows != 2 {
		t.Errorf("双栈热点 853 尝试计入本机或入站连接 %+v %+v", first, w.encdns)
	}
	if split := scan(false, rows[0]); split.HotspotFlows != 0 || len(split.PerClientFlows) != 0 || w.encdns.dotFlows != 0 {
		t.Errorf("失败后仍发布部分样本 %+v %+v", split, w.encdns)
	}
	rows[0] = strings.Replace(rows[0], "6 90", "6 60", 1)
	scan(true, rows...)
	if w.encdns.dotAttempts != 2 || w.encdns.dotFlows != 2 {
		t.Errorf("旧版连接表超时字段变化导致重复计数 %+v", w.encdns)
	}
	scan(true)
	if !w.state.ConntrackReadable || w.encdns.dotFlows != 0 || w.encdns.dotAttempts != 2 {
		t.Errorf("空表未清空实时数或丢失累计值 %+v", w.encdns)
	}
}

func TestConntrackReadBudget630(t *testing.T) {
	const limit = 1 << 16
	path := filepath.Join(t.TempDir(), "nf_conntrack")
	oldPaths := ConntrackPaths
	t.Cleanup(func() { ConntrackPaths = oldPaths })
	ConntrackPaths = []string{path, path}
	const row = "ipv4 2 tcp 6 120 ESTABLISHED src=192.0.2.1 dst=192.0.2.7 sport=41000 dport=443\n"
	if err := os.WriteFile(path, []byte(strings.Repeat(row, limit)), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		seen := 0
		got := ReadConntrackLines(func(string) { seen++ })
		if !got.Available || got.Readable != want || want && got.Flows != limit || !want && got.Flows != 0 || seen != limit {
			t.Errorf("表的有效性应为 %v，读取结果 %+v，回调 %d 次", want, got, seen)
		}
	}
	check(true)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString(row + row); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestConntrackRenewalScope630(t *testing.T) {
	now := time.Now()
	const first, second = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"
	opts := ConntrackFlowOptions{HotspotActive: true, Clients: []ConntrackClient{
		{MAC: first, IPs: []string{"192.0.2.1", "2001:db8::1", "192.0.2.3"}},
		{MAC: second, IPs: []string{"192.0.2.2", "192.0.2.3"}},
	}}
	const rows = "tcp 6 60 ESTABLISHED src=192.0.2.2 dst=198.51.100.1 sport=50001 dport=443\n" +
		"tcp 6 60 ESTABLISHED src=192.0.2.2 dst=198.51.100.2 sport=50002 dport=443\n" +
		"tcp 6 60 ESTABLISHED src=192.0.2.1 dst=198.51.100.2 sport=50003 dport=443\n" +
		"tcp 6 60 ESTABLISHED src=192.0.2.3 dst=198.51.100.3 sport=50004 dport=443\n" +
		"tcp 6 60 ESTABLISHED src=192.0.2.1 dst=198.51.100.4 sport=50005 dport=443\n" +
		"ipv6 10 udp 17 20 src=2001:db8::1 dst=2001:db8::8 sport=50006 dport=443\n"
	path := filepath.Join(t.TempDir(), "nf_conntrack")
	oldPaths := ConntrackPaths
	t.Cleanup(func() { ConntrackPaths = oldPaths })
	ConntrackPaths = []string{path}
	if err := os.WriteFile(path, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	w := NewWriter(filepath.Join(t.TempDir(), "dpi_state.json"), "test")
	for _, tc := range []struct {
		ip, owner string
		keep      bool
	}{
		{"198.51.100.1", first, false}, {"198.51.100.1", second, true},
		{"198.51.100.2", first, true}, {"198.51.100.2", second, true},
		{"198.51.100.3", first, false}, {"198.51.100.4", SelfCaptureScope, false},
		{"2001:db8::8", first, true}, {"2001:db8::8", second, false},
	} {
		names := NewIPNameTable()
		names.RecordDNS("example.test", []string{tc.ip}, 600, now.Add(-9*time.Minute), tc.owner)
		w.ObserveConntrack(opts, names, now)
		if _, ok := names.LookupForClient(tc.ip, tc.owner, now.Add(2*time.Minute)); ok != tc.keep {
			t.Errorf("地址 %s 归属 %s 续期 %v，应为 %v", tc.ip, tc.owner, ok, tc.keep)
		}
	}
}

func TestConntrackRenewalRechecksOwner630(t *testing.T) {
	const ip, first, second = "198.51.100.8", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"
	now := time.Now()
	for range 16 {
		names := NewIPNameTable()
		names.RecordDNS("same.example", []string{ip}, 600, now.Add(-9*time.Minute), first)
		pending := names.pendingRenewals(now.Unix())
		pending.record(ip, first)
		for range 1024 {
			pending.record("192.0.2.1", second)
		}
		if len(pending) != 1 || !pending[ip].active {
			t.Fatal("本轮临时集合只能包含表内需续期的名称")
		}
		// 同名异主的观测可能在扫描期间到达。无论谁先拿到表锁，
		// 新主的过期时间都应只来自自己的观测。
		done := make(chan struct{})
		go func() {
			defer close(done)
			names.RecordDNS("same.example", []string{ip}, 600, now.Add(-8*time.Minute), second)
		}()
		names.applyRenewals(pending, now.Unix())
		<-done
		e, ok := names.LookupForClient(ip, second, now)
		if !ok || e.Exp != now.Add(2*time.Minute).Unix() {
			t.Fatalf("跨设备借用了旧连接的过期时间 %+v", e)
		}
	}
}

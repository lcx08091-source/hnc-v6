package output

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDPIClientIPOwnershipRenewal(t *testing.T) {
	const (
		a    = "aa:bb:cc:00:00:01"
		b    = "aa:bb:cc:00:00:02"
		ip   = "192.168.43.20"
		next = "192.168.43.21"
	)
	p := filepath.Join(t.TempDir(), "dpi_state.json")
	w := NewWriter(p, "test")
	now := time.Now().Add(-10 * time.Second)
	w.RecordDNS("", ip, "192.0.2.53", "first.example", now)
	w.RecordTLS(a, ip, "192.0.2.1", "first.example", "", now.Add(time.Second))
	w.RecordFlow(b, ip, "192.0.2.1", false, 443, 500, true, now.Add(2*time.Second))
	w.RecordDNS(b, ip, "192.0.2.53", "second.example", now.Add(3*time.Second))
	w.RecordFlow("", ip, "192.0.2.1", false, 443, 127, true, now.Add(4*time.Second))
	w.RecordTLS(a, "2001:db8::2", "192.0.2.5", "first.example", "", now.Add(4*time.Second))
	w.RecordDNS(a, "192.168.43.22", "192.0.2.53", "first.example", now.Add(5*time.Second))
	w.RecordTLS(a, next, "192.0.2.5", "first.example", "", now.Add(6*time.Second))
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var state State
	if err = json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if state.ClientCount != 2 {
		t.Errorf("IP 复用导致设备被合并或重复: %d", state.ClientCount)
	}
	owners := map[string]string{}
	for _, c := range state.Clients {
		for _, addr := range c.ClientIPs {
			if prev := owners[addr]; prev != "" && prev != c.ClientMAC {
				t.Errorf("IP %s 同时归属 %s 及 %s", addr, prev, c.ClientMAC)
			}
			owners[addr] = c.ClientMAC
		}
		switch c.ClientMAC {
		case a:
			if c.DNSEvents != 2 || c.TLSEvents != 3 || c.ClientIP != next || c.TxBytes != 0 || c.LastHostname != "first.example" {
				t.Errorf("首次 MAC 承接或归属错误 %+v", c)
			}
		case b:
			if c.DNSEvents != 1 || c.ClientIP != ip || c.TxBytes != 127 || c.LastHostname != "second.example" {
				t.Errorf("新设备归属错误 %+v", c)
			}
		default:
			t.Errorf("多余设备 %+v", c)
		}
	}
	if owners[ip] != b || owners[next] != a || owners["2001:db8::2"] != a {
		t.Errorf("地址归属不正确 %v", owners)
	}
}

func TestDPIClientIPExpiryAndLatePackets(t *testing.T) {
	const a, b, ip = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "192.168.43.20"
	p := filepath.Join(t.TempDir(), "dpi_state.json")
	w := NewWriter(p, "test")
	now := time.Now()
	w.RecordDNS(a, ip, "192.0.2.53", "first.example", now.Add(-8*time.Minute))
	w.RecordDNS(a, "2001:db8::2", "192.0.2.53", "second.example", now.Add(-time.Minute))
	w.RecordFlow("", ip, "192.0.2.1", true, 443, 99, true, now.Add(-time.Minute))
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var state State
	if err = json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if c := state.Clients[a]; c.ClientIP != "2001:db8::2" || len(c.ClientIPs) != 1 || c.TxBytes != 0 {
		t.Errorf("已过期地址仍可归属 %+v", c)
	}
	w.RecordDNS(b, ip, "192.0.2.53", "new.example", now)
	w.RecordTLS(a, ip, "192.0.2.1", "old.example", "", now.Add(-time.Minute))
	w.RecordFlow("", ip, "192.0.2.1", true, 443, 91, true, now)
	if w.clients[b].TxBytes != 91 || w.clients[a].TxBytes != 0 {
		t.Error("迟到事件抢回已转移的地址")
	}
}

func TestDPIClientIndicesStayBounded(t *testing.T) {
	w := NewWriter(filepath.Join(t.TempDir(), "dpi_state.json"), "test")
	now := time.Now()
	for i := 1; i < maxClients*3; i++ {
		mac := fmt.Sprintf("aa:bb:cc:dd:%02x:%02x", i>>8, i&255)
		w.RecordDNS(mac, fmt.Sprintf("2001:db8::%x", i), "192.0.2.53", "test.example", now)
	}
	for i := 1; i < maxIPsPerClient*3; i++ {
		w.RecordDNS("aa:bb:cc:00:ff:ff", fmt.Sprintf("2001:db8:abcd::%x", i), "192.0.2.53", "test.example", now.Add(time.Second))
	}
	if len(w.clients) > maxClients || len(w.ipIndex) > maxClients+maxIPsPerClient {
		t.Fatalf("索引随地址轮换增长: clients=%d index=%d", len(w.clients), len(w.ipIndex))
	}
	for ip, c := range w.ipIndex {
		if _, ok := c.ClientIPs[ip]; !ok || w.clients[c.ClientMAC] != c {
			t.Fatal("驱逐后残留旧地址索引", ip)
		}
	}
}

func TestConntrackConflictCountsOnlyHotspotTotal(t *testing.T) {
	ips := []string{"192.168.43.12"}
	got := ClassifyConntrackLines([]string{
		"ipv4 2 tcp 6 300 ESTABLISHED src=192.168.43.12 dst=198.51.100.8 sport=40000 dport=443 packets=1 bytes=110 src=198.51.100.8 dst=10.1.1.1 sport=443 dport=40000 packets=1 bytes=220 [ASSURED] mark=0 use=1",
	}, ConntrackFlowOptions{HotspotActive: true, Clients: []ConntrackClient{
		{MAC: "aa:bb:cc:00:00:01", IPs: ips}, {MAC: "aa:bb:cc:00:00:02", IPs: ips},
	}})
	if got.HotspotFlows != 1 || got.HostFlows != 0 || len(got.PerClientFlows) > 0 {
		t.Fatalf("有歧义的地址不应计入具体设备: %+v", got)
	}
}

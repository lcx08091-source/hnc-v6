package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"testing"
)

func TestDNSUpstream620GatewayScope(t *testing.T) {
	gateway := func(ip string) uint32 { return binary.NativeEndian.Uint32(net.ParseIP(ip).To4()) }
	raw := fmt.Sprintf("Iface Destination Gateway Flags RefCnt Use Metric Mask\nwlan0 00000000 %08X 0003 0 0 1 00000000\n", gateway("192.168.1.1"))
	for _, tc := range []struct{ label, route, arp, wantIP, wantMAC string }{
		{"matching", raw, "192.168.1.1 0x1 0x2 02:00:00:00:00:11 * wlan0\n", "192.168.1.1", "02:00:00:00:00:11"},
		{"other", raw, "192.168.1.1 0x1 0x2 02:00:00:00:00:11 * eth0\n", "192.168.1.1", ""},
		{"incomplete", raw, "192.168.1.1 0x1 0x4 02:00:00:00:00:11 * wlan0\n", "192.168.1.1", ""},
		{"split", raw, "192.168.1.1 0x1 0x2 02:00:00:00:00:11 * wlan0\n192.168.1.1 0x1 0x2 02:00:00:00:00:12 * wlan0\n", "192.168.1.1", ""},
		{"noGatewayPreferred", raw + "rmnet0 00000000 00000000 0001 0 0 0 00000000\n", "", "", ""},
		{"badMetric", raw + fmt.Sprintf("wlan1 00000000 %08X 0003 0 0 ? 00000000\n", gateway("10.7.8.9")), "", "192.168.1.1", ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			ip, mac := parseDefaultGatewayFromProc([]byte(tc.route), []byte("arp header\n"+tc.arp), nil)
			if ip != tc.wantIP || mac != tc.wantMAC {
				t.Errorf("got %q %q want %q %q", ip, mac, tc.wantIP, tc.wantMAC)
			}
		})
	}
}

func BenchmarkDNSUpstream620(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		_ = defaultUpstreamSig("wlan2")
	}
}

func TestDNSLocalUDPSelection620(t *testing.T) {
	if dnsRouteSource(-1, &syscall.SockaddrInet4{}) != nil {
		t.Fatal("invented source for closed socket")
	}
	addr := &syscall.SockaddrInet4{Port: 53, Addr: [4]byte{127, 0, 0, 1}}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if got := dnsRouteSource(fd, addr); !got.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("v4 %s", got)
	}
	if _, ok := fastFlagUpIfacesOnSocket("/sys/class/net", nil, fd); !ok {
		t.Fatal("cannot reuse local datagram socket for interface readback")
	}
	if _, ok := parseDecIntFast([]byte("99999999999999999999999")); ok {
		t.Fatal("metric overflow")
	}
}

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func dnsCostRoute620(name string, gw [4]byte, metric int) string {
	flags := 1
	if gw != ([4]byte{}) {
		flags |= 2
	}
	return fmt.Sprintf("%s\t00000000\t%08X\t%04X\t0\t0\t%d\t00000000\t0\t0\t0\n", name, binary.NativeEndian.Uint32(gw[:]), flags, metric)
}

// With a direct mobile uplink the ARP table is never part of the signature.
// Observing opens on this fixture checks actual I/O rather than a guessed
// execution time. An immediately following Wi-Fi transition must see ARP.
func TestDNSUpstreamCost620NoARPForDirectRoute(t *testing.T) {
	d := t.TempDir()
	route, arp := filepath.Join(d, "route"), filepath.Join(d, "arp")
	write := func(path, rows string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("header\n"+rows), 0600); err != nil {
			t.Fatal(err)
		}
	}
	wifi := dnsCostRoute620("wlan0", [4]byte{192, 168, 1, 1}, 10)
	write(arp, "192.168.1.1 0x1 0x2 02:00:00:00:00:aa * wlan0\n")
	write(route, wifi+dnsCostRoute620("rmnet0", [4]byte{}, 1))
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if _, err = syscall.InotifyAddWatch(fd, arp, syscall.IN_OPEN); err != nil {
		t.Fatal(err)
	}
	var events [256]byte
	if ip, mac := defaultGatewaySigFromProc(route, arp, nil); ip != "" || mac != "" {
		t.Fatalf("direct route picked Wi-Fi: %q %q", ip, mac)
	}
	if n, err := syscall.Read(fd, events[:]); n > 0 || err != syscall.EAGAIN {
		t.Errorf("consulted ARP without a gateway: bytes=%d err=%v", n, err)
	}
	write(route, wifi)
	if ip, mac := defaultGatewaySigFromProc(route, arp, nil); ip != "192.168.1.1" || mac != "02:00:00:00:00:aa" {
		t.Fatalf("missed gateway change: %q %q", ip, mac)
	}
	if n, err := syscall.Read(fd, events[:]); n <= 0 || err != nil {
		t.Errorf("did not read current ARP: bytes=%d err=%v", n, err)
	}
	write(arp, "192.168.1.1 0x1 0x2 02:00:00:00:00:BB * wlan0\n")
	if _, mac := defaultGatewaySigFromProc(route, arp, nil); mac != "02:00:00:00:00:bb" {
		t.Fatalf("stale gateway MAC %q", mac)
	}
}

func TestDNSUpstreamCost620LiveInterfaceFlags(t *testing.T) {
	dir := t.TempDir()
	set := func(name, raw string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "flags"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(skip map[string]bool, want ...string) {
		t.Helper()
		// No real interfaces. Force the sysfs fallback using an invalid socket.
		got, ok := fastFlagUpIfacesOnSocket(dir, skip, -1)
		if !ok || !slices.Equal(got, want) {
			t.Errorf("got %q available=%v want %q", got, ok, want)
		}
	}
	set("rmnet_data9", "0x1091\n")
	set("ccmni0", "0x1090\n")
	set("ap0", "0x1003\n")
	set("ifb0", "0x1003\n")
	set("loop", "0x0049\n")
	check(nil, "rmnet_data9")
	set("ccmni0", "0x1091\n")
	check(map[string]bool{"ap0": true}, "ccmni0", "rmnet_data9")
	set("rmnet_data9", "0x1090\n")
	check(nil, "ccmni0")
	if err := os.RemoveAll(filepath.Join(dir, "ccmni0")); err != nil {
		t.Fatal(err)
	}
	check(nil)
}

func TestDNSUpstreamCost620DirSnapshots(t *testing.T) {
	dir := t.TempDir()
	var want []string
	for i := 0; i < 40; i++ {
		name := fmt.Sprintf("rmnet_data%02d", i)
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
		want = append(want, name)
	}
	// Force multiple getdents calls with reused scratch space. Names must
	// survive overwritten batches, including after the inline list fills.
	var buf [64]byte
	var got []string
	collect := func(name string) { got = append(got, name) }
	if !dnsVisitNetNames(dir, buf[:], collect) {
		t.Fatal("cannot read fixture directory")
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("incomplete snapshot: got %q want %q", got, want)
	}
	// A later record may fail to fit (EINVAL). Partial lists would make
	// callers infer a switch to a different network.
	if err := os.Mkdir(filepath.Join(dir, strings.Repeat("a", 100)), 0700); err != nil {
		t.Fatal(err)
	}
	got = nil
	if dnsVisitNetNames(dir, buf[:], collect) || len(got) != 0 {
		t.Fatalf("reported a failed snapshot as usable: %q", got)
	}
}

func BenchmarkDNSUpstreamCost620(b *testing.B) {
	route := []byte("header\n" + strings.Repeat(fmt.Sprintf("%-127s\n", "wlan0 0001A8C0 00000000 0001 0 0 0 00FFFFFF"), 25) + dnsCostRoute620("wlan0", [4]byte{192, 168, 1, 1}, 10))
	arp := []byte("header\n" + strings.Repeat("192.168.1.2 0x1 0x2 02:00:00:00:00:01 * wlan0\n", 40) + "192.168.1.1 0x1 0x2 02:00:00:00:00:02 * wlan0\n")
	b.Run("route-parse", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = parseDefaultGatewayFromProc(route, arp, nil)
		}
	})
	b.Run("gateway-proc", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = defaultGatewaySigFromProc(procNetRoutePath, neighArpPath, nil)
		}
	})
	b.Run("interface-flags", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = fastFlagUpIfaces(nil)
		}
	})
}

//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSelfFirewallStatus620(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "run", "hnc_state")
	writeFileT(t, filepath.Join(dir, "run", "iface_detect.json"), `{"iface":"wlan1","authoritative":true}`)
	if got := selfFirewallDetectActiveHotspotIface(dir); got != "wlan1" {
		t.Fatalf("旧版缺省状态 %q", got)
	}
	for _, state := range []string{"PENDING", "OFF", "PASSIVE", "ACTIVE:../bad"} {
		writeFileT(t, p, state)
		got := selfFirewallDetectActiveHotspotIface(dir)
		if got != "" || evalCellularOnlyVPNFromRoutes([]string{"tun0", "rmnet_data0", "wlan1"}, nil, got) {
			t.Errorf("旧记录吞掉上游 Wi-Fi %q -> %q", state, got)
		}
	}
	writeFileT(t, p, "ACTIVE:ap0")
	if got := selfFirewallDetectActiveHotspotIface(dir); got != "ap0" {
		t.Fatalf("状态就绪 %q", got)
	}
	if err := os.Rename(p, p+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p+".old", p); err != nil {
		t.Fatal(err)
	}
	if got := selfFirewallDetectActiveHotspotIface(dir); got != "" {
		t.Errorf("软链被视为热点 %q", got)
	}
}

func TestSelfFirewallStatus620FIFO(t *testing.T) {
	t.Run("state", func(t *testing.T) {
		dir := t.TempDir()
		requireReadonlyFIFO620(t, filepath.Join(dir, "run", "hnc_state"), func() { _ = selfFirewallDetectActiveHotspotIface(dir) })
	})
	t.Run("metadata", func(t *testing.T) {
		dir := t.TempDir()
		e := &selfFirewallEngine{srv: &server{hncDir: dir}, packagesListPath: filepath.Join(dir, "packages.list")}
		writeFileT(t, e.packagesListPath, "test.local 10123\n")
		requireReadonlyFIFO620(t, filepath.Join(dir, "run", "dpi_state.json"), func() { _, _, _ = e.resolveLocalAppMetadata(10123, "test.local", "Test") })
	})
}

//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func setupWebUIBoundary620(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	mk := func(name, cidr string) webuiIfaceInfo {
		ip, network, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		network.IP = ip
		return webuiIfaceInfo{Name: name, Up: true, Addrs: []*net.IPNet{network}}
	}
	fake := []webuiIfaceInfo{mk("wlan0", "10.0.0.1/24"), mk("wlan1", "10.0.1.1/24"), mk("ap0", "192.168.43.1/24"), mk("rndis0", "172.20.1.1/24")}
	old, ttl := webuiListIfaces, webuiBoundaryTTL
	webuiListIfaces = func() []webuiIfaceInfo { return fake }
	webuiBoundaryTTL = time.Minute
	t.Cleanup(func() {
		webuiListIfaces, webuiBoundaryTTL = old, ttl
		webuiBoundaryMu.Lock()
		delete(webuiBoundarySnap, dir)
		webuiBoundaryMu.Unlock()
	})
	return dir
}

func TestWebUIStatus620FIFO(t *testing.T) {
	for _, file := range []string{"run/hnc_state", "run/iface_detect.json", "run/hotspot_iface", "run/iface.cache", "run/wan_iface", "data/rules.json"} {
		t.Run(file, func(t *testing.T) {
			dir := setupWebUIBoundary620(t)
			requireReadonlyFIFO620(t, filepath.Join(dir, file), func() { _ = loadWebUIBoundary(dir) })
		})
	}
}

func TestWebUIStatus620Generation(t *testing.T) {
	dir := setupWebUIBoundary620(t)
	p := filepath.Join(dir, "run", "hnc_state")
	peer := net.ParseIP("192.168.43.8")
	gateway := net.ParseIP("192.168.43.1")
	allowed := func() bool { return webuiAccessDecision(dir, peer, gateway) }
	check := func(want bool, reason string) {
		t.Helper()
		if got := allowed(); got != want {
			t.Errorf("%s，远程访问 %v，预期 %v", reason, got, want)
		}
		if !webuiAccessDecision(dir, net.ParseIP("127.0.0.1")) {
			t.Error("回环意外受限")
		}
	}
	check(true, "干净首装保留原有 ACL")
	writeFileT(t, p, "ACTIVE:ap0")
	check(true, "热点就绪")
	if webuiAccessDecision(dir, net.ParseIP("10.0.1.8")) {
		t.Error("没有本地目标地址的外部来源未拒绝")
	}
	writeFileT(t, p, "PENDING")
	check(false, "停用立即生效")
	writeFileT(t, p, "ACTIVE:ap0")
	check(true, "重连")
	if err := os.Rename(p, p+".old"); err != nil {
		t.Fatal(err)
	}
	check(false, "已见状态消失")
	if err := os.Symlink(p+".old", p); err != nil {
		t.Fatal(err)
	}
	check(false, "状态软链")
	if err := os.Rename(p+".old", p); err != nil {
		t.Fatal(err)
	}
	check(true, "状态恢复")
	for _, wrong := range []string{"", "PENDING\nACTIVE:ap0", "ACTIVE:bad iface", "ACTIVE:missing0"} {
		writeFileT(t, p, wrong)
		check(false, "异常或无法核实的热点 "+wrong)
	}
}

func TestWebUIStatus620NoStaleDown(t *testing.T) {
	dir := setupWebUIBoundary620(t)
	run := filepath.Join(dir, "run")
	writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:ap0")
	writeFileT(t, filepath.Join(run, "iface.cache"), "wlan1")
	det := filepath.Join(run, "iface_detect.json")
	now := time.Now()
	writeFileT(t, det, fmt.Sprintf(`{"ts":%d,"iface":"wlan1","usb_tether":["rndis0"]}`, now.Add(-time.Hour).Unix()))
	check := func(src, dst string, want bool) {
		t.Helper()
		if got := webuiRemoteBoundaryAllowed(dir, net.ParseIP(src), net.ParseIP(dst)); got != want {
			t.Errorf("%s -> %s 得到 %v，预期 %v", src, dst, got, want)
		}
	}
	check("192.168.43.8", "192.168.43.1", true)
	check("10.0.1.9", "10.0.1.1", false)
	check("172.20.1.9", "172.20.1.1", false)
	writeFileT(t, det, fmt.Sprintf(`{"ts":%d,"iface":"ap0","upstream":"wlan1","usb_tether":["rndis0"]}`, now.Unix()))
	check("172.20.1.9", "172.20.1.1", true)
	check("10.0.1.9", "10.0.1.1", false)
	next := det + ".next"
	writeFileT(t, next, fmt.Sprintf(`{"ts":%d,"iface":"ap0","upstream":"wlan1","usb_tether":["rndis9"]}`, now.Unix()))
	old, err := os.Stat(det)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(next, old.ModTime(), old.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, det); err != nil {
		t.Fatal(err)
	}
	check("172.20.1.9", "172.20.1.1", false)
	fake := webuiListIfaces
	webuiBoundaryTTL = 0
	webuiListIfaces = func() []webuiIfaceInfo { writeFileT(t, filepath.Join(run, "hnc_state"), "PENDING"); return fake() }
	check("192.168.43.8", "192.168.43.1", false)
}

func TestWebUIStatus620Legacy(t *testing.T) {
	for _, file := range []string{"iface_detect.json", "hotspot_iface", "iface.cache"} {
		t.Run(file, func(t *testing.T) {
			dir := setupWebUIBoundary620(t)
			path := filepath.Join(dir, "run", file)
			content := "ap0"
			if file == "iface_detect.json" {
				content = `{"iface":"ap0","authoritative":true}`
			}
			writeFileT(t, path, content)
			check := func(want bool) {
				t.Helper()
				if got := webuiRemoteBoundaryAllowed(dir, net.ParseIP("192.168.43.9"), net.ParseIP("192.168.43.1")); got != want {
					t.Errorf("旧版来源访问=%v，预期 %v", got, want)
				}
			}
			check(true)
			future := time.Now().Add(time.Hour)
			if err := os.Chtimes(path, future, future); err != nil {
				t.Fatal(err)
			}
			check(false)
			if err := os.Rename(path, path+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".old", path); err != nil {
				t.Fatal(err)
			}
			check(false)
		})
	}
}

func TestWebUIStatus620UnknownThenMissing(t *testing.T) {
	dir := setupWebUIBoundary620(t)
	state := filepath.Join(dir, "run", "hnc_state")
	allowed := func() bool { return webuiRemoteBoundaryAllowed(dir, net.ParseIP("10.0.0.2"), nil) }
	writeFileT(t, state+".old", "ACTIVE:wlan0")
	if err := os.Symlink(state+".old", state); err != nil {
		t.Fatal(err)
	}
	if allowed() {
		t.Error("首次读取为软链仍可远程访问")
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if allowed() {
		t.Error("状态损坏后消失被当作了干净首装")
	}
	writeFileT(t, state, "ACTIVE:wlan0")
	if !allowed() {
		t.Error("合法的单 Wi-Fi 热点未恢复")
	}
	writeFileT(t, filepath.Join(dir, "run", "iface_detect.json"), `{"upstream":"wlan0","iface":"wlan0"}`)
	if allowed() {
		t.Error("上游 STA 与热点相同被放行")
	}
}

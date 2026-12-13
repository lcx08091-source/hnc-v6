//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMultiIfaceStatus620(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "run", "iface_detect.json")
	requireReadonlyFIFO620(t, p, func() { _, _ = v6ReadIfaceDetectDefaultWANs(dir) })
}

func TestMultiIfaceStatus620Sources(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "run", "iface_detect.json")
	state := filepath.Join(dir, "run", "hnc_state")
	writeFileT(t, p, `{"iface":"wlan2","authoritative":true,"upstream":"wlan0","default_route_ifaces":"wlan1,v4-rmnet_data0 tun0"}`)
	wans, ap := v6ReadIfaceDetectDefaultWANs(dir)
	if ap != "wlan2" || !wans["wlan1"] || !wans["wlan0"] || !wans["rmnet_data0"] || wans["tun0"] {
		t.Fatal(wans, ap)
	}
	for _, s := range []string{"PENDING", "ACTIVE:ap0", "ACTIVE:../bad"} {
		writeFileT(t, state, s)
		if _, ap := v6ReadIfaceDetectDefaultWANs(dir); ap != "" {
			t.Errorf("状态为 %q，旧代 %s 仍被当作权威热点", s, ap)
		}
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	for _, stamp := range []int64{time.Now().Add(-time.Hour).Unix(), time.Now().Add(time.Hour).Unix(), -1} {
		writeFileT(t, p, fmt.Sprintf(`{"ts":%d,"iface":"wlan1","authoritative":true,"upstream":"wlan0"}`, stamp))
		if wans, ap := v6ReadIfaceDetectDefaultWANs(dir); ap != "" || len(wans) > 0 {
			t.Errorf("过期或异常时间被当作当前路由 %d %s %v", stamp, ap, wans)
		}
	}
	writeFileT(t, p, `{"iface":"wlan2","authoritative":true,"default_route_ifaces":["wlan1","wlan0"]}`)
	if err := os.Rename(p, p+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p+".old", p); err != nil {
		t.Fatal(err)
	}
	if wans, ap := v6ReadIfaceDetectDefaultWANs(dir); ap != "" || len(wans) > 0 {
		t.Errorf("链接被当作当前路由 %s %v", ap, wans)
	}
}

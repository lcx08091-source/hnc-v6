//go:build linux

package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestWiFiTargetsRequireCurrentRole(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan0")
	prev := v6CollectProbeInputsFn
	t.Cleanup(func() { v6CollectProbeInputsFn = prev })
	for _, tc := range []struct {
		name, ip, upstream string
		index              int
		want               bool
	}{
		{"active", "192.168.43.1", "rmnet0", 7, true},
		{"sta", "192.168.43.1", "wlan0", 7, false},
		{"clat", "192.168.43.1", "v4-wlan0", 7, false},
		{"changed", "192.168.43.1", "rmnet0", 8, false},
		{"address", "192.168.43.9", "rmnet0", 7, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFileT(t, filepath.Join(dir, "run", "iface_detect.json"), fmt.Sprintf(`{"schema":1,"ts":%d,"iface":"wlan0","method":"tethering","wlan0_ap":true,"authoritative":true,"ipv4":"192.168.43.1","ifindex":7,"upstream":"rmnet0","tether_upstreams":["rmnet0",%q]}`, time.Now().Unix(), tc.upstream))
			inputs := []V6IfaceProbeInput{
				{Name: "wlan0", Ifindex: tc.index, OperUp: true, IPv4CIDRs: []string{tc.ip + "/24"}},
				{Name: "ap_br_wlan1", Ifindex: 9, OperUp: true, IPv4CIDRs: []string{"192.168.44.1/24"}},
				{Name: "wlan1", Ifindex: 10, OperUp: true, MasterBridge: "ap_br_wlan1", IPv4CIDRs: []string{"192.168.44.1/24"}},
				{Name: "usb2", Ifindex: 11, OperUp: true, IPv4CIDRs: []string{"192.168.42.1/24"}},
				{Name: "ap3", Ifindex: 12, OperUp: true, IsDefaultWAN: true, IPv4CIDRs: []string{"192.168.49.1/24"}},
			}
			v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput { return inputs }
			want := []string{"ap_br_wlan1"}
			if tc.want {
				want = append([]string{"wlan0"}, want...)
			}
			var got []string
			for _, d := range v6WiFiTargets(dir, "wlan0") {
				got = append(got, d.Name)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("三层 Wi-Fi 目标 %v，期望 %v", got, want)
			}
			inputs[0].IsDefaultWAN = true
			if ds := v6WiFiTargets(dir, "wlan0"); len(ds) != 1 || ds[0].Name != "ap_br_wlan1" {
				t.Fatal("当前路由必须优先于旧的 AP 提示", ds)
			}
		})
	}
}

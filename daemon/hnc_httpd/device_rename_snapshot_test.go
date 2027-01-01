package main

import (
	"testing"
	"time"

	"hnc.io/dpid/devname"
)

func TestDeviceRenameIgnoresClearedSnapshot(t *testing.T) {
	dir, s := identityServer(t, map[string]string{identityC: "原备注"})
	mmWrite(t, dir, "run/hnc_state", "ACTIVE:wlan1")
	mmWrite(t, dir, "run/neigh_fallback.disabled", "1")
	check := func(name, src string) {
		t.Helper()
		payload := captureGETHandlerJSON(s.apiDevices, "/api/devices")
		for _, raw := range payload["devices"].([]any) {
			row := raw.(map[string]any)
			if row["mac"] != identityC {
				continue
			}
			if row["hostname"] != name || row["hostname_src"] != src {
				t.Errorf("返回 %v/%v，期望 %s/%s", row["hostname"], row["hostname_src"], name, src)
			}
			return
		}
		t.Fatal("缺少目标设备")
	}
	rename := func(name string) {
		t.Helper()
		code, r := hnc01PostAction(t, s, "device_rename", map[string]string{"mac": identityC, "name": name})
		if code != 200 || !r.OK {
			t.Fatal(r)
		}
	}
	stale := func(ip string) {
		mmWrite(t, dir, "data/devices.json", map[string]any{identityC: map[string]any{"mac": identityC, "ip": ip, "online": true, "last_seen": time.Now().Unix(), "hostname": "原备注", "hostname_src": "manual"}})
	}
	stale("192.168.43.44")
	check("原备注", "manual")
	rename("")
	check(devname.MACFallback(identityC), "mac")
	stale("")
	check(devname.MACFallback(identityC), "mac")
	rename("新备注")
	check("新备注", "manual")
	rename("")
	check(devname.MACFallback(identityC), "mac")
	mmWrite(t, dir, "run/dpi_devid.json", map[string]any{"devices": map[string]any{identityC: map[string]any{"hostname": "AutoTablet", "hostname_src": "mdns", "os": "android"}}})
	check("AutoTablet", "mdns")
	names, _ := s.buildDeviceDirectory()
	if names[identityC] != "AutoTablet" {
		t.Errorf("连接目录残留旧名称 %v", names)
	}
	mmWrite(t, dir, deviceNamesRelPath, "{")
	check("原备注", "manual")
	mmWrite(t, dir, deviceNamesRelPath, map[string]string{"AA:BB:04:00:09:03": "大写键"})
	check("大写键", "manual")
}

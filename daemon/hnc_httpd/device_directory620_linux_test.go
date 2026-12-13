package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// 目录与连接页必须使用同一套当前地址归属；标题可以保留离线昵称。
func TestDeviceDirectory620AddressAuthority(t *testing.T) {
	dir := t.TempDir()
	s := newServer(dir)
	defer simStores.Delete(dir)
	now := time.Now().Unix()
	const a, b, c, d, e = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03", "aa:bb:cc:dd:ee:04", "aa:bb:cc:dd:ee:05"
	path := filepath.Join(dir, "data/devices.json")
	writeFileT(t, path, fmt.Sprintf(`{
        "%s":{"online":false,"ip":"192.0.2.11","ipv6":"2001:db8::11","last_seen":%d,"hostname":"old"},
        "%s":{"online":true,"ip":"192.0.2.12","ipv6":["2001:db8::12","2001:db8::22"],"ips":["::ffff:192.0.2.22","127.0.0.1"],"last_seen":%d},
        "%s":{"online":true,"ip":"192.0.2.12","ip6":"2001:0db8::12","last_seen":%d},
        "%s":{"online":true,"ip":"192.0.2.14","client_ips":["2001:db8::14"],"last_seen":%d},
        "%s":{"online":true,"ip":"192.0.2.15","last_seen":%d},
        "02:5e:00:00:00:77":{"sim":true,"online":true,"ip":"192.0.2.77","last_seen":%d}
    }`, a, now, b, now, c, now, d, now-700, e, now+600, now))
	writeFileT(t, filepath.Join(dir, "data/device_names.json"), `{"aa:bb:cc:dd:ee:01":"离线设备"}`)
	writeFileT(t, filepath.Join(dir, "run/dpi_state.json"), fmt.Sprintf(`{"mode":"ok","generated_at":%d,"clients":{
       "old":{"client_mac":"%s","client_ip":"192.0.2.11","last_seen":%d},
       "new":{"client_mac":"%s","client_ip":"192.0.2.21","last_seen":%d}
    }}`, now, a, now, b, now))
	want := map[string]string{"192.0.2.22": b, "192.0.2.21": b, "2001:db8::22": b}
	check := func(kind string, names, ips map[string]string) {
		if !reflect.DeepEqual(ips, want) {
			t.Errorf("%s 串用了离线、同代冲突或历史地址 %+v，期望 %+v", kind, ips, want)
		}
		if names != nil && names[a] != "离线设备" {
			t.Errorf("%s 离线名称丢失 %v", kind, names)
		}
	}
	raw := map[string]string{}
	for mac, ips := range s.deviceIPsByMAC() {
		for _, ip := range ips {
			raw[ip] = mac
		}
	}
	check("连接页", nil, raw)
	names, ips := s.buildDeviceDirectory()
	check("设备目录", names, ips)
	names, ips = scalpelBuildDeviceDirectory(s)
	check("连接归属", names, ips)
	// 同一文件替换使新租约生效，不得泄露旧昵称或保留旧的冲突结论。
	writeFileT(t, path+".next", fmt.Sprintf(`{"%s":{"ip":"192.0.2.12","last_seen":%d,"online":true,"ipv6":"2001:db8::12"}}`, c, now))
	if err := os.Rename(path+".next", path); err != nil {
		t.Fatal(err)
	}
	_, ips = scalpelBuildDeviceDirectory(s)
	if ips["192.0.2.12"] != c || ips["2001:db8::12"] != c {
		t.Errorf("有效的新地址未恢复 %+v", ips)
	}
}

func TestDeviceDirectory620Online(t *testing.T) {
	for _, tc := range []struct {
		name   string
		online bool
		delta  int64
		want   bool
	}{
		{"离线有近期时间戳", false, -1, false}, {"时间超前", true, 600, false}, {"已过期", true, -600, false}, {"当前", true, -1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := newServer(dir)
			defer simStores.Delete(dir)
			now := time.Now()
			writeFileT(t, filepath.Join(dir, "data/rules.json"), `{"devices":{},"blacklist":[]}`)
			writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"aa:bb:cc:dd:ee:12":{"ip":"192.0.2.12","last_seen":%d,"online":%t}}`, now.Unix()+tc.delta, tc.online))
			_, payload := s.buildDevicesPayload()
			devices, ok := payload["devices"].([]map[string]any)
			v := buildVectorLiveSummary(s, now)
			_, n, _, _ := scalpelHotspotOnlineState(s)
			if !ok || len(devices) != 1 || devices[0]["online"] != tc.want || (v.Online == 1) != tc.want || (n == 1) != tc.want {
				t.Errorf("三处状态与有效证据不符，期望 %v：终端%+v，摘要%d，连接%d", tc.want, devices, v.Online, n)
			}
		})
	}
}

func TestDeviceDirectory620FIFO(t *testing.T) {
	for _, name := range []string{"devices.json", "device_names.json"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := newServer(dir)
			defer simStores.Delete(dir)
			requireReadonlyFIFO620(t, filepath.Join(dir, "data", name), func() { s.buildDeviceDirectory() })
		})
	}
}

func TestDeviceDirectory620DPIEvidence(t *testing.T) {
	dir := t.TempDir()
	s := newServer(dir)
	defer simStores.Delete(dir)
	now := time.Now()
	writeFileT(t, filepath.Join(dir, "data/devices.json"), "{}")
	p := filepath.Join(dir, "run/dpi_state.json")
	for _, tc := range []struct {
		mode   string
		delta  int64
		active bool
	}{
		{"ok", 0, true}, {"ok", -600, false}, {"ok", 500, false}, {"no_capture", 0, false},
	} {
		writeFileT(t, p, fmt.Sprintf(`{"mode":%q,"generated_at":%d,"clients":{"a":{"client_ip":"192.0.2.3","client_mac":"aa:bb:cc:dd:ee:03","last_seen":%d}}}`, tc.mode, now.Unix()+tc.delta, now.Unix()))
		_, payload := s.buildDevicesPayload()
		list, _ := payload["devices"].([]map[string]any)
		got := len(list) == 1 && list[0]["online"] == true
		online := buildVectorLiveSummary(s, now).Online
		if got != tc.active || (online > 0) != tc.active {
			t.Errorf("失效的 DPI 快照仍冒充在线 %+v 设备%v 摘要%d", tc, got, online)
		}
	}
	writeFileT(t, filepath.Join(dir, "run/hnc_state"), "PENDING")
	writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"aa:bb:cc:dd:ee:03":{"ip":"192.0.2.3","last_seen":%d,"online":true}}`, now.Unix()))
	_, ips := s.buildDeviceDirectory()
	active, count, _, _ := scalpelHotspotOnlineState(s)
	if active || count != 0 || len(ips) > 0 {
		t.Fatalf("热点已关仍沿用旧归属 active=%v count=%d owners=%v", active, count, ips)
	}
}

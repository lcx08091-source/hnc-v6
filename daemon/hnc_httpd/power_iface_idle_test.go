package main

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestActivityScreenCertaintyBroadcast(t *testing.T) {
	defer actState.cur.Store(actState.cur.Load())
	a := Activity{Known: true}
	activityPublish(a)
	for _, known := range []bool{true, false} {
		ch := activityChanged()
		a.ScreenKnown, a.ScreenOn = known, known
		if !activityPublish(a) {
			t.Fatalf("已知亮屏和未知互换未唤醒，known=%v", known)
		}
		select {
		case <-ch:
		default:
			t.Fatal("未通知等待者")
		}
	}
}

func TestActivityIfaceFreshness(t *testing.T) {
	dir := t.TempDir()
	s := &server{hncDir: dir, jsonCache: newJSONFileCache()}
	put := func(name, data string) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		if got := s.currentHotspotIface(); got != want {
			t.Fatalf("热点口=%q，期望 %q", got, want)
		}
	}
	put("run/iface.cache", "wlan1")
	put("data/rules.json", `{"hotspot_iface":"wlan2"}`)
	put("data/devices.json", `{"old":{"iface":"wlan1"}}`)
	put("run/hnc_state", "PENDING")
	check("")
	w := httptest.NewRecorder()
	s.apiIfaceInfo(w, httptest.NewRequest("GET", "/api/iface_info", nil))
	if strings.TrimSpace(w.Body.String()) != "{}" {
		t.Fatalf("待机不应从旧设备表复活接口 %s", w.Body.String())
	}
	put("run/hnc_state", "")
	now := time.Now().Unix()
	put("run/iface_detect.json", fmt.Sprintf(`{"ts":%d,"method":"none","iface":""}`, now))
	check("")
	put("run/iface_detect.json", fmt.Sprintf(`{"ts":%d,"iface":"ap0","method":"scan"}`, now))
	check("ap0")
	put("run/iface.cache", "wlan0")
	put("data/rules.json", `{"hotspot_iface":"wlan0"}`)
	put("run/iface_detect.json", fmt.Sprintf(`{"ts":%d,"iface":"wlan0","authoritative":true}`, now-601))
	check("")
	put("run/iface_detect.json", fmt.Sprintf(`{"ts":%d,"iface":"wlan0"}`, now))
	check("")
	put("run/iface_detect.json", fmt.Sprintf(`{"ts":%d,"iface":"wlan0","wlan0_ap":true}`, now))
	check("wlan0")
	put("run/hnc_state", "ACTIVE:ap0")
	check("ap0")
}

func TestActivityDetectRejectsStaleSTA(t *testing.T) {
	d := ifaceDetect{Ts: time.Now().Unix(), Iface: "wlan0", Authoritative: true, IPv4: "192.168.43.1"}
	if !d.matchesActivity("wlan0", d.IPv4) || d.matchesActivity("wlan0", "192.168.1.127") {
		t.Fatal("应仅接受与权威探测匹配的 wlan0 地址")
	}
	d = ifaceDetect{Ts: time.Now().Unix(), Method: "none"}
	if d.matchesActivity("wlan1", "192.168.43.1") {
		t.Fatal("明确无热点时不能沿用旧 ACTIVE 网卡")
	}
}

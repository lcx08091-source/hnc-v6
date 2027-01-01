package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestControlInput620DuplicateSnapshot(t *testing.T) {
	now := time.Now()
	for _, body := range []string{
		`{"02:5a:00:00:00:11":{"ip":"192.168.43.5","online":false,"online":true}}`,
		`{"02:5a:00:00:00:11":{"online":false},"02:5a:00:00:00:11":{"ip":"192.168.43.5","online":true}}`,
	} {
		s := listingServer620(t, body, now)
		_, page := s.buildDevicesPayload()
		v := buildVectorLiveSummary(s, now)
		_, ok := s.limitCtl.readDevices(true, now)
		active := s.activityClients(now, readLiveHotspotState(s.hncDir))
		if page["devices_available"] != false || v.DevicesAvailable || v.Online != 0 || ok || active != 0 {
			t.Errorf("重复行应视为不可用 devices=%v vector=%v online=%d policy=%v activity=%d", page["devices_available"], v.DevicesAvailable, v.Online, ok, active)
		}
	}
}

func TestControlInput620Simulation(t *testing.T) {
	now := time.Now()
	s := listingServer620(t, `{"02:5a:00:00:00:11":{"ip":"192.168.43.5","online":true,"sim":true,"rx_bytes":12345,"tx_bytes":4567}}`, now)
	seen, ok := s.limitCtl.readDevices(true, now)
	if !ok || seen[listingMAC620].online || seen[listingMAC620].hasCnt {
		t.Fatalf("仿真行不能计入真实设备的在线、配额或限速 %+v, ok=%v", seen, ok)
	}
}

func TestControlInput620RulesPreserved(t *testing.T) {
	for _, body := range []string{
		`{"auth_required":true,"auth_\u0072equired":false,"devices":{}}`,
		`{"devices":{"02:5a:00:00:00:11":{"mark_id":16,"mark_id":42}}}`,
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "data", "rules.json")
		writeFileT(t, filepath.Join(dir, "bin", "hnc_constants.sh"), "HNC_MARK_BASE=0x800000\n")
		writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
		writeFileT(t, path, body)
		if _, err := decodeControlRules([]byte(body)); err == nil {
			t.Error("不可选择重名字段中靠后的开关或设备编号")
		}
		if _, err := newJSONFileCache().read(path); err == nil {
			t.Error("展示缓存不得接受二义性规则")
		}
		if err := rulesStore.SetDeviceField(dir, listingMAC620, "name", "test"); err == nil {
			t.Error("不可把损坏表覆盖成新配置")
		}
		raw, err := os.ReadFile(path)
		if err != nil || string(raw) != body {
			t.Errorf("未保留原始配置 %q %v", raw, err)
		}
	}
}

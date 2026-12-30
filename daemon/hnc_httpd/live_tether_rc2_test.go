package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// 同时核对直接读取和聚合 API 真正序列化的字段，包括 false、空值和省略字段。
func liveReadingsRC2(t *testing.T, s *server) []map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	s.apiLive(rec, httptest.NewRequest("GET", "/api/live?devices=1", nil))
	v, err := json.Marshal(buildVectorLiveSummary(s, time.Now()))
	if rec.Code != 200 || err != nil {
		t.Fatalf("live=%d, vector=%v", rec.Code, err)
	}
	var out []map[string]any
	for _, b := range [][]byte{rec.Body.Bytes(), v} {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func TestLiveTetherRC2(t *testing.T) {
	now := time.Now()
	s := listingServer620(t, "{}", now)
	write := func(state, iface, method string, at int64) {
		writeFileT(t, filepath.Join(s.hncDir, "run", "hnc_state"), state)
		writeFileT(t, filepath.Join(s.hncDir, "run", "iface_detect.json"), fmt.Sprintf(`{"ts":%d,"method":%q,"iface":%q,"usb_tether":["rndis0","ncm1"],"bt_tether":["bt-pan"],"eth_tether":["eth0"]}`, at, method, iface))
	}
	for _, tc := range []struct {
		name, state, iface, method       string
		offset                           int64
		known, active, share, showMethod bool
	}{
		{"热点运行中", "ACTIVE:ap0", "ap0", "tethering", 0, true, true, true, true},
		{"只开其他共享", "PENDING", "", "none", 0, true, false, true, false},
		{"接口已切换", "ACTIVE:ap1", "ap0", "scan", 0, true, true, true, false},
		{"历史记录", "ACTIVE:ap0", "ap0", "scan", -3600, true, true, false, false},
		{"时钟回拨", "ACTIVE:ap0", "ap0", "scan", 60, true, true, false, false},
		{"读不到状态", "ACTIVE:", "ap0", "scan", 0, false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(tc.state, tc.iface, tc.method, now.Unix()+tc.offset)
			for i, got := range liveReadingsRC2(t, s) {
				if got["hotspot_state_available"] != tc.known || got["hotspot_active"] != tc.active {
					t.Errorf("来源 %d 热点可用/活跃=%v/%v", i, got["hotspot_state_available"], got["hotspot_active"])
				}
				if (tc.showMethod && got["iface_method"] != tc.method) || (!tc.showMethod && got["iface_method"] != nil) {
					t.Errorf("来源 %d 探测方式=%v", i, got["iface_method"])
				}
				for key, want := range map[string][]any{"usb_tether": {"rndis0", "ncm1"}, "bt_tether": {"bt-pan"}, "eth_tether": {"eth0"}} {
					if tc.share && !reflect.DeepEqual(got[key], want) || !tc.share && got[key] != nil {
						t.Errorf("来源 %d %s=%v", i, key, got[key])
					}
				}
			}
		})
	}
}

func TestLiveRatesOnlineOnlyRC2(t *testing.T) {
	now := time.Now()
	const mac2 = "02:5a:00:00:00:22"
	s := listingServer620(t, fmt.Sprintf(`{"%s":{"ip":"192.168.43.2","online":true,"last_seen":%d},"%s":{"ip":"192.168.43.3","online":false,"last_seen":%d,"rx_bytes":5784,"tx_bytes":2345}}`, listingMAC620, now.Unix(), mac2, now.Unix()), now)
	writeFileT(t, filepath.Join(s.hncDir, "run", "hnc_state"), "ACTIVE:ap0")
	s.rates = map[string]rateOut{listingMAC620: {rxBps: 17, txBps: 9}, mac2: {rxBps: 321, txBps: 456}}
	for i, got := range liveReadingsRC2(t, s) {
		if got["online"] != float64(1) || got["rx_bps"] != float64(17) || got["tx_bps"] != float64(9) {
			t.Errorf("来源 %d 在线数 %v 速率 %v/%v", i, got["online"], got["rx_bps"], got["tx_bps"])
		}
		rows := got["devices"].([]any)
		if len(rows) != 2 {
			t.Fatalf("来源 %d 丢失设备行", i)
		}
		foundOffline := false
		for _, row := range rows {
			d := row.(map[string]any)
			if d["mac"] != mac2 {
				continue
			}
			foundOffline = true
			if d["online"] != false || d["rx_bps"] != float64(0) || d["tx_bps"] != float64(0) {
				t.Errorf("来源 %d 离线设备速率 %v/%v", i, d["rx_bps"], d["tx_bps"])
			}
			if i == 0 && (d["rx_bytes"] != float64(5784) || d["tx_bytes"] != float64(2345)) {
				t.Errorf("历史流量被清空 %+v", d)
			}
		}
		if !foundOffline {
			t.Errorf("来源 %d 丢失离线设备", i)
		}
	}
}

func TestLiveTetherExcludesUpstreamRC2(t *testing.T) {
	now := time.Now()
	s := listingServer620(t, "{}", now)
	writeFileT(t, filepath.Join(s.hncDir, "run", "hnc_state"), "PENDING")
	writeFileT(t, filepath.Join(s.hncDir, "run", "iface_detect.json"), fmt.Sprintf(`{
		"ts":%d,"method":"none","usb_tether":["rndis0","wlan0"],"bt_tether":["bt-pan","ncm0"],
		"eth_tether":["eth0","eth1","ap0"],"upstream":"eth0","local_upstream":"rndis0"
	}`, now.Unix()))
	for i, got := range liveReadingsRC2(t, s) {
		if got["usb_tether"] != nil || !reflect.DeepEqual(got["bt_tether"], []any{"bt-pan"}) ||
			!reflect.DeepEqual(got["eth_tether"], []any{"eth1"}) {
			t.Errorf("来源 %d 将本机上游或其他接口误报为共享 %+v", i, got)
		}
	}
}

func TestQuickHealthTetherRC2(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	now := time.Now()
	s := newServer(dir)
	env := defaultQuickHealthEnv()
	env.IfaceIPv4 = func(name string) string {
		if name == "ap0" {
			return "192.168.43.1"
		}
		return ""
	}
	env.Now = func() time.Time { return now }
	write := func(path, data string) { writeFileT(t, filepath.Join(dir, path), data) }
	check := func() QuickHealthCheckItem {
		t.Helper()
		report := s.buildQuickHealthReport(env)
		card := report.Items[0]
		for _, claim := range []string{"转发通畅", "在线上网", "恢复网关转发", "基础热点上网不受影响", "一键恢复转发"} {
			if strings.Contains(report.Headline+report.Subline+card.Badge+card.Verdict+card.Detail+card.FixLabel, claim) {
				t.Errorf("无依据的结论 %q %#v", claim, card)
			}
		}
		return card
	}
	for _, state := range []string{"missing", "", "ACTIVE:"} {
		if state != "missing" {
			write("run/hnc_state", state)
		}
		card := check()
		if card.Status == "ok" || card.Metrics["hotspot_state_available"] != false || card.Metrics["online_devices"] != nil {
			t.Errorf("未确认热点误报待机或在线数量 %+v", card)
		}
	}
	write("run/hnc_state", "ACTIVE:ap0")
	write("data/devices.json", fmt.Sprintf(`{
      "02:5a:00:00:00:11":{"ip":"192.168.43.2","online":true,"last_seen":%d},
      "02:5a:00:00:00:12":{"ip":"192.168.43.3","online":false,"last_seen":%d},
      "02:5a:00:00:00:13":{"ip":"192.168.43.4","last_seen":%d},
      "02:5a:00:00:00:14":{"ip":"192.168.43.5","last_seen":%d},
      "02:5e:00:00:00:15":{"ip":"192.168.43.6","sim":true,"last_seen":%d}
    }`, now.Unix(), now.Unix(), now.Unix()+3600, now.Unix()-91, now.Unix()))
	for _, tc := range []struct {
		name, iface, ip, source string
		offset                  int64
		want                    string
	}{
		{"系统上游", "ap0", "192.168.43.1", "tethering", 0, "rmnet_data1"},
		{"本机出口", "ap0", "192.168.43.1", "route", 0, ""},
		{"旧接口", "ap1", "192.168.43.1", "tethering", 0, ""},
		{"已换址", "ap0", "192.168.43.8", "tethering", 0, ""},
		{"过期", "ap0", "192.168.43.1", "tethering", -3600, ""},
	} {
		write("run/iface_detect.json", fmt.Sprintf(`{"ts":%d,"method":"tethering","iface":%q,"ipv4":%q,"upstream":"rmnet_data1","upstream_source":%q}`, now.Unix()+tc.offset, tc.iface, tc.ip, tc.source))
		card := check()
		if card.Metrics["online_devices"] != 1 || card.Metrics["upstream"] != tc.want || card.Metrics["devices_available"] != true {
			t.Errorf("%s %+v", tc.name, card)
		}
	}
	write("run/hnc_state", "PENDING")
	if card := check(); card.Status != "ok" || card.Metrics["online_devices"] != 0 {
		t.Errorf("停用后保留在线客户端 %+v", card)
	}
	write("run/hnc_state", "ACTIVE:ap0")
	if err := os.Remove(filepath.Join(dir, "data", "devices.json")); err != nil {
		t.Fatal(err)
	}
	if card := check(); card.Metrics["online_devices"] != nil || card.Status == "ok" || card.Metrics["devices_available"] != false {
		t.Errorf("设备名单丢失后仍报在线数 %+v", card)
	}
	write("run/fake_ip_forward_default", "0")
	if card := check(); card.Status != "fail" || card.FixLabel != "重新扫描设备" || card.FixAction != "refresh" {
		t.Errorf("扫描设备不能直接恢复系统转发 %+v", card)
	}
	// 本地 AP 与 USB 共享并存，不能把 USB 上游当成 Wi-Fi 的共享证据。
	write("run/iface_detect.json", fmt.Sprintf(`{"ts":%d,"method":"tethering","iface":"ap0","local_only":["ap0"],"tethered":["rndis0"],"tether_upstream":"rmnet_data1"}`, now.Unix()))
	if card := check(); card.ReasonCode != "hotspot_local_only" || card.Metrics["upstream"] != "" || card.FixAction != "" {
		t.Errorf("仅本地热点误报共享或要求修复 %+v", card)
	}
}

func TestQuickHealthHTBUnknownRC2(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	now := time.Now()
	write := func(path, data string) { writeFileT(t, filepath.Join(dir, path), data) }
	write("run/hnc_state", "ACTIVE:ap0")
	write("run/offload_guard.json", fmt.Sprintf(`{"last_check":%d,"iface":"ap0","offload_state":"IDLE","sample_available":true}`, now.Unix()))
	write("data/rules.json", `{"global_shaper_enabled":true,"devices":{}}`)
	s := newServer(dir)
	for _, tc := range []struct {
		body, code string
		want       any
	}{
		{`{}`, "tc_htb_unknown", nil},
		{`{"tc_htb":false}`, "tc_htb_unsupported", false},
		{`{"tc_htb":true}`, "", true},
	} {
		write("run/capabilities.json", tc.body)
		card := s.evalShapingOffloadCardAt(dir, true, now)
		if card.ReasonCode != tc.code || card.Metrics["tc_htb_supported"] != tc.want ||
			card.Metrics["tc_htb_known"] != (tc.want != nil) || (card.Status == "ok") != (tc.want == true) {
			t.Errorf("HTB 能力 %s %+v", tc.body, card)
		}
	}
}

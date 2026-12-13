package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ifaceFixture620(t *testing.T) (*server, string) {
	t.Helper()
	dir := t.TempDir()
	script := func(name, cmd string) {
		p := filepath.Join(dir, "bin", name)
		writeFileT(t, p, "#!/system/bin/sh\n"+cmd+"\n")
		if err := os.Chmod(p, 0755); err != nil {
			t.Fatal(err)
		}
	}
	script("device_detect.sh", fmt.Sprintf("echo called >> '%s'\ncat '%s' 2>/dev/null", filepath.Join(dir, "detect"), filepath.Join(dir, "answer")))
	script("dpi_rebind.sh", fmt.Sprintf("printf '%%s %%s' \"$1\" \"$2\" > '%s'", filepath.Join(dir, "arg")))
	return &server{hncDir: dir, jsonCache: newJSONFileCache()}, dir
}

func getIfaceInfo620(t *testing.T, s *server) string {
	t.Helper()
	w := httptest.NewRecorder()
	s.apiIfaceInfo(w, httptest.NewRequest("GET", "/api/iface_info", nil))
	var info ifaceInfoResp
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &info) != nil {
		t.Errorf("接口信息响应无效 %v", w.Body.String())
	}
	return info.Iface
}

func TestIfaceSnapshot620DoNotRevive(t *testing.T) {
	for _, tc := range []struct{ state, detect, want string }{
		{"PASSIVE", "", ""}, {"PENDING", "", ""}, {"IDLE", "", ""}, {"OFF", "", ""}, {"DOWN", "", ""}, {"ACTIVE:ap0\nIDLE", "", ""}, {"ACTIVE:../ap0", "", ""},
		{"ACTIVE:ap0", "", "ap0"}, {"", "none", ""}, {"", "scan", "ap2"},
	} {
		t.Run(tc.state+"-"+tc.detect, func(t *testing.T) {
			s, dir := ifaceFixture620(t)
			writeFileT(t, filepath.Join(dir, "run/hnc_state"), tc.state)
			writeFileT(t, filepath.Join(dir, "run/iface.cache"), "wlan1")
			writeFileT(t, filepath.Join(dir, "run/hotspot_iface"), "wlan2")
			writeFileT(t, filepath.Join(dir, "answer"), "ap3")
			if tc.detect != "" {
				name := ""
				if tc.detect == "scan" {
					name = "ap2"
				}
				writeFileT(t, filepath.Join(dir, "run/iface_detect.json"), fmt.Sprintf(`{"ts":%d,"iface":%q,"method":%q}`, time.Now().Unix(), name, tc.detect))
			}
			if got := getIfaceInfo620(t, s); got != tc.want {
				t.Errorf("接口信息启用了旧端口 %q", got)
			}
			if _, err := os.Stat(filepath.Join(dir, "detect")); !os.IsNotExist(err) {
				t.Errorf("有明确状态时重复派生检测程序 %v", err)
			}
			if got := readRunStatusIface(dir); got != tc.want {
				t.Errorf("运行摘要端口 %q，期望 %q", got, tc.want)
			}
			if err := triggerDPIRulesRebind(dir); err != nil {
				t.Fatal(err)
			}
			want := tc.want
			if want == "" {
				want = "auto"
			}
			if got, err := os.ReadFile(filepath.Join(dir, "arg")); err != nil || string(got) != "--rules-reload "+want {
				t.Errorf("重载选择旧端口 %q，期望 %s", got, want)
			}
		})
	}
}

func TestIfaceSnapshot620Fallback(t *testing.T) {
	const a = `"aa:bb:cc:dd:ee:05":{"iface":"ap2","online":true}`
	const b = `"aa:bb:cc:dd:ee:06":{"iface":"ap1","online":true}`
	for _, tt := range []struct {
		answer, dev, want string
		stale             bool
	}{
		{"ap2", "", "ap2", false}, {"none", "", "", false}, {"auto", "", "", false}, {"-x", "", "", false}, {"ap1\nap2", "", "", false},
		{"", a, "ap2", false}, {"", a, "", true}, {"", strings.Replace(a, "true", "false", 1), "", false}, {"", a + "," + b, "", false}, {"", strings.Replace(a, "ap2", "rmnet0", 1), "", false},
		{"", strings.Replace(a, "ap2", "wlan0", 1), "", false}, {"", strings.Replace(a, "aa:bb:cc:dd:ee:05", "?", 1), "", false},
	} {
		s, dir := ifaceFixture620(t)
		writeFileT(t, filepath.Join(dir, "answer"), tt.answer)
		path := filepath.Join(dir, "data/devices.json")
		writeFileT(t, path, "{"+tt.dev+"}")
		if tt.stale {
			stamp := time.Now().Add(-time.Hour)
			if err := os.Chtimes(path, stamp, stamp); err != nil {
				t.Fatal(err)
			}
		}
		if got := getIfaceInfo620(t, s); got != tt.want {
			t.Errorf("%+v 得到 %q", tt, got)
		}
	}
}

func TestIfaceSnapshot620FIFOs(t *testing.T) {
	for _, tt := range []struct {
		kind, path string
		fn         func(*server)
	}{
		{"iface", "data/devices.json", func(s *server) { _ = getIfaceInfo620(t, s) }},
		{"rebind", "run/hotspot_iface", func(s *server) { _ = triggerDPIRulesRebind(s.hncDir) }},
		{"rebind", "run/hnc_state", func(s *server) { _ = triggerDPIRulesRebind(s.hncDir) }},
		{"status", "run/iface.cache", func(s *server) { _ = readRunStatusIface(s.hncDir) }},
		{"status", "run/hnc_state", func(s *server) { _ = readRunStatusIface(s.hncDir) }},
		{"self", "run/hotspot_iface", func(s *server) {
			s.apiSelfIfaces(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/self_ifaces", nil))
		}},
		{"export", "data/rules.json", func(s *server) {
			s.apiRulesExport(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/rules_export", nil))
		}},
		{"export", "data/templates.json", func(s *server) {
			s.apiRulesExport(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/rules_export", nil))
		}},
		{"shared", "data/rules.json", func(s *server) { _ = appLimitIncludeShared(s.hncDir) }},
		{"ip", "data/rules.json", func(s *server) { _ = readPersistedDeviceIPFromRules(s.hncDir, "aa:bb:cc:dd:ee:05") }},
		{"cert", "data/rules.json", func(s *server) { _ = certProbeEnabled(s.hncDir) }},
	} {
		t.Run(tt.kind+"/"+tt.path, func(t *testing.T) {
			s, dir := ifaceFixture620(t)
			if tt.path == "data/templates.json" {
				writeFileT(t, filepath.Join(dir, "data/rules.json"), "{}")
			}
			requireReadonlyFIFO620(t, filepath.Join(dir, tt.path), func() { tt.fn(s) })
		})
	}
}

func TestRulesExport620DataBoundary(t *testing.T) {
	s, dir := ifaceFixture620(t)
	p := filepath.Join(dir, "data/rules.json")
	tpl := filepath.Join(dir, "data/templates.json")
	export := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.apiRulesExport(w, httptest.NewRequest("GET", "/api/rules_export", nil))
		return w
	}
	writeFileT(t, p, `{"normal":"visible","HoTSpot_pass":"fixture-1","nested":[{"Auth_Token":"fixture-2","psk":"fixture-3"}]}`)
	writeFileT(t, tpl, `[{"a":{"Wifi_Password":"fixture-4"},"label":"stored"}]`)
	w := export()
	b := w.Body.String()
	if w.Code != 200 || strings.Contains(b, "fixture-") || !strings.Contains(b, "visible") || !strings.Contains(b, "stored") {
		t.Error("导出字段脱敏或普通数据留存错误")
	}
	if err := os.Remove(tpl); err != nil {
		t.Fatal(err)
	}
	if w := export(); w.Code != 200 {
		t.Fatalf("兼容无模板 %d", w.Code)
	}
	writeFileT(t, tpl, "{")
	if w := export(); w.Code == 200 {
		t.Error("损坏的模板不得静默替换为空结构")
	}
	writeFileT(t, tpl, "{}")
	writeFileT(t, p, "null")
	if w := export(); w.Code == 200 {
		t.Error("无效配置仍然导出成功")
	}
}

func TestIfaceSnapshot620TemplateStatus(t *testing.T) {
	s, dir := ifaceFixture620(t)
	p := filepath.Join(dir, "data/templates.json")
	get := func(want int) {
		w := httptest.NewRecorder()
		s.apiTemplates(w, httptest.NewRequest("GET", "/api/templates", nil))
		if w.Code != want || !json.Valid(w.Body.Bytes()) {
			t.Errorf("模板读取状态 %d，期望 %d", w.Code, want)
		}
	}
	get(200)
	requireReadonlyFIFO620(t, p, func() { get(503) })
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, p, "{")
	get(503)
	writeFileT(t, p, `{"A":{},"A":{}}`)
	get(503)
	writeFileT(t, p, `{"A":{}}`)
	get(200)
}

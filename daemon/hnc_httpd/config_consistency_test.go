package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"hnc.io/dpid/alert"
)

func configHTTP(t *testing.T, fn http.HandlerFunc, path string, code int) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	fn(rec, httptest.NewRequest(http.MethodGet, path, nil))
	var body map[string]any
	if rec.Code != code || json.Unmarshal(rec.Body.Bytes(), &body) != nil || code != 200 && (body["ok"] != false || body["error"] == nil) {
		t.Errorf("%s status=%d want=%d malformed or unreported failure", path, rec.Code, code)
	}
	return body
}
func TestConfigVisibility620(t *testing.T) {
	d := t.TempDir()
	s := newServer(d)
	path := filepath.Join(d, "data", "rules.json")
	writeFileT(t, path, `{"auth_required":true,"remote_enabled":true,"hotspot_auto":false,"hotspot_autostart":true,"hotspot_delay":10,"hotspot_delay_sec":30,"tc_qos_scale":61,"stale_rule_ttl_days":18}`)
	got := configHTTP(t, s.apiConfig, "/api/config", 200)
	if got["remote_enabled"] != true || got["hotspot_autostart"] != false || got["hotspot_delay_sec"] != float64(10) || got["tc_qos_scale"] != float64(61) || got["stale_rule_ttl_days"] != float64(18) {
		t.Error("stale alias wins, numeric settings changed, or remote missing")
	}
	for _, raw := range []string{"{", "null", "[]", `{"auth_required":null}`, `{"remote_enabled":"true"}`, `{"devices":"broken"}`} {
		writeFileT(t, path, raw)
		configHTTP(t, s.apiConfig, "/api/config", 503)
	}
	writeFileT(t, path, `{"hotspot_autostart":true,"hotspot_delay_sec":30}`)
	got = configHTTP(t, s.apiConfig, "/api/config", 200)
	if got["hotspot_autostart"] != true || got["hotspot_delay_sec"] != float64(30) || got["auth_required"] != readAuthRequired(d) {
		t.Error("legacy defaults disagree")
	}
	if e := os.Rename(path, path+".other"); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(path+".other", path); e != nil {
		t.Fatal(e)
	}
	configHTTP(t, s.apiConfig, "/api/config", 503)
}

func TestAlertConfig620(t *testing.T) {
	d := t.TempDir()
	s := newServer(d)
	path := alertConfigPath(d)
	if e := os.Mkdir(filepath.Dir(path), 0700); e != nil {
		t.Fatal(e)
	}
	setMonthly := func() actionResp {
		return actionAlertConfigSet(d, map[string]string{"section": "monthly_quota", "enabled": "true", "limit_gb": "12", "warn_pct": "85"})
	}
	master := func(on string) actionResp {
		return actionAlertConfigSet(d, map[string]string{"section": "master", "enabled": on})
	}
	mustOK(t, setMonthly(), "first section")
	got := alert.LoadConfig(path)
	api := configHTTP(t, s.apiAlertConfig, "/api/alert_config", 200)
	if !got.Enabled || got.Enabled != api["enabled"] || got.MonthlyQuota.LimitBytes != 12<<30 || !got.MonthlyQuota.Enabled {
		t.Errorf("first section disabled master: %+v", got)
	}
	mustOK(t, master("false"), "disable")
	mustOK(t, setMonthly(), "section")
	if alert.LoadConfig(path).Enabled || s.limitCtl.globalQuotaOn() || s.limitCtl.globalQuotaOnCached(true) {
		t.Error("master disabled ignored")
	}
	writeFileT(t, path, `{"enabled":false}`)
	if alert.LoadConfig(path).Enabled {
		t.Error("standalone master false ignored")
	}
	writeFileT(t, path, `{"enabled":true,"unknown_device":{"enabled":false},"future":{"id":9007199254740993}}`)
	got = alert.LoadConfig(path)
	if got.UnknownDevice.Enabled || got.UnknownDevice.MinIntervalSec != 1800 {
		t.Error("section overrides not merged")
	}
	mustOK(t, setMonthly(), "preserve")
	if b, e := os.ReadFile(path); e != nil || !bytes.Contains(b, []byte("9007199254740993")) {
		t.Error("lost extension precision")
	}
	for _, raw := range []string{"{", "null", `{"enabled":null}`, `{"monthly_quota":"foo"}`, `{"monthly_quota":{"warn_at_pct":100}}`, `{"anomaly_traffic":{"min_bytes":-1}}`} {
		writeFileT(t, path, raw)
		configHTTP(t, s.apiAlertConfig, "/api/alert_config", 503)
		if r := master("true"); r.OK {
			t.Errorf("overwrote %s", raw)
		}
		b, _ := os.ReadFile(path)
		if string(b) != raw {
			t.Errorf("changed prior file %s", raw)
		}
		if validateBackupFileSemantics("alerts_config.json", []byte(raw)) == nil {
			t.Errorf("bad backup accepted %s", raw)
		}
	}
	writeFileT(t, path, "{}")
	for _, bad := range []map[string]string{
		{"section": "monthly_quota", "enabled": "true", "limit_gb": "1", "warn_pct": "wrong"},
		{"section": "monthly_quota", "enabled": "true", "limit_gb": "0.00000000001"},
		{"section": "anomaly_traffic", "enabled": "true", "ratio": "3", "min_mb": "9223372036854775807"},
		{"section": "unknown_device", "enabled": "false", "quiet_end": "-"},
		{"section": "unknown_device", "enabled": "true", "min_interval_sec": "1.5"},
	} {
		if r := actionAlertConfigSet(d, bad); r.OK || r.Error != "bad params" {
			t.Errorf("invalid request accepted %v: %+v", bad, r)
		}
	}
	writeFileT(t, path, "{}")
	if err := os.Rename(path, path+".other"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".other", path); err != nil {
		t.Fatal(err)
	}
	if r := master("true"); r.OK {
		t.Fatal("followed or replaced symlink")
	}
	configHTTP(t, s.apiAlertConfig, "/api/alert_config", 503)
}

func TestAlertConfig620ParallelSave(t *testing.T) {
	d := t.TempDir()
	path := alertConfigPath(d)
	writeFileT(t, path, "{}")
	var wg sync.WaitGroup
	for _, section := range []string{"monthly_quota", "unknown_device", "anomaly_traffic", "master"} {
		wg.Go(func() {
			for i := 1; i <= 4; i++ {
				p := map[string]string{"section": section, "enabled": "true"}
				switch section {
				case "monthly_quota":
					p["limit_gb"] = fmt.Sprint(i)
				case "unknown_device":
					p["min_interval_sec"] = fmt.Sprint(100 * i)
				case "anomaly_traffic":
					p["ratio"] = fmt.Sprint(10 * i)
				}
				if r := actionAlertConfigSet(d, p); !r.OK {
					t.Errorf("%s: %+v", section, r)
				}
			}
		})
	}
	wg.Wait()
	uc := alert.LoadConfig(path)
	if !uc.Enabled || uc.MonthlyQuota.LimitBytes != 4<<30 || uc.UnknownDevice.MinIntervalSec != 400 || uc.AnomalyTraffic.RatioThreshold != 40 {
		t.Errorf("lost a section %+v", uc)
	}
	tx := filepath.Join(d, "data", backupTxnDir)
	if e := os.Mkdir(tx, 0700); e != nil {
		t.Fatal(e)
	}
	writeFileT(t, filepath.Join(tx, backupTxnMarker), "1")
	if r := actionAlertConfigSet(d, map[string]string{"section": "master", "enabled": "false"}); r.OK {
		t.Error("overwrote incomplete restore")
	}
}

func TestRemoteListenerConfigGeneration620(t *testing.T) {
	dir := t.TempDir()
	path := rulesFilePath(dir)
	rl := newRemoteListener(dir, "127.0.0.1", 0, 0, true, nil)
	writeFileT(t, path, `{"remote_enabled":true ,"auth_required":false}`)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !rl.wantRemote() || readAuthRequired(dir) {
		t.Fatal("initial settings not loaded")
	}
	writeFileT(t, path+".next", `{"remote_enabled":false,"auth_required":true }`)
	if err := os.Chtimes(path+".next", st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".next", path); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || st.Size() != after.Size() || !st.ModTime().Equal(after.ModTime()) {
		t.Fatal("fixture mismatch")
	}
	if rl.wantRemote() || !readAuthRequired(dir) {
		t.Fatal("missed same size & mtime atomic replacement")
	}
	for _, raw := range []string{`{"devices":"broken","auth_required":false,"remote_enabled":true}`, `{"auth_required":null,"remote_enabled":true}`, `{"auth_required":false,"remote_enabled":"true"}`} {
		writeFileT(t, path, raw)
		if rl.wantRemote() || !readAuthRequired(dir) {
			t.Fatal("invalid settings weakened policy")
		}
		configHTTP(t, newServer(dir).apiConfig, "/api/config", 503)
		if b, e := os.ReadFile(path); e != nil || string(b) != raw {
			t.Fatal("GET changed settings")
		}
	}
}

func TestAlertConfig620TogglePreservesOldUnits(t *testing.T) {
	dir := t.TempDir()
	path := alertConfigPath(dir)
	toggle := func(section, state string) actionResp {
		return actionAlertConfigSet(dir, map[string]string{"section": section, "enabled": state})
	}
	writeFileT(t, path, `{}`)
	if got := toggle("monthly_quota", "true"); got.OK || got.Error != "bad params" {
		t.Fatalf("enabled missing quota: %+v", got)
	}
	writeFileT(t, path, `{"enabled":true,"monthly_quota":{"enabled":true,"limit_bytes":555,"warn_at_pct":78},"unknown_device":{"min_interval_sec":777},"anomaly_traffic":{"ratio_threshold":2.75,"min_bytes":9876}}`)
	orig := alert.LoadConfig(path)
	for _, section := range []string{"unknown_device", "anomaly_traffic", "monthly_quota"} {
		mustOK(t, toggle(section, "false"), "disable "+section)
		mustOK(t, toggle(section, "true"), "enable "+section)
		if now := alert.LoadConfig(path); now != orig {
			t.Errorf("%s changed settings: %+v", section, now)
		}
	}
}

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDevicesRuleEvidenceForDiscoveredAndRememberedRows(t *testing.T) {
	const one = "02:1c:00:00:00:01"
	const two = "02:1c:00:00:00:02"
	dir := t.TempDir()
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2")
	t.Setenv("HNC_SYS_NET", filepath.Join(dir, "net"))
	writeFileT(t, filepath.Join(dir, "net", "wlan2", "ifindex"), "11\n")
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), fmt.Sprintf(`{"%s":{"ip":"192.168.43.10","last_seen":%d,"delay_apply_mode":"full"}}`, one, time.Now().Unix()))
	dm := `"limit_enabled":true,"limit_pending_sync":true,"limit_target_up_mbps":2,"down_mbps":3,"up_mbps":0,"delay_enabled":true,"delay_ms":80,"delay_apply_mode":"full"`
	rp := filepath.Join(dir, "data", "rules.json")
	writeFileT(t, rp, fmt.Sprintf(`{"devices":{"%s":{"mark_id":5,%s},"%s":{"mark_id":6,%s}}}`, one, dm, two, dm))
	writeFileT(t, filepath.Join(dir, "run", "tc_delay_5"), "wlan2 11 80 0 0 egress_only\n")
	writeFileT(t, filepath.Join(dir, "run", "tc_delay_6"), "wlan2 10 80 0 0 full\n")
	s := newServer(dir)
	read := func() map[string]map[string]any {
		rec := httptest.NewRecorder()
		s.apiDevices(rec, httptest.NewRequest(http.MethodGet, "/api/devices", nil))
		var result struct {
			Devices []map[string]any `json:"devices"`
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &result) != nil {
			t.Fatal(rec.Body.String())
		}
		rows := map[string]map[string]any{}
		for _, row := range result.Devices {
			rows[asString(row["mac"])] = row
		}
		return rows
	}
	rows := read()
	for _, mac := range []string{one, two} {
		r := rows[mac]
		if r["limit_apply_mode"] != "down_only" || r["limit_target_up_mbps"] != float64(2) || r["limit_pending_sync"] != true {
			t.Errorf("%s 未带待同步上行 %+v", mac, r)
		}
		eff, _ := r["effective"].(map[string]any)
		if eff["apply_state"] != actionStatusPartial || eff["applied"] == true {
			t.Errorf("%s 目标误报进度 %+v", mac, eff)
		}
	}
	if rows[one]["delay_apply_mode"] != "egress_only" || rows[two]["delay_apply_mode"] != "none" || rows[two]["delay_pending_sync"] != true {
		t.Errorf("使用了过时方向 %+v", rows)
	}
	writeFileT(t, rp, "{")
	r := read()[one]
	eff, _ := r["effective"].(map[string]any)
	if eff["observation_available"] != false || eff["apply_state"] != "unavailable" {
		t.Errorf("配置损坏伪装成无限制 %+v", eff)
	}
}

func TestHubsDoNotTrustStaleDPIClaims(t *testing.T) {
	dir := t.TempDir()
	writeFileT(t, filepath.Join(dir, "run", "dpi_state.json"), `{"mode":"ok","generated_at":1,"capture_available":true,"capture_status":"active","stats":{"packets":100}}`)
	s := newServer(dir)
	s.signalCtl = nil
	for path, fn := range map[string]http.HandlerFunc{"apps_overview": s.apiAppsOverview, "rules_hub": s.apiRulesHub, "dpi_cockpit": s.apiDPICockpit} {
		r := captureGETHandlerJSON(fn, "/api/"+path)
		state, _ := r["dpi_state"].(map[string]any)
		if state["capture_status"] != "stale" || state["capture_available"] != false {
			t.Errorf("%s 采信旧文件 %+v", path, state)
		}
	}
}

func TestDPIRulesActionDoesNotWaitBehindDeviceControls(t *testing.T) {
	dir := t.TempDir()
	release, err := tryDPIRulesUpdateLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	s := newServer(dir)
	s.actionMu.Lock()
	done := make(chan int, 1)
	go func() {
		r := httptest.NewRequest(http.MethodPost, "/api/action", strings.NewReader(`{"action":"dpi_rules_update","params":{"mode":"check"}}`))
		r.RemoteAddr = "127.0.0.1:41374"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-HNC-CSRF", "1")
		w := httptest.NewRecorder()
		s.handleAction(w, r)
		done <- w.Code
	}()
	select {
	case status := <-done:
		s.actionMu.Unlock()
		if status != 409 {
			t.Fatalf("文件锁冲突返回 %d", status)
		}
	case <-time.After(2 * time.Second):
		s.actionMu.Unlock()
		<-done
		t.Fatal("DPI 更新被无关设备操作阻塞")
	}
}

func TestActionRejectsTrailingJSONBeforeDispatch(t *testing.T) {
	s := newServer(t.TempDir())
	for _, suffix := range []string{"{}", "null", strings.Repeat(" ", 16385)} {
		r := httptest.NewRequest(http.MethodPost, "/api/action", strings.NewReader(`{"action":"sim_set","params":{"enabled":"false"}}`+suffix))
		r.RemoteAddr = "127.0.0.1:41374"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-HNC-CSRF", "1")
		w := httptest.NewRecorder()
		s.handleAction(w, r)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "bad json") {
			t.Fatalf("尾部/超限负载被执行: %d %s", w.Code, w.Body.String())
		}
	}
}

func TestJSONCacheAtomicReplacementSameSizeAndTime(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "rules.json")
	stamp := time.Unix(1757800000, 0)
	c := newJSONFileCache()
	for _, v := range []string{"off", "yes"} {
		tmp := f + ".new"
		writeFileT(t, tmp, `{"mode":"`+v+`"}`)
		if err := os.Chtimes(tmp, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, f); err != nil {
			t.Fatal(err)
		}
		x, err := c.read(f)
		if err != nil || x.(map[string]any)["mode"] != v {
			t.Fatalf("读到替换前的缓存 %+v %v", x, err)
		}
	}
}

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestDPIRebind621HTTPStatus(t *testing.T) {
	for _, tc := range []struct {
		mode, status, binding, detail string
		code                          int
	}{
		{"disabled", "pending_sync", "pending", "采集已禁用", http.StatusAccepted},
		{"waiting", "pending_sync", "pending", "采集器尚未就绪", http.StatusAccepted},
		{"unavailable", "failed", "failed", "无法确认正在运行", http.StatusInternalServerError},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir, _ := rebindWebFixture(t)
			writeFileT(t, filepath.Join(dir, "run/fixture.mode"), tc.mode)
			if tc.mode == "disabled" {
				writeFileT(t, filepath.Join(dir, "etc/dpi_config.json"), `{"iface":"ap0","disable_capture":true}`)
			}
			r := localMutationReq620("/api/action", `{"action":"dpi_rebind","params":{}}`, "application/json")
			w := httptest.NewRecorder()
			newServer(dir).handleAction(w, r)
			var got actionResp
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if w.Code != tc.code || got.OK || got.Error != "dpi rebind failed" || got.Status != tc.status ||
				got.stepState("binding") != tc.binding || got.stepState("config") != "skipped" || !strings.Contains(got.Detail, tc.detail) {
				t.Fatalf("want HTTP %d, got HTTP %d, body %s", tc.code, w.Code, w.Body)
			}
		})
	}
}

func TestDPIRebind621HTTPStatusScope(t *testing.T) {
	for _, r := range []actionResp{
		{Error: "another action failed", Status: "pending_sync", Steps: map[string]string{"binding": "pending"}},
		{Error: "dpi rebind failed", Status: "partial", Steps: map[string]string{"binding": "pending"}},
		{Error: "dpi rebind failed", Status: "pending_sync"},
		{Error: "dpi rebind failed", Status: "pending_sync", Steps: map[string]string{"binding": "failed"}},
	} {
		if got := actionHTTPStatus(r); got != http.StatusInternalServerError {
			t.Fatalf("HTTP %d for %+v", got, r)
		}
	}
}

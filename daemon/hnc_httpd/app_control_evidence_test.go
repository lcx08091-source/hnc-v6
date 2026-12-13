package main

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestFilterAppControlsStatus(t *testing.T) {
	resetAppTimeGlobals(t)
	dir, s := setupAppCtlDir(t)
	t.Cleanup(s.dnsTK().Shutdown)
	filterWrite(t, filepath.Join(dir, "data", "devices.json"), `{"aa:bb:cc:00:00:07":{"ip":"192.168.43.7"}}`)
	filterWrite(t, rulesFilePath(dir), `{"devices":{}}`)
	p := map[string]string{"mac": filterMAC, "category": "video", "enabled": "true"}
	check := func(available, pending, enforced bool) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.apiDevices(rec, httptest.NewRequest("GET", "/api/devices", nil))
		var payload struct {
			Available *bool `json:"app_controls_available"`
			Pending   *bool `json:"app_controls_sync_pending"`
			Devices   []struct {
				MAC        string `json:"mac"`
				Categories []struct {
					Enforced *bool `json:"enforced"`
				} `json:"category_blocks"`
			} `json:"devices"`
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &payload) != nil || payload.Available == nil || payload.Pending == nil ||
			*payload.Available != available || *payload.Pending != pending {
			t.Fatalf("top status %d %s", rec.Code, rec.Body.String())
		}
		if !available {
			return
		}
		for _, d := range payload.Devices {
			if d.MAC == filterMAC && len(d.Categories) == 1 && d.Categories[0].Enforced != nil && *d.Categories[0].Enforced == enforced {
				return
			}
		}
		t.Fatalf("missing accurate enforcement status %s", rec.Body.String())
	}
	writeStub(t, dir, "connblock_sync.sh", "echo busy;exit 14\n")
	assertFilter(t, actionCategoryBlockSet(s, p), false, "partial", "verified", "failed")
	check(true, true, false)
	filterStubConn(t, dir)
	assertFilter(t, actionCategoryBlockSet(s, p), true, "verified", "verified", "verified")
	check(true, false, true)
	filterWrite(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
	check(true, true, false)
	s.connBlockRefresh()
	check(true, false, true)
	filterWrite(t, appControlsPath(dir), "{")
	check(false, true, false)
}

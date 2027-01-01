package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"hnc.io/dpid/alert"
)

func TestAlertClearInterruptedReadback(t *testing.T) {
	s := &server{hncDir: t.TempDir()}
	cfg := alert.NewConfig(s.hncDir)
	log := cfg.AlertsJSONLPath
	seen := filepath.Join(cfg.HNCDir, "run", "alerts_seen.json")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	get := func(code, unread int, hint bool) {
		t.Helper()
		rr := httptest.NewRecorder()
		s.apiAlerts(rr, httptest.NewRequest("GET", "/api/alerts", nil))
		var data struct {
			OK     bool   `json:"ok"`
			Hint   string `json:"error_hint"`
			Unread int    `json:"unread"`
		}
		check(json.Unmarshal(rr.Body.Bytes(), &data))
		if rr.Code != code || data.OK != (code == http.StatusOK) || data.Unread != unread || (data.Hint != "") != hint {
			t.Fatalf("GET 告警返回 %d %s", rr.Code, rr.Body.String())
		}
	}
	// 空列表成功与日志读错必须可区分。
	get(200, 0, false)
	check(os.MkdirAll(log, 0700))
	get(200, 0, true)
	check(os.Remove(log))
	row := alert.Alert{ID: "test_hour", Ts: 1800000123, Kind: "anomaly_traffic"}
	check(alert.Append(log, row))
	check(alert.MarkSeen(cfg, []string{row.ID}))

	// 模拟已读替换中断，原路径暂不可恢复。部分状态必须明示，且不能误报为全未读。
	check(os.WriteFile(log+".clear-next", nil, 0600))
	check(os.Rename(seen, seen+".clear-prev"))
	check(os.Mkdir(seen, 0700))
	result := actionAlertClear(s.hncDir, nil)
	if result.OK || result.Status != actionStatusPartial || result.Error == "" || actionHTTPStatus(result) != 500 {
		t.Fatalf("未说明清空部分生效 %+v", result)
	}
	get(503, 0, false)
	if result := actionAlertMarkSeen(s.hncDir, map[string]string{"ids": "new"}); result.OK {
		t.Fatal("恢复前不能改写已读记录")
	}
	check(os.Remove(seen))
	get(200, 0, false)
	restored, err := alert.ReadSeen(cfg)
	check(err)
	if _, ok := restored[row.ID]; !ok || len(restored) != 1 {
		t.Fatal("旧记录未恢复", restored)
	}
	if result = actionAlertClear(s.hncDir, nil); !result.OK {
		t.Fatal(result)
	}
	get(200, 0, false)
	check(alert.Append(log, row))
	get(200, 1, false)
}

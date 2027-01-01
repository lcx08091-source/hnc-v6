package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hnc.io/dpid/alert"
)

type alertSeenReply struct {
	OK     bool
	Error  string
	Unread int
	Alerts []struct {
		ID   string
		Seen bool
	}
}

func readSeenReply(t *testing.T, cfg alert.Config, wantOK bool) alertSeenReply {
	t.Helper()
	rec := httptest.NewRecorder()
	(&server{hncDir: cfg.HNCDir}).apiAlerts(rec, httptest.NewRequest("GET", "/api/alerts", nil))
	var reply alertSeenReply
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.OK != wantOK || (wantOK && rec.Code != 200) || (!wantOK && (rec.Code < 400 || reply.Error == "")) {
		t.Fatalf("GET 告警状态 %d, ok=%t, error=%q", rec.Code, reply.OK, reply.Error)
	}
	return reply
}

func TestAlertSeenWindow(t *testing.T) {
	cfg := alert.NewConfig(t.TempDir())
	var ids []string
	appendRows := func(n int) []string {
		t.Helper()
		start := len(ids)
		for i := start; i < start+n; i++ {
			id := fmt.Sprintf("device_%d", i)
			if err := alert.Append(cfg.AlertsJSONLPath, alert.Alert{ID: id, Kind: "unknown_device", Ts: 1798502400 + int64(i)}); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		return ids[start:]
	}
	appendRows(1000)
	// 旧版只保证新一批在前，其余 ID 可能任意排列。故意把仍在列表中的已读行放到尾部。
	raw, err := json.Marshal(alert.SeenFile{IDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.HNCDir, "run", "alerts_seen.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for round := 1; round <= 5; round++ {
		batch := appendRows(60)
		if list := readSeenReply(t, cfg, true); len(list.Alerts) != 100 || list.Unread != 60 {
			t.Fatal("本轮应有 60 条新消息", list.Unread)
		}
		if r := actionAlertMarkSeen(cfg.HNCDir, map[string]string{"ids": strings.Join(batch, ",")}); !r.OK {
			t.Fatal(r)
		}
		if list := readSeenReply(t, cfg, true); list.Unread != 0 {
			t.Errorf("第 %d 轮有 %d 条旧消息重新未读", round, list.Unread)
		}
		if n := len(alert.LoadSeen(cfg)); n != 1000 {
			t.Fatalf("保留了 %d 个已读 ID", n)
		}
	}
}

func TestAlertSeenReadRecovery(t *testing.T) {
	for _, mode := range []string{"denied", "incomplete", "missing_ids", "null_ids"} {
		t.Run(mode, func(t *testing.T) {
			cfg := alert.NewConfig(t.TempDir())
			for _, id := range []string{"old", "new"} {
				if err := alert.Append(cfg.AlertsJSONLPath, alert.Alert{ID: id, Kind: "unknown_device", Ts: 1798502400}); err != nil {
					t.Fatal(err)
				}
			}
			mark := func(id string) actionResp { return actionAlertMarkSeen(cfg.HNCDir, map[string]string{"ids": id}) }
			if r := mark("old"); !r.OK {
				t.Fatal(r)
			}
			path := filepath.Join(cfg.HNCDir, "run", "alerts_seen.json")
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			expected := saved
			if mode == "denied" {
				if err = os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
				if _, err = os.ReadFile(path); !os.IsPermission(err) {
					t.Skip("当前进程仍可读该文件")
				}
			} else {
				expected = []byte(map[string]string{"incomplete": `{"ids":["old"]`, "missing_ids": `{}`, "null_ids": `{"ids":null}`}[mode])
				if err = os.WriteFile(path, expected, 0600); err != nil {
					t.Fatal(err)
				}
			}
			readSeenReply(t, cfg, false)
			if mark("new").OK || actionAlertDismissAll(cfg.HNCDir, nil).OK {
				t.Fatal("读取失败时覆盖了已读记录")
			}
			if err = os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != string(expected) {
				t.Fatal("已读文件在恢复前被改写")
			}
			if err = os.WriteFile(path, saved, 0600); err != nil {
				t.Fatal(err)
			}
			if reply := readSeenReply(t, cfg, true); reply.Unread != 1 || !reply.Alerts[1].Seen {
				t.Fatal("原标记应保留")
			}
			if !mark("new").OK || readSeenReply(t, cfg, true).Unread != 0 {
				t.Fatal("恢复后应全部已读")
			}
		})
	}
}

// 看门狗沿用通用编号。当前约定是同一小时确认一次，跨整点再提示。
func TestAlertSeenHourContract(t *testing.T) {
	cfg := alert.NewConfig(t.TempDir())
	const start int64 = 1798502400 / 3600 * 3600
	emit := func(offset int64) string {
		t.Helper()
		id := alert.MakeAlertID("watchdog_stall", "host", start+offset)
		if err := alert.Append(cfg.AlertsJSONLPath, alert.Alert{ID: id, Kind: "watchdog_stall", Ts: start + offset}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := emit(125)
	if !actionAlertMarkSeen(cfg.HNCDir, map[string]string{"ids": first}).OK {
		t.Fatal("首次确认失败")
	}
	if emit(3599) != first || readSeenReply(t, cfg, true).Unread != 0 {
		t.Fatal("同类同设备同小时应共享已读")
	}
	if emit(3600) == first || readSeenReply(t, cfg, true).Unread != 1 {
		t.Fatal("跨整点应产生新的提醒")
	}
}

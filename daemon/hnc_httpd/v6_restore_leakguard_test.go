package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupPendingLeakGuardEdits(t *testing.T) {
	for _, tc := range []struct{ name, endpoint, body string }{
		{"改配置", "config", `{"capacity":10}`},
		{"清空记录", "clear", `{}`},
		{"添加忽略", "whitelist", `{"action":"add","scope":"host","dst_host":"seen.example.org"}`},
		{"改备注", "whitelist", `{"action":"add","scope":"host","dst_host":"old.example.org","note":"测试"}`},
		{"移除忽略", "whitelist", `{"action":"remove","scope":"host","dst_host":"old.example.org"}`},
		{"清空忽略", "whitelist", `{"action":"clear"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, mux := newRestoreTarget(t)
			post := func(path, body string) int {
				return doV6JSONReq(t, mux, "POST", "/api/leakguard/"+path, body).Code
			}
			if post("config", `{"capacity":100,"notify_enabled":false}`) != 200 ||
				post("whitelist", `{"action":"add","scope":"host","dst_host":"old.example.org"}`) != 200 {
				t.Fatal("建立初始配置失败")
			}
			eng := s.v6State().leakGuard
			writeFileT(t, eng.dpidEventsPath(), `{"events":[{"id":"one","ts":1800000100,"dst_host":"seen.example.org","leak_type":"phone","raw_value":"fixture"}]}`)
			read := func() string {
				w := doV6JSONReq(t, mux, "GET", "/api/leakguard/events", "")
				var state struct {
					Config   LeakGuardConfig
					Events   []LeakEvent
					Rules    []json.RawMessage `json:"ignore_rules"`
					Clear    int64             `json:"clear_seq"`
					Revision uint64            `json:"events_revision"`
				}
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &state) != nil {
					t.Fatal(w.Body.String())
				}
				return restoreJSON(t, state)
			}
			live := read()
			config := filterRead(t, eng.persistPath())
			events := filterRead(t, eng.dpidEventsPath())
			if _, err := stageBackupTransaction(filepath.Join(s.hncDir, "data"), map[string][]byte{"leakguard_config.json": []byte("{}")}); err != nil {
				t.Fatal(err)
			}
			if code := post(tc.endpoint, tc.body); code < 400 {
				t.Fatalf("未拒绝待撤销期间的写入 %d", code)
			}
			if got := read(); got != live {
				t.Errorf("拒绝后在线设置或事件变动，原值 %s，当前 %s", live, got)
			}
			if filterRead(t, eng.persistPath()) != config || filterRead(t, eng.dpidEventsPath()) != events {
				t.Error("拒绝后仍改动了配置或事件文件")
			}
			if err := recoverInterruptedBackup(s.hncDir); err != nil {
				t.Fatal(err)
			}
			if post("config", `{"cooldown_sec":300}`) != 200 || filterRead(t, eng.persistPath()) != config {
				t.Error("后续无关保存夹带了失败请求的修改")
			}
			if post(tc.endpoint, tc.body) != 200 || read() == live {
				t.Error("恢复结束后重试未生效")
			}
		})
	}
}

func TestLeakGuardCleanupRetry(t *testing.T) {
	for _, tc := range []struct{ name, endpoint, body string }{
		{"清除告警", "clear", `{}`},
		{"添加忽略", "whitelist", `{"action":"add","scope":"host","dst_host":"seen.example.org"}`},
		{"清除记录", "clear", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, mux := newRestoreTarget(t)
			events := s.v6State().leakGuard.dpidEventsPath()
			logPath := filepath.Join(s.hncDir, "run/alerts.jsonl")
			seen := filepath.Join(s.hncDir, "run/alerts_seen.json")
			const original = `{"id":"one","kind":"leakguard","extra":{"dst_host":"seen.example.org","leak_type":"phone"}}
{"id":"two","kind":"monthly_quota"}
`
			writeFileT(t, logPath, original)
			if tc.name == "清除记录" {
				if err := os.Mkdir(events, 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				writeFileT(t, seen, `{`)
			}
			post := func() (int, string) {
				w := doV6JSONReq(t, mux, "POST", "/api/leakguard/"+tc.endpoint, tc.body)
				return w.Code, w.Body.String()
			}
			if code, reply := post(); code < 400 || !strings.Contains(reply, `"ok":false`) || !strings.Contains(reply, `"status":"partial"`) {
				t.Errorf("清理失败却报告成功 %d %s", code, reply)
			}
			if tc.name == "清除记录" {
				if err := os.Remove(events); err != nil {
					t.Fatal(err)
				}
			} else if filterRead(t, logPath) != original || filterRead(t, seen) != `{` {
				t.Fatal("损坏的告警记录未保留")
			}
			writeFileT(t, seen, `{"ids":["one","two"]}`)
			if code, reply := post(); code != 200 {
				t.Fatalf("清理重试失败 %d %s", code, reply)
			}
			for _, path := range []string{logPath, seen} {
				if got := filterRead(t, path); strings.Contains(got, "one") || !strings.Contains(got, "two") {
					t.Fatalf("清理重试结果异常 %s %s", path, got)
				}
			}
		})
	}
}

func TestBackupLeakGuardSyncRetry(t *testing.T) {
	for _, fault := range []string{"告警已读", "运行控制"} {
		t.Run(fault, func(t *testing.T) {
			s, mux := newRestoreTarget(t)
			eng := s.v6State().leakGuard
			src := t.TempDir()
			writeFileT(t, filepath.Join(src, "data/leakguard_config.json"), `{"config":{"capacity":432},"ignore_rules":[{"scope":"host","dst_host":"seen.example.org"}]}`)
			bundle := policyBundle(t, src)
			broken := eng.ctrlPath()
			if fault == "告警已读" {
				broken = filepath.Join(s.hncDir, "run/alerts_seen.json")
				writeFileT(t, filepath.Join(s.hncDir, "run/alerts.jsonl"), `{"id":"one","kind":"leakguard","extra":{"dst_host":"seen.example.org","leak_type":"phone"}}`)
				writeFileT(t, broken, `{`)
			} else if err := os.Mkdir(broken, 0700); err != nil {
				t.Fatal(err)
			}
			post := func(want string) {
				w := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, bundle))
				var reply struct {
					Status   string
					Warnings []string
				}
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Status != want || (want == "partial" && !strings.Contains(strings.Join(reply.Warnings, ","), "leakguard_config.json")) {
					t.Errorf("恢复结果与运行状态不符，应为 %s，得到 %d %s", want, w.Code, w.Body.String())
				}
			}
			post("partial")
			if err := os.Remove(broken); err != nil {
				t.Fatal(err)
			}
			post("applied")
			var got leakGuardCtrlFile
			if err := json.Unmarshal([]byte(filterRead(t, eng.ctrlPath())), &got); err != nil || got.Capacity != 432 || len(got.IgnoreRules) != 1 {
				t.Errorf("重试后运行配置不符 %v %+v", err, got)
			}
		})
	}
}

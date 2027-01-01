package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 使用真实的状态文件和探活处理函数，区分安装版本、运行快照及配置恢复结果。
func TestRollback650Status(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(key, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(data, key), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	env := realSelfcheckEnv(root)
	ctx := &scCtx{env: env}
	s := &server{hncDir: root}
	probe := func() *rollbackOut {
		t.Helper()
		w := httptest.NewRecorder()
		s.apiHealth(w, httptest.NewRequest(http.MethodGet, "/api/health", nil))
		var body struct{ Rollback *rollbackOut }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatalf("探活响应有误 %d %s", w.Code, w.Body.String())
		}
		return body.Rollback
	}
	if it := scRollbackItem(ctx); it.Status != scOK || probe() != nil {
		t.Fatalf("首次安装不应报回滚 %+v", it)
	}
	for _, damaged := range []string{"", "{", "null", "{}"} {
		write("rollback.json", damaged)
		if it := scRollbackItem(ctx); it.Status != scWarn || strings.Contains(it.Value, "已自动退回") || probe() != nil {
			t.Fatalf("读数缺失时不能声称正常或已退回 %+v", it)
		}
	}
	for _, target := range []string{"", "0", "unknown", "6049302", "06049302", "9999999999"} {
		b, err := json.Marshal(rollbackJSON{From: "6049302", To: target, Action: "rolled_back"})
		if err != nil {
			t.Fatal(err)
		}
		write("rollback.json", string(b))
		if it := scRollbackItem(ctx); it.Status != scWarn || !strings.Contains(it.Detail, "未确认") {
			t.Fatalf("目标版本 %q 无法确认回退结果 %+v", target, it)
		}
	}
	write("runtime_version", "6020001\n")
	write("rollback.pinned", "6049302\n")
	for _, tc := range []struct{ action, reason, want string }{
		{"recorded_only", "failstreak=6 restarts=0", "只记录未回滚"},
		{"no_snapshot", "failstreak=6 restarts=0", "没有可用快照"},
		{"unknown", "failstreak=6 restarts=0", "未确认"},
		{"rolled_back", "failstreak=6 restarts=0 config_restore=skipped", "保留了原有配置"},
		{"rolled_back", "interrupted config_restore=absent", "没有配置快照"},
		{"rolled_back", "interrupted config_restore=restored", "已恢复配置快照"},
		{"rolled_back", "failstreak=6 restarts=0", "核对配置"},
	} {
		b, err := json.Marshal(rollbackJSON{From: "6049302", To: "6020001", Reason: tc.reason, Action: tc.action})
		if err != nil {
			t.Fatal(err)
		}
		write("rollback.json", string(b))
		got := probe()
		if got == nil || got.FromName != "6.5.0-rc.2" || got.ToName != "6.2.1" || got.Action != tc.action || got.Reason != tc.reason {
			t.Fatalf("探活版本/状态错误 %+v", got)
		}
		it := scRollbackItem(ctx)
		if it.Status != scWarn || !strings.Contains(it.Detail, tc.want) || strings.Contains(it.Fix, "把诊断包发给开发者") {
			t.Errorf("%+v 自检文案错误 %+v", tc, it)
		}
		if tc.action == "rolled_back" {
			if !got.Pinned || !strings.Contains(it.Detail, "管理器") || !strings.Contains(it.Detail, "6.2.1") {
				t.Errorf("未提示运行快照和管理器差异 %+v %+v", got, it)
			}
		} else if strings.Contains(it.Value, "已自动退回") {
			t.Errorf("未确认回退不能显示成功 %+v", it)
		}
	}
	write("rollback.pinned", "6049301\n")
	if got := probe(); got == nil || got.Pinned {
		t.Fatalf("不应沿用其他版本的固定标记 %+v", got)
	}
	write("runtime_version", "6049302\n")
	if it := scRollbackItem(ctx); it.Status != scWarn || strings.Contains(it.Value, "已自动退回") || !strings.Contains(it.Detail, "不一致") {
		t.Errorf("运行版本不符合回退记录 %+v", it)
	}
	write("rollback.ack", probe().RecordID+"\n")
	if it := scRollbackItem(ctx); it.Status != scWarn || !strings.Contains(it.Detail, "不一致") {
		t.Errorf("已读不能消除版本不一致警告 %+v", it)
	}
	write("runtime_version", "6020001\n")
	if got := probe(); got == nil || !got.Acknowledged {
		t.Fatalf("用户确认未读回 %+v", got)
	}
	write("runtime_version", "6049303\n")
	if got := probe(); got != nil {
		t.Fatalf("新的运行版本必须忽略旧记录 %+v", got)
	}
}

// 同一秒内同一失败版本也可能留下两份不同回执。以横幅看到的标识为准。
func TestRollbackAckBoundToReceipt(t *testing.T) {
	s := notifServer621(t)
	data := filepath.Join(s.hncDir, "data")
	ctx := &scCtx{env: realSelfcheckEnv(s.hncDir)}
	record := func(id string) {
		writeFileT(t, filepath.Join(data, "rollback.json"), `{"from":"6049302","to":"6049301","at":100,"action":"rolled_back","record_id":"`+id+`"}`)
	}
	post := func(body string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.apiRollbackAck(w, httptest.NewRequest(http.MethodPost, "/api/rollback_ack", strings.NewReader(body)))
		if w.Code != status || status == 409 && !strings.Contains(w.Body.String(), "刷新") {
			t.Fatalf("确认结果 %d %s，期望 %d", w.Code, w.Body.String(), status)
		}
	}
	check := func(ack bool) {
		t.Helper()
		got, item := s.rollbackStatus(), scRollbackItem(ctx)
		if got == nil || got.Acknowledged != ack || !got.Pinned || (item.Status == scOK) != ack {
			t.Fatalf("已读应为 %v，实际 %+v %+v", ack, got, item)
		}
	}
	writeFileT(t, filepath.Join(data, "runtime_version"), "6049301")
	writeFileT(t, filepath.Join(data, "rollback.pinned"), "6049302")
	record("one")
	check(false)
	late := `{"record_id":"one"}`
	record("two")
	post(late, 409)
	post(`{}`, 409)
	post(`{"record_id":"one","record_id":"two"}`, 400)
	post(strings.Repeat(" ", 1025)+`{"record_id":"two"}`, 400)
	ack := filepath.Join(data, "rollback.ack")
	if _, err := os.Stat(ack); !os.IsNotExist(err) {
		t.Fatal("迟到确认写入了标记")
	}
	for _, old := range []string{"", "one\n", "two\nextra"} {
		writeFileT(t, ack, old)
		check(false)
	}
	post(`{"record_id":"two"}`, 200)
	check(true)
	post(`{"record_id":"two"}`, 200)
	post(late, 409)
	check(true)
	if b, err := os.ReadFile(ack); err != nil || strings.TrimSpace(string(b)) != "two" {
		t.Fatalf("标识 %q %v", b, err)
	}
	if st, err := os.Stat(ack); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("确认权限 %v %v", st, err)
	}
	record("three")
	check(false)
	post(`{"record_id":"two"}`, 409)
	if err := os.Remove(filepath.Join(data, "rollback.json")); err != nil {
		t.Fatal(err)
	}
	post(`{"record_id":"three"}`, 409)
}

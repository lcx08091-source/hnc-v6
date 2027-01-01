// rollback_test.go — v5.29 T3: 回滚信息的转出与自检行。
package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRollbackStatusNilWhenNoFile(t *testing.T) {
	s := &server{hncDir: t.TempDir()}
	if got := s.rollbackStatus(); got != nil {
		t.Fatalf("无 rollback.json 应 nil, got %+v", got)
	}
}

func TestRollbackStatusRecordAndAck(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "rollback.json"),
		[]byte(`{"from":"5290001","to":"5280001","reason":"failstreak=6","at":1791204231,"action":"rolled_back"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// rollback.pinned 存在 → pinned=true
	if err := os.WriteFile(filepath.Join(data, "rollback.pinned"), []byte("5290001"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &server{hncDir: dir}
	got := s.rollbackStatus()
	if got == nil || !got.Rolled || got.From != "5290001" || got.To != "5280001" ||
		got.FromName != "5.29.0-rc1" || got.ToName != "5.28.0-rc1" {
		t.Fatalf("got %+v", got)
	}
	if !got.Pinned || got.Acknowledged {
		t.Fatalf("pinned=%v ack=%v, want true/false", got.Pinned, got.Acknowledged)
	}
	if !strings.HasPrefix(got.RecordID, "legacy-") || s.rollbackStatus().RecordID != got.RecordID {
		t.Fatal("旧版回执缺少稳定编号")
	}
	// ack 之后 acknowledged=true
	if err := os.WriteFile(filepath.Join(data, "rollback.ack"), []byte(got.RecordID), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := s.rollbackStatus(); got == nil || !got.Acknowledged {
		t.Fatalf("ack 后应 acknowledged, got %+v", got)
	}
}

func TestScRollbackItemStates(t *testing.T) {
	// 回执和已读标识都来自同一虚拟文件系统。
	f := newFakeSys(t.TempDir())
	c := &scCtx{env: f.scEnv()}
	f.files[f.h("data", "rollback.json")] = `{"from":"5290001","to":"5280001","reason":"failstreak=6","at":1791204231,"action":"rolled_back"}`
	it := scRollbackItem(c)
	if it.Status != scWarn {
		t.Fatalf("未 ack 应 WARN, got %v", it.Status)
	}
	// rc1: from/to 读反(「检测到 5280001 启动失败, 已退回 5290001」), 且 action
	// 恒非空 → 回滚成功也追加「本次仅记录未回滚」
	if it.Value != "已自动退回 5.28.0-rc1" || !strings.Contains(it.Detail, "检测到 5.29.0-rc1 启动失败") ||
		strings.Contains(it.Detail, "仅记录") {
		t.Fatalf("rolled_back 文案不对: value=%q detail=%q", it.Value, it.Detail)
	}
	f.files[f.h("data", "rollback.json")] = `{"from":"5290001","to":"5280001","reason":"failstreak=6","at":1791204231,"action":"recorded_only","record_id":"first"}`
	if it := scRollbackItem(c); !strings.Contains(it.Detail, "只记录未回滚") || strings.Contains(it.Value, "已自动退回") {
		t.Fatalf("recorded_only 文案不对: value=%q detail=%q", it.Value, it.Detail)
	}
	f.files[f.h("data", "rollback.ack")] = "first\n"
	if it := scRollbackItem(c); it.Status != scOK {
		t.Fatalf("已 ack 应 OK, got %v", it.Status)
	}
}

func TestVcName(t *testing.T) {
	for in, want := range map[string]string{
		"5290001": "5.29.0-rc1",
		"5180000": "5.18.0",
		"5271002": "5.27.1-rc2",
		"6000000": "6.0.0",
		"6000001": "6.0.1",
		"6009101": "6.1.0-alpha.1",
		"6009201": "6.1.0-beta.1",
		"6009301": "6.1.0-rc.1",
		"6009302": "6.1.0-rc.2",
		"6009303": "6.1.0-rc.3",
		"6009304": "6.1.0-rc.4",
		"6009305": "6.1.0-rc.5",
		"6009306": "6.1.0-rc.6",
		"6009307": "6.1.0-rc.7",
		"6009308": "6.1.0-rc.8",
		"6009309": "6.1.0-rc.9",
		"6009310": "6.1.0-rc.10",
		"6010000": "6.1.0",
		"6010002": "6.1.2",
		"6019203": "6.2.0-beta.3",
		"6009100": "6009100",
		"unknown": "unknown",
		"":        "",
		"52900x1": "52900x1",
		"-600001": "-600001",
	} {
		if got := vcName(in); got != want {
			t.Errorf("vcName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRollbackCorridorRC2And610(t *testing.T) {
	// 场景 1: 6009302 (6.1.0-rc.2) 启动失败自动退回黄金底包 6000001 (6.0.1)
	dir1 := t.TempDir()
	data1 := filepath.Join(dir1, "data")
	if err := os.MkdirAll(data1, 0o755); err != nil {
		t.Fatal(err)
	}
	rc2JSON := `{"from":"6009302","to":"6000001","reason":"failstreak=6 restarts=0","at":1795382400,"action":"rolled_back"}`
	if err := os.WriteFile(filepath.Join(data1, "rollback.json"), []byte(rc2JSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data1, "rollback.pinned"), []byte("6009302\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s1 := &server{hncDir: dir1}
	got1 := s1.rollbackStatus()
	if got1 == nil || !got1.Rolled || got1.From != "6009302" || got1.To != "6000001" ||
		got1.FromName != "6.1.0-rc.2" || got1.ToName != "6.0.1" || !got1.Pinned || got1.Acknowledged {
		t.Fatalf("rc.2 -> 6.0.1 rollbackStatus mismatch: %+v", got1)
	}

	f := newFakeSys(t.TempDir())
	c := &scCtx{env: f.scEnv()}
	f.files[f.h("data", "rollback.json")] = rc2JSON
	if it := scRollbackItem(c); it.Status != scWarn || it.Value != "已自动退回 6.0.1" ||
		!strings.Contains(it.Detail, "检测到 6.1.0-rc.2 启动失败") {
		t.Fatalf("rc.2 scRollbackItem mismatch: status=%v value=%q detail=%q", it.Status, it.Value, it.Detail)
	}

	// 场景 1b: 6009304 (6.1.0-rc.4) 启动失败自动退回黄金底包 6000001 (6.0.1)
	dirRC4 := t.TempDir()
	dataRC4 := filepath.Join(dirRC4, "data")
	if err := os.MkdirAll(dataRC4, 0o755); err != nil {
		t.Fatal(err)
	}
	rc4JSON := `{"from":"6009304","to":"6000001","reason":"failstreak=6 restarts=0","at":1795390000,"action":"rolled_back"}`
	if err := os.WriteFile(filepath.Join(dataRC4, "rollback.json"), []byte(rc4JSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataRC4, "rollback.pinned"), []byte("6009304\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sRC4 := &server{hncDir: dirRC4}
	gotRC4 := sRC4.rollbackStatus()
	if gotRC4 == nil || !gotRC4.Rolled || gotRC4.From != "6009304" || gotRC4.To != "6000001" ||
		gotRC4.FromName != "6.1.0-rc.4" || gotRC4.ToName != "6.0.1" || !gotRC4.Pinned || gotRC4.Acknowledged {
		t.Fatalf("rc.4 -> 6.0.1 rollbackStatus mismatch: %+v", gotRC4)
	}
	f.files[f.h("data", "rollback.json")] = rc4JSON
	if it := scRollbackItem(c); it.Status != scWarn || it.Value != "已自动退回 6.0.1" ||
		!strings.Contains(it.Detail, "检测到 6.1.0-rc.4 启动失败") {
		t.Fatalf("rc.4 scRollbackItem mismatch: status=%v value=%q detail=%q", it.Status, it.Value, it.Detail)
	}

	// 场景 1c: 历史候选版 6009309 (6.1.0-rc.9) 与当前候选版 6009310 (6.1.0-rc.10) 启动失败自动退回黄金底包 6000001 (6.0.1)
	dirRC10 := t.TempDir()
	dataRC10 := filepath.Join(dirRC10, "data")
	if err := os.MkdirAll(dataRC10, 0o755); err != nil {
		t.Fatal(err)
	}
	rc10JSON := `{"from":"6009310","to":"6000001","reason":"failstreak=6 restarts=0","at":1795440000,"action":"rolled_back"}`
	if err := os.WriteFile(filepath.Join(dataRC10, "rollback.json"), []byte(rc10JSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataRC10, "rollback.pinned"), []byte("6009310\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sRC10 := &server{hncDir: dirRC10}
	gotRC10 := sRC10.rollbackStatus()
	if gotRC10 == nil || !gotRC10.Rolled || gotRC10.From != "6009310" || gotRC10.To != "6000001" ||
		gotRC10.FromName != "6.1.0-rc.10" || gotRC10.ToName != "6.0.1" || !gotRC10.Pinned || gotRC10.Acknowledged {
		t.Fatalf("rc.10 -> 6.0.1 rollbackStatus mismatch: %+v", gotRC10)
	}
	f.files[f.h("data", "rollback.json")] = rc10JSON
	if it := scRollbackItem(c); it.Status != scWarn || it.Value != "已自动退回 6.0.1" ||
		!strings.Contains(it.Detail, "检测到 6.1.0-rc.10 启动失败") {
		t.Fatalf("rc.10 scRollbackItem mismatch: status=%v value=%q detail=%q", it.Status, it.Value, it.Detail)
	}

	// 场景 2: 6010000 (6.1.0 正式版) 回退至 6000001 (6.0.1) 与后续预发布回退至 6010000 (6.1.0)
	dir2 := t.TempDir()
	data2 := filepath.Join(dir2, "data")
	if err := os.MkdirAll(data2, 0o755); err != nil {
		t.Fatal(err)
	}
	gaJSON := `{"from":"6010000","to":"6000001","reason":"restarts=5","at":1795468800,"action":"rolled_back"}`
	if err := os.WriteFile(filepath.Join(data2, "rollback.json"), []byte(gaJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	s2 := &server{hncDir: dir2}
	got2 := s2.rollbackStatus()
	if got2 == nil || got2.FromName != "6.1.0" || got2.ToName != "6.0.1" {
		t.Fatalf("6.1.0 -> 6.0.1 rollbackStatus mismatch: %+v", got2)
	}
	f.files[f.h("data", "rollback.json")] = `{"from":"6019301","to":"6010000","reason":"failstreak=6","at":1795555200,"action":"rolled_back"}`
	if it := scRollbackItem(c); it.Status != scWarn || it.Value != "已自动退回 6.1.0" ||
		!strings.Contains(it.Detail, "检测到 6.2.0-rc.1 启动失败") {
		t.Fatalf("6.2.0-rc.1 -> 6.1.0 scRollbackItem mismatch: status=%v value=%q detail=%q", it.Status, it.Value, it.Detail)
	}
}

func TestRollbackStaleRecordFilteredByRuntimeVersion(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	rec := `{"from":"6009309","to":"6000001","reason":"failstreak=6","at":1795430000,"action":"rolled_back"}`
	if err := os.WriteFile(filepath.Join(data, "rollback.json"), []byte(rec), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &server{hncDir: dir}
	f := newFakeSys(t.TempDir())
	c := &scCtx{env: f.scEnv()}
	f.files[f.h("data", "rollback.json")] = rec

	// 1) runtime_version 缺失 / 空 / "0" -> 保持展示(兼容单测与早期缺省状态)
	for _, rv := range []string{"", "0"} {
		if rv != "" {
			if err := os.WriteFile(filepath.Join(data, "runtime_version"), []byte(rv+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			f.files[f.h("data", "runtime_version")] = rv
		}
		if got := s.rollbackStatus(); got == nil || !got.Rolled {
			t.Fatalf("rv=%q should keep rollback banner, got %+v", rv, got)
		}
		if it := scRollbackItem(c); it.Status != scWarn {
			t.Fatalf("rv=%q scRollbackItem want warn, got %+v", rv, it)
		}
	}

	// 2) runtime_version 等于 to ("6000001") 或 from ("6009309") -> 当前关联记录, 保持展示
	for _, rv := range []string{"6000001", "6009309"} {
		if err := os.WriteFile(filepath.Join(data, "runtime_version"), []byte(rv+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		f.files[f.h("data", "runtime_version")] = rv
		if got := s.rollbackStatus(); got == nil || !got.Rolled {
			t.Fatalf("rv=%q matching from/to should keep rollback banner, got %+v", rv, got)
		}
		if it := scRollbackItem(c); it.Status != scWarn {
			t.Fatalf("rv=%q matching from/to scRollbackItem want warn, got %+v", rv, it)
		}
	}

	// 3) 已升级至 v6.1.0-rc.10 ("6009310"), 既不等于 from 也不等于 to -> 陈旧记录自动隐藏
	if err := os.WriteFile(filepath.Join(data, "runtime_version"), []byte("6009310\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.files[f.h("data", "runtime_version")] = "6009310\n"
	if got := s.rollbackStatus(); got != nil {
		t.Fatalf("stale rollback record with rv=6009310 should be nil, got %+v", got)
	}
	if it := scRollbackItem(c); it.Status != scOK || it.Value != "正常" {
		t.Fatalf("stale rollback record scRollbackItem want ok/正常, got %+v", it)
	}
}

func TestRollbackAckRequiresMutation(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := newServer(dir)
	h := s.requireMutation(s.apiRollbackAck)

	// 缺少 Content-Type → 415
	req := httptest.NewRequest(http.MethodPost, "/api/rollback_ack", strings.NewReader("{}"))
	req.Header.Set("X-HNC-CSRF", "1")
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("missing content-type status=%d, want 415", rec.Code)
	}

	// 缺少 CSRF header → 400
	req = httptest.NewRequest(http.MethodPost, "/api/rollback_ack", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing csrf status=%d, want 400", rec.Code)
	}

	// 合法 JSON + CSRF → 200 并写 rollback.ack
	req = httptest.NewRequest(http.MethodPost, "/api/rollback_ack", strings.NewReader(seedRollbackAck(t, s)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-HNC-CSRF", "1")
	rec = httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid ack status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "rollback.ack")); err != nil {
		t.Fatalf("rollback.ack not written: %v", err)
	}
}

// 写限流测试和确认入口均提交确实存在的回执。
func seedRollbackAck(t *testing.T, s *server) string {
	t.Helper()
	writeFileT(t, filepath.Join(s.hncDir, "data", "rollback.json"), `{"from":"6049302","to":"6049301","action":"recorded_only","record_id":"first"}`)
	return `{"record_id":"first"}`
}

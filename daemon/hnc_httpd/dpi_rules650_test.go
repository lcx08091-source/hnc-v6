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

// 直接执行 HTTP 处理函数和导入脚本。临时目录没有运行中的采集器，不建立网络监听。
func TestDPIRuleImportReceipt650(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"dpi_rules_import.sh", "dpi_rebind.sh", "json_guard.sh"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		writeFileT(t, filepath.Join(dir, "bin", name), string(b))
	}
	t.Setenv("HNC_DPI_RULES_NO_REBIND", "0")
	s := newServer(dir)
	post := func(path, body string, want int, state string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:42001"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HNC-CSRF", "1")
		w := httptest.NewRecorder()
		if path == "/api/dpi_rules" {
			s.apiDPIRules(w, req)
		} else {
			s.handleAction(w, req)
		}
		var resp actionResp
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != want ||
			resp.OK != (want == http.StatusOK) ||
			!strings.HasSuffix(resp.Detail, "reload_notification="+state+"; activation=pending") {
			t.Fatalf("%s 回执不符合落盘与通知状态，HTTP %d，内容 %s，错误 %v", path, w.Code, w.Body, err)
		}
	}

	const reset = `{"action":"dpi_rules_reset"}`
	input := func(rules string) string {
		body, err := json.Marshal(map[string]string{"rules": rules})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	post("/api/dpi_rules", input(dpiUserRules), http.StatusOK, "sent")
	flag := filepath.Join(dir, "run", "dpi_rules.reload")
	if err := os.Remove(flag); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(flag, 0700); err != nil {
		t.Fatal(err)
	}
	// 写通知失败仍须保留本次落盘结果，同时维持 HTTP 失败语义。
	post("/api/dpi_rules", input(dpiNewRules), http.StatusBadRequest, "failed")
	dpiRequireFile(t, dir, "etc/dpi_rules.d/99-user-custom.json", dpiNewRules)
	post("/api/action", reset, http.StatusInternalServerError, "failed")
	if _, err := os.Stat(userRulesPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("重置后用户规则仍在，错误 %v", err)
	}
	if err := os.Remove(flag); err != nil {
		t.Fatal(err)
	}
	post("/api/action", reset, http.StatusOK, "sent")
	if _, err := os.Stat(filepath.Join(dir, "run", "dpi_state.json")); !os.IsNotExist(err) {
		t.Fatalf("导入脚本不应写入采集器状态，错误 %v", err)
	}
}

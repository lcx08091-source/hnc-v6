package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 仅本机临时 TLS 服务和临时模块目录。执行实际的规则检查与通知脚本，
// 不拉起 dpid，也不访问手机上的 /data/local/hnc 或任何真实发布源。
func dpiUpdateFixture(t *testing.T, rules string) string {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"data", "run", "bin", "etc/dpi_rules.d"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"dpi_rebind.sh", "dpi_rules_import.sh", "dpi_rules_update.sh", "hnc_json", "json_guard.sh"} {
		body, err := os.ReadFile(filepath.Join("..", "..", "bin", file))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "bin", file), body, 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeFileT(t, filepath.Join(dir, "run/hotspot_iface"), "ap0\n")
	writeFileT(t, filepath.Join(dir, "run/hnc_state"), "ACTIVE:ap0\n")
	writeFileT(t, filepath.Join(dir, "run/dpi_state.json"), `{"mode":"disabled","test":17}`)
	writeFileT(t, filepath.Join(dir, "etc/dpi_config.json"), dpiDisabledConfig)
	writeFileT(t, filepath.Join(dir, "etc/dpi_rules.d/99-user-custom.json"), dpiUserRules)
	writeFileT(t, filepath.Join(dir, "etc/dpi_rules.d/97-online-update.json"), dpiOldRules)
	writeFileT(t, filepath.Join(dir, "etc/dpi_rules_online.version"), "rules-v6.1.0")
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	f, err := z.Create("dpi_rules.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(f, rules); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		switch r.URL.Path {
		case "/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v6.1.1", "assets": []map[string]string{
					{"name": "dpi-rules.zip", "browser_download_url": base + "/dpi-rules.zip"},
					{"name": "dpi-rules.zip.sha256", "browser_download_url": base + "/dpi-rules.zip.sha256"},
				}})
		case "/dpi-rules.zip":
			_, _ = w.Write(buf.Bytes())
		case "/dpi-rules.zip.sha256":
			_, _ = io.WriteString(w, sum+"  dpi-rules.zip\n")
		default:
			http.NotFound(w, r)
		}
	}))
	oldURL, oldClient := dpiRulesReleaseURL, dpiRulesHTTPClient
	dpiRulesReleaseURL, dpiRulesHTTPClient = srv.URL+"/latest", srv.Client()
	t.Cleanup(func() { srv.Close(); dpiRulesReleaseURL, dpiRulesHTTPClient = oldURL, oldClient })
	return dir
}

const (
	dpiDisabledConfig = `{"disable_capture":true,"snaplen":1500,"log_level":"debug","future":{"iface":"nested"}}`
	dpiUserRules      = `{"rules":[{"id":"test","category":"social","suffixes":["user.example"]}]}`
	dpiOldRules       = `{"rules_version":"rules-v6.1.0","rules":[{"id":"old","category":"social","suffixes":["old.example"]}]}`
	dpiNewRules       = `{"rules_version":"rules-v6.1.1","rules":[{"id":"new","category":"social","suffixes":["new.example"]}]}`
)

func dpiRequireFile(t *testing.T, dir, rel, want string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil || string(b) != want {
		t.Errorf("%s 未保留，内容 %q，错误 %v", rel, b, err)
	}
}

func TestDPIRuleInstallPreservesCapture(t *testing.T) {
	dir := dpiUpdateFixture(t, dpiNewRules)
	r := actionDPIRulesUpdate(dir, map[string]string{"mode": "install"})
	if !r.OK {
		t.Fatal(r)
	}
	dpiRequireFile(t, dir, "etc/dpi_config.json", dpiDisabledConfig)
	dpiRequireFile(t, dir, "etc/dpi_rules.d/99-user-custom.json", dpiUserRules)
	dpiRequireFile(t, dir, "etc/dpi_rules.d/97-online-update.json", dpiNewRules)
	dpiRequireFile(t, dir, "etc/dpi_rules_online.version", "rules-v6.1.1")
	dpiRequireFile(t, dir, "run/dpi_state.json", `{"mode":"disabled","test":17}`)
	if _, err := os.Stat(filepath.Join(dir, "run/dpi_rules.reload")); err != nil {
		t.Errorf("缺少热更新通知: %v", err)
	}
	if r = actionDPIRulesUpdate(dir, map[string]string{"mode": "check"}); !r.OK || !strings.Contains(r.Detail, `"update_available":"no"`) {
		t.Errorf("规则已更新仍提示有新版本: %+v", r)
	}
}

func TestDPIRuleInstallRejectsNoUsableRules(t *testing.T) {
	for _, body := range []string{`{"rules":[]}`, `{"rules":[{"id":"inert"}]}`, `{"rules":[{"id":"broken","category":"video","suffixes":[17]}]}`} {
		t.Run(body, func(t *testing.T) {
			dir := dpiUpdateFixture(t, body)
			if r := actionDPIRulesUpdate(dir, map[string]string{"mode": "install"}); r.OK {
				t.Errorf("无可编译规则却报告更新成功: %+v", r)
			}
			dpiRequireFile(t, dir, "etc/dpi_rules.d/97-online-update.json", dpiOldRules)
			dpiRequireFile(t, dir, "etc/dpi_rules_online.version", "rules-v6.1.0")
			dpiRequireFile(t, dir, "etc/dpi_config.json", dpiDisabledConfig)
		})
	}
}

func TestDPIRuleInstallVersionFailure(t *testing.T) {
	dir := dpiUpdateFixture(t, dpiNewRules)
	marker := filepath.Join(dir, "etc/dpi_rules_online.version")
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(marker, 0755); err != nil {
		t.Fatal(err)
	}
	if r := actionDPIRulesUpdate(dir, map[string]string{"mode": "install"}); r.OK {
		t.Errorf("版本文件写入失败却成功: %+v", r)
	}
	dpiRequireFile(t, dir, "etc/dpi_rules.d/97-online-update.json", dpiOldRules)
	dpiRequireFile(t, dir, "etc/dpi_config.json", dpiDisabledConfig)
}

func TestDPIRuleInstallNoStaleMarker(t *testing.T) {
	dir := dpiUpdateFixture(t, dpiNewRules)
	writeFileT(t, filepath.Join(dir, "etc/dpi_rules_online.version"), "rules-v6.1.1")
	for _, body := range []string{dpiOldRules, `{}`, ""} {
		writeFileT(t, filepath.Join(dir, "etc/dpi_rules.d/97-online-update.json"), body)
		if r := actionDPIRulesUpdate(dir, map[string]string{"mode": "check"}); !r.OK || !strings.Contains(r.Detail, `"update_available":"yes"`) {
			t.Errorf("文件与版本标记不一致时应提示修复: %+v", r)
		}
	}
}

func TestDPIManualRebindKeepsUnrelatedFields(t *testing.T) {
	dir := dpiUpdateFixture(t, dpiNewRules)
	// 不安装 launcher/dpid，脚本重启一定失败，修改配置必须只动顶层 iface。
	_, _ = runBin(dir, "dpi_rebind.sh", "ap1")
	b, err := os.ReadFile(filepath.Join(dir, "etc/dpi_config.json"))
	var got struct {
		Disable bool `json:"disable_capture"`
		Iface   string
		Snaplen int
		Future  struct{ Iface string }
	}
	if err != nil || json.Unmarshal(b, &got) != nil || !got.Disable || got.Iface != "ap1" || got.Snaplen != 1500 || got.Future.Iface != "nested" {
		t.Fatalf("手动重绑改写无关配置: %s (%v)", b, err)
	}
}

func TestDPIRuleConcurrentAndInterruptedUpdate(t *testing.T) {
	dir := dpiUpdateFixture(t, dpiNewRules)
	unlock, err := tryDPIRulesUpdateLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := actionDPIRulesUpdate(dir, map[string]string{"mode": "install"})
	unlock()
	if r.OK || r.Error != "conflict" {
		t.Fatalf("重入更新未拒绝: %+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r = actionDPIRulesUpdateContext(ctx, dir, map[string]string{"mode": "install"}); r.OK {
		t.Fatal("请求取消仍继续安装")
	}
	dpiRequireFile(t, dir, "etc/dpi_rules.d/97-online-update.json", dpiOldRules)
	dpiRequireFile(t, dir, "etc/dpi_rules_online.version", "rules-v6.1.0")
	if r = actionDPIRulesUpdate(dir, map[string]string{"mode": "install"}); !r.OK {
		t.Fatalf("释放后未恢复: %+v", r)
	}
}

func TestDPIRuleInstallRenameAndReloadFailure(t *testing.T) {
	dir := dpiUpdateFixture(t, dpiNewRules)
	dst := filepath.Join(dir, "etc/dpi_rules.d/97-online-update.json")
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dst, 0755); err != nil {
		t.Fatal(err)
	}
	if r := actionDPIRulesUpdate(dir, map[string]string{"mode": "install"}); r.OK {
		t.Fatal("规则 rename 失败仍报告成功")
	}
	dpiRequireFile(t, dir, "etc/dpi_rules_online.version", "rules-v6.1.0")
	if leftovers, _ := filepath.Glob(dst + ".tmp.*"); len(leftovers) != 0 {
		t.Errorf("异常后残留临时规则: %v", leftovers)
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	flag := filepath.Join(dir, "run/dpi_rules.reload")
	if err := os.Mkdir(flag, 0755); err != nil {
		t.Fatal(err)
	}
	if r := actionDPIRulesUpdate(dir, map[string]string{"mode": "install"}); r.OK || !strings.Contains(r.Detail, "热加载通知失败") {
		t.Errorf("未告诉用户规则已落盘但通知失败: %+v", r)
	}
	dpiRequireFile(t, dir, "etc/dpi_rules.d/97-online-update.json", dpiNewRules)
	if err := os.Remove(flag); err != nil {
		t.Fatal(err)
	}
	if r := actionDPIRulesUpdate(dir, map[string]string{"mode": "install"}); !r.OK {
		t.Fatal(r)
	}
	if _, err := os.Stat(flag); err != nil {
		t.Fatalf("再次安装应能恢复通知: %v", err)
	}
}

func TestDPIRuleInstallDoesNotDowngrade(t *testing.T) {
	dir := dpiUpdateFixture(t, dpiNewRules)
	writeFileT(t, filepath.Join(dir, "module.prop"), "version=v6.2.0-rc.1\n")
	if r := actionDPIRulesUpdate(dir, map[string]string{"mode": "check"}); !r.OK || !strings.Contains(r.Detail, `"update_available":"no"`) {
		t.Errorf("内置规则比稳定源新仍提示更新: %+v", r)
	}
	if r := actionDPIRulesUpdate(dir, map[string]string{"mode": "install"}); r.OK {
		t.Fatal("内置规则被低版本覆盖")
	}
	dpiRequireFile(t, dir, "etc/dpi_rules.d/97-online-update.json", dpiOldRules)
}

func TestDPIRuleImportPreservesDisabled(t *testing.T) {
	dir := dpiUpdateFixture(t, dpiNewRules)
	cfg := `{"disable_capture":true,"snaplen":3072,"future":["x",null,2]}`
	writeFileT(t, filepath.Join(dir, "etc/dpi_config.json"), cfg)
	path := filepath.Join(dir, "run/input.json")
	writeFileT(t, path, dpiNewRules)
	if rc, out := runBin(dir, "dpi_rules_import.sh", "--merge", path); rc != 0 {
		t.Fatalf("合并失败 %d %s", rc, out)
	}
	dpiRequireFile(t, dir, "etc/dpi_config.json", cfg)
	dpiRequireFile(t, dir, "run/dpi_state.json", `{"mode":"disabled","test":17}`)
	if rc, out := runBin(dir, "dpi_rules_import.sh", "--export"); rc != 0 || !strings.Contains(out, "new.example") || !strings.Contains(out, "user.example") {
		t.Errorf("合并后缺少规则 %d %s", rc, out)
	}
	if rc, out := runBin(dir, "dpi_rules_import.sh", "--reset"); rc != 0 {
		t.Fatalf("重置失败 %d %s", rc, out)
	}
	dpiRequireFile(t, dir, "etc/dpi_config.json", cfg)
	if r := actionDPIRulesUpdate(dir, map[string]string{"mode": "install"}); !r.OK {
		t.Fatal(r)
	}
	dpiRequireFile(t, dir, "etc/dpi_config.json", cfg)
}

func TestDPIRuleMismatchedPublishedVersion(t *testing.T) {
	dir := dpiUpdateFixture(t, strings.ReplaceAll(dpiNewRules, "6.1.1", "6.0.0"))
	if r := actionDPIRulesUpdate(dir, map[string]string{"mode": "install"}); r.OK || !strings.Contains(r.Detail, "不符") {
		t.Fatalf("不匹配的版本未被拒绝 %+v", r)
	}
	dpiRequireFile(t, dir, "etc/dpi_rules.d/97-online-update.json", dpiOldRules)
	dpiRequireFile(t, dir, "etc/dpi_rules_online.version", "rules-v6.1.0")
}

func TestDPIRuleImportHTTPRejectsMalformed(t *testing.T) {
	dir := dpiUpdateFixture(t, dpiNewRules)
	srv := newServer(dir)
	for _, tc := range []struct{ raw, extra string }{
		{dpiNewRules, "{}"}, {dpiNewRules, "trailing"}, {"{}", ""}, {"{\"rules\":[{}]}", ""},
	} {
		body, _ := json.Marshal(map[string]string{"rules": tc.raw})
		r := httptest.NewRequest(http.MethodPost, "/api/dpi_rules", strings.NewReader(string(body)+tc.extra))
		r.RemoteAddr = "127.0.0.1:42001"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-HNC-CSRF", "1")
		w := httptest.NewRecorder()
		srv.apiDPIRules(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("无效请求未被拒绝: code=%d body=%s", w.Code, w.Body.String())
		}
		dpiRequireFile(t, dir, "etc/dpi_rules.d/99-user-custom.json", dpiUserRules)
	}
}

func TestDPIRulesCLIForwardsOnlyModes(t *testing.T) {
	dir := dpiUpdateFixture(t, dpiNewRules)
	if rc, _ := runBin(dir, "dpi_rules_update.sh", "--check"); rc == 0 {
		t.Fatal("缺少程序未失败")
	}
	httpd := filepath.Join(dir, "daemon", "hnc_httpd", "hnc_httpd")
	if err := os.MkdirAll(filepath.Dir(httpd), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(httpd, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"check", "install"} {
		rc, out := runBin(dir, "dpi_rules_update.sh", "--"+mode)
		if rc != 0 || strings.TrimSpace(out) != "-hnc-dir\n"+dir+"\n-dpi-rules-update\n"+mode {
			t.Errorf("错误的参数或路径: rc=%d %q", rc, out)
		}
	}
	if rc, _ := runBin(dir, "dpi_rules_update.sh", "--unknown"); rc == 0 {
		t.Fatal("未拒绝未知模式")
	}
}

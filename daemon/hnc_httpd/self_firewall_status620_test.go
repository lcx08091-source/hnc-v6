//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSelfFirewallStatus620(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "run", "hnc_state")
	writeFileT(t, filepath.Join(dir, "run", "iface_detect.json"), `{"iface":"wlan1","authoritative":true}`)
	if got := selfFirewallDetectActiveHotspotIface(dir); got != "wlan1" {
		t.Fatalf("旧版缺省状态 %q", got)
	}
	for _, state := range []string{"PENDING", "OFF", "PASSIVE", "ACTIVE:../bad"} {
		writeFileT(t, p, state)
		got := selfFirewallDetectActiveHotspotIface(dir)
		if got != "" || evalCellularOnlyVPNFromRoutes([]string{"tun0", "rmnet_data0", "wlan1"}, nil, got) {
			t.Errorf("旧记录吞掉上游 Wi-Fi %q -> %q", state, got)
		}
	}
	writeFileT(t, p, "ACTIVE:ap0")
	if got := selfFirewallDetectActiveHotspotIface(dir); got != "ap0" {
		t.Fatalf("状态就绪 %q", got)
	}
	if err := os.Rename(p, p+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p+".old", p); err != nil {
		t.Fatal(err)
	}
	if got := selfFirewallDetectActiveHotspotIface(dir); got != "" {
		t.Errorf("软链被视为热点 %q", got)
	}
}

func TestSelfFirewallStatus620FIFO(t *testing.T) {
	t.Run("state", func(t *testing.T) {
		dir := t.TempDir()
		requireReadonlyFIFO620(t, filepath.Join(dir, "run", "hnc_state"), func() { _ = selfFirewallDetectActiveHotspotIface(dir) })
	})
	t.Run("metadata", func(t *testing.T) {
		dir := t.TempDir()
		e := &selfFirewallEngine{srv: &server{hncDir: dir}, packagesListPath: filepath.Join(dir, "packages.list")}
		writeFileT(t, e.packagesListPath, "test.local 10123\n")
		requireReadonlyFIFO620(t, filepath.Join(dir, "run", "dpi_state.json"), func() { _, _, _ = e.resolveLocalAppMetadata(10123, "test.local", "Test") })
	})
}

const firewallSeed620 = `{"version":1,"updated_at":42,"uid_rules":[{"uid":10123,"pkg":"test.alpha","app_name":"Alpha","mode":"block_all","block_targets":["198.51.100.88:9443"]}],"blocked_domains":[{"domain":"tracker.test.example"}]}`
const firewallApps620 = "test.alpha 10123 0\ncom.google.android.webview 10124 0\n"

func firewallFixture620(t *testing.T) (*selfFirewallEngine, *int) {
	t.Helper()
	dir := t.TempDir()
	oldIfaces, oldRoute := webuiListIfaces, blProcNetRoutePath
	webuiListIfaces = func() []webuiIfaceInfo { return nil }
	blProcNetRoutePath = filepath.Join(dir, "proc_route")
	writeFileT(t, blProcNetRoutePath, "Iface Destination Gateway\n")
	calls := 0
	srv := &server{hncDir: dir, jsonCache: newJSONFileCache(), writeCounter: NewWriteCounter()}
	e := &selfFirewallEngine{
		srv: srv, forceDataplane: true, packagesListPath: filepath.Join(dir, "packages.list"),
		uidRules: map[int]SelfFirewallUIDRule{}, blockedDomains: map[string]bool{},
		restoreExec: func(bool, string) error { calls++; return nil },
		iptExec: func(_ bool, args ...string) (string, error) {
			calls++
			if strings.Contains(strings.Join(args, " "), "-D OUTPUT") {
				return "Bad rule (does a matching rule exist in that chain?).", errors.New("exit status 1")
			}
			return "", nil
		},
		cellularVPNHook: func() bool { return false }, resolveBin: func(string) string { return "" },
	}
	v6Registry.Store(srv, &v6ServerState{selfFirewall: e})
	t.Cleanup(func() { v6Registry.Delete(srv); webuiListIfaces, blProcNetRoutePath = oldIfaces, oldRoute })
	writeFileT(t, e.packagesListPath, firewallApps620)
	writeFileT(t, e.persistPath(), firewallSeed620)
	e.ReloadFromDisk()
	if calls == 0 || e.IsSyncDirty() || !e.IsDomainBlocked("tracker.test.example") || !e.IsHostEventBlocked(10123, "", "", 0, "") {
		t.Fatalf("初始规则未从合法文件下发 %v %d", e.summary(), calls)
	}
	calls = 0
	return e, &calls
}

func TestSelfFirewallStatus620Reload(t *testing.T) {
	for _, bad := range []string{"missing", "link", "null", "broken", "bad-domains", "duplicate", "broken-packages", "missing-packages"} {
		t.Run(bad, func(t *testing.T) {
			e, calls := firewallFixture620(t)
			file := e.persistPath()
			damaged := map[string]string{"broken": "{", "null": "null", "bad-domains": `{"uid_rules":[],"blocked_domains":{"item":"unexpected"}}`, "duplicate": `{"uid_rules":[{"uid":10123,"mode":"block_all"}],"uid_rules":[]}`}
			switch bad {
			case "missing":
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
			case "link":
				if err := os.Rename(file, file+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(file+".old", file); err != nil {
					t.Fatal(err)
				}
			case "broken-packages":
				writeFileT(t, e.packagesListPath, "test.alpha 10123\nbroken\n")
			case "missing-packages":
				if err := os.Remove(e.packagesListPath); err != nil {
					t.Fatal(err)
				}
			default:
				writeFileT(t, file, damaged[bad])
			}
			e.ReloadFromDisk()
			if !e.IsSyncDirty() || e.SyncIfDirty() == nil || *calls != 0 || !e.IsHostEventBlocked(10123, "", "", 0, "") || !e.IsDomainBlocked("tracker.test.example") {
				t.Errorf("异常重载或补偿误清已有规则，执行调用 %d 次，状态 %v", *calls, e.summary())
			}
			w := httptest.NewRecorder()
			e.srv.apiSelfFirewall(w, httptest.NewRequest("GET", "/api/local_apps/firewall", nil))
			if w.Code != 503 || !strings.Contains(w.Body.String(), `"config_available":false`) || !strings.Contains(w.Body.String(), `"last_sync_error"`) {
				t.Errorf("异常被当作已生效，HTTP %d %s", w.Code, w.Body.String())
			}
			if !strings.HasSuffix(bad, "packages") {
				if _, _, err := e.ClearAll("all"); err == nil {
					t.Error("损坏文件被误覆盖")
				}
				if bad == "link" {
					if err := os.Remove(file); err != nil {
						t.Fatal(err)
					}
				}
			}
			writeFileT(t, e.packagesListPath, firewallApps620)
			writeFileT(t, file, `{"version":1,"uid_rules":[],"blocked_domains":[]}`)
			if err := e.SyncIfDirty(); err != nil || e.IsSyncDirty() || *calls == 0 || e.IsDomainBlocked("tracker.test.example") || e.IsHostEventBlocked(10123, "", "", 0, "") {
				t.Errorf("明确清空的有效文件修复后未重载 %v %v", err, e.summary())
			}
		})
	}
}

func TestSelfFirewallStatus620DiskFIFO(t *testing.T) {
	for _, name := range []string{"self_firewall.json", "packages.list"} {
		t.Run(name, func(t *testing.T) {
			e, calls := firewallFixture620(t)
			file := e.persistPath()
			if name == "packages.list" {
				file = e.packagesListPath
			}
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			requireReadonlyFIFO620(t, file, e.ReloadFromDisk)
			if *calls != 0 || !e.IsSyncDirty() {
				t.Fatalf("管道被视为正常配置，执行 %d 次", *calls)
			}
		})
	}
}

func TestSelfFirewallStatus620SaveFailure(t *testing.T) {
	for _, action := range []string{"set", "clear", "remove", "add-target", "remove-target", "block", "unblock"} {
		t.Run(action, func(t *testing.T) {
			e, calls := firewallFixture620(t)
			before := e.snapshotPayload()
			// 旧版配置首次成功恢复已补齐成员，用故障注入前的真实文件校验整份内容。
			beforeDisk, readErr := os.ReadFile(e.persistPath())
			if readErr != nil {
				t.Fatal(readErr)
			}
			tmp := fmt.Sprintf("%s.tmp.%d.%d", e.persistPath(), os.Getpid(), selfFirewallWriteSeq.Load()+1)
			if err := os.Mkdir(tmp, 0700); err != nil {
				t.Fatal(err)
			}
			var err error
			switch action {
			case "set":
				_, _, err = e.SetUIDRule(10123, SelfFirewallModeBlockCleartext, "test.alpha", "Alpha", nil)
			case "clear":
				_, _, err = e.ClearAll("all")
			case "remove":
				_, err = e.RemoveUIDRule(10123)
			case "add-target":
				_, _, err = e.AddUIDBlockTarget(10123, "198.51.100.99:9443", "test.alpha", "Alpha")
			case "remove-target":
				_, err = e.RemoveUIDBlockTarget(10123, "198.51.100.88:9443")
			case "block":
				_, _, _, err = e.BlockDomain("other.test.example", true)
			case "unblock":
				_, _, err = e.UnblockDomain("tracker.test.example")
			}
			if err == nil || !strings.Contains(err.Error(), ".tmp.") {
				t.Fatalf("未执行写失败路径 %v", err)
			}
			if got := e.snapshotPayload(); fmt.Sprint(before) != fmt.Sprint(got) || *calls != 0 {
				t.Errorf("落盘失败却改动了内存或下发 %v", got)
			}
			if b, err := os.ReadFile(e.persistPath()); err != nil || string(b) != string(beforeDisk) {
				t.Fatalf("落盘失败污染原文件 %v", err)
			}
		})
	}
}

func TestSelfFirewallStatus620Identity(t *testing.T) {
	e, calls := firewallFixture620(t)
	if err := os.Remove(e.packagesListPath); err != nil {
		t.Fatal(err)
	}
	if _, saved, err := e.SetUIDRule(10124, SelfFirewallModeBlockAll, "test.disguise", "Unknown", nil); err == nil || saved || *calls != 0 {
		t.Error("包归属缺失时仍对未知 UID 新增限制")
	}
	e.ReloadFromDisk()
	if removed, err := e.RemoveUIDRule(10123); err != nil || !removed || e.IsHostEventBlocked(10123, "", "", 0, "") {
		t.Errorf("撤销已有规则受阻 %v", err)
	}
	writeFileT(t, e.packagesListPath, firewallApps620)
	if _, _, err := e.SetUIDRule(10124, SelfFirewallModeBlockAll, "test.disguise", "Unknown", nil); err == nil {
		t.Error("受保护 UID 被下发")
	}
}

func TestSelfFirewallStatus620Lock(t *testing.T) {
	e, _ := firewallFixture620(t)
	dir := e.srv.hncDir
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	done := make(chan error, 1)
	go func() { _, err := e.RemoveUIDRule(10123); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("持有备份锁仍写入 %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	newer := `{"version":1,"uid_rules":[],"blocked_domains":["new.test.example"]}`
	writeFileT(t, e.persistPath(), newer)
	unlock()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("跨世代写入未拒绝")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("解锁后未返回")
	}
	if b, err := os.ReadFile(e.persistPath()); err != nil || string(b) != newer {
		t.Fatalf("备份覆盖丢失 %v", err)
	}
	if err := e.SyncIfDirty(); err != nil || !e.IsDomainBlocked("new.test.example") {
		t.Fatalf("备份写入后未成功恢复 %v", err)
	}
}

func TestSelfFirewallStatus620Receipts(t *testing.T) {
	e, calls := firewallFixture620(t)
	req := func(verb, body string, code int) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(verb, "/api/v6/local_apps/firewall", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-HNC-CSRF", "1")
		e.srv.apiSelfFirewall(w, r)
		var out map[string]any
		if w.Code != code || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("响应异常 %d %s", w.Code, w.Body.String())
		}
		return out
	}
	old := e.restoreExec
	e.restoreExec = func(bool, string) error { return errors.New("permission denied") }
	post := req("POST", `{"action":"set","uid":10123,"mode":"block_cleartext","pkg":"test.alpha","app_name":"Alpha"}`, 500)
	steps, _ := post["steps"].(map[string]any)
	if post["ok"] != false || post["status"] != "partial" || steps["config"] != "applied" || steps["firewall"] != "failed" {
		t.Fatalf("已保存却无执行失败回执 %v", post)
	}
	if got := req("GET", "", 200); got["config_available"] != true || got["snapshot_stale"] != false || got["sync_dirty"] != true || got["last_sync_error"] == nil {
		t.Fatalf("执行失败不应混同配置故障 %v", got)
	}
	action := dispatchSelfFirewallAction(e.srv, "self_dns_block", map[string]string{"domain": "separate.test.example"})
	if action.OK || action.Status != "partial" || action.Steps["config"] != "applied" {
		t.Fatal(action)
	}
	e.restoreExec = old
	if err := e.SyncIfDirty(); err != nil {
		t.Fatal(err)
	}
	*calls = 0
	writeFileT(t, e.persistPath(), "{")
	if got := req("GET", "", 503); got["config_available"] != false || got["snapshot_stale"] != true || got["sync_dirty"] != true {
		t.Fatalf("读取变化未失效 %v", got)
	}
	if got := e.summary(); got["config_available"] != false || got["snapshot_stale"] != true || got["sync_dirty"] != true {
		t.Fatalf("摘要未同步 %v", got)
	}
	post = req("POST", `{"action":"clear","scope":"all"}`, 500)
	steps, _ = post["steps"].(map[string]any)
	if post["ok"] != false || post["status"] != "failed" || steps["config"] != "failed" || steps["firewall"] != "skipped" {
		t.Fatalf("配置失败相位异常 %v", post)
	}
	writeFileT(t, e.persistPath(), firewallSeed620)
	if got := req("GET", "", 200); got["config_available"] != true || got["snapshot_stale"] != false || got["sync_dirty"] != true || *calls != 0 {
		t.Fatalf("只读恢复时意外下发 %v %d", got, *calls)
	}
	if err := e.SyncIfDirty(); err != nil || *calls == 0 {
		t.Fatalf("补偿失败 %v", err)
	}
	if got := req("GET", "", 200); got["sync_dirty"] != false || got["last_sync_error"] != nil {
		t.Fatalf("补偿后未清除错误 %v", got)
	}
}

func TestSelfFirewallStatus620ColdAndLinkedSave(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "data", "self_firewall.json")
	writeFileT(t, file, "{")
	cold := newSelfFirewallEngine(&server{hncDir: dir})
	if got := cold.snapshotPayload(); got["config_available"] != false || got["snapshot_stale"] != false || got["sync_dirty"] != true {
		t.Fatalf("受损冷启动快照状态 %v", got)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := cold.SyncIfDirty(); err == nil {
		t.Error("损坏后消失的文件被当作正常空配置")
	}
	writeFileT(t, file, `{"uid_rules":[],"blocked_domains":[]}`)
	if err := cold.SyncIfDirty(); err != nil {
		t.Error(err)
	}

	e, calls := firewallFixture620(t)
	target := filepath.Join(dir, "sentinel")
	writeFileT(t, target, "untouched")
	tmp := fmt.Sprintf("%s.tmp.%d.%d", e.persistPath(), os.Getpid(), selfFirewallWriteSeq.Load()+1)
	if err := os.Symlink(target, tmp); err != nil {
		t.Fatal(err)
	}
	if removed, err := e.RemoveUIDRule(10123); err == nil || removed || *calls != 0 {
		t.Fatalf("临时路径被占用时未中止 %v", err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "untouched" {
		t.Fatalf("写穿软链 %v", err)
	}
}

func TestSelfFirewallStatus620PackageTail(t *testing.T) {
	e, calls := firewallFixture620(t)
	// 老版本只读取前 4 MiB，丢失尾部的核心应用 UID 证据。
	data := strings.Repeat("test.alpha 10123 "+strings.Repeat("x", 1024)+"\n", 4096) + "com.android.webview 10124 0\n"
	writeFileT(t, e.packagesListPath, data)
	_, _, err := e.SetUIDRule(20124, SelfFirewallModeBlockAll, "test.alias", "Alias", nil)
	var guard *selfFirewallValidationError
	if !errors.As(err, &guard) || guard.Code != "protected_package" || *calls != 0 {
		t.Fatalf("截断尾部包名导致错误判断 %v", err)
	}
}

func TestSelfFirewallStatus620BackupReceipt(t *testing.T) {
	e, _ := firewallFixture620(t)
	dir := e.srv.hncDir
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "PENDING")
	t.Cleanup(func() {
		rootShaperArbiterRegistry.Delete(e.srv)
		dnsTKReg.Lock()
		if ctrl := dnsTKReg.m[e.srv]; ctrl != nil {
			ctrl.cancel()
			delete(dnsTKReg.m, e.srv)
		}
		dnsTKReg.Unlock()
	})
	old := e.restoreExec
	e.restoreExec = func(bool, string) error { return errors.New("permission denied") }
	const body = `{"version":1,"uid_rules":[],"blocked_domains":[{"domain":"new.test.example"}]}`
	if err := validateBackupFileSemanticsWithDir(dir, "self_firewall.json", []byte(body)); err != nil {
		t.Fatal(err)
	}
	docs := map[string][]byte{"self_firewall.json": []byte(body)}
	restored, err := restoreBackupFiles(dir, docs, true, e.srv)
	if len(restored) != 1 || !restoreCommitted(err) || !strings.Contains(err.Error(), "本机防火墙") || !e.IsDomainBlocked("new.test.example") {
		t.Fatalf("热恢复执行失败被误报 %v %v", restored, err)
	}
	e.restoreExec = old
	if err := e.SyncIfDirty(); err != nil || e.IsSyncDirty() {
		t.Fatal(err)
	}
	for _, bad := range []string{"null", "{}", `{"uid_rules":[],"blocked_domains":{}}`} {
		if err := validateBackupFileSemanticsWithDir(dir, "self_firewall.json", []byte(bad)); err == nil {
			t.Errorf("损坏备份会拆链 %s", bad)
		}
	}
}

func TestSelfFirewallStatus620RetryAfterSourceChanged(t *testing.T) {
	e, calls := firewallFixture620(t)
	previous := e.restoreExec
	e.restoreExec = func(bool, string) error { return errors.New("permission denied") }
	if _, _, err := e.SetUIDRule(10123, SelfFirewallModeBlockAll, "test.alpha", "Alpha", nil); err == nil || !e.IsSyncDirty() {
		t.Fatal("缺少待补偿操作")
	}
	e.restoreExec = previous
	*calls = 0
	writeFileT(t, e.persistPath(), "null")
	if err := e.SyncIfDirty(); err == nil || !e.IsSyncDirty() || *calls != 0 || e.summary()["config_available"] != false {
		t.Fatalf("补偿越过失效配置，执行 %d 次 %v", *calls, e.summary())
	}
}

func TestSelfFirewallStatus620ConcurrentApplyFailure(t *testing.T) {
	e, _ := firewallFixture620(t)
	e.syncDirty.Store(true)
	previous := e.restoreExec
	once := false
	e.restoreExec = func(v6 bool, payload string) error {
		if !once {
			once = true
			writeFileT(t, e.persistPath(), "{")
			if _, err := e.RemoveUIDRule(10123); err == nil {
				t.Error("不应覆盖未知配置")
			}
		}
		return previous(v6, payload)
	}
	if err := e.SyncIfDirty(); err == nil || !e.IsSyncDirty() || e.summary()["last_sync_error"] == nil {
		t.Fatalf("旧代执行完成抹去了新错误 %v", e.summary())
	}
}

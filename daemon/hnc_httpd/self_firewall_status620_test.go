//go:build linux

package main

import (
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
	srv := &server{hncDir: dir, jsonCache: newJSONFileCache()}
	e := &selfFirewallEngine{
		srv: srv, forceDataplane: true, packagesListPath: filepath.Join(dir, "packages.list"),
		uidRules: map[int]SelfFirewallUIDRule{}, blockedDomains: map[string]bool{},
		restoreExec: func(bool, string) error { calls++; return nil },
		iptExec: func(_ bool, args ...string) (string, error) {
			calls++
			if strings.Contains(strings.Join(args, " "), "-D OUTPUT") {
				return "", errors.New("deleted")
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
			if b, err := os.ReadFile(e.persistPath()); err != nil || string(b) != firewallSeed620 {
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

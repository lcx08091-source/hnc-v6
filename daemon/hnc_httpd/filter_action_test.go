package main

// 所有动作都运行 t.TempDir() 内的回执桩。只验证控制面落盘、重试与回执解释，
// 不执行真实网络命令，脚本的内核读回由 test/unit 的隔离仿真另行检查。
import (
	"os"
	"path/filepath"
	"testing"
)

const filterMAC = "aa:bb:cc:00:00:07"

func filterEnv(t *testing.T) (string, *server) {
	t.Helper()
	dir, s := setupEncdnsDir(t)
	t.Setenv("HNC_DIR", dir)
	t.Cleanup(func() { s.dnsTK().Shutdown(); waitOffloadGuardAsyncIdle() })
	writeStub(t, dir, "hnc_constants.sh", "# no kernel operations\n")
	filterWrite(t, rulesFilePath(dir), `{"devices":{"aa:bb:cc:00:00:07":{"whitelist":true}}}`)
	return dir, s
}
func filterWrite(t *testing.T, p, data string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}
func filterRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
func assertFilter(t *testing.T, r actionResp, ok bool, status, config, fw string) {
	t.Helper()
	if r.OK != ok || r.Status != status || r.stepState("config") != config || r.stepState("firewall") != fw || (!ok && r.Error == "") {
		t.Fatalf("want ok=%v status=%s config=%s firewall=%s got %+v", ok, status, config, fw, r)
	}
}
func TestFilterReceipts(t *testing.T) {
	for _, tt := range []struct {
		kind, script, receipt, status, fw string
		ok                                bool
	}{
		{"whitelist", "whitelist_sync.sh", "echo WHITELIST=on count=1; exit 8", "partial", "partial", false},
		{"whitelist", "whitelist_sync.sh", "echo WHITELIST=pending", "pending_sync", "pending", true},
		{"whitelist", "whitelist_sync.sh", "echo WHITELIST=on count=1", "verified", "verified", true},
		{"whitelist", "whitelist_sync.sh", "echo WHITELIST=on count=0", "partial", "unknown", false},
		{"device", "whitelist_sync.sh", "echo WHITELIST=off", "verified", "verified", true},
		{"quic", "quic_block_sync.sh", "echo QUIC_BLOCK=partial ipv6_filter=unsupported; exit 8", "partial", "partial", false},
		{"quic", "quic_block_sync.sh", "echo QUIC_BLOCK=pending", "pending_sync", "pending", true},
		{"quic", "quic_block_sync.sh", "echo QUIC_BLOCK=on iface=wlan2", "verified", "verified", true},
		{"quic", "quic_block_sync.sh", "echo QUIC_BLOCK=off", "partial", "unknown", false},
		{"quic", "quic_block_sync.sh", "echo QUIC_BLOCK=on iface=wlan2; exit 14", "partial", "failed", false},
		{"quic", "quic_block_sync.sh", "echo QUIC_BLOCK=on iface=wlan2; echo stale", "partial", "unknown", false},
		{"quic", "quic_block_sync.sh", "exit 0", "partial", "unknown", false},
	} {
		t.Run(tt.kind+"_"+tt.fw, func(t *testing.T) {
			dir, _ := filterEnv(t)
			writeStub(t, dir, tt.script, tt.receipt+"\n")
			var r actionResp
			p := map[string]string{"enabled": "true"}
			switch tt.kind {
			case "whitelist":
				r = actionWhitelistSet(dir, p)
			case "device":
				r = actionDeviceWhitelistSet(dir, map[string]string{"mac": filterMAC, "enabled": "false"})
			case "quic":
				r = actionQUICBlockSet(dir, p)

			}
			assertFilter(t, r, tt.ok, tt.status, "verified", tt.fw)
		})
	}
}

func TestFilterWhitelistEmptyRejectsBeforeWrite(t *testing.T) {
	for _, items := range []string{`"aa:bb:cc:00:00:07":{"whitelist":"true"}`, `"02:5e:00:11:22:33":{"whitelist":true}`, `"00:00:00:00:00:00":{"whitelist":true}`} {
		dir, _ := filterEnv(t)
		old := `{"devices":{` + items + `}}`
		filterWrite(t, rulesFilePath(dir), old)
		writeStub(t, dir, "whitelist_sync.sh", `echo bad > "$HNC_DIR/run/wrong";echo WHITELIST=on count=0`)
		r := actionWhitelistSet(dir, map[string]string{"enabled": "true"})
		_, err := os.Stat(filepath.Join(dir, "run", "wrong"))
		if r.OK || r.Error != "empty whitelist" || !os.IsNotExist(err) || filterRead(t, rulesFilePath(dir)) != old {
			t.Errorf("unsafe whitelist %s => %+v", old, r)
		}
	}
}

package main

// 所有动作都运行 t.TempDir() 内的回执桩。只验证控制面落盘、重试与回执解释，
// 不执行真实网络命令，脚本的内核读回由 test/unit 的隔离仿真另行检查。
import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
		{"encdns", "encdns_sync.sh", "echo ENCDNS=on global=pending devices=0 rules=0 string_layer=0", "pending_sync", "pending", true},
		{"encdns", "encdns_sync.sh", "echo ENCDNS=on global=strict devices=0 rules=2 string_layer=0; exit 8", "partial", "partial", false},
		{"encdns", "encdns_sync.sh", "echo ENCDNS=on global=dot devices=0 rules=2 string_layer=1", "partial", "unknown", false},
		{"encdns", "encdns_sync.sh", "echo ENCDNS=on global=strict devices=0 rules=2 string_layer=1", "verified", "verified", true},
		{"encdns", "encdns_sync.sh", "echo ENCDNS=on global=strict devices=0 rules=0 string_layer=1", "partial", "unknown", false},
		{"connblock", "connblock_sync.sh", "echo CONN_BLOCK=on rules=1; exit 8", "partial", "partial", false},
		{"connblock", "connblock_sync.sh", "echo CONN_BLOCK=on rules=0", "partial", "unknown", false},
		{"connblock", "connblock_sync.sh", "echo CONN_BLOCK=off", "partial", "unknown", false},
		{"connblock", "connblock_sync.sh", "echo CONN_BLOCK=on rules=1", "verified", "verified", true},
	} {
		t.Run(tt.kind+"_"+tt.fw, func(t *testing.T) {
			dir, s := filterEnv(t)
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
			case "encdns":
				r = actionEncdnsSet(s, map[string]string{"policy": "strict"})
			case "connblock":
				r = actionConnBlockAdd(s, map[string]string{"mac": filterMAC, "kind": "ip", "value": "198.51.100.55"})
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

func TestFilterEncdnsRetryAfterFailure(t *testing.T) {
	dir, s := filterEnv(t)
	p := map[string]string{"mac": filterMAC, "policy": "strict"}
	writeStub(t, dir, "encdns_sync.sh", "echo boom; exit 14\n")
	if r := actionEncdnsSet(s, p); r.OK {
		t.Fatal(r)
	}
	old := filterRead(t, encdnsPath(dir))
	writeStub(t, dir, "encdns_sync.sh", `if [ "$1" = --counters ]; then echo '{}'; exit 0; fi
 echo yes > "$HNC_DIR/run/applied"
 echo ENCDNS=on global=off devices=1 rules=3 string_layer=1`)
	encdnsCountersInvalidate()
	rec := httptest.NewRecorder()
	s.apiEncdns(rec, httptest.NewRequest("GET", "/api/encdns", nil))
	var body map[string]any
	if json.Unmarshal(rec.Body.Bytes(), &body) != nil || body["sync_pending"] != true {
		t.Errorf("failed sync masked: %d %s", rec.Code, rec.Body.String())
	}
	r := actionEncdnsSet(s, p)
	if !r.OK || r.Status != "verified" || r.Detail == "no change" {
		t.Errorf("retry skipped or unverified: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "applied")); err != nil {
		t.Errorf("did not invoke recovery: %v", err)
	}
	if filterRead(t, encdnsPath(dir)) != old {
		t.Error("retry rewrote policy")
	}
	rec = httptest.NewRecorder()
	s.apiEncdns(rec, httptest.NewRequest("GET", "/api/encdns", nil))
	if json.Unmarshal(rec.Body.Bytes(), &body) != nil || body["sync_pending"] != false {
		t.Errorf("still pending: %s", rec.Body.String())
	}
}

func TestFilterConnRetryAfterFailedAddAndEmptyClear(t *testing.T) {
	dir, s := filterEnv(t)
	p := map[string]string{"mac": filterMAC, "kind": "ip", "value": "198.51.100.55"}
	count := filepath.Join(dir, "run", "count")
	writeStub(t, dir, "connblock_sync.sh", `echo failed >> "$HNC_DIR/run/count"; exit 14`)
	if r := actionConnBlockAdd(s, p); r.OK {
		t.Fatal(r)
	}
	writeStub(t, dir, "connblock_sync.sh", `echo add >> "$HNC_DIR/run/count"; echo CONN_BLOCK=on rules=1`)
	// 重建 server，已落盘的 flat 不能证明上次内核同步成功。
	s2 := newServer(dir)
	t.Cleanup(s2.dnsTK().Shutdown)
	s2.connBlockRefresh()
	s2.connBlockRefresh()
	if got := filterRead(t, count); got != "failed\nadd\n" {
		t.Errorf("failed add was not recovered exactly once: %q", got)
	}
	writeStub(t, dir, "connblock_sync.sh", `echo clearfailed >> "$HNC_DIR/run/count";exit 14`)
	if r := actionConnBlockDel(s2, p); r.OK {
		t.Fatal(r)
	}
	writeStub(t, dir, "connblock_sync.sh", `echo clear >> "$HNC_DIR/run/count";echo CONN_BLOCK=off`)
	s2.connBlockRefresh()
	s2.connBlockRefresh()
	if got := filterRead(t, count); !strings.HasSuffix(got, "clearfailed\nclear\n") {
		t.Errorf("empty clear was not recovered exactly once: %q", got)
	}
}

func TestFilterDamagedSourceMustNotClear(t *testing.T) {
	for _, name := range []string{"conn_blocks.json", "app_controls.json", "encdns.json"} {
		t.Run(name, func(t *testing.T) {
			dir, s := filterEnv(t)
			source := filepath.Join(dir, "data", name)
			filterWrite(t, source, `{"items":[`)
			filterWrite(t, connBlocksFlat(dir), filterMAC+" 198.51.100.1\n")
			flag := filepath.Join(dir, "run", "touched")
			for _, script := range []string{"connblock_sync.sh", "encdns_sync.sh"} {
				writeStub(t, dir, script, `echo bad > "$HNC_DIR/run/touched"; echo CONN_BLOCK=off`)
			}
			var r actionResp
			switch name {
			case "conn_blocks.json":
				s.connBlockRefresh()
				r = actionConnBlockAdd(s, map[string]string{"mac": filterMAC, "kind": "ip", "value": "198.51.100.33"})
			case "app_controls.json":
				s.connBlockRefresh()
				r = actionCategoryBlockSet(s, map[string]string{"mac": filterMAC, "category": "video", "enabled": "false"})
			case "encdns.json":
				rec := httptest.NewRecorder()
				s.apiEncdns(rec, httptest.NewRequest("GET", "/api/encdns", nil))
				if rec.Code != 503 {
					t.Errorf("damaged encdns defaulted: %d %s", rec.Code, rec.Body.String())
				}
				r = actionEncdnsSet(s, map[string]string{"policy": "dot"})
			}
			_, err := os.Stat(flag)
			if r.OK || !os.IsNotExist(err) || filterRead(t, source) != `{"items":[` || filterRead(t, connBlocksFlat(dir)) != filterMAC+" 198.51.100.1\n" {
				t.Errorf("invalid source triggered writes or stale success: %+v", r)
			}
		})
	}
}

// 模拟同一批完成后脚本应报告实际 IP/DNS 行数，空集只能回报已清除。
func filterStubConn(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	writeStub(t, dir, "connblock_sync.sh", `set -e
cp "$HNC_DIR/run/conn_blocks.flat" "$HNC_DIR/run/synced"
ip=$(wc -l < "$HNC_DIR/run/conn_blocks.flat")
dns=$(wc -l < "$HNC_DIR/run/conn_blocks.dns")
if [ "$dns" -gt 0 ];then echo CONN_BLOCK=on rules="$ip" dns="$dns" dns_layer=1
elif [ "$ip" -gt 0 ];then echo CONN_BLOCK=on rules="$ip"
else echo CONN_BLOCK=off; fi
`)
}

func TestFilterDNSRetainsVerifiedPolicyOnDamage(t *testing.T) {
	dir, s := filterEnv(t)
	tk := s.dnsTK()
	tk.refreshBlocklist(time.Now())
	if tk.blocked(filterMAC, "dns.google") {
		t.Fatal("unexpected first-install block")
	}
	file := encdnsPath(dir)
	filterWrite(t, file, `{"policy":"strict","devices":{}}`)
	tk.refreshBlocklist(time.Now())
	if !tk.blocked(filterMAC, "dns.google") {
		t.Fatal("strict not applied")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	tk.refreshBlocklist(time.Now())
	if !tk.blocked(filterMAC, "dns.google") {
		t.Fatal("transiently missing source released DNS rule")
	}
	filterWrite(t, file, `{"policy":`)
	tk.refreshBlocklist(time.Now())
	if !tk.blocked(filterMAC, "dns.google") {
		t.Fatal("damaged source released DNS rule")
	}
	filterWrite(t, file, `{"policy":"off","devices":{}}`)
	tk.refreshBlocklist(time.Now())
	if tk.blocked(filterMAC, "dns.google") {
		t.Fatal("valid off did not release DNS rule")
	}
}

func TestFilterEncdnsImplicitRetryAndCooldown(t *testing.T) {
	dir, s := filterEnv(t)
	p := map[string]string{"policy": "strict"}
	writeStub(t, dir, "encdns_sync.sh", `echo fail >> "$HNC_DIR/run/calls";exit 13`)
	if actionEncdnsSet(s, p).OK {
		t.Fatal("failed script accepted")
	}
	s.connBlockRefresh()
	s.connBlockRefresh()
	if got := filterRead(t, filepath.Join(dir, "run", "calls")); got != "fail\nfail\n" {
		t.Fatalf("retry/hold wrong: %q", got)
	}
	writeStub(t, dir, "encdns_sync.sh", "echo ENCDNS=on global=strict devices=0 rules=3 string_layer=1\n")
	filterWrite(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
	s.connBlockRefresh()
	if lastFilterSync(dir, encSyncFile).State != actionStepVerified {
		t.Fatal("interface change did not invalidate cooldown")
	}
}
func TestFilterCrossWriteDuringSync(t *testing.T) {
	dir, s := filterEnv(t)
	writeStub(t, dir, "quic_block_sync.sh", `echo '{"quic_block":false}' > "$HNC_DIR/data/rules.json";echo QUIC_BLOCK=on iface=wlan2`)
	assertFilter(t, actionQUICBlockSet(dir, map[string]string{"enabled": "true"}), false, "partial", "unknown", "unknown")
	writeStub(t, dir, "connblock_sync.sh", `echo 'bad' > "$HNC_DIR/run/conn_blocks.flat"; echo CONN_BLOCK=on rules=1`)
	p := map[string]string{"mac": filterMAC, "kind": "ip", "value": "198.51.100.55"}
	assertFilter(t, actionConnBlockAdd(s, p), false, "partial", "verified", "unknown")
	filterStubConn(t, dir)
	assertFilter(t, actionConnBlockAdd(s, p), true, "verified", "verified", "verified")
	if len(readConnBlocks(dir).Items) != 1 {
		t.Fatal("duplicate after retry")
	}
	writeStub(t, dir, "connblock_sync.sh", "echo bad;exit 4\n")
	assertFilter(t, actionConnBlockDel(s, p), false, "partial", "verified", "failed")
	filterStubConn(t, dir)
	assertFilter(t, actionConnBlockDel(s, p), true, "verified", "verified", "verified")
}

func TestFilterRejectsPriorHotspotReceipt(t *testing.T) {
	dir, _ := filterEnv(t)
	state := filepath.Join(dir, "run", "hnc_state")
	filterWrite(t, state, "ACTIVE:wlan2\n")
	p := map[string]string{"enabled": "true"}
	writeStub(t, dir, "whitelist_sync.sh", `echo ACTIVE:wlan3 > "$HNC_DIR/run/hnc_state";echo WHITELIST=on count=1`)
	assertFilter(t, actionWhitelistSet(dir, p), false, "partial", "verified", "unknown")
	writeStub(t, dir, "quic_block_sync.sh", "echo QUIC_BLOCK=on iface=wlan2\n")
	assertFilter(t, actionQUICBlockSet(dir, p), false, "partial", "verified", "unknown")
	writeStub(t, dir, "quic_block_sync.sh", `echo ACTIVE:wlan2 > "$HNC_DIR/run/hnc_state";echo QUIC_BLOCK=on iface=wlan3`)
	assertFilter(t, actionQUICBlockSet(dir, p), false, "partial", "verified", "unknown")
	writeStub(t, dir, "quic_block_sync.sh", "echo QUIC_BLOCK=on iface=wlan2\n")
	assertFilter(t, actionQUICBlockSet(dir, p), true, "verified", "verified", "verified")
}
func TestFilterConnPartialOrPending(t *testing.T) {
	dir, s := filterEnv(t)
	p := map[string]string{"mac": allHotspotMAC, "kind": "domain", "value": "test-filter.example"}
	writeStub(t, dir, "connblock_sync.sh", "echo CONN_BLOCK=on rules=0 dns=0 dns_layer=1 global=pending\n")
	assertFilter(t, actionConnBlockAdd(s, p), true, "pending_sync", "verified", "pending")
	writeStub(t, dir, "connblock_sync.sh", "echo CONN_BLOCK=on rules=0 dns=0 dns_layer=0;exit 8\n")
	assertFilter(t, actionConnBlockAdd(s, p), false, "partial", "verified", "partial")
	filterStubConn(t, dir)
	assertFilter(t, actionConnBlockAdd(s, p), true, "verified", "verified", "verified")
}

func TestFilterReadOnlyObservationAndTransientLoss(t *testing.T) {
	dir, s := filterEnv(t)
	// GET 能读取空白首装状态，不能替用户移入默认配置或伪造已应用回执。
	read := func() int {
		t.Helper()
		rec := httptest.NewRecorder()
		s.apiEncdns(rec, httptest.NewRequest("GET", "/api/encdns", nil))
		return rec.Code
	}
	if read() != 200 {
		t.Fatal("fresh install lost defaults")
	}
	for _, path := range []string{encdnsPath(dir), connBlocksPath(dir), appControlsPath(dir)} {
		var file string
		switch path {
		case encdnsPath(dir):
			file = `{"policy":"dot","devices":{}}`
		case connBlocksPath(dir):
			file = `{"items":[]}`
		default:
			file = `{"category_blocks":[],"time_limits":[]}`
		}
		filterWrite(t, path, file)
		_, ok, _ := s.blocksForAPI(filterMAC, time.Now())
		if read() != 200 || !ok {
			t.Fatal("could not observe initial source", path)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if path == encdnsPath(dir) {
			if read() != 503 {
				t.Fatal("transient loss was mistaken for default off")
			}
		} else if _, ok, _ := s.blocksForAPI(filterMAC, time.Now()); ok {
			t.Fatal("missing source shown as empty list", path)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("GET wrote defaults", path)
		}
		filterWrite(t, path, file)
	}
	for _, marker := range []string{encSyncFile, connSyncFile} {
		if _, err := os.Stat(filepath.Join(dir, "run", marker)); !os.IsNotExist(err) {
			t.Fatalf("GET published receipt %s", marker)
		}
	}
}
func TestFilterRefreshYieldsToForegroundWriter(t *testing.T) {
	dir, s := filterEnv(t)
	filterStubConn(t, dir)
	filterWrite(t, connBlocksPath(dir), `{"items":[{"mac":"aa:bb:cc:00:00:07","kind":"ip","value":"198.51.100.55"}]}`)
	s.actionMu.Lock()
	done := make(chan struct{})
	go func() { s.connBlockRefresh(); close(done) }()
	select {
	case <-done:
		s.actionMu.Unlock()
	case <-time.After(2 * time.Second):
		s.actionMu.Unlock()
		<-done
		t.Fatal("background sync waited for foreground queue")
	}
	if _, err := os.Stat(connBlocksFlat(dir)); !os.IsNotExist(err) {
		t.Fatal("background refresh competed with foreground")
	}
	s.connBlockRefresh()
	if got := filterRead(t, filepath.Join(dir, "run", "synced")); got != filterMAC+" 198.51.100.55\n" {
		t.Fatal(got)
	}
}

func TestFilterEncdnsObservationAndRecovery(t *testing.T) {
	dir, s := filterEnv(t)
	state := filepath.Join(dir, "run", "hnc_state")
	calls := filepath.Join(dir, "run", "applied")
	filterWrite(t, state, "ACTIVE:wlan2\n")
	writeStub(t, dir, "encdns_sync.sh", `
if [ "$1" = --counters ]; then echo '{"chain":false,"total_pkts":0,"total_bytes":0}'; exit 0; fi
cat "$HNC_DIR/run/hnc_state" >> "$HNC_DIR/run/applied"
echo ENCDNS=on global=dot devices=0 rules=2 string_layer=0`)
	p := map[string]string{"policy": "dot"}
	assertFilter(t, actionEncdnsSet(s, p), true, "verified", "verified", "verified")
	read := func() {
		t.Helper()
		rr := httptest.NewRecorder()
		s.apiEncdns(rr, httptest.NewRequest("GET", "/api/encdns", nil))
		var result map[string]any
		if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &result) != nil || result["sync_pending"] != true || result["counters_error"] != nil {
			t.Fatalf("lost chain not recognized %d %s", rr.Code, rr.Body.String())
		}
	}
	read()
	if got := filterRead(t, calls); got != "ACTIVE:wlan2\n" {
		t.Fatal("GET rewrote rules", got)
	}
	assertFilter(t, actionEncdnsSet(s, p), true, "verified", "verified", "verified")
	read()
	s.connBlockRefresh()
	s.connBlockRefresh()
	filterWrite(t, state, "ACTIVE:wlan3\n")
	s.connBlockRefresh()
	s.connBlockRefresh()
	if got := filterRead(t, calls); got != "ACTIVE:wlan2\nACTIVE:wlan2\nACTIVE:wlan2\nACTIVE:wlan3\n" {
		t.Fatalf("wrong recovery sequence %q", got)
	}
}

func TestFilterEncdnsCountersUnavailableAndCancel(t *testing.T) {
	dir, s := filterEnv(t)
	for _, script := range []string{"exit 13", "echo null", `echo '{}'`, `echo '{"chain":true,"total_pkts":-1,"total_bytes":20}'`} {
		writeStub(t, dir, "encdns_sync.sh", script+"\n")
		encdnsCountersInvalidate()
		if got, reason := s.encdnsCounters(context.Background()); got != nil || reason == "" {
			t.Fatal("reported zero instead of unavailable", script, got, reason)
		}
	}
	writeStub(t, dir, "encdns_sync.sh", "sleep 10\n")
	encdnsCountersInvalidate()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if got, reason := s.encdnsCounters(ctx); got != nil || reason == "" || time.Since(start) > 3*time.Second {
		t.Fatal("counter read did not stop", got, reason, time.Since(start))
	}
	// 取消上一调用不能污染下一个读请求，即使两次间隔不到缓存有效期。
	writeStub(t, dir, "encdns_sync.sh", `echo '{"chain":true,"total_pkts":0,"total_bytes":0}'`)
	if got, reason := s.encdnsCounters(context.Background()); reason != "" || got["total_pkts"] != float64(0) {
		t.Fatal("valid zero lost", got, reason)
	}
}

func TestFilterEncdnsReturnOnlyDoesNotLoop(t *testing.T) {
	dir, s := filterEnv(t)
	writeStub(t, dir, "encdns_sync.sh", `
if [ "$1" = --counters ]; then echo '{"chain":false,"total_pkts":0,"total_bytes":0}'; exit 0; fi
echo apply >> "$HNC_DIR/run/applied"
echo ENCDNS=on global=off devices=1 rules=2 string_layer=0`)
	p := map[string]string{"mac": filterMAC, "policy": "off"}
	assertFilter(t, actionEncdnsSet(s, p), true, "verified", "verified", "verified")
	rr := httptest.NewRecorder()
	s.apiEncdns(rr, httptest.NewRequest("GET", "/api/encdns", nil))
	var result map[string]any
	if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &result) != nil || result["sync_pending"] != false || result["counters_error"] != nil {
		t.Fatal(rr.Code, rr.Body.String())
	}
	s.connBlockRefresh()
	if got := filterRead(t, filepath.Join(dir, "run", "applied")); got != "apply\n" {
		t.Fatal("replayed an existing exception", got)
	}
}

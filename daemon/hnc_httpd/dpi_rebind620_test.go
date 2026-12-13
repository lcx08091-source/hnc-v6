package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hnc.io/dpid/rebind"
)

// 执行真实 runBin、./bin/dpi_rebind.sh 和 hnc_json。进程表、接口和 dpid 客户端为临时桩，不拉起守护进程或发送信号。
func rebindWebFixture(t *testing.T) (string, rebind.Runtime) {
	t.Helper()
	dir := t.TempDir()
	proc := filepath.Join(dir, "proc")
	for _, d := range []string{"run", "etc", "bin", "data", "proc/90000000"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"dpi_rebind.sh", "hnc_json", "json_guard.sh"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "bin", name), b, 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeFileT(t, filepath.Join(dir, "etc/dpi_config.json"), `{"iface":"ap0","disable_capture":false,"snaplen":1400,"future":{"iface":"ap8"}}`)
	stub := `#!/bin/sh
run="$HNC_DIR/run"
test "$3" = "-manual-rebind" && test "$5" = "-rebind-id" || exit 3
echo "$6" >> "$run/fixture.requests"
mode=$(cat "$run/fixture.mode")
case "$mode" in
    old) exit 2 ;;
    unsupported) echo 'DPI_REBIND=unsupported'; exit 1 ;;
    success) echo 'ok: rebind requested'; exit 0 ;;
    false_ok) echo 'DPI_REBIND=bound'; exit 0 ;;
    unavailable) echo 'DPI_REBIND=service_unavailable'; exit 1 ;;
    disabled) echo 'DPI_REBIND=disabled'; exit 1 ;;
    waiting) echo 'DPI_REBIND=supervisor_waiting'; exit 1 ;;
    wrong) echo 'DPI_REBIND=wrong_iface'; exit 1 ;;
    bad_config) echo '{"iface":"ap2"}' > "$2" ;;
    changed_policy) echo '{"iface":"ap1","disable_capture":true}' > "$2" ;;
esac
epoch=11223344556677889900aabbccddeeff
echo "90000000" > "$run/dpid.pid"
printf '{"PID":90000000,"Epoch":"%s"}\n' "$epoch" > "$run/dpi_rebind.ready"
now=$(date +%s%3N)
id=$6
[ "$mode" != stale ] || id=ffeeddccbbaa00998877665544332211
[ "$mode" != restarted ] || epoch=ffeeddccbbaa00998877665544332211
printf '{"PID":90000000,"Epoch":"%s","ID":"%s","Target":"%s","Created":%s,"Result":"bound","Iface":"ap1","IfIndex":22}\n' "$epoch" "$id" "$4" "$now" > "$run/dpi_rebind.ack"
iface=ap1
[ "$mode" != bad_state ] || iface=ap0
printf '{"mode":"ok","interface":"%s","generated_at":%s}\n' "$iface" "$(date +%s)" > "$run/dpi_state.json"
[ "$mode" != dead ] || rm "$run/dpid.pid"
echo 'DPI_REBIND=bound'
[ "$mode" != nonzero ]
`
	client := filepath.Join(dir, "bin", "hnc_dpid")
	if err := os.WriteFile(client, []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(client, filepath.Join(proc, "90000000", "exe")); err != nil {
		t.Fatal(err)
	}
	return dir, rebind.Runtime{RunDir: filepath.Join(dir, "run"), ProcRoot: proc, IfIndex: func(s string) int {
		if s == "ap1" {
			return 22
		}
		return 0
	}}
}

func TestDPIRebind620RealShellAndReadback(t *testing.T) {
	for _, c := range []struct{ mode, iface, status, binding, config string }{
		{"ok", "ap1", "verified", "verified", "verified"},
		{"ok", "", "verified", "verified", "skipped"},
		{"old", "", "unsupported", "unsupported", "skipped"},
		{"unsupported", "ap1", "partial", "unsupported", "verified"},
		{"unavailable", "ap1", "partial", "failed", "verified"},
		{"waiting", "", "pending_sync", "pending", "skipped"},
		{"disabled", "ap1", "pending_sync", "pending", "verified"},
		{"wrong", "ap1", "partial", "failed", "verified"},
		{"bad_config", "ap1", "failed", "failed", "failed"},
		{"changed_policy", "ap1", "partial", "failed", "verified"},
		{"success", "", "failed", "failed", "skipped"},
		{"false_ok", "ap1", "partial", "failed", "verified"},
		{"nonzero", "ap1", "partial", "failed", "verified"},
		{"stale", "", "failed", "failed", "skipped"},
		{"restarted", "", "failed", "failed", "skipped"},
		{"dead", "", "failed", "failed", "skipped"},
		{"bad_state", "", "failed", "failed", "skipped"},
	} {
		t.Run(c.mode+"-"+c.iface, func(t *testing.T) {
			dir, rt := rebindWebFixture(t)
			writeFileT(t, filepath.Join(dir, "run/fixture.mode"), c.mode)
			got := requestDPIRebind620(dir, c.iface, rt)
			if got.OK != (c.status == "verified") || got.Status != c.status || got.Steps["config"] != c.config || got.Steps["binding"] != c.binding || got.Detail == "" {
				t.Fatalf("mode=%s got %+v", c.mode, got)
			}
			if got.OK && (!strings.Contains(got.Detail, "ap1") || !strings.Contains(got.Detail, "22")) {
				t.Fatalf("no evidence for successful operation: %+v", got)
			}
		})
	}
}

func TestDPIRebind620NoStaleSuccessOrInvalidSideEffects(t *testing.T) {
	dir, rt := rebindWebFixture(t)
	mode := filepath.Join(dir, "run/fixture.mode")
	writeFileT(t, mode, "ok")
	if got := requestDPIRebind620(dir, "auto", rt); !got.OK {
		t.Fatal(got)
	}
	writeFileT(t, mode, "false_ok")
	if got := requestDPIRebind620(dir, "auto", rt); got.OK {
		t.Fatal("replayed previous receipt")
	}
	for _, iface := range []string{"ap0:1", "abcdefghijklmnop", "--rules-reload", "a\nb"} {
		if got := actionDPIRebind620(dir, map[string]string{"iface": iface}); got.OK || got.Error != "bad params" {
			t.Fatal(got)
		}
	}
	calls, err := os.ReadFile(filepath.Join(dir, "run/fixture.requests"))
	if err != nil || len(strings.Fields(string(calls))) != 2 {
		t.Fatal("invalid input reached helper", err)
	}
}

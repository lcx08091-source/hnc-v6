package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// 地址在清除弱网、重新挂载预设 SQM 之间也可能换主。命令只写到临时目录。
func TestDelayClearUsesCurrentOwner(t *testing.T) {
	const first = `"aa:bb:cc:00:00:05":{"ip":"192.168.43.5","online":true,"iface":"wlan2"}`
	const second = `"aa:bb:cc:00:00:06":{"ip":"192.168.43.5","online":true,"iface":"wlan2"}`
	const config = `"ip":"192.168.43.5","delay_enabled":true,"delay_ms":10,"sqm_enabled":true,"limit_enabled":true,"down_mbps":4`
	for _, tc := range []struct {
		name, table   string
		expect, after bool
	}{
		{"online", "{" + first + "}", true, true},
		{"offline", "{" + strings.Replace(first, "true", "false", 1) + "}", false, false},
		{"wrong_iface", "{" + strings.Replace(first, "wlan2", "ap0", 1) + "}", false, false},
		{"stale", "{" + first + "}", false, false},
		{"duplicate", "{" + first + "," + second + "}", false, false},
		{"reassigned", "{" + second + "}", false, false},
		{"changed_while_clearing", "{" + first + "}", true, false},
		{"broken_json_with_old_flat", "{", false, false},
		{"no_snapshot", "", false, false},
		{"legacy_flat", "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := delayTestEnv(t, config, `case "$1" in
    set_delay)
        if [ -f "$HNC_DIR/data/next" ]; then mv "$HNC_DIR/data/next" "$HNC_DIR/data/devices.json" || exit 1; fi
        echo DELAY_APPLY_MODE=none
        echo DELAY_VERIFY=verified ;;
    set_sqm) echo SQM_APPLY_MODE=on; echo SQM_QDISC=fq_codel; echo SQM_QDISC_UP=fq_codel ;;
    *) exit 1 ;;
esac`)
			writeFileT(t, filepath.Join(d, "run", "hnc_state"), "ACTIVE:wlan2\n")
			path := filepath.Join(d, "data", "devices.json")
			if tc.table != "" {
				writeFileT(t, path, tc.table)
			}
			switch tc.name {
			case "legacy_flat", "broken_json_with_old_flat":
				writeFileT(t, filepath.Join(d, "run", "devices.flat"), delayTestMAC+" 192.168.43.5 wlan2\n")
			case "changed_while_clearing":
				writeFileT(t, filepath.Join(d, "data", "next"), "{"+second+"}")
			case "stale":
				old := time.Now().Add(-5 * time.Minute)
				if err := os.Chtimes(path, old, old); err != nil {
					t.Fatal(err)
				}
			}
			initial := lookupCurrentDeviceIP(d, delayTestMAC)
			r := actionDelayClear(d, delayParams(delayTestMAC))
			calls := aqCalls(t, d)
			if !r.OK || !strings.Contains(calls, "tc set_sqm wlan2 5 on ") || !strings.Contains(calls, "delay_enabled false") ||
				(initial == "192.168.43.5") != tc.expect || strings.Contains(calls, "0 0 0 192.168.43.5 strict") != tc.expect ||
				strings.Contains(calls, "set_sqm wlan2 5 on 192.168.43.5") != tc.after {
				t.Fatalf("initial IP=%q, clear=%+v, calls=%q", initial, r, calls)
			}
		})
	}
}

func TestDelayClearRequiresReceipt(t *testing.T) {
	for _, tc := range []struct{ name, fields, receipt string }{
		{"empty", `"limit_enabled":true`, "exit 0"},
		{"still_enabled", `"limit_enabled":true`, "echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified"},
		{"no_verify", `"limit_enabled":true`, "echo DELAY_APPLY_MODE=none"},
		{"duplicate", `"limit_enabled":true`, "echo DELAY_APPLY_MODE=none; echo DELAY_VERIFY=verified; echo DELAY_VERIFY=applied"},
		{"reset_no_verify", `"sqm_enabled":true`, `if [ "$1" = set_limit ]; then exit 0; fi
echo DELAY_APPLY_MODE=none; echo DELAY_VERIFY=verified; echo SQM_APPLY_MODE=on; echo SQM_QDISC=cake; echo SQM_QDISC_UP=cake`},
		{"remove_unverified", `"limit_enabled":false`, "exit 0"},
		{"remove_conflict", `"limit_enabled":false`, "echo LIMIT_VERIFY=verified; echo LIMIT_VERIFY=unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := delayTestEnv(t, `"delay_enabled":true,"delay_ms":10,`+tc.fields,
				`if [ "$1" = set_delay ] && [ "$4" = 10 ]; then echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified; exit 0; fi
`+tc.receipt)
			r := actionDelayClear(d, delayParams(delayTestMAC))
			calls := aqCalls(t, d)
			if r.OK || r.stepState("rollback") != actionStepCompensated || !strings.Contains(calls, "tc set_delay wlan2 5 10") ||
				strings.Contains(calls, "delay_enabled false") || strings.Contains(calls, "iptables unmark") {
				t.Fatalf("unverified clear: %+v calls=%q", r, calls)
			}
		})
	}
}

func TestDelayStatusRejectsNonregularRecords(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HNC_SYS_NET", d)
	if err := os.MkdirAll(filepath.Join(d, "wlan2"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(d, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, filepath.Join(d, "wlan2", "ifindex"), "5\n")
	target := filepath.Join(d, "record")
	writeFileT(t, target, "wlan2 5 10 0 0 full\n")
	path := filepath.Join(d, "run", "tc_delay_5")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	dm := map[string]interface{}{"mark_id": 5, "delay_enabled": true, "delay_ms": 10}
	if m, p := delayDeviceStatus(d, delayTestMAC, dm); m != "none" || !p {
		t.Errorf("trusted symlink: %q %t", m, p)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() { m, p := delayDeviceStatus(d, delayTestMAC, dm); done <- m == "none" && p }()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("trusted FIFO")
		}
	case <-time.After(2 * time.Second):
		// 解开旧实现的阻塞读，避免失败用例遗留后台任务。
		if fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			syscall.Close(fd)
			<-done
		}
		t.Fatal("FIFO blocked device status")
	}
}

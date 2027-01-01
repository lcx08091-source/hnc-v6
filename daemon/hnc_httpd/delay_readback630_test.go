package main

import (
	"path/filepath"
	"testing"
)

func TestDelayStatus630(t *testing.T) {
	// 旧版六字段回执仍需有对应的 IFB 记录，缺失时必须等待重新核验。
	// 明确停用、换代或有新写入尚未完成时，旧回执不能证明已经生效。
	for _, tc := range []struct {
		name, state, ifb, mode string
	}{
		{"legacy", "", "6 10 0 1", "full"},
		{"missing_ifb", "ACTIVE:wlan2", "", "none"},
		{"legacy_empty", "\n", "6 10 0 1", "full"},
		{"active", "ACTIVE:wlan2", "6 10 0 1", "full"},
		{"down_pending", "ACTIVE:wlan2", "6 10 0 1", "none"},
		{"down_stale", "ACTIVE:wlan2", "6 10 0 1", "none"},
		{"inactive", "OFF", "6 10 0 1", "none"},
		{"pending", "PENDING", "", "none"},
		{"invalid", "ACTIVE:wlan2\nPENDING", "", "none"},
		{"ifb_pending", "ACTIVE:wlan2", "6 pending", "none"},
		{"ifb_rebuilt", "ACTIVE:wlan2", "7 10 0 1", "none"},
		{"ifb_gone", "ACTIVE:wlan2", "6 10 0 1", "none"},
		{"ifb_changed", "ACTIVE:wlan2", "6 80 0 1", "none"},
		{"ifb_malformed", "ACTIVE:wlan2", "6 invalid 0 1", "none"},
		{"down_only", "ACTIVE:wlan2", "7 10 0 1", "egress_only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			root := filepath.Join(dir, "net")
			t.Setenv("HNC_SYS_NET", root)
			writeFileT(t, filepath.Join(root, "wlan2", "ifindex"), "5\n")
			if tc.name != "ifb_gone" {
				writeFileT(t, filepath.Join(root, "ifb0", "ifindex"), "6\n")
			}
			if tc.state != "" {
				writeFileT(t, filepath.Join(dir, "run", "hnc_state"), tc.state+"\n")
			}
			if tc.ifb != "" {
				writeFileT(t, filepath.Join(dir, "run", "tc_netem_ifb0.100"), tc.ifb+"\n")
			}
			switch tc.name {
			case "down_pending":
				writeFileT(t, filepath.Join(dir, "run", "tc_netem_wlan2.100"), "5 pending\n")
			case "down_stale":
				writeFileT(t, filepath.Join(dir, "run", "tc_netem_wlan2.100"), "4 10 0 1\n")
			case "active":
				writeFileT(t, filepath.Join(dir, "run", "tc_netem_wlan2.100"), "5 10 0 1\n")
			}
			mode := "full"
			if tc.name == "down_only" {
				mode = "egress_only"
			}
			writeFileT(t, filepath.Join(dir, "run", "tc_delay_1"), "wlan2 5 20 0 1 "+mode+"\n")
			dm := map[string]any{"mark_id": 1, "delay_ms": 20, "loss_pct": 1.0}
			if m, pending := delayDeviceStatus(dir, delayTestMAC, dm); m != tc.mode || pending != (tc.mode == "none") {
				t.Fatalf("旧会话被采信或正常兼容回执丢失 mode=%q pending=%v", m, pending)
			}
		})
	}
}

func TestNetemReadback630(t *testing.T) {
	for _, tc := range []struct {
		name, actual string
		loss         float64
		want         string
	}{
		{"normal", "delay 20ms loss random 2.5%", 2.5, ""},
		{"duplicate_delay", "delay 90ms delay 20ms loss 2.5%", 2.5, "netem_unconfirmed"},
		{"duplicate_loss", "delay 20ms loss 99% loss 2.5%", 2.5, "netem_unconfirmed"},
		{"micro_wrong", "delay 20ms loss 0.0005%", 0.00001, "netem_mismatch"},
		{"micro_quantized", "delay 20000us loss 1.00117e-05%", 0.00001, ""},
		{"minimum_quantum", "delay 20000us loss 2.32831e-08%", 0.00000002, ""},
		{"micro_lost", "delay 20ms", 0.00001, "netem_mismatch"},
		// Linux 6.12.117 的 tc 文本。近 100% 可能与 100% 具有同一输出。
		{"linux_scientific", "delay 20ms loss 9.98843e-06%", 0.00001, ""},
		{"linux_rounded", "delay 20ms loss 52.1235%", 52.12347, ""},
		{"linux_top", "delay 20ms loss 100%", 99.99999, ""},
		{"outside_quantum", "delay 20ms loss 0.00001003%", 0.00001, "netem_mismatch"},
		{"outside_rounded", "delay 20ms loss 52.1234%", 52.12347, "netem_mismatch"},
		{"outside_top", "delay 20ms loss 100%", 99.9999, "netem_mismatch"},
		{"zero_requested", "delay 20ms loss 2.32831e-08%", 0, "netem_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := dpCheckNetem("qdisc netem 1005: parent 1:5 limit 100 "+tc.actual, 20, delayTarget{delay: 40, loss: tc.loss}); got != tc.want {
				t.Fatalf("读回 %q 得到 %q，应为 %q", tc.actual, got, tc.want)
			}
		})
	}
}

func TestDelayLossPrecision630(t *testing.T) {
	for _, s := range []string{"0.000001", "0.00001", "0.01", "2.5", "52.12347", "99.99999", "100"} {
		target, err := parseDelayTarget("40", "0", s)
		if err != nil || target.lossString() != s {
			t.Fatalf("丢包百分比 %q 未能无损传给脚本 %v %v", s, target, err)
		}
	}
}

func TestDelayStatusMulti630(t *testing.T) {
	// 多口重放最后一个下游的回执未必写着主口。主口变化时，只有同代
	// 保护记录与本次 RTT 分配相符才可沿用，避免旧口仍在线时串用。
	for _, tc := range []struct {
		name, primary, receipt, want string
	}{
		{"new_primary", "", "full", "none"},
		{"replaced", "3 11 2 1", "full", "none"},
		{"pending", "4 pending", "full", "none"},
		{"wrong_half", "4 10 2 1", "full", "none"},
		{"lost_jitter", "4 11 0 1", "full", "none"},
		{"lost_loss", "4 11 2 0", "full", "none"},
		{"dual", "4 11 2 1", "full", "full"},
		{"egress", "4 21 2 1", "egress_only", "egress_only"},
		{"stale_egress", "4 11 2 1", "egress_only", "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			root := filepath.Join(dir, "net")
			t.Setenv("HNC_SYS_NET", root)
			writeFileT(t, filepath.Join(root, "wlan2", "ifindex"), "5\n")
			writeFileT(t, filepath.Join(root, "wlan3", "ifindex"), "4\n")
			writeFileT(t, filepath.Join(root, "ifb0", "ifindex"), "6\n")
			writeFileT(t, filepath.Join(dir, "run", "tc_netem_ifb0.5"), "6 10 2 1\n")
			writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan3\n")
			writeFileT(t, filepath.Join(dir, "run", "tc_delay_5"), "wlan2 5 21 2 1 "+tc.receipt+"\n")
			if tc.primary != "" {
				writeFileT(t, filepath.Join(dir, "run", "tc_netem_wlan3.5"), tc.primary+"\n")
			}
			dm := map[string]any{"mark_id": 5, "delay_ms": 21, "jitter_ms": 2, "loss_pct": 1.0}
			if m, pending := delayDeviceStatus(dir, delayTestMAC, dm); m != tc.want || pending != (tc.want == "none") {
				t.Fatalf("主口变更后回执错误 mode=%q pending=%v", m, pending)
			}
		})
	}
}

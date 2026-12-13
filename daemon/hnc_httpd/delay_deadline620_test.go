package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDelayOwnership620Reassigned(t *testing.T) {
	dir := delayHTTPEnv(t)
	s := newServer(dir)
	if r := delayRequest(t, s, "delay_set"); !r.OK || r.Status != actionStatusVerified {
		t.Fatal(r)
	}
	const addr = "c0a82b05/ffffffff"
	for _, dev := range []string{"wlan2", "ifb0"} {
		if !strings.Contains(delayRead(t, dir, "tc-"+dev+".filters"), addr) {
			t.Fatal("未建立原始分类器", dev)
		}
	}
	// 基础夹具的 IPv6 同步默认返回成功。这里显式断开该依赖，
	// 模拟缺少可信上行地址，不能沿用另一个客户端的 IPv4。
	writeStub(t, dir, "v6_sync.sh", "exit 1\n")
	writeFileT(t, filepath.Join(dir, "data/devices.json"), `{"02:55:66:77:88:99":{"ip":"192.168.43.5","online":true}}`)
	r := delayRequest(t, s, "delay_set")
	if !r.OK || r.Status != actionStatusPartial || r.stepState("up") != actionStepUnsupported {
		t.Fatalf("缺失上行证据 %+v", r)
	}
	for _, dev := range []string{"wlan2", "ifb0"} {
		rows := delayRead(t, dir, "tc-"+dev+".filters")
		if strings.Contains(rows, addr) || !strings.Contains(rows, "classid 1:5") {
			t.Errorf("%s 换主后应清除旧地址匹配，保留本设备标记 %q", dev, rows)
		}
	}
	writeFileT(t, filepath.Join(dir, "data/devices.json"), `{"aa:bb:cc:00:00:05":{"ip":"192.168.43.88","online":true}}`)
	r = delayRequest(t, s, "delay_set")
	if !r.OK || r.Status != actionStatusVerified {
		t.Fatalf("重新取得地址后未恢复双向 %+v", r)
	}
	for _, dev := range []string{"wlan2", "ifb0"} {
		rows := delayRead(t, dir, "tc-"+dev+".filters")
		if strings.Contains(rows, addr) || !strings.Contains(rows, "c0a82b58/ffffffff") {
			t.Errorf("%s 地址刷新失败 %q", dev, rows)
		}
	}
}

func TestDelayOwnership620Replay(t *testing.T) {
	dir := delayHTTPEnv(t)
	s := newServer(dir)
	if r := delayRequest(t, s, "delay_set"); !r.OK || r.Status != actionStatusVerified {
		t.Fatal(r)
	}
	writeStub(t, dir, "v6_sync.sh", "exit 1\n")
	writeFileT(t, filepath.Join(dir, "data/devices.json"), `{"02:55:66:77:88:99":{"ip":"192.168.43.5","online":true}}`)
	err := replayNativeDelay(dir, []string{"wlan2"}, delayTestMAC, "192.168.43.5", 5)
	for _, dev := range []string{"wlan2", "ifb0"} {
		rows := delayRead(t, dir, "tc-"+dev+".filters")
		if strings.Contains(rows, "c0a82b05/ffffffff") || !strings.Contains(rows, "classid 1:5") {
			t.Errorf("%s 旧计划中的地址已易主 %q, replay=%v", dev, rows, err)
		}
	}
}

func TestDelayOwnership620MAC(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":true,"down_mbps":4`, `[ "$HNC_CLIENT_MAC" = "aa:bb:cc:00:00:05" ] || exit 14
echo DELAY_APPLY_MODE=full
echo DELAY_VERIFY=verified`)
	if r := actionDelaySet(dir, delayParams(delayTestMAC)); !r.OK || r.Status != actionStatusVerified {
		t.Fatalf("应按锁内核实的设备同步 %+v", r)
	}
}

func TestDelayOwnership620TimeLeft(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":true,"down_mbps":4,"delay_enabled":true,"delay_ms":20`, "echo should-not-run")
	d, resp := startInteractiveDelayChange(dir, delayTestMAC)
	if d == nil {
		t.Fatal(resp)
	}
	if a := d.detectIface(); a.Error != "" {
		t.Fatal(a)
	}
	if rem := time.Until(d.commandDeadline); rem > 96*time.Second || rem < 90*time.Second {
		t.Fatal(rem)
	}
	d.commandDeadline = time.Now().Add(time.Second)
	r := d.applySQM(true)
	if r.OK || r.Error != "tc_busy" || !strings.Contains(r.Detail, "剩余时间") {
		t.Fatal(r)
	}
	if err := d.iptables("unmark"); err == nil || d.unmarked {
		t.Fatal("剩余时间不足时不应开始拆除标记", err)
	}
	// 前一步可能已经写入，留给看门狗核实。未执行的补偿不能算成功。
	r = d.compensate(actionResp{Error: "injected"})
	if r.OK || r.Status != actionStatusPartial || r.stepState("rollback") != actionStepFailed || aqCalls(t, dir) != "" {
		t.Fatalf("超期不得再派发写命令 %+v %s", r, aqCalls(t, dir))
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "tc_action.lock")); !os.IsNotExist(err) {
		t.Fatal("仍在持锁", err)
	}
}
func TestDelayOwnership620RestoreTime(t *testing.T) {
	d := new(delayChange)
	if got := d.restoreBudget(false); got != 20 {
		t.Fatalf("后台重放时限被扩大 %ds", got)
	}
	d.commandDeadline = time.Now().Add(95 * time.Second)
	if got := d.restoreBudget(false); got != 40 {
		t.Fatalf("双向恢复时限 %ds", got)
	}
	d.commandDeadline = time.Now().Add(51 * time.Second)
	if got := d.restoreBudget(true); got < 23 || got > 26 {
		t.Fatalf("未预留 SQM 时限 %ds", got)
	}
	d.commandDeadline = time.Now().Add(40 * time.Second)
	if d.restoreBudget(true) != 0 || d.restoreBudget(false) < 32 {
		t.Fatal("不能把两个完整步骤塞进一个可用窗口")
	}
}

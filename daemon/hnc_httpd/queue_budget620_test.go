package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 命令窗口只剩一次操作的时间时，撤标后无法再提交编号释放。
// 用临时脚本记录实际派发，不能从返回值猜测命令是否执行。
func TestQueueBudget620Release(t *testing.T) {
	for _, test := range []struct {
		name     string
		left     time.Duration
		missing  bool
		wantCall bool
	}{
		{"too_late_for_commit", 18 * time.Second, false, false},
		{"dependency_disappeared", 80 * time.Second, true, false},
		{"room_for_both", 30 * time.Second, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := delayTestEnv(t, `"limit_enabled":false`, "exit 90")
			d, resp := startInteractiveDelayChange(dir, delayTestMAC)
			if d == nil {
				t.Fatal(resp)
			}
			d.iface = "wlan2"
			if test.missing {
				if err := os.Remove(filepath.Join(dir, "bin", "json_set_batch.sh")); err != nil {
					t.Fatal(err)
				}
			}
			d.commandDeadline = time.Now().Add(test.left)
			err := d.iptables("unmark")
			log := aqCalls(t, dir)
			if (err == nil) != test.wantCall || d.unmarked != test.wantCall || strings.Contains(log, "iptables unmark ") != test.wantCall {
				t.Fatalf("unmark=%v err=%v unexpected writes %q", d.unmarked, err, log)
			}
		})
	}
}

func TestQueueBudget620Preflight(t *testing.T) {
	for _, action := range []string{"set", "clear", "zero", "sqm_on", "sqm_off"} {
		t.Run(action, func(t *testing.T) {
			fields := `"limit_enabled":false`
			if action == "clear" || action == "zero" {
				fields = `"delay_enabled":true,"delay_ms":40`
			}
			if action == "sqm_off" {
				fields = `"sqm_enabled":true`
			}
			dir := delayTestEnv(t, fields, "exit 77")
			if err := os.Remove(filepath.Join(dir, "bin", "json_set_batch.sh")); err != nil {
				t.Fatal(err)
			}
			p := delayParams(delayTestMAC)
			var r actionResp
			switch action {
			case "set":
				r = actionDelaySet(dir, p)
			case "clear":
				r = actionDelayClear(dir, p)
			case "zero":
				p["delay_ms"], p["jitter_ms"], p["loss_pct"] = "0", "0", "0"
				r = actionDelaySet(dir, p)
			default:
				p["enabled"] = "false"
				if action == "sqm_on" {
					p["enabled"] = "true"
				}
				r = actionDeviceSQMSet(dir, p)
			}
			if log := aqCalls(t, dir); r.OK || r.Status != actionStatusFailed || r.Error != "rules.json write failed" || log != "" {
				t.Fatalf("没有可用的批量提交脚本，应在修改队列前拒绝。result=%+v calls=%q", r, log)
			}
			dm, ok, err := rulesStore.limitDeviceAndSlot(dir, delayTestMAC)
			if !ok || err != nil || anyToRuleInt(dm["mark_id"]) != 5 {
				t.Fatalf("编号发生改变 %+v %v", dm, err)
			}
		})
	}
}

// 使用单调时钟构造排队时间，不实际休眠。耗时从服务端准备 HTTP
// 响应时起算，外部参数不能改写截止点，重复进入不会再获得新窗口。
func TestQueueBudget620Deadline(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":false`, "exit 77")
	now := time.Now()
	for _, wait := range []time.Duration{0, 8 * time.Second, 12 * time.Second, 20 * time.Second, 106 * time.Second} {
		t.Run(wait.String(), func(t *testing.T) {
			started := now.Add(-wait)
			d, r := (queueWindow{started: started}).start(dir, delayTestMAC)
			if d == nil {
				t.Fatal(r)
			}
			if !d.commandDeadline.Equal(started.Add(108 * time.Second)) {
				t.Fatalf("等待 %v 后不能重置固定截止点 %v", wait, d.commandDeadline.Sub(started))
			}
			if wait == 106*time.Second && (d.canStartCommand(1) || d.batchSeconds(10) != 0) {
				t.Fatal("到达收尾窗口仍允许写入")
			}
		})
	}
	// 真实分发及弱网全零转清除也不能重开窗口。即使来参带了超时，
	// 到达收尾区间都应在探测与写入之前失败。
	late := queueWindow{started: now.Add(-109 * time.Second)}
	for _, action := range []string{"delay_set", "delay_clear", "zero", "rule_sqm"} {
		directory := delayTestEnv(t, `"limit_enabled":false,"delay_enabled":true,"delay_ms":40`, "exit 77")
		p := delayParams(delayTestMAC)
		p["timeout"] = "9999"
		key := action
		if action == "zero" {
			key = "delay_set"
			p["delay_ms"], p["loss_pct"], p["jitter_ms"] = "0", "0", "0"
		}
		if action == "rule_sqm" {
			directory = delayTestEnv(t, `"limit_enabled":false`, "exit 77")
			p["enabled"] = "true"
		}
		r := dispatchActionAt(&server{hncDir: directory}, key, p, true, late)
		if log := aqCalls(t, directory); r.OK || r.Error != "tc_busy" || log != "" {
			t.Fatalf("截止后仍派发 %s: %+v %q", action, r, log)
		}
	}
	// 同一笔请求已花掉 25 秒（含排队、探测和首次分配），
	// 同时要留出忙时取得锁、进程回收、清类及撤标的最低窗口。
	d, r := (queueWindow{started: time.Now().Add(-25 * time.Second)}).start(dir, delayTestMAC)
	if d == nil {
		t.Fatal(r)
	}
	d.newMID = true
	budget := d.firstQueueBudget(delayClearSeconds)
	if budget < 40 || budget > 44 || !d.canStartCommand(budget) {
		t.Fatalf("首次设置分配不当: %ds", budget)
	}
	if b := d.firstQueueBudget(delayCommandSeconds); b < 40 || b > 44 {
		t.Fatalf("首次 SQM 预算 %ds", b)
	}
	d.commandDeadline = time.Time{}
	if d.firstQueueBudget(20) != 20 {
		t.Fatal("后台预算被扩大")
	}
}

func TestQueueBudget620TakeoverFirst(t *testing.T) {
	// 预算或依赖不足不能掩盖接管，避免调用者按旧归属重放。
	for _, kind := range []string{"late", "missing"} {
		t.Run(kind, func(t *testing.T) {
			dir := delayTestEnv(t, `"sqm_enabled":true`, "exit 77")
			d, r := startInteractiveDelayChange(dir, delayTestMAC)
			if d == nil {
				t.Fatal(r)
			}
			d.iface = "wlan2"
			if kind == "late" {
				d.commandDeadline = time.Now().Add(5 * time.Second)
			} else if err := os.Remove(filepath.Join(dir, "bin", "json_set_batch.sh")); err != nil {
				t.Fatal(err)
			}
			writeFileT(t, filepath.Join(dir, "run", "app_qos.pending"), "wlan2 5\n")
			if err := d.iptables("unmark"); err == nil || !d.releaseUncertain || d.unmarked {
				t.Fatalf("接管后不应重新使用旧标记: %v %+v", err, d)
			}
			r = d.compensateSQM(actionResp{Error: "unmark failed"})
			if r.stepState("repair") != actionStepPending || aqCalls(t, dir) != "" {
				t.Fatalf("必须保留全局待恢复，不再写队列: %+v", r)
			}
		})
	}
}

// 双栈撤标还会核验 IPv6 历史地址及防火墙读回。旧实现共享普通打标
// 的 24 秒时限，即使总预算足够也会杀掉尚在核验的脚本。
func TestQueueBudget620SlowUnmark(t *testing.T) {
	dir := delayTestEnv(t, `"delay_enabled":true,"delay_ms":30`, "exit 77")
	writeStub(t, dir, "iptables_manager.sh", `[ "$1" = unmark ] || exit 77
echo "started $*" >> "$HNC_DIR/run/calls.log"
sleep 25 || exit 78
echo finished >> "$HNC_DIR/run/calls.log"`)
	d, r := startInteractiveDelayChange(dir, delayTestMAC)
	if d == nil {
		t.Fatal(r)
	}
	d.iface = "wlan2"
	start := time.Now()
	d.commandDeadline = start.Add(57 * time.Second)
	err := d.iptables("unmark")
	elapsed := time.Since(start)
	log := aqCalls(t, dir)
	t.Logf("elapsed=%v writes=%q err=%v", elapsed, log, err)
	if err != nil || elapsed < 25*time.Second || elapsed > 38*time.Second || !d.unmarked || !strings.HasSuffix(log, "finished\n") || d.batchSeconds(execTimeoutSec) < execTimeoutSec {
		t.Fatalf("撤标应核验完整回执并为写回留时间 elapsed=%v err=%v calls=%q", elapsed, err, log)
	}
}

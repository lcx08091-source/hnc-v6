package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func disableDelayAQM630(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "bin", "tc")
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	writeStub(t, dir, "tc", "#!"+testShellBin()+"\n"+`
if [ "$1" = qdisc ] && [ "$2" != show ]; then
    case " $* " in *' cake '*|*' fq_codel '*|*' fq '*|*' sfq '*) exit 2 ;; esac
fi
exec "$HNC_DIR/bin/tc.real" "$@"`)
	return path
}

// 模拟内核没有任一种设备低延迟叶。下行和上行均已核实撤销的 100%
// 丢包不能因重挂 SQM 不可用而恢复。保持原限速及下一次重挂的用户意图。
func TestClearDelay630NoAQM(t *testing.T) {
	dir := delayHTTPEnv(t)
	p := map[string]string{"mac": delayTestMAC, "delay_ms": "0", "jitter_ms": "0", "loss_pct": "100", "enabled": "true"}
	mustOK(t, actionDelaySet(dir, p), "启用丢包")
	if r := actionDeviceSQMSet(dir, p); !r.OK || r.Status != actionStatusPendingSync {
		t.Fatal(r)
	}
	path := disableDelayAQM630(t, dir)
	r := delayRequest(t, newServer(dir), "delay_clear")
	if !r.OK || r.Status != actionStatusPartial || r.stepState("delay") != actionStepVerified ||
		r.stepState("sqm") != actionStepUnsupported || r.stepState("rollback") != "" {
		t.Fatalf("弱网清除与低延迟重挂结果要分别报告 %+v", r)
	}
	dm, ok, err := rulesStore.GetDeviceMap(dir, delayTestMAC)
	if !ok || err != nil || anyToRuleBool(dm["delay_enabled"]) || anyToRuleString(dm["loss_pct"]) != "0" ||
		!anyToRuleBool(dm["sqm_enabled"]) || !anyToRuleBool(dm["limit_enabled"]) || anyToRuleInt(dm["mark_id"]) != 5 ||
		anyToRuleInt(dm["down_mbps"]) != 3 || anyToRuleInt(dm["up_mbps"]) != 3 {
		t.Fatalf("清除后配置错误 %+v %v", dm, err)
	}
	for _, dev := range []string{"wlan2", "ifb0"} {
		q := delayRead(t, dir, "tc-"+dev+".leaf")
		if !strings.HasPrefix(q, "netem delay 0ms") || strings.Contains(q, "loss") || delayRead(t, dir, "tc-"+dev+".rate") != "3Mbit" {
			t.Fatalf("清除后队列或速率错误 %s %q", dev, q)
		}
	}
	if err := os.Rename(path+".real", path); err != nil {
		t.Fatal(err)
	}
	if r := actionDeviceSQMSet(dir, p); !r.OK || r.Status != actionStatusVerified {
		t.Fatalf("能力恢复后不能重新启用 %+v", r)
	}
}

func TestClearDelay630SQMReceipt(t *testing.T) {
	for _, c := range []struct {
		name, result string
		unsupported  bool
	}{
		{"htb", "echo SQM_APPLY_MODE=unsupported; exit 66", true},
		{"no_aqm", "echo SQM_APPLY_MODE=no_aqm; exit 67", true},
		{"missing", "exit 67", false},
		{"mismatch", "echo SQM_APPLY_MODE=no_aqm; exit 66", false},
		{"duplicate", "echo SQM_APPLY_MODE=no_aqm; echo SQM_APPLY_MODE=no_aqm; exit 67", false},
		{"down", "echo SQM_APPLY_MODE=no_aqm; echo SQM_QDISC=fq; exit 67", false},
		{"up", "echo SQM_APPLY_MODE=unsupported; echo SQM_QDISC_UP=fq; exit 66", false},
		{"busy", "exit 12", false},
		{"other", "echo SQM_APPLY_MODE=no_aqm; exit 1", false},
		{"write_failed", "echo SQM_APPLY_MODE=no_aqm; exit 67", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := delayTestEnv(t, `"limit_enabled":true,"delay_enabled":true,"loss_pct":100,"sqm_enabled":true`, `
case "$1:$6" in
  set_delay:0) echo DELAY_APPLY_MODE=none ;;
  set_delay:100) echo DELAY_APPLY_MODE=full ;;
  set_sqm:*) `+c.result+` ;;
  *) exit 77 ;;
esac
echo DELAY_VERIFY=verified`)
			if c.name == "write_failed" {
				writeStub(t, dir, "json_set_batch.sh", "exit 75")
			}
			r := actionDelayClear(dir, map[string]string{"mac": delayTestMAC})
			calls := aqCalls(t, dir)
			if c.unsupported {
				if !r.OK || r.Status != actionStatusPartial || r.stepState("delay") != actionStepVerified ||
					r.stepState("sqm") != actionStepUnsupported || !strings.Contains(calls, "delay_enabled false") {
					t.Fatalf("未保留已完成的清除 %+v %q", r, calls)
				}
			} else if r.OK || r.stepState("rollback") != actionStepCompensated || strings.Contains(calls, "save ") {
				t.Fatalf("失败时未正确补偿 %+v %q", r, calls)
			}
			if strings.Contains(calls, "tc set_delay wlan2 5 0 0 100") == c.unsupported {
				t.Fatalf("补偿派发错误 %+v %q", r, calls)
			}
		})
	}
}

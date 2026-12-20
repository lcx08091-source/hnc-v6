package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 使用已知编号的临时规则和假命令。锁目录或登记即使保留了相同文本，
// 原进程也不能用旧操作的输出确认新一代队列。
func TestQueueLease630(t *testing.T) {
	t.Setenv("HNC_SYS_NET", t.TempDir())
	for _, op := range []string{"set_delay", "set_sqm", "remove"} {
		for _, fault := range []string{"stable", "owner", "directory"} {
			t.Run(op+"/"+fault, func(t *testing.T) {
				dir := delayTestEnv(t, `"limit_enabled":true`, `
lock="$HNC_DIR/run/tc_action.lock"
case "`+fault+`" in
    owner) mv "$lock/owner" "$HNC_DIR/run/old" && cp "$HNC_DIR/run/old" "$lock/owner" || exit 77 ;;
    directory) mv "$lock" "$HNC_DIR/run/old" && mkdir "$lock" && cp "$HNC_DIR/run/old/owner" "$lock/owner" || exit 77 ;;
esac
echo verified
`)
				d, r := startInteractiveDelayChange(dir, delayTestMAC)
				if d == nil {
					t.Fatal(r)
				}
				d.iface = "wlan2"
				args := map[string][]string{"set_delay": {"40", "0", "0", "strict"}, "set_sqm": {"on"}}
				rc, out := d.runTC(op, args[op]...)
				_, err := os.Lstat(filepath.Join(dir, "run", "tc_action.lock", "owner"))
				if fault == "stable" {
					if rc != 0 || strings.TrimSpace(out) != "verified" || !os.IsNotExist(err) {
						t.Fatalf("正常写入或解锁失败 rc=%d out=%q err=%v", rc, out, err)
					}
				} else if rc != 14 || strings.Contains(out, "verified") || err != nil {
					t.Fatalf("采信已失锁的命令或删除新锁 rc=%d out=%q err=%v", rc, out, err)
				}
			})
		}
	}
}

// rc=14 包含接口或队列换主。此时再发 set_sqm off 或 remove 会进入新一代
// IFB。保留标记和恢复请求，交给重新核验槽位的恢复方处理。
func TestSQMUncertainQueue630(t *testing.T) {
	t.Setenv("HNC_SYS_NET", t.TempDir())
	for _, scenario := range []string{"existing", "new", "repaired"} {
		t.Run(scenario, func(t *testing.T) {
			fields := `"limit_enabled":false`
			if scenario == "existing" {
				fields = `"limit_enabled":true,"down_mbps":3`
			}
			dir := delayTestEnv(t, fields, `case "$1:$4" in
    set_sqm:on) exit 14 ;;
    set_sqm:off) echo SQM_APPLY_MODE=off ;;
    remove:*) echo LIMIT_VERIFY=verified ;;
    *) exit 77 ;;
esac`)
			d, r := startInteractiveDelayChange(dir, delayTestMAC)
			if d == nil {
				t.Fatal(r)
			}
			d.iface, d.newMID, d.repairedMID = "wlan2", scenario == "new", scenario == "repaired"
			r = d.applySQM(true)
			if r.OK || r.Status != actionStatusPartial {
				t.Fatal("不允许接受不确定的下发", r)
			}
			r = d.compensateSQM(r)
			calls := aqCalls(t, dir)
			if r.OK || r.Status != actionStatusPartial || r.stepState("repair") != actionStepPending ||
				r.stepState("rollback") != actionStepFailed || strings.TrimSpace(calls) != "tc set_sqm wlan2 5 on" {
				t.Fatalf("向换代后的队列发出补偿，或未留下恢复请求 %+v calls=%q", r, calls)
			}
			b, err := os.ReadFile(limitRepairPath(dir, 5))
			if scenario == "existing" {
				if !os.IsNotExist(err) {
					t.Fatalf("现有限速不得发布裸编号清理票 %q %v", b, err)
				}
			} else if err != nil || string(b) != delayTestMAC+" 5\n" || r.stepState("slot_repair") != actionStepPending {
				t.Fatalf("未登记无策略编号 %q %v %+v", b, err, r)
			}
		})
	}
}

// 从完整 SQM 关闭动作验证跨命令的接口约束。真实锁、设备规则、脚本派发，
// 网卡代次和命令返回值均来自临时目录。
func TestSQMGeneration630(t *testing.T) {
	for _, scenario := range []string{"ap", "ifb", "first_ifb", "stable"} {
		t.Run(scenario, func(t *testing.T) {
			dir := delayTestEnv(t, `"sqm_enabled":true`, `case "$1:$4" in
    set_sqm:off)
        [ "$HNC_QUEUE_IFINDEX" = 5 ] || exit 77
        case "`+scenario+`" in
            first_ifb)
                [ -z "$HNC_QUEUE_IFB_INDEX" ] || exit 77
                mkdir -p "$HNC_DIR/net/ifb0"
                echo 16 > "$HNC_DIR/net/ifb0/ifindex" ;;
            *)
                [ "$HNC_QUEUE_IFB_INDEX" = 6 ] || exit 77
                case "`+scenario+`" in
                    ap) echo 15 > "$HNC_DIR/net/wlan2/ifindex" ;;
                    ifb) echo 16 > "$HNC_DIR/net/ifb0/ifindex" ;;
                esac ;;
        esac
        echo SQM_APPLY_MODE=off ;;
    remove:*)
        echo "ifb=$HNC_QUEUE_IFB_INDEX" >> "$HNC_DIR/run/calls.log"
        exit 14 ;;
    *) exit 77 ;;
esac`)
			root := filepath.Join(dir, "net")
			t.Setenv("HNC_SYS_NET", root)
			writeFileT(t, filepath.Join(root, "wlan2", "ifindex"), "5\n")
			if scenario != "first_ifb" {
				writeFileT(t, filepath.Join(root, "ifb0", "ifindex"), "6\n")
			}
			r := actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "false"})
			calls := aqCalls(t, dir)
			want := "tc set_sqm wlan2 5 off \n"
			switch scenario {
			case "first_ifb":
				want += "tc remove wlan2 5\nifb=16\n"
			case "stable":
				want += "tc remove wlan2 5\nifb=6\n"
			}
			if r.OK || r.Status != actionStatusPartial || r.stepState("repair") != actionStepPending || calls != want {
				t.Fatalf("跨代继续写入或丢失恢复记录 %+v calls=%q", r, calls)
			}
		})
	}
}

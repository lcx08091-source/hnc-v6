//go:build linux && hnc_kernel_vm

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/dataplan"
)

// The dedicated guest submits one native rule_set before disconnecting.
// Its HTTP receipt covers the limit, but v6_sync can still take tc_action.lock.
// Join the dispatched child instead of observing an instant with no lock.
// No command is cancelled and no stale lock is removed by this test.
func labOfflineWaitInitial(t *testing.T, ctx context.Context) {
	t.Helper()
	if lane := laneSideEffects.health(); lane.Completed != 1 || lane.Failed != 0 || lane.InFlight != 0 {
		t.Fatalf("initial rule side effects not dispatched: %+v", lane)
	}
	done := make(chan struct{})
	go func() {
		httpCommands.wait()
		close(done)
	}()
	select {
	case <-done:
		t.Log("OFFLINE_INITIAL_COMMANDS_DRAINED")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(10 * time.Second):
		t.Fatal("initial rule helpers did not exit")
	}
}

// 只供 ./test/sim/run_http_tc_lab.sh 中 HNC_OFFLINE_LAB=1 的独立来宾调用。
// 两次都让 HTTP 辅助进程达到自身时限，测试不替它删锁、不模拟超时回执。
func labOfflineRecovery(t *testing.T, ctx context.Context, dir string, call func(string, []byte, any, int), disconnect, reconnect func()) {
	t.Helper()
	run := filepath.Join(dir, "run")
	labOfflineWaitInitial(t, ctx)
	page := func(revision string, online, entry bool) {
		t.Helper()
		var p struct {
			Revision string           `json:"cleanup_revision"`
			Devices  []map[string]any `json:"devices"`
		}
		call("/api/devices", nil, &p, http.StatusOK)
		found := 0
		for _, row := range p.Devices {
			if row["mac"] == labMAC && row["online"] == online && row["cleanup_has_entry"] == entry {
				found++
			}
		}
		if found != 1 || len(p.Revision) != 64 || p.Revision != revision {
			t.Fatalf("设备与磁盘不符 online=%t entry=%t page=%+v", online, entry, p)
		}
	}
	for _, phase := range []string{"before", "after"} {
		committed := phase == "after"
		before, ok := readOfflineRules(dir)
		row, _ := before.devices[labMAC].(map[string]any)
		if !ok || row["limit_enabled"] != true || row["mark_id"] != json.Number("5") ||
			row["down_mbps"] != json.Number("3") || row["up_mbps"] != json.Number("2") {
			t.Fatalf("%s 初始规则异常 %+v", phase, row)
		}
		labOfflineSettled(t, run)
		labOfflineKernel(t, ctx, true)
		disconnect()
		page(before.revision, false, true)
		body, err := json.Marshal(actionReq{Action: "cleanup_offline_confirmed", Params: map[string]string{
			"targets": labMAC, "include_rules": "1", "revision": before.revision,
		}})
		if err != nil {
			t.Fatal(err)
		}
		var res actionResp
		labOfflineInterrupt(t, dir, phase, func() {
			start := time.Now()
			call("/api/action", body, &res, http.StatusInternalServerError)
			elapsed := time.Since(start)
			t.Logf("OFFLINE_TIMEOUT phase=%s elapsed=%s response=%+v", phase, elapsed, res)
			if elapsed < 30*time.Second || elapsed >= 90*time.Second || res.OK ||
				res.Status != actionStatusPartial || res.stepState("cleanup") != actionStepPartial ||
				!strings.Contains(res.Detail, "超时") || !strings.Contains(res.Detail, "已核实撤销 0 条规则") {
				t.Fatalf("%s 并非预期的单台超时 %+v", phase, res)
			}
		})
		// 未收到回执时，只允许原配置不变，或用户确认的那一行已完成持久删除。
		if committed {
			delete(before.devices, labMAC)
		}
		after, valid := readOfflineRules(dir)
		if !valid || !reflect.DeepEqual(before.root, after.root) || (before.revision != after.revision) != committed {
			t.Fatalf("%s 超时后磁盘状态不符 %+v", phase, after.root)
		}
		labOfflineKernel(t, ctx, false)
		labOfflineAbsent(t, run, "tc_delay_5", "json.lock")
		ready := labOfflineOrphan(t, run, phase)
		t.Logf("OFFLINE_INTERRUPTED phase=%s config_removed=%t working=true classes=false marks=false", phase, committed)

		reconnect()
		// TC 锁为活进程和初始化留有 25 秒宽限。只等待真实时间，不回拨锁时间戳。
		if wait := time.Until(ready); wait > 0 {
			if wait > 26*time.Second {
				t.Fatalf("异常锁时间 %v", ready)
			}
			time.Sleep(wait)
		}
		labOfflineReplay(t, ctx, dir)
		labOfflineSettled(t, run)
		labOfflineKernel(t, ctx, !committed)
		final, valid := readOfflineRules(dir)
		if !valid || final.revision != after.revision || !reflect.DeepEqual(final.root, after.root) {
			t.Fatalf("%s 重放改变了保存的规则 %+v", phase, final.root)
		}
		page(final.revision, true, !committed)
		// 两次都从上游真实发送，重放后的已删规则不能继续限制任一方向。
		down, up := labWAN(t, ctx, "down"), labWAN(t, ctx, "up")
		if committed {
			if down < 4 || up < 2.5 {
				t.Fatalf("未解除限速 %.3f/%.3f Mbps", down, up)
			}
			t.Log("OFFLINE_TIMEOUT_AFTER_COMMIT_OK")
		} else {
			if down < 2.1 || down > 3.45 || up < 1.4 || up > 2.3 {
				t.Fatalf("未恢复 3/2 Mbps 限速 %.3f/%.3f Mbps", down, up)
			}
			t.Log("OFFLINE_TIMEOUT_BEFORE_COMMIT_OK")
		}
	}
}

// 保留 /src 和来宾安装副本的原文件，仅在私有 tmpfs 中临时换入注入版本。
func labOfflineInterrupt(t *testing.T, dir, phase string, request func()) {
	t.Helper()
	bin := filepath.Join(dir, "bin")
	const name = "cleanup_stale_rules.sh"
	worker := filepath.Join(bin, name)
	fs, err := queryDirStatfsPlatform(bin)
	if real, e := filepath.EvalSymlinks(worker); err != nil || !fs.IsTmpfs || e != nil || real != worker {
		t.Fatalf("清理脚本必须位于来宾私有 tmpfs %s %v %v", real, err, e)
	}
	src := filepath.Join("/src/bin", name)
	original, e1 := os.Stat(src)
	copyInfo, e2 := os.Stat(worker)
	if e1 != nil || e2 != nil || !copyInfo.Mode().IsRegular() || os.SameFile(original, copyInfo) {
		t.Fatalf("未找到独立的清理脚本副本 %v %v", e1, e2)
	}
	raw, e1 := os.ReadFile(src)
	mounted, e2 := os.ReadFile(worker)
	const line = `    sh "$JSON" del-device "$RULES" "$mac" "$generation" >> "$LOG" 2>&1 || csr_defer delete_failed`
	if e1 != nil || e2 != nil || !bytes.Equal(raw, mounted) || bytes.Count(raw, []byte(line)) != 1 {
		t.Fatal("清理脚本副本或故障注入点已变化", e1, e2)
	}
	pause := `    echo "$$" > "$HNC_DIR/run/offline_lab_` + phase + `" || exit 85
    sleep 90
    exit 86`
	replacement := pause + "\n" + line
	if phase == "after" {
		replacement = line + "\n" + pause
	}
	tmp, err := os.MkdirTemp(bin, ".offline-lab-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp)
	injected, saved := filepath.Join(tmp, "injected"), filepath.Join(tmp, "original")
	defer os.Remove(injected)
	if err = os.WriteFile(injected, bytes.Replace(raw, []byte(line), []byte(replacement), 1), 0755); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(worker, saved); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Rename(saved, worker); err != nil {
			t.Fatalf("未能还原来宾清理脚本 %v", err)
		}
	}()
	if err = os.Rename(injected, worker); err != nil {
		t.Fatal(err)
	}
	request()
}

func labOfflineAbsent(t *testing.T, run string, files ...string) {
	t.Helper()
	for _, name := range files {
		if _, err := os.Lstat(filepath.Join(run, name)); !os.IsNotExist(err) {
			t.Fatalf("应不存在的记录 %s err=%v", name, err)
		}
	}
}

func labOfflineSettled(t *testing.T, run string) {
	t.Helper()
	labOfflineAbsent(t, run, "tc_restore_pending", "tc_restore_pending.working", "tc_action.lock",
		"lock/gate", "json.lock", "tc_limit_repair_5", "tc_restore_partial")
}

// 关联本次进入注入点的 PID、锁与待重放标记。不能拿历史遗留文件当作故障证据。
func labOfflineOrphan(t *testing.T, run, phase string) time.Time {
	t.Helper()
	read := func(name string) string {
		t.Helper()
		b, err := readStatusFile(filepath.Join(run, name), 256)
		if err != nil {
			t.Fatalf("未找到本次 %s 记录 %s %v", phase, name, err)
		}
		return strings.TrimSpace(string(b))
	}
	pid := read("offline_lab_" + phase)
	n, err := strconv.Atoi(pid)
	if err != nil || n <= 1 {
		t.Fatalf("无效中断进程 %q", pid)
	}
	if _, err := os.Stat("/proc/" + pid); !os.IsNotExist(err) {
		t.Fatalf("清理进程尚未回收 pid=%s err=%v", pid, err)
	}
	owner := strings.Fields(read("tc_action.lock/owner"))
	if len(owner) != 3 || owner[0] != pid || owner[1] != "stale_cleanup" || read("lock/gate/pid") != pid ||
		read("tc_restore_pending.working") != "stale "+pid {
		t.Fatalf("中断时的锁和重放凭证不符 pid=%s owner=%v", pid, owner)
	}
	if pending, err := dataplan.RestorePending(run); err != nil || !pending {
		t.Fatal("看门狗无法识别中断待办", err)
	}
	stamp, err := strconv.ParseInt(owner[2], 10, 64)
	if err != nil || stamp <= 0 {
		t.Fatalf("锁时间无效 %q", owner[2])
	}
	return time.Unix(stamp+26, 0)
}

// 复用 ./bin/watchdog.sh 的 wd_restore_tc 所用命令，真实执行锁接管和 .working 消费。
// 此处验证重放器，不声称运行了完整的看门狗调度循环。
func labOfflineReplay(t *testing.T, parent context.Context, dir string) {
	t.Helper()
	idx, err := nlIfaceIndexByName("wlan2")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(parent, 80*time.Second)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, "sh", filepath.Join(dir, "bin", "tc_manager.sh"), "restore", "wlan2"))
	cmd.Env = append(os.Environ(), "HNC_IPT_IFACE=wlan2")
	rc, out := captureHelper(ctx, cmd, 80, 64<<10)
	want := fmt.Sprintf("RESTORE_VERIFY=verified iface=wlan2 ifindex=%d", idx)
	t.Logf("OFFLINE_REPLAY rc=%d %s", rc, out)
	if rc != 0 || lastLine(strings.TrimSpace(out)) != want || strings.Count(out, "RESTORE_VERIFY=") != 1 {
		t.Fatalf("重放未收到同代回执 %q", want)
	}
}

func labOfflineKernel(t *testing.T, ctx context.Context, applied bool) {
	t.Helper()
	for _, side := range []struct {
		dev  string
		rate uint64
	}{{"wlan2", 375000}, {"ifb0", 250000}} {
		idx, err := nlIfaceIndexByName(side.dev)
		if err != nil {
			t.Fatal(err)
		}
		if err = nlVerifyDeviceClass(idx, 5, applied, side.rate); err != nil {
			t.Fatalf("%s 目标队列不符 applied=%t err=%v", side.dev, applied, err)
		}
	}
	for _, family := range []string{"iptables", "ip6tables"} {
		args := []string{"-t", "mangle", "-S", "HNC_MARK"}
		if applied {
			args = []string{"-t", "mangle", "-C", "HNC_MARK", "-m", "mac", "--mac-source", labMAC, "-m", "mark",
				"--mark", "0x0/0xff0000", "-j", "MARK", "--set-xmark", "0x850000/0xff0000"}
		}
		out, err := exec.CommandContext(ctx, family, args...).CombinedOutput()
		// 独立来宾只有一个目标设备。撤销后 MAC、源与目标地址规则均须消失。
		if err != nil || !applied && bytes.Contains(out, []byte("-A HNC_MARK ")) {
			t.Fatalf("%s 标记不符 applied=%t err=%v %s", family, applied, err, out)
		}
	}
}

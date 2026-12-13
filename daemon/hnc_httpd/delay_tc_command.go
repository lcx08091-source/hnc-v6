package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

// 交互式双向 netem 涉及多次队列、过滤器和归属回读。让 HTTPD 持有同一把
// 跨进程锁并只借给本次受控子进程。命令超时或被取消时，先终止进程组并
// 等待回收，再按原目录与 owner 释放。不会缩短其他 TC 写入者的回收宽限。
func (d *delayChange) runTC(action string, values ...string) (int, string) {
	dir := d.dir
	if d.mid < 1 || d.mid > 99 || !isValidHotspotIfaceName(d.iface) {
		return 14, "设备标记或接口无效"
	}
	parent, done := httpCommands.acquire()
	defer done()
	if parent.Err() != nil {
		return 125, "command canceled"
	}
	release, err := acquireNativeDataplaneLock(dir, action)
	if err != nil {
		return 12, "TC_ACTION_BUSY=1"
	}
	defer release()
	if !d.ownerCurrent() {
		return 14, "设备编号、队列策略或接口已变化"
	}
	args := []string{action, d.iface, d.midString()}
	// 排队期间 DHCP 租约可能易主。只把此刻仍可核实的地址交给 TC。
	d.refreshIP()
	if d.plannedIP != "" && d.ip != "" && d.ip != d.plannedIP {
		return 14, "设备在线地址已变化，请按当前设备清单重试"
	}
	switch {
	case action == "set_delay" && len(values) == 4:
		args = append(args, values[0], values[1], values[2], d.ip, values[3])
	case action == "set_sqm" && len(values) == 1:
		args = append(args, values[0], d.ip)
	case action == "set_limit" && len(values) == 0:
		args = append(args, "0", "0", d.ip)
	case action == "remove" && len(values) == 0:
	default:
		return -1, "invalid queue command"
	}
	// 命令执行仍通过统一的进程组、环境白名单和输出大小限制。
	const budget = 20
	ctx, cancel := context.WithTimeout(parent, budget*time.Second)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, "sh", append([]string{filepath.Join(dir, "bin", "tc_manager.sh")}, args...)...))
	cmd.Env = hubAppendAndroidEnv("HNC_DIR="+dir, "HNC="+dir, "PATH="+hncExecPATH, "HNC_TC_LOCK_HELD="+strconv.Itoa(os.Getpid()))
	finish := laneShellExec.begin()
	rc, out := captureHelper(ctx, cmd, budget, 4096)
	if !d.ownerCurrent() {
		rc, out = 14, "操作期间设备编号、队列策略或接口已变化"
	}
	if rc != 0 {
		finish(fmt.Errorf("tc_manager.sh %s rc=%d", args[0], rc))
	} else {
		finish(nil)
	}
	return rc, out
}

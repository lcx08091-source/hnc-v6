package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	delayCommandSeconds  = 20 // 单步命令、后台重放和恢复最低可用时间
	delaySetSeconds      = 45
	delayClearSeconds    = 35
	delayRestoreSeconds  = 40
	delayBudgetExhausted = "本次操作剩余时间不足，未启动下一步队列变更。请刷新核对。"
)

// 仅供交互式主命令使用。额外时间由本轮剩余预算提供，不能挤占锁等待、
// 回收及至少一次补偿的窗口。后台重放、嵌套恢复和补偿仍用各自固定上限。
func (d *delayChange) queueActionBudget(base, ceiling int, unmark bool) int {
	if d.commandDeadline.IsZero() {
		return base
	}
	const pollSeconds = int((dpTCLockMaxRounds*dpLockPollInterval + time.Second - 1) / time.Second)
	reserve := delayCommandSeconds + 2 // 恢复旧叶或移除新类及脚本回收
	if unmark {
		reserve += execTimeoutSec + 2 // 还需撤销防火墙标记
	}
	left := int(time.Until(d.commandDeadline)/time.Second) - pollSeconds - 2 - reserve
	// 不降低既有单步下限，runTCWithin 在取锁前后均检查是否仍可启动。
	return min(ceiling, max(base, left))
}

// 首次 SQM 与弱网都要建立双向类与双栈过滤器。用同一上限，按本次
// 实际排队时间留出回收空间。撤标前还会独立检查编号写回所需的时间。
func (d *delayChange) firstQueueBudget(base int) int {
	return d.queueActionBudget(base, delaySetSeconds, true)
}

// 最后一个策略的清除需要核验两侧类、队列和过滤器均已撤销。
func (d *delayChange) removeLastQueue() (int, string) {
	return d.runTCWithin(d.queueActionBudget(delayCommandSeconds, delayClearSeconds, true), "remove")
}

// 交互式双向 netem 涉及多次队列、过滤器和归属回读。让 HTTPD 持有同一把
// 跨进程锁并只借给本次受控子进程。命令超时或被取消时，先终止进程组并
// 等待回收，再按原目录与 owner 释放。不会缩短其他 TC 写入者的回收宽限。
func (d *delayChange) runTC(action string, values ...string) (int, string) {
	return d.runTCWithin(delayCommandSeconds, action, values...)
}

func (d *delayChange) runTCWithin(budget int, action string, values ...string) (rc int, out string) {
	// rc=14 用于端口、锁和队列归属不再可信的情形。后续补偿不能按
	// 同名接口清理新主人的队列，保留槽位交给恢复流程重新核实。
	defer func() {
		if rc == 14 {
			d.queueUncertain = true
		}
	}()
	dir := d.dir
	if !macRE.MatchString(d.mac) || d.mid < 1 || d.mid > 99 || !isValidHotspotIfaceName(d.iface) {
		return 14, "设备标记或接口无效"
	}
	parent, done := httpCommands.acquire()
	defer done()
	if parent.Err() != nil {
		return 125, "command canceled"
	}
	if !d.canStartCommand(budget) {
		return 12, delayBudgetExhausted
	}
	op := action
	leaf := d.restoreIPv6
	if leaf != nil {
		if action != "set_delay" && action != "set_sqm" || leaf.limit < 1 || leaf.limit > v6IPv6MaxAddrs {
			return 14, "IPv6 恢复参数无效"
		}
		op = "restore_v6_leaf"
	}
	if err := d.awaitQueueSync(parent, budget); err != nil {
		return 125, "command canceled"
	}
	if !d.canStartCommand(budget) {
		return 12, delayBudgetExhausted
	}
	lease, err := acquireNativeDataplaneLease(dir, op)
	if err != nil {
		return 12, "TC_ACTION_BUSY=1"
	}
	defer lease.release()
	// 只允许原生恢复借用本轮已经核验的地址子集。脚本还会独立检查
	// 持锁者、同代快照、实时地址归属和两侧的实际过滤器。
	current := func() bool {
		return (leaf == nil || limitRootLive(dir, d.iface, leaf.ap) && limitRootLive(dir, "ifb0", leaf.ifb)) && lease.current()
	}
	if !d.ownerCurrent() {
		return 14, "设备编号、队列策略或接口已变化"
	}
	// remove 取得跨进程锁之前，应用策略可能刚在另一个下游发布。
	// 同一编号的标记是共享的，不能靠原来的 rules.json 快照排除接管。
	if action == "remove" && !d.commandDeadline.IsZero() && deviceHasApplicationOwner(d.dir, "", d.mac, d.mid, d.before) {
		d.releaseUncertain = true
		return 13, "设备应用策略已接管，未移除队列"
	}
	args := []string{action, d.iface, d.midString()}
	// 排队期间 DHCP 租约可能易主。只把此刻仍可核实的地址交给 TC。
	live, liveErr := readLimitLiveDevices(dir, d.iface, time.Now())
	mac := strings.ToLower(d.mac)
	d.ip = live[mac].IP
	if d.plannedIP != "" && d.ip != "" && d.ip != d.plannedIP {
		return 14, "设备在线地址已变化，请按当前设备清单重试"
	}
	ip := d.ip
	// 兼容脚本以空值保留未知的分类器，以 "-" 明确撤销旧 IPv4 匹配。
	// 新鲜名单不再确认地址时，不能把下一位 DHCP 租户的包送入旧队列。
	if ip == "" && liveErr == nil {
		if !d.commandDeadline.IsZero() {
			ip = "-"
		} else {
			// 多口重放可能在另一个下游获得同设备地址，共用 IFB。
			// 仅在当前口明确发现旧地址已易主时撤回旧匹配。
			old := asString(d.before["ip"])
			for other, client := range live {
				if other != mac && client.Online && client.IP != "" && (client.IP == d.plannedIP || client.IP == old) {
					ip = "-"
					break
				}
			}
		}
	}
	switch {
	case action == "set_delay" && len(values) == 4:
		args = append(args, values[0], values[1], values[2], ip, values[3])
	case action == "set_sqm" && len(values) == 1:
		args = append(args, values[0], ip)
	case action == "set_limit" && len(values) == 0:
		args = append(args, "0", "0", ip)
	case action == "remove" && len(values) == 0:
	default:
		return -1, "invalid queue command"
	}
	// 命令执行仍通过统一的进程组、环境白名单和输出大小限制。
	if !d.canStartCommand(budget) {
		return 12, delayBudgetExhausted
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(budget)*time.Second)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, "sh", append([]string{filepath.Join(dir, "bin", "tc_manager.sh")}, args...)...))
	cmd.Env = hubAppendAndroidEnv("HNC_DIR="+dir, "HNC="+dir, "PATH="+hncExecPATH, "HNC_TC_LOCK_HELD="+strconv.Itoa(os.Getpid()))
	if d.ifindex > 0 {
		cmd.Env = append(cmd.Env, "HNC_QUEUE_IFINDEX="+strconv.Itoa(d.ifindex))
	}
	if d.ifbIndex > 0 {
		cmd.Env = append(cmd.Env, "HNC_QUEUE_IFB_INDEX="+strconv.Itoa(d.ifbIndex))
	}
	// 全量恢复逐口重放。交互操作只入队一次，同时处理已核实同属该设备的其它下行叶子。
	if !d.commandDeadline.IsZero() && !d.newMID {
		cmd.Env = append(cmd.Env, "HNC_QUEUE_ALL=1")
	}
	if action == "set_delay" || action == "set_sqm" {
		cmd.Env = append(cmd.Env, "HNC_CLIENT_MAC="+mac)
	}
	if !current() {
		return 14, "队列操作前接口或锁已改变"
	}
	if leaf != nil {
		cmd.Env = append(cmd.Env, "HNC_V6_MAX_ADDRS="+strconv.Itoa(leaf.limit))
	}
	// 首次安装前在本轮 TC 租约内记录裸编号。进程即使在脚本写入后、
	// 配置提交前被杀，恢复端也能区分无策略的遗留队列和已提交的策略。
	if !d.commandDeadline.IsZero() && d.queueTicket == nil && (d.newMID || d.repairedMID) &&
		!d.old.active() && bareQueueFields(d.before) &&
		(action == "set_delay" && (values[0] != "0" || values[1] != "0" || values[2] != "0") ||
			action == "set_sqm" && values[0] == "on") {
		if d.recordQueueRepair(lease) != actionStepPending || !current() {
			return 14, "未能确认设备队列恢复记录，未执行队列命令"
		}
	}
	finish := laneShellExec.begin()
	rc, out = captureHelper(ctx, cmd, budget, 4096)
	if !current() || !d.ownerCurrent() {
		rc, out = 14, "操作期间设备编号、队列策略、接口或锁已变化"
	} else if rc == 0 && d.ifbIndex == 0 {
		// 建根可能带起新的 IFB。从本次成功下发到后续写回或撤销保持同代。
		d.ifbIndex = queueIfaceIndex("ifb0")
	}
	if rc != 0 {
		finish(fmt.Errorf("tc_manager.sh %s rc=%d", args[0], rc))
	} else {
		finish(nil)
	}
	return rc, out
}

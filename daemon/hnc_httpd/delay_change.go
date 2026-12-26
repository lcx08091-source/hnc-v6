package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

// HTTP 写操作已在 actionMu 内串行化。执行命令时另持 tc_action.lock。
// 应用成功到持久化之间不长持文件锁，所以提交和补偿前均复核设备归属。
type delayChange struct {
	dir, iface, mac, ip                 string
	mid                                 int
	newMID, repairedMID, unmarked       bool
	releaseByReadback, releaseUncertain bool
	releaseStarted, queueUncertain      bool
	queueTicket                         *limitRepairTicket
	before                              map[string]interface{}
	owners                              appOwners
	old                                 delayTarget
	oldMode                             string
	stateFile                           os.FileInfo
	stateIface, plannedIP               string
	ifindex, ifbIndex                   int
	commandDeadline                     time.Time
	waitedSync                          bool
	restoreIPv6                         *nativeIPv6Leaf
}

const queueResponseBudget = 120 * time.Second

// HTTP 从准备响应开始计时。锁仍最多等待 12 秒，没用完的等待时间可用于
// 首次建类。截止点不随探测、重试或清除延后，始终留出最后 12 秒收尾。
// 非 HTTP 直接调用沿用 96 秒，后台逐口重放仍有各自独立的时限。
type queueWindow struct{ started time.Time }

func startInteractiveDelayChange(dir, mac string) (*delayChange, actionResp) {
	return queueWindow{}.start(dir, mac)
}

func (window queueWindow) start(dir, mac string) (*delayChange, actionResp) {
	deadline := time.Now().Add(96 * time.Second)
	if !window.started.IsZero() {
		deadline = window.started.Add(queueResponseBudget - 12*time.Second)
	}
	d, resp := startDelayChange(dir, mac)
	if d != nil {
		d.commandDeadline = deadline
		if d.queueRepairOpen() {
			return nil, actionResp{Error: "tc_busy", Status: actionStatusFailed, Detail: "该设备上次操作仍待恢复，请在队列核验完成后重试。"}.withStep("slot_repair", actionStepPending)
		}
	}
	return d, resp
}

func (d *delayChange) canStartCommand(seconds int) bool {
	// 保留进程组和输出管道的回收时间。
	return d.commandDeadline.IsZero() || time.Until(d.commandDeadline) >= time.Duration(seconds+2)*time.Second
}

func startDelayChange(dir, mac string) (*delayChange, actionResp) {
	mac = strings.ToLower(mac)
	if !macRE.MatchString(mac) || isProtectedMAC(dir, mac) {
		return nil, actionResp{Error: "bad params", Detail: "invalid or protected mac"}
	}
	dm, _, err := rulesStore.limitDeviceAndSlot(dir, mac)
	if err != nil {
		return nil, actionResp{Error: "rules read failed", Detail: err.Error()}
	}
	owners, err := readAppOwners(dir)
	if err != nil {
		return nil, appOwnerConflict()
	}
	d := &delayChange{dir: dir, mac: mac, before: dm, owners: owners}
	d.old, err = savedDelayTarget(dm)
	if err != nil {
		return nil, actionResp{Error: "rules read failed", Detail: err.Error()}
	}
	d.oldMode, _ = delayDeviceStatus(dir, mac, dm)
	if d.oldMode == "none" {
		d.oldMode = anyToRuleString(dm["delay_apply_mode"])
	}
	if v := strings.TrimSpace(anyToRuleString(dm["mark_id"])); v != "" && v != "0" {
		mid, ok := atoiClamp(v, 1, 99)
		if !ok {
			return nil, actionResp{Error: "mid invalid", Detail: "mark_id must be 1..99"}
		}
		d.mid = mid
	}
	return d, actionResp{}
}

// 首次探测可能依次等待 tethering、旧版 connectivity 和 wifi（5+5+8 秒）。
// 给交互操作留出解析时间，沿用本次操作的截止点。查询和后台任务维持原时限。
const delayProbeSeconds = 22

func (d *delayChange) detectIface() actionResp {
	parent, done := httpCommands.acquire()
	defer done()
	const script = "device_detect.sh"
	seconds, limit := scriptExecutionLimits(script, "iface")
	if !d.commandDeadline.IsZero() {
		seconds = delayProbeSeconds
		if parent.Err() != nil {
			return actionResp{Error: "iface detect failed", Detail: "command canceled"}
		}
		if r := d.preflightQueue(seconds); r.Error != "" {
			return r
		}
		if _, err := d.batchDependency(); err != nil {
			return actionResp{Error: "rules.json write failed", Status: actionStatusFailed, Detail: "批量写入脚本不可用，未修改设备队列。"}
		}
	}
	rc, out := runBinWithLimits(parent, d.dir, script, []string{"iface"}, seconds, limit)
	if rc != 0 {
		return actionResp{Error: "iface detect failed", Detail: strings.TrimSpace(out)}
	}
	d.iface = strings.TrimSpace(out)
	if !isValidHotspotIfaceName(d.iface) {
		return actionResp{Error: "no hotspot iface", Detail: "热点接口不可用"}
	}
	return d.pinState(d.iface)
}

// 没有竞争时只读目录状态。已有占用时沿用实际写入的等待和过期回收协议，
// 成功即释放，避免跨探测、配置和打标持锁。写入前 runTCWithin 必须重新
// 取锁并复核队列、地址及接口归属，不能依赖这里的瞬时检查。
func (d *delayChange) preflightQueue(seconds int) actionResp {
	exhausted := actionResp{Error: "tc_busy", Status: actionStatusFailed, Detail: delayBudgetExhausted}
	if !d.canStartCommand(seconds) {
		return exhausted
	}
	run := filepath.Join(d.dir, "run")
	if _, err := os.Lstat(filepath.Join(run, "tc_action.lock")); os.IsNotExist(err) {
		if _, err := os.Lstat(filepath.Join(run, "lock", "gate")); os.IsNotExist(err) {
			return actionResp{}
		}
	}
	parent, done := httpCommands.acquire()
	defer done()
	if d.awaitQueueSync(parent, seconds) != nil || !d.canStartCommand(seconds) {
		return exhausted
	}
	release, err := acquireNativeDataplaneLock(d.dir, "queue_probe")
	if err != nil {
		return actionResp{Error: "tc_busy", Status: actionStatusFailed, Detail: "流量控制队列正在更新，请稍后重试。"}
	}
	release()
	if !d.canStartCommand(seconds) {
		return exhausted
	}
	return actionResp{}
}

// 多个下游共用主热点的生命周期。操作每个端口时单独记录端口代次。
func (d *delayChange) pinState(primary string) actionResp {
	d.stateIface = primary
	state := filepath.Join(d.dir, "run", "hnc_state")
	st, err := os.Lstat(state)
	if err == nil {
		if !st.Mode().IsRegular() || readHotspotIfaceName(d.dir) != d.stateIface {
			return actionResp{Error: "no hotspot iface", Detail: "热点接口已改变"}
		}
		d.stateFile = st
	} else if !os.IsNotExist(err) {
		return actionResp{Error: "iface detect failed", Detail: "热点状态不可读"}
	}
	d.bindPort(d.iface)
	return actionResp{}
}

func (d *delayChange) bindPort(iface string) {
	d.iface = iface
	d.ifindex = queueIfaceIndex(iface)
	// 多口重放共用同一 IFB，不能在切换下游时重新绑定已换代的上行。
	if d.ifbIndex == 0 {
		d.ifbIndex = queueIfaceIndex("ifb0")
	}
	d.refreshIP()
}

func (d *delayChange) refreshIP() {
	d.ip = currentClientIPv4(d.dir, d.iface, d.mac)
}

func (d *delayChange) midString() string { return strconv.Itoa(d.mid) }

// 首次分配还包含接口探测、配置提交和双栈打标。只有交互式设备策略
// 使用这些上限，不能扩大普通脚本、后台同步或整个 HTTP 请求的预算。
const (
	delayAllocateSeconds = 30
	delayMarkSeconds     = 24
	// 双栈撤标包含地址同步与删除后读回；仍从本次剩余时间扣除批量写回和回收。
	delayUnmarkSeconds = 36
)

// 计入脚本回收时间。如果后面仍需发队列命令，也保留该命令及其回收时间。
func (d *delayChange) markBudget(maxSeconds, nextSeconds int) int {
	if d.commandDeadline.IsZero() {
		return execTimeoutSec
	}
	available := int(time.Until(d.commandDeadline)/time.Second) - 2
	if nextSeconds > 0 {
		available -= nextSeconds + 2
	}
	if available < execTimeoutSec {
		return 0
	}
	return min(maxSeconds, available)
}

func (d *delayChange) iptables(action string) error {
	return d.iptablesBefore(action, 0)
}

func (d *delayChange) iptablesBefore(action string, nextSeconds int) error {
	if action != "mark" && action != "unmark" {
		return errors.New("设备打标操作无效")
	}
	if action == "mark" && d.markBudget(delayMarkSeconds, nextSeconds) == 0 {
		return errors.New("剩余时间不足，未执行打标变更")
	}
	d.refreshIP()
	// remove 可能等待数十秒。应用分流可在此期间单独发布持有记录，
	// 不改变 rules.json。设备标记跨下游共用，撤标前检查所有接口。
	if action == "unmark" && deviceHasApplicationOwner(d.dir, "", d.mac, d.mid, d.before) {
		d.releaseUncertain = true
		return errors.New("撤标前应用归属已变化或无法核实，已保留设备标记。")
	}
	if !d.ownsMark(action == "unmark") {
		if action == "unmark" {
			d.releaseUncertain = true
		}
		return errors.New("设备编号、黑名单或接口已变化")
	}
	if action == "unmark" {
		// 归属检查必须先于预算拒绝，以免按已被接管的编号执行补偿。
		// 撤标不能消耗释放编号所需的最小提交窗口。
		delegated, err := d.batchDependency()
		if err != nil {
			return err
		}
		if delegated {
			base, _ := scriptExecutionLimits("json_set_batch.sh", "release-device")
			nextSeconds = max(nextSeconds, base)
		}
	}
	parent, done := httpCommands.acquire()
	defer done()
	ceiling := delayMarkSeconds
	if action == "unmark" {
		ceiling = delayUnmarkSeconds
	}
	seconds := d.markBudget(ceiling, nextSeconds)
	if seconds == 0 || parent.Err() != nil {
		return errors.New("命令已取消或剩余时间不足，未执行打标变更")
	}
	if action == "unmark" {
		// 发出写入后即使回执丢失，也可能需要按旧归属补回。
		d.unmarked = true
	}
	ip := d.ip
	if ip == "" {
		ip = "-"
	}
	args := []string{action, ip, d.mac, d.midString()}
	_, limit := scriptExecutionLimits("iptables_manager.sh", args...)
	if rc, out := runBinWithLimits(parent, d.dir, "iptables_manager.sh", args, seconds, limit); rc != 0 {
		return fmt.Errorf("%s failed (rc=%d) %s", action, rc, strings.TrimSpace(out))
	}
	return nil
}

// 通用 AllocMarkID 允许复用已有编号。这里在同一次规则事务内确认
// 目标仍未分配，防止把探测期间由别人创建的编号当成自己的补偿对象。
func (d *delayChange) claimFirstMark() (int, error) {
	if d.mid != 0 {
		return 0, errLimitChanged
	}
	var mid int
	err := rulesStore.Mutate(d.dir, func(root map[string]any) error {
		dm, _, err := inspectDeviceSlots(root, d.mac)
		if err != nil {
			return err
		}
		if !d.stillOwns(dm) {
			return errLimitChanged
		}
		mid, err = allocMarkIDFromRootLocked(d.dir, root, d.mac)
		return err
	})
	if err != nil {
		return 0, err
	}
	return mid, nil
}

// 取得编号不代表内核已生效。首次与恢复都重新确认同一份规则中的归属和封禁状态。
func (d *delayChange) applyNativeMark() error {
	root, err := readControlRules(d.dir, nil)
	if err != nil || !d.ownsMarkIn(root, false) {
		return errors.New("无法确认打标前的设备编号或接口归属")
	}
	d.refreshIP()
	return applyDeviceFirewallAtomic(d.dir, d.iface, d.mac, d.ip, d.mid, true, rmacBlacklistedMACSet(root)[d.mac])
}

// 编号写盘后若进程被中断，队列计划尚未生成。仅有编号不能证明已打标。
// 对未被策略使用的旧编号先幂等恢复，并保持 newMID=false，后续失败不能释放旧编号。
func (d *delayChange) repairUnusedMark(nextSeconds int) actionResp {
	if d.old.active() || d.owners.needsMark(d.mac, d.mid, d.before) ||
		d.owners.holds(d.iface, d.mac, d.mid, d.before) || anyToRuleBool(d.before["limit_enabled"]) ||
		anyToRuleBool(d.before["sqm_enabled"]) || anyToRuleBool(d.before["limit_pending_sync"]) {
		return actionResp{}
	}
	// 复用旧编号走完整的 set_delay 窗口，首次新建才使用较短的窗口。
	if nextSeconds == delayClearSeconds {
		nextSeconds = delaySetSeconds
	}
	if r := d.preflightQueue(execTimeoutSec + 2 + nextSeconds); r.Error != "" {
		return r
	}
	available := func() bool {
		owners, err := readAppOwners(d.dir)
		return err == nil && !owners.holds(d.iface, d.mac, d.mid, d.before) && d.ownerCurrent()
	}
	if !available() {
		return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: "设备编号、队列策略或接口已变化，请刷新后重试。"}
	}
	var err error
	if useNativeDataplane(d.dir) {
		err = d.applyNativeMark()
	} else {
		err = d.iptablesBefore("mark", nextSeconds)
	}
	if err == nil && available() {
		d.repairedMID = true
		return actionResp{}
	}
	r := actionResp{Error: "mid assign failed", Status: actionStatusPartial, Detail: "旧设备编号的打标结果或归属尚未确认，未更新队列。"}
	if err != nil {
		r.Detail += " " + err.Error()
	}
	if err := markLimitRepair(d.dir); err != nil {
		r.Detail += " 无法记录待同步状态，请手动核验队列。"
	}
	return r.withStep("firewall", actionStepFailed)
}

func (d *delayChange) allocate(nextSeconds int) actionResp {
	if d.mid > 0 {
		return d.repairUnusedMark(nextSeconds)
	}
	// 探测期间可能有新写者。分配首个标记前为打标和首条队列命令预留时间。
	if r := d.preflightQueue(execTimeoutSec + 2 + nextSeconds); r.Error != "" {
		return r
	}
	changed := actionResp{Error: "conflict", Status: actionStatusFailed, Detail: "设备标记、队列策略或热点接口已变化，请刷新后重试。"}
	if !useNativeDataplane(d.dir) {
		dm, _, err := rulesStore.limitDeviceAndSlot(d.dir, d.mac)
		if err != nil || !d.stillOwns(dm) {
			return changed
		}
		parent, done := httpCommands.acquire()
		defer done()
		seconds := d.markBudget(delayAllocateSeconds, nextSeconds)
		if seconds == 0 || parent.Err() != nil {
			return actionResp{Error: "tc_busy", Status: actionStatusFailed, Detail: delayBudgetExhausted}
		}
		args := []string{"alloc_mid", d.mac, "--new-only"}
		_, limit := scriptExecutionLimits("apply_device_rule.sh", args...)
		rc, out := runBinWithLimits(parent, d.dir, "apply_device_rule.sh", args, seconds, limit)
		if rc == 14 {
			return changed
		}
		out = strings.TrimSpace(out)
		mid, valid := atoiClamp(out, 1, 99)
		if rc != 0 || !valid {
			r := actionResp{Error: "mid assign failed", Detail: out}
			// 只有脚本确认本次创建且打标失败，才可尝试撤回；releaseNew
			// 仍会核验接口、规则和其他使用者。普通错误正文不能证明归属。
			if n, ok := atoiClamp(strings.TrimPrefix(out, "new_mark_failed="), 1, 99); rc == 15 && ok && out == "new_mark_failed="+strconv.Itoa(n) {
				d.mid, d.newMID = n, true
				r.Detail = "首次分配设备编号后打标失败。"
				return d.releaseNew(r, false)
			}
			// 命令可能在写盘后被中断。未知的编号只能留给后续恢复。
			dm, _, err := rulesStore.limitDeviceAndSlot(d.dir, d.mac)
			if err != nil || anyToRuleInt(dm["mark_id"]) != 0 {
				r.Detail += " 设备编号归属未核实，未尝试删除。"
				if err := markLimitRepair(d.dir); err != nil {
					log.Printf("打标恢复标志写入失败: %v", err)
					r.Detail += " 无法记录待同步状态，请手动核验队列。"
				}
				return r.withStatus(actionStatusPartial).withStep("rollback", actionStepFailed)
			}
			return r
		}
		d.mid, d.newMID = mid, true
		return actionResp{}
	}
	mid, err := d.claimFirstMark()
	if errors.Is(err, errLimitChanged) {
		return changed
	}
	if err != nil {
		return actionResp{Error: "mid assign failed", Detail: err.Error()}
	}
	d.mid, d.newMID = mid, true
	if err = d.applyNativeMark(); err != nil {
		r := actionResp{Error: "mid assign failed", Detail: err.Error()}
		return d.releaseNew(r, false)
	}
	return actionResp{}
}

func (d *delayChange) sameGeneration() bool {
	if d.iface == "" {
		return true
	}
	if d.stateFile == nil && d.stateIface != "" {
		if _, e := os.Lstat(filepath.Join(d.dir, "run", "hnc_state")); !os.IsNotExist(e) {
			return false
		}
	}
	if d.stateFile != nil {
		st, err := os.Lstat(filepath.Join(d.dir, "run", "hnc_state"))
		if err != nil || !st.Mode().IsRegular() || !os.SameFile(st, d.stateFile) || !st.ModTime().Equal(d.stateFile.ModTime()) || readHotspotIfaceName(d.dir) != d.stateIface {
			return false
		}
	}
	return (d.ifindex == 0 || queueIfaceIndex(d.iface) == d.ifindex) &&
		(d.ifbIndex == 0 || queueIfaceIndex("ifb0") == d.ifbIndex)
}

func (d *delayChange) stillOwns(dm map[string]interface{}) bool {
	if !d.sameGeneration() {
		return false
	}
	for _, key := range []string{"limit_enabled", "app_qos", "sqm_enabled"} {
		if anyToRuleBool(dm[key]) != anyToRuleBool(d.before[key]) {
			return false
		}
	}
	t, err := savedDelayTarget(dm)
	return err == nil && t == d.old && anyToRuleInt(dm["mark_id"]) == d.mid
}

// 不能先持有 TC 锁再进入配置自动修复。只读最新普通文件，拒绝重复
// MAC、共享编号、清单损坏及在途策略变更，避免对接管设备执行清除。
func (d *delayChange) ownerCurrent() bool {
	return d.ownsMark(false)
}

func (d *delayChange) ownsMark(unmark bool) bool {
	root, err := readControlRules(d.dir, nil)
	return err == nil && d.ownsMarkIn(root, unmark)
}

func (d *delayChange) ownsMarkIn(root map[string]any, unmark bool) bool {
	if d.queueRepairOpen() || !ruleSnapshotAvailable(root) || (unmark && rmacBlacklistedMACSet(root)[d.mac]) {
		return false
	}
	dm, _, err := inspectDeviceSlots(root, d.mac)
	return err == nil && dm != nil && d.mid > 0 && d.stillOwns(dm)
}

// 兼容脚本必须一次批量提交，不能回落到逐字段写。分别在探测前、
// 撤标前和实际提交前核验，避免已知无法持久化时仍修改内核状态。
func (d *delayChange) batchDependency() (bool, error) {
	if !shouldDelegateJSONSetStub(d.dir) {
		return false, nil
	}
	st, err := os.Lstat(filepath.Join(d.dir, "bin", "json_set_batch.sh"))
	if err != nil {
		return true, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return true, errors.New("批量写入脚本不可用")
	}
	return true, nil
}

// 交互式批量提交可能包含 7 个字段、同步文件和清理备份。命令窗口内
// 留 1 秒处理结果，末尾 12 秒供进程回收、锁内读回和 IPC 通知（2+3+5+2）。
func (d *delayChange) batchSeconds(base int) int {
	if d.commandDeadline.IsZero() {
		return base
	}
	available := int(time.Until(d.commandDeadline)/time.Second) - 1
	if available < base {
		return 0
	}
	return min(24, available)
}

func (d *delayChange) runBatch(args []string) (int, string) {
	const script = "json_set_batch.sh"
	parent, done := httpCommands.acquire()
	defer done()
	seconds, limit := scriptExecutionLimits(script, args...)
	seconds = d.batchSeconds(seconds)
	if seconds == 0 || parent.Err() != nil {
		return 125, "提交前操作已取消或超时"
	}
	if d.unmarked {
		d.releaseStarted = true
	}
	return runBinWithLimits(parent, d.dir, script, args, seconds, limit)
}

// release-device 在原子替换后仍须清理，期间丢失回执不能再发一次删除。
// 只在取得跨进程写锁后比对完整快照。锁内不调用会修复配置的规则存储。
func (d *delayChange) confirmRelease(before, fields map[string]any, timedOut bool) error {
	if timedOut {
		// 不能据可能尚未提交的快照重放旧策略，先取得与写入端相同的锁。
		d.releaseUncertain = true
		unlock, err := acquireCrossProcJSONLock(d.dir)
		if err != nil {
			return err
		}
		defer unlock()
	}
	after, err := readControlRules(d.dir, nil)
	if err != nil || !ruleSnapshotAvailable(after) || !d.sameGeneration() {
		return errors.New("无法核实设备编号释放")
	}
	dm, used, err := inspectDeviceSlots(after, d.mac)
	if err != nil || dm == nil || rmacBlacklistedMACSet(after)[d.mac] {
		return errors.New("设备编号归属不明确")
	}
	owners, err := readAppOwners(d.dir)
	if err != nil || owners.holds("", d.mac, d.mid, dm) || !d.sameGeneration() {
		d.releaseUncertain = true
		return errors.New("设备编号释放时应用或接口归属已变化")
	}
	if timedOut && reflect.DeepEqual(before, after) && d.stillOwns(dm) {
		// 原样未提交，调用方可以按原策略走补偿。
		d.releaseUncertain = false
		return errors.New("释放命令未提交")
	}
	if used[d.mid] || owners.needsMark(d.mac, d.mid, dm) {
		return errors.New("设备编号归属不明确")
	}
	// before 由本次读取的字节单独解码，未与缓存共享。
	expected, _, err := inspectDeviceSlots(before, d.mac)
	if err != nil || expected == nil {
		return errors.New("原设备编号归属不明确")
	}
	for k, v := range fields {
		expected[k] = coerceAutoString(anyToRuleString(v))
		if !reflect.DeepEqual(dm[k], expected[k]) {
			return fmt.Errorf("设备字段 %s 写后核验失败", k)
		}
	}
	if timedOut && (!reflect.DeepEqual(before, after) || !d.sameGeneration()) {
		return errors.New("设备编号释放后规则或归属已变化")
	}
	d.releaseUncertain = false
	return nil
}

func (d *delayChange) releaseResult(r actionResp) actionResp {
	if d.releaseByReadback && r.OK {
		r.Detail = "写入命令超时，已核实设备编号和策略均已释放。"
		return r.withStep("readback", actionStepVerified)
	}
	return r
}

// 普通脚本写入只接受 1..99。撤销最后一个策略需要同时清零编号，
// 在脚本持有 JSON 锁后再核对原始文件摘要和唯一持有者，防止检查与写入之间换主。
func (d *delayChange) releaseScriptFields(fields map[string]any) error {
	b, err := readControlRulesBytes(d.dir, nil)
	if err != nil {
		return err
	}
	root, err := decodeControlRules(b)
	if err != nil || !d.ownsMarkIn(root, true) || anyToRuleString(fields["mark_id"]) != "0" {
		return errors.New("设备标记已变化")
	}
	if deviceHasApplicationOwner(d.dir, "", d.mac, d.mid, d.before) {
		d.releaseUncertain = true
		return errors.New("设备应用策略已变化，保留编号")
	}
	args := []string{"release-device", d.mac, d.midString(), fmt.Sprintf("%x", sha256.Sum256(b)), "mark_id", "0"}
	var keys []string
	for k := range fields {
		if k != "mark_id" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, k, anyToRuleString(fields[k]))
	}
	rc, out := d.runBatch(args)
	rulesStore.Invalidate(d.dir)
	if rc != 0 && rc != 124 {
		return fmt.Errorf("设备编号释放失败 (rc=%d): %s", rc, strings.TrimSpace(out))
	}
	if err := d.confirmRelease(root, fields, rc == 124); err != nil {
		if rc == 124 {
			return fmt.Errorf("设备编号释放超时，读回失败: %w", err)
		}
		return err
	}
	if rc == 124 {
		d.releaseByReadback = true
		log.Printf("设备编号释放命令超时，完整配置读回已确认")
	}
	return nil
}

func (d *delayChange) writeFields(fields map[string]interface{}) error {
	if d.queueRepairOpen() {
		if d.unmarked {
			d.releaseUncertain = true
		}
		return errors.New("该设备有尚未完成的队列恢复记录")
	}
	delegated, err := d.batchDependency()
	if err != nil {
		return err
	}
	if delegated {
		if d.unmarked {
			return d.releaseScriptFields(fields)
		}
		dm, _, err := rulesStore.limitDeviceAndSlot(d.dir, d.mac)
		if err != nil {
			return err
		}
		if !d.stillOwns(dm) || d.queueRepairOpen() {
			return errors.New("设备配置已变化")
		}
		return rulesStore.setDeviceBatch(d.dir, d.mac, fields, d.runBatch)
	}
	return rulesStore.Mutate(d.dir, func(root map[string]interface{}) error {
		dm, _, err := inspectDeviceSlots(root, d.mac)
		if err != nil || d.queueRepairOpen() || !d.stillOwns(dm) || d.unmarked && rmacBlacklistedMACSet(root)[d.mac] {
			return errors.New("设备配置已变化")
		}
		if d.unmarked && deviceHasApplicationOwner(d.dir, "", d.mac, d.mid, dm) {
			d.releaseUncertain = true
			return errors.New("设备应用策略已变化，保留编号")
		}
		dm, _ = getOrEnsureDeviceEntryLocked(root, d.mac, true)
		if dm == nil {
			return errors.New("设备配置已变化")
		}
		if d.unmarked {
			d.releaseStarted = true
		}
		for key, v := range fields {
			dm[key] = v
		}
		return nil
	})
}

func (d *delayChange) delayFields(t delayTarget, mode string) map[string]any {
	fields := map[string]interface{}{
		"delay_enabled": t.active(), "delay_ms": t.delay, "jitter_ms": t.jitter,
		"loss_pct": json.Number(t.lossString()), "delay_apply_mode": mode, "delay_pending_sync": false,
	}
	if d.unmarked {
		fields["mark_id"] = 0
	}
	return fields
}

// 编号可能已经换主。只通知全局恢复，不能覆盖接管者的 tc_delay_<mid>。
func (d *delayChange) releasePending(r actionResp) actionResp {
	r.OK = false
	r = r.withStatus(actionStatusPartial).withStep("rollback", actionStepFailed)
	if err := markLimitRepair(d.dir); err != nil {
		log.Printf("无法标记设备策略待同步: %v", err)
		r.Detail += " 无法记录待同步状态，请手动核验队列。"
		return r.withStep("repair", actionStepFailed)
	}
	return r.withStep("repair", actionStepPending)
}

func (d *delayChange) pending(r actionResp) actionResp {
	if d.releaseUncertain {
		// 释放方仍可能提交，不能以旧编号写本地标志、重打标或恢复队列。
		r.Detail += " 编号归属尚未确认，未按旧编号回放。"
		if !d.unmarked {
			r = r.withStep("unmark", actionStepSkipped)
		}
		return d.queueRepairResult(r, false)
	}
	if d.mid > 0 && d.old.active() && !d.newMID && !d.repairedMID {
		// 只有仍受本次操作管理的旧弱网目标才有本地回执。写前取得
		// 与队列共用的锁，不能从旧配置推断应用没有接管。
		lease, err := acquireNativeDataplaneLease(d.dir, "delay_pending")
		if err == nil {
			defer lease.release()
			if d.ownsMark(true) && !deviceHasApplicationOwner(d.dir, "", d.mac, d.mid, d.before) && lease.current() {
				record := fmt.Sprintf("%s - %d %d %s pending\n", d.iface, d.old.delay, d.old.jitter, d.old.lossString())
				path := filepath.Join(d.dir, "run", "tc_delay_"+d.midString())
				if e := writeFileAtomicWithPerm(path, []byte(record), 0600); e != nil {
					log.Printf("弱网恢复标志写入失败: %v", e)
					r.Detail += " 无法记录设备弱网状态，请手动核验。"
				}
			}
		}
	}
	r.Detail += " 队列结果尚未确认，请核验设备状态。"
	return d.queueRepairResult(r, true)
}

// 只回收本次新建且无人共用的标记。不删除已被其他策略接管的类。
func (d *delayChange) releaseNew(r actionResp, removeClass bool) actionResp {
	if !d.newMID {
		return r
	}
	incomplete := func(step, label string, started bool) actionResp {
		state, reason := actionStepSkipped, "未启动"
		if started {
			state, reason = actionStepFailed, "结果未核实"
		}
		r.Detail += " 补偿时" + label + reason + "，请核对设备状态。"
		return d.queueRepairResult(r.withStep(step, state), step != "release")
	}
	dm, ok, err := rulesStore.limitDeviceAndSlot(d.dir, d.mac)
	if err != nil || !ok || !d.stillOwns(dm) ||
		anyToRuleBool(dm["limit_enabled"]) || deviceHasSecondaryQdiscOwner(d.dir, "", d.mac, d.mid, dm) ||
		rulesStore.IsBlacklisted(d.dir, d.mac) {
		if removeClass {
			return incomplete("remove", "移除设备队列", false)
		}
		return incomplete("unmark", "撤销设备标记", false)
	}
	if removeClass {
		if rc, out := d.runTC("remove"); rc != 0 || !delayRateCleared(out, false) {
			return incomplete("remove", "移除设备队列", rc != 11 && rc != 12)
		}
	}
	if err := d.iptables("unmark"); err != nil {
		return incomplete("unmark", "撤销设备标记", d.unmarked)
	}
	// 只有本次创建、已完成队列补偿并撤标的槽位可以清票。清号一旦提交，
	// 此编号可能立即被其他 MAC 复用，不能再让旧票指向它。
	if !d.completeQueueRepair(nil) {
		return d.queueRepairResult(r.withStep("release", actionStepSkipped), true)
	}
	if err := d.writeFields(map[string]interface{}{"mark_id": 0}); err != nil {
		return incomplete("release", "写回设备编号", d.releaseStarted)
	}
	return r.withStep("rollback", actionStepCompensated)
}

func (d *delayChange) apply(t delayTarget, budget int) (int, string) {
	if !d.sameGeneration() {
		return 14, "热点接口已重建"
	}
	return d.runTCWithin(budget, "set_delay", strconv.Itoa(t.delay), strconv.Itoa(t.jitter), t.lossString(), "strict")
}

// 恢复也是完整的双向安装。只在本次剩余时间内扩展，不提高响应时限。
// 若还要重挂 SQM，先留出一条命令及回收时间。低于最短窗口交给 pending。
func (d *delayChange) restoreBudget(needSQM bool) int {
	if d.commandDeadline.IsZero() {
		return delayCommandSeconds
	}
	available := int(time.Until(d.commandDeadline)/time.Second) - 3
	if needSQM {
		available -= delayCommandSeconds + 2
	}
	if available < delayCommandSeconds {
		return 0
	}
	return min(available, delayRestoreSeconds)
}

// 旧目标仍归本 MAC 时才回放。部分恢复和收据丢失保留待同步标志，
// 无法证明写入前状态已复原时不向客户端宣称回滚成功。
func (d *delayChange) compensate(r actionResp) actionResp {
	if d.releaseUncertain || d.queueUncertain {
		return d.pending(r)
	}
	r.Status = actionStatusFailed
	if d.newMID && !d.old.active() {
		return d.releaseNew(r, true)
	}
	dm, _, err := rulesStore.limitDeviceAndSlot(d.dir, d.mac)
	if err != nil || !d.stillOwns(dm) {
		return d.pending(r)
	}
	d.refreshIP()
	if d.unmarked && d.iptables("mark") != nil {
		return d.pending(r)
	}
	needSQM := !d.old.active() && anyToRuleBool(dm["sqm_enabled"])
	budget := d.restoreBudget(needSQM)
	if budget == 0 {
		return d.pending(r)
	}
	rc, out := d.apply(d.old, budget)
	mode, verified := delayReceipt(out)
	if rc != 0 || !verified || !d.sameGeneration() || (d.old.active() && mode != "full" && !(mode == "egress_only" && d.oldMode == "egress_only")) ||
		(!d.old.active() && (mode != "none" || !verified)) {
		return d.pending(r)
	}
	if needSQM {
		if sqm := d.applySQM(true); !sqm.OK || sqm.Status == actionStatusPartial {
			return d.pending(r)
		}
	}
	return d.failedQueueResult(r.withStep("rollback", actionStepCompensated), true)
}

func (d *delayChange) failTC(kind string, rc int, out string) actionResp {
	r := delayTCFailure(kind, rc, out)
	// 超时不等于未执行。即使模式已写入运行目录，也必须恢复并核验
	// 持久化的上一份策略；新策略不能在丢失回执后被视为成功。
	if rc == 124 || rc == 75 {
		return d.compensate(r)
	}
	if rc == 14 || rc == 125 || rc < 0 {
		return d.pending(r)
	}
	if delayRollbackReceipt(out) && d.sameGeneration() {
		r = r.withStep("rollback", actionStepCompensated)
	}
	if d.newMID && rc != 13 {
		return d.releaseNew(r, rc != 11 && rc != 12 && rc != 66)
	}
	return d.failedQueueResult(r, rc == 11 || rc == 12 || rc == 66 || r.stepState("rollback") == actionStepCompensated)
}

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// hnc08_limit_compensate_test.go — HNC-08: 单设备限速中途失败后的补偿 / 读回核验 / 待修复语义。
//
// 覆盖验收用例:
//   HNC-08-1 旧值 10/2 → 改 20/5: 下行成功、上行失败(Shell 回退也失败) → 旧值恢复, 禁止静默成功
//   HNC-08-2 新增设备 / 已有设备、方向改零、IFB 删除失败、police 清除失败、共享子树
//   HNC-08-3 补偿期间接口变化不得改新接口; 回退成功需读回核验; 不得重复执行旧补偿

const (
	hnc08MAC   = "aa:bb:cc:dd:ee:08"
	hnc08IP    = "192.168.43.88"
	hnc08Iface = "wlan2"
	hnc08Down  = 11
	hnc08Up    = 12
	hnc08NewIf = 21
)

type hnc08Call struct {
	Ifidx int
	Minor uint16
	Rate  uint64
	Dir   string
}

// hnc08Kernel 假内核: 记录每次 upsert / delete, 并可按 ifindex 或按调用序号注入失败。
type hnc08Kernel struct {
	mu         sync.Mutex
	rates      map[int]map[uint16]uint64
	uplinkV4   map[uint16]string
	uplinkV6   map[uint16][]string
	downlinkV6 map[uint16][]string
	idx        map[string]int
	upsertErr  map[int]error
	delErr     map[int]error
	dumpErr    map[int]error
	upsertHook func(n int, c hnc08Call) error
	delHook    func(n int, c hnc08Call) error
	upserts    []hnc08Call
	deletes    []hnc08Call
}

func newHNC08Kernel() *hnc08Kernel {
	return &hnc08Kernel{
		uplinkV4: map[uint16]string{}, uplinkV6: map[uint16][]string{}, downlinkV6: map[uint16][]string{},
		rates: map[int]map[uint16]uint64{
			hnc08Down: {1: DefaultHTBRootRateBps},
			hnc08Up:   {1: DefaultHTBRootRateBps},
		},
		idx:       map[string]int{hnc08Iface: hnc08Down, "ifb0": hnc08Up},
		upsertErr: map[int]error{},
		delErr:    map[int]error{},
		dumpErr:   map[int]error{},
	}
}

func (k *hnc08Kernel) put(ifidx int, minor uint16, bps uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.rates[ifidx] == nil {
		k.rates[ifidx] = map[uint16]uint64{}
	}
	k.rates[ifidx][minor] = bps
}

func (k *hnc08Kernel) rate(ifidx int, minor uint16) (uint64, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.rates[ifidx][minor]
	return v, ok
}

func (k *hnc08Kernel) resolve(name string) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if idx, ok := k.idx[name]; ok && idx > 0 {
		return idx, nil
	}
	return 0, errors.New("no such device: " + name)
}

func (k *hnc08Kernel) dump(ifidx int) (map[string]HTBClassStat, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.dumpErr[ifidx]; err != nil {
		return nil, err
	}
	out := make(map[string]HTBClassStat, len(k.rates[ifidx]))
	for minor, rate := range k.rates[ifidx] {
		id := fmt.Sprintf("1:%x", minor)
		out[id] = HTBClassStat{ClassID: id, RateBps: rate, CeilBps: rate}
	}
	return out, nil
}

func (k *hnc08Kernel) upsert(_ string, ifidx int, minor uint16, rateBps, _ uint64, _, _, _, _, _ uint32, ip string, isUplink bool) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	dir := "down"
	if isUplink {
		dir = "up"
	}
	c := hnc08Call{Ifidx: ifidx, Minor: minor, Rate: rateBps, Dir: dir}
	k.upserts = append(k.upserts, c)
	if k.upsertHook != nil {
		if err := k.upsertHook(len(k.upserts), c); err != nil {
			return err
		}
	}
	if err := k.upsertErr[ifidx]; err != nil {
		return err
	}
	if k.rates[ifidx] == nil {
		k.rates[ifidx] = map[uint16]uint64{}
	}
	k.rates[ifidx][minor] = rateBps
	if isUplink {
		k.uplinkV4[minor] = ip
	}
	return nil
}

func (k *hnc08Kernel) del(_ string, ifidx int, minor uint16, _, _ uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	c := hnc08Call{Ifidx: ifidx, Minor: minor}
	k.deletes = append(k.deletes, c)
	if k.delHook != nil {
		if err := k.delHook(len(k.deletes), c); err != nil {
			return err
		}
	}
	if err := k.delErr[ifidx]; err != nil {
		return err
	}
	delete(k.rates[ifidx], minor)
	if ifidx == k.idx["ifb0"] {
		delete(k.uplinkV4, minor)
		delete(k.uplinkV6, minor)
	} else if ifidx == k.idx[hnc08Iface] {
		delete(k.downlinkV6, minor)
	}
	return nil
}

// countUpserts / countDeletes: ifidx <= 0 表示统计全部调用。
func (k *hnc08Kernel) countUpserts(ifidx int) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, c := range k.upserts {
		if ifidx <= 0 || c.Ifidx == ifidx {
			n++
		}
	}
	return n
}

func (k *hnc08Kernel) countDeletes(ifidx int) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, c := range k.deletes {
		if ifidx <= 0 || c.Ifidx == ifidx {
			n++
		}
	}
	return n
}

func (k *hnc08Kernel) lastUpsert() hnc08Call {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.upserts) == 0 {
		return hnc08Call{}
	}
	return k.upserts[len(k.upserts)-1]
}

// hnc08Install 安装假内核替身, 并在用例结束后恢复全部全局函数变量。
func mockLimitLink(t *testing.T, idx, ifb int) {
	t.Helper()
	owner, link, ingress, v6, ipt := nlLimitRootOwnedFn, nlLimitLinkUpFn, nlReadIngressFiltersFn, nativeCollectDevIPv6Fn, nativeIptCmdRunner
	t.Cleanup(func() {
		nlLimitRootOwnedFn, nlLimitLinkUpFn, nlReadIngressFiltersFn, nativeCollectDevIPv6Fn, nativeIptCmdRunner = owner, link, ingress, v6, ipt
	})
	nlLimitRootOwnedFn = func(_, name string, i int) bool { return (name == "ifb0" && i == ifb) || (name != "ifb0" && i == idx) }
	nlLimitLinkUpFn = func(i int) bool { return i == ifb }
	nlReadIngressFiltersFn = func(i int) ([]tcIngressFilter, error) {
		if i != idx {
			return nil, errors.New("unknown mock link")
		}
		if ifb <= 0 {
			return nil, nil
		}
		return []tcIngressFilter{{priority: 2, protocol: rtnlEthPAll, redirect: ifb, kind: "matchall"}}, nil
	}
	nativeCollectDevIPv6Fn = func(string, string, string) []string { return nil }
	nativeIptCmdRunner = func(string, ...string) (string, error) { return "", nil }
}

func hnc08Install(t *testing.T, k *hnc08Kernel) {
	t.Helper()
	mockLimitLink(t, hnc08Down, k.idx["ifb0"])
	k.installUplinkFilters(t)
	t.Setenv("HNC_TEST_MODE", "1")
	origResolve := nlResolveIfaceIndexFn
	origDump := nlDumpClassesForRuleFn
	origEnsureFW := nlEnsureFWBaseHooksFn
	origUpsert := nlUpsertDevHTBFn
	origDel := nlDeleteDevHTBFn
	origPipeFW := nlPipeFirewallOnlyFn
	origOpen := nlOpenRuleSocketFn
	origSendAck := nlSendSingleRtnlAckFn
	origApplyPolice := applyNativeIngressPoliceFn
	origClearPolice := clearNativeIngressPoliceFn
	t.Cleanup(func() {
		nlResolveIfaceIndexFn = origResolve
		nlDumpClassesForRuleFn = origDump
		nlEnsureFWBaseHooksFn = origEnsureFW
		nlUpsertDevHTBFn = origUpsert
		nlDeleteDevHTBFn = origDel
		nlPipeFirewallOnlyFn = origPipeFW
		nlOpenRuleSocketFn = origOpen
		nlSendSingleRtnlAckFn = origSendAck
		applyNativeIngressPoliceFn = origApplyPolice
		clearNativeIngressPoliceFn = origClearPolice
	})
	nlResolveIfaceIndexFn = k.resolve
	nlDumpClassesForRuleFn = k.dump
	nlEnsureFWBaseHooksFn = func() bool { return true }
	nlUpsertDevHTBFn = k.upsert
	nlDeleteDevHTBFn = k.del
	nlPipeFirewallOnlyFn = func(_, _, _, _ string, _ int, _, _ bool) error { return nil }
	nlOpenRuleSocketFn = func() (int, error) { return -1, nil }
	nlSendSingleRtnlAckFn = func(_ int, _ []byte, _ uint32) error { return nil }
	applyNativeIngressPoliceFn = func(string, string, int, string, string, uint64, uint32, uint32) error { return nil }
	clearNativeIngressPoliceFn = func(string, string, int) error { return nil }
}

func hnc08Online(t *testing.T, dir string) {
	t.Helper()
	body := `{"` + hnc08MAC + `":{"ip":"` + hnc08IP + `","online":true}}`
	if err := os.WriteFile(filepath.Join(dir, "data", "devices.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func hnc08Seed(t *testing.T, dir, dn, up string) int {
	t.Helper()
	mid, err := rulesStore.UpdateDeviceLimit(dir, hnc08MAC, hnc08IP, dn, up, true)
	if err != nil || mid < 1 || mid > 99 {
		t.Fatalf("seed limit failed: mid=%d err=%v", mid, err)
	}
	return mid
}

func hnc08Minor(t *testing.T, mid int) uint16 {
	t.Helper()
	minor, err := htbClassMinorForMid(mid)
	if err != nil {
		t.Fatalf("htbClassMinorForMid(%d): %v", mid, err)
	}
	return minor
}

func hnc08Bps(t *testing.T, mbps string) uint64 {
	t.Helper()
	v, err := mbpsStrToBytesPerSec(mbps)
	if err != nil {
		t.Fatalf("mbpsStrToBytesPerSec(%q): %v", mbps, err)
	}
	return v
}

func hnc08Cfg(t *testing.T, dir string) (string, string) {
	t.Helper()
	dm, existed, err := rulesStore.GetDeviceMap(dir, hnc08MAC)
	if err != nil || !existed {
		t.Fatalf("device entry must exist: existed=%v err=%v", existed, err)
	}
	return anyToRuleString(dm["down_mbps"]), anyToRuleString(dm["up_mbps"])
}

func hnc08Script(t *testing.T, dir string, rc int) string {
	t.Helper()
	logPath := filepath.Join(dir, "run", "apply_calls.log")
	script := "#!/bin/sh\necho \"$*\" >> '" + logPath + "'\nexit " + fmt.Sprintf("%d", rc) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "bin", "apply_device_rule.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return logPath
}

func hnc08ScriptCalls(logPath string) string {
	b, err := os.ReadFile(logPath)
	if err != nil {
		return ""
	}
	return string(b)
}

// hnc08Env 已有设备 10/2 + 内核同样是 10/2 的标准场景。
func hnc08Env(t *testing.T) (*hnc08Kernel, string, uint16) {
	t.Helper()
	dir := setupNativeTierTestEnv(t, hnc08Iface)
	k := newHNC08Kernel()
	hnc08Install(t, k)
	hnc08Online(t, dir)
	mid := hnc08Seed(t, dir, "10", "2")
	minor := hnc08Minor(t, mid)
	k.put(hnc08Down, minor, hnc08Bps(t, "10"))
	k.put(hnc08Up, minor, hnc08Bps(t, "2"))
	k.uplinkV4[minor] = hnc08IP
	return k, dir, minor
}

// HNC-08-1: 下行成功、上行失败 → 只还原本操作改过的下行, 读回核验后回到旧值, 禁止静默成功。
func TestHNC08DownOKUpFailRestoresPreviousKernelState(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	k.upsertErr[hnc08Up] = errors.New("simulated kernel ENOBUFS on ifb0")

	res := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
	if res.OK {
		t.Fatalf("上行失败时不得返回成功: %+v", res)
	}
	if res.Steps[limitStepDown] != actionStepApplied || res.Steps[limitStepUp] != actionStepFailed {
		t.Fatalf("步骤记录不对: %+v", res.Steps)
	}
	if !res.DownTouched {
		t.Fatal("下行方向已改动, 必须记为已触碰")
	}
	if !res.Compensated || !res.Verified || res.PendingRepair {
		t.Fatalf("应补偿并核验通过: %+v", res)
	}
	if got, ok := k.rate(hnc08Down, minor); !ok || got != hnc08Bps(t, "10") {
		t.Fatalf("下行必须回到旧值 10Mbps, got=%d ok=%v", got, ok)
	}
	if got, ok := k.rate(hnc08Up, minor); !ok || got != hnc08Bps(t, "2") {
		t.Fatalf("上行未被本操作改成功, 必须保持旧值 2Mbps, got=%d ok=%v", got, ok)
	}
	if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
		t.Fatalf("配置必须回滚到 10/2, got %s/%s", dn, up)
	}
	if n := k.countUpserts(hnc08Up); n != 1 {
		t.Fatalf("上行只应有一次失败尝试, 实际写入 %d 次", n)
	}
}

// HNC-08-1: 原生失败(已补偿) + Shell 回退也失败 → 必须报失败, 不得静默成功。
func TestHNC08ActionDoubleFailureNeverReportsSuccess(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	k.upsertErr[hnc08Up] = errors.New("simulated kernel ENOBUFS on ifb0")
	logPath := hnc08Script(t, dir, 3)

	resp := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"})
	if resp.OK {
		t.Fatalf("原生与 Shell 双失败时不得报成功: %+v", resp)
	}
	if resp.Status != actionStatusFailed {
		t.Fatalf("期望 status=failed, got %q (%+v)", resp.Status, resp)
	}
	if hnc08ScriptCalls(logPath) == "" {
		t.Fatal("补偿成功后应允许回退脚本")
	}
	if got, _ := k.rate(hnc08Down, minor); got != hnc08Bps(t, "10") {
		t.Fatalf("内核下行必须仍是旧值 10Mbps, got=%d", got)
	}
}

// HNC-08-2/3: 基线读不回来 → 无法确认已还原 → 明确标为待修复, 且不得再叠加脚本回退。
func TestHNC08UnreadableBaselineMarksPendingRepairAndSkipsShell(t *testing.T) {
	k, dir, _ := hnc08Env(t)
	k.dumpErr[hnc08Down] = errors.New("simulated dump failure")
	k.upsertErr[hnc08Up] = errors.New("simulated kernel ENOBUFS on ifb0")
	logPath := hnc08Script(t, dir, 0)

	resp := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"})
	if resp.OK {
		t.Fatalf("无法确认已还原时不得报成功: %+v", resp)
	}
	if resp.Status != actionStatusPartial {
		t.Fatalf("期望 status=partial, got %q (%+v)", resp.Status, resp)
	}
	if !strings.Contains(resp.Detail, "not restored") {
		t.Fatalf("详情必须说明未还原: %q", resp.Detail)
	}
	if calls := hnc08ScriptCalls(logPath); calls != "" {
		t.Fatalf("待修复状态下不得再叠加脚本回退, got calls=%q", calls)
	}
}

// HNC-08-2: 新增设备上行失败 → 本次创建的下行队列必须删除, 配置条目回滚。
func TestHNC08NewDeviceUpFailRemovesCreatedDownQueue(t *testing.T) {
	dir := setupNativeTierTestEnv(t, hnc08Iface)
	k := newHNC08Kernel()
	hnc08Install(t, k)
	hnc08Online(t, dir)
	k.upsertErr[hnc08Up] = errors.New("simulated kernel ENOBUFS on ifb0")

	res := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
	if res.OK || res.PendingRepair {
		t.Fatalf("新增设备上行失败必须失败且可补偿: %+v", res)
	}
	if !res.Compensated || !res.Verified {
		t.Fatalf("应补偿并核验: %+v", res)
	}
	if len(k.upserts) == 0 {
		t.Fatal("应记录到下行下发")
	}
	minor := k.upserts[0].Minor
	if _, ok := k.rate(hnc08Down, minor); ok {
		t.Fatal("本次创建的下行队列必须被删除, 不得残留")
	}
	if _, existed, _ := rulesStore.GetDeviceMap(dir, hnc08MAC); existed {
		t.Fatal("失败的新增设备条目必须回滚")
	}
}

// HNC-08-2: 方向改零 + IFB 删除真实失败 → 报错并把下行补偿回旧值, 不静默成功。
func TestHNC08DirectionToZeroIFBDeleteRealFailure(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	k.delErr[hnc08Up] = errors.New("rtnl kernel errno 5: input/output error")

	res := tryNativeRuleSetEx(dir, hnc08MAC, "20", "0")
	if res.OK {
		t.Fatalf("IFB 删除真实失败时不得报成功: %+v", res)
	}
	if res.Steps[limitStepUp] != actionStepFailed {
		t.Fatalf("上行步骤必须记为失败: %+v", res.Steps)
	}
	if got, _ := k.rate(hnc08Down, minor); got != hnc08Bps(t, "10") {
		t.Fatalf("下行必须补偿回 10Mbps, got=%d", got)
	}
	if _, ok := k.rate(hnc08Up, minor); !ok {
		t.Fatal("上行删除失败时不得被补偿路径误删")
	}
	if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
		t.Fatalf("配置必须回滚到 10/2, got %s/%s", dn, up)
	}
}

// HNC-08-2: 删除时「已不存在」不算失败。
func TestHNC08DeleteAbsentIsNotFailure(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	delete(k.rates[hnc08Up], minor)
	k.delErr[hnc08Up] = fmt.Errorf("rtnl kernel errno 2: %w", syscall.ENOENT)

	res := tryNativeRuleSetEx(dir, hnc08MAC, "20", "0")
	if !res.OK {
		t.Fatalf("上行队列本来就不存在时不应算失败: %+v", res)
	}
	if got, _ := k.rate(hnc08Down, minor); got != hnc08Bps(t, "20") {
		t.Fatalf("下行应已生效 20Mbps, got=%d", got)
	}
}

// HNC-08-2: police 清除真实失败必须报错并回滚配置; 「没有可清的东西」不算失败。
func TestHNC08PoliceClearRealFailureVsAbsent(t *testing.T) {
	dir := setupNativeTierTestEnv(t, hnc08Iface)
	k := newHNC08Kernel()
	delete(k.idx, "ifb0")
	hnc08Install(t, k)
	hnc08Online(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "run", "capabilities.json"),
		[]byte(`{"ifb_supported":false,"uplink_police_supported":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	mid := hnc08Seed(t, dir, "10", "2")
	minor := hnc08Minor(t, mid)
	k.put(hnc08Down, minor, hnc08Bps(t, "10"))

	clearNativeIngressPoliceFn = func(string, string, int) error {
		return errors.New("tc filter del ip prio 6005: permission denied")
	}
	res := tryNativeRuleClearEx(dir, hnc08MAC)
	if res.OK {
		t.Fatalf("police 清除真实失败必须报错: %+v", res)
	}
	if res.Steps[limitStepUp] != actionStepFailed {
		t.Fatalf("上行步骤必须记为失败: %+v", res.Steps)
	}
	if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
		t.Fatalf("配置必须回滚到 10/2, got %s/%s", dn, up)
	}

	clearNativeIngressPoliceFn = func(string, string, int) error { return nil }
	res2 := tryNativeRuleClearEx(dir, hnc08MAC)
	if !res2.OK {
		t.Fatalf("没有可清的 police 过滤器时不应算失败: %+v", res2)
	}
}

// HNC-08-2: 存在 delay 二级子树持有者 → 补偿只恢复默认速率, 绝不删共享队列。
func TestHNC08SharedSubtreeRestoresDefaultRateWithoutDeleting(t *testing.T) {
	dir := setupNativeTierTestEnv(t, hnc08Iface)
	k := newHNC08Kernel()
	hnc08Install(t, k)
	hnc08Online(t, dir)
	mid := hnc08Seed(t, dir, "10", "2")
	if err := rulesStore.SetDeviceField(dir, hnc08MAC, "delay_ms", 1); err != nil {
		t.Fatal(err)
	}
	if err := rulesStore.SetDeviceField(dir, hnc08MAC, "delay_enabled", true); err != nil {
		t.Fatalf("SetDeviceField delay_enabled: %v", err)
	}
	minor := hnc08Minor(t, mid)
	// 设备刚上线: 内核里还没有该设备的类。
	// 只让「上行 5Mbps 下发」失败; 补偿阶段的默认速率恢复必须允许成功。
	k.upsertHook = func(_ int, c hnc08Call) error {
		if c.Ifidx == hnc08Up && c.Rate != DefaultHTBRootRateBps {
			return errors.New("simulated kernel ENOBUFS on ifb0")
		}
		return nil
	}

	res := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
	if res.OK {
		t.Fatalf("上行失败时不得报成功: %+v", res)
	}
	if res.PendingRepair {
		t.Fatalf("共享子树场景应可补偿: %+v", res)
	}
	if n := k.countDeletes(hnc08Down); n != 0 {
		t.Fatalf("共享子树只允许恢复默认速率, 不得删除队列, 实际删除 %d 次", n)
	}
	got, ok := k.rate(hnc08Down, minor)
	if !ok || got != DefaultHTBRootRateBps {
		t.Fatalf("共享子树必须恢复到默认速率, got=%d ok=%v", got, ok)
	}
}

// HNC-08-3: 补偿期间接口 ifindex 变化 → 放弃补偿, 绝不修改新接口上的任何设备。
func TestHNC08CompensationAbortsWhenIfindexChanges(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	k.upsertErr[hnc08Up] = errors.New("simulated kernel ENOBUFS on ifb0")
	k.upsertHook = func(n int, c hnc08Call) error {
		if n == 1 && c.Ifidx == hnc08Down {
			// 已在 upsert 内持有 k.mu, 这里不能再次加锁。
			k.idx[hnc08Iface] = hnc08NewIf
		}
		return nil
	}

	res := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
	if res.OK {
		t.Fatalf("上行失败时不得报成功: %+v", res)
	}
	if !res.PendingRepair {
		t.Fatalf("接口变化时必须标为待修复: %+v", res)
	}
	if !strings.Contains(res.CompensateErr, "ifindex") {
		t.Fatalf("补偿错误必须说明 ifindex 变化: %q", res.CompensateErr)
	}
	if k.countUpserts(hnc08NewIf) != 0 || k.countDeletes(hnc08NewIf) != 0 {
		t.Fatal("接口变化后不得在新接口上做任何写入")
	}
	_ = minor
}

// HNC-08-3: 补偿幂等 —— 已处于上一次有效状态时不得重复执行旧补偿。
func TestHNC08RestoreIsIdempotentAndSkipsWhenAlreadyAtTarget(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	prev := limitPrevKernel{
		Iface: hnc08Iface, Ifidx: hnc08Down, IfbIdx: hnc08Up, Minor: minor,
		DownKnown: true, DownExisted: true, DownBps: hnc08Bps(t, "10"),
		UpKnown: true, UpExisted: true, UpBps: hnc08Bps(t, "2"), UpMode: limitUpModeIFB,
	}

	// 已经处于目标态 → 零写入。
	if err := nlRestoreDeviceClasses(dir, prev, true, true, false); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if k.countUpserts(0) != 0 || k.countDeletes(0) != 0 {
		t.Fatalf("已处于上一次有效状态时不得写入内核: upserts=%d deletes=%d", k.countUpserts(0), k.countDeletes(0))
	}

	// 被改坏 → 补偿一次; 再次补偿必须跳过。
	k.put(hnc08Down, minor, hnc08Bps(t, "20"))
	if err := nlRestoreDeviceClasses(dir, prev, true, true, false); err != nil {
		t.Fatalf("restore: %v", err)
	}
	after := k.countUpserts(0)
	if after == 0 {
		t.Fatal("内核被改坏后必须补偿")
	}
	if err := nlRestoreDeviceClasses(dir, prev, true, true, false); err != nil {
		t.Fatalf("restore(2): %v", err)
	}
	if k.countUpserts(0) != after {
		t.Fatalf("重复补偿不得再次写入内核: before=%d after=%d", after, k.countUpserts(0))
	}
}

// HNC-08-3: Shell 回退报成功后必须读回核验 —— 内核不一致时不得报完整成功。
func TestHNC08ShellFallbackReadbackMismatchIsPartial(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	k.upsertErr[hnc08Up] = errors.New("simulated kernel ENOBUFS on ifb0")
	hnc08Script(t, dir, 0)

	resp := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"})
	if resp.OK {
		t.Fatalf("脚本报成功但内核读回不一致时不得报成功: %+v", resp)
	}
	if resp.Status != actionStatusPartial {
		t.Fatalf("期望 status=partial, got %q (%+v)", resp.Status, resp)
	}
	if !strings.Contains(resp.Detail, "readback") {
		t.Fatalf("详情必须说明读回不一致: %q", resp.Detail)
	}
	if got, _ := k.rate(hnc08Down, minor); got != hnc08Bps(t, "10") {
		t.Fatalf("补偿后内核应仍是旧值 10Mbps, got=%d", got)
	}
}

func TestHNC08LimitRateMatchTolerance(t *testing.T) {
	if !limitRateMatch(1000, 1000) {
		t.Fatal("完全一致应匹配")
	}
	if !limitRateMatch(1010, 1000) {
		t.Fatal("1% 误差应匹配")
	}
	if limitRateMatch(1100, 1000) {
		t.Fatal("10% 误差不应匹配")
	}
	if !limitRateMatch(0, 0) || limitRateMatch(1, 0) {
		t.Fatal("期望速率为 0 时必须严格为 0")
	}
}

func TestHNC08NativeTCAbsentErrClassification(t *testing.T) {
	if !nativeTCAbsentErr(nil) {
		t.Fatal("nil 应视为已不存在")
	}
	if !nativeTCAbsentErr(errors.New("RTNETLINK answers: No such file or directory")) {
		t.Fatal("No such file 应视为已不存在")
	}
	if nativeTCAbsentErr(errors.New("permission denied")) {
		t.Fatal("真实失败不得当成已不存在")
	}
}

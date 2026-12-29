package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// hnc07_restore_finalize_test.go — HNC-07: 恢复后必须重放同一套动态带宽仲裁结果。
//
// 覆盖验收用例:
//   HNC-07-1 静态 100 + 动态 40: 原生恢复 / 一键修复 / Watchdog 恢复后有效上限仍是仲裁结果, 静态配置保持 100
//   HNC-07-2 无静态上限、关闭动态策略、热点中途关闭、接口名相同但 ifindex 变化、连续修复两次幂等
//   HNC-07-3 注入重放错误不得提示完整成功; 保留无热点 / 待重试处理

const (
	hnc07Iface  = "wlan2"
	hnc07Down   = 11
	hnc07Up     = 12
	hnc07NewIdx = 21
)

type hnc07Kernel struct {
	mu         sync.Mutex
	rates      map[int]map[uint16]uint64
	idx        map[string]int
	dumpErr    map[int]error
	resolveErr map[string]error
	writes     int
}

func newHNC07Kernel() *hnc07Kernel {
	return &hnc07Kernel{
		rates: map[int]map[uint16]uint64{
			hnc07Down: {1: DefaultHTBRootRateBps},
			hnc07Up:   {1: DefaultHTBRootRateBps},
		},
		idx:        map[string]int{hnc07Iface: hnc07Down, "ifb0": hnc07Up},
		dumpErr:    map[int]error{},
		resolveErr: map[string]error{},
	}
}

func (k *hnc07Kernel) put(ifidx int, minor uint16, bps uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.rates[ifidx] == nil {
		k.rates[ifidx] = map[uint16]uint64{}
	}
	k.rates[ifidx][minor] = bps
	k.writes++
}

func (k *hnc07Kernel) rate(ifidx int, minor uint16) uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.rates[ifidx][minor]
}

func (k *hnc07Kernel) writeCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.writes
}

func (k *hnc07Kernel) resolve(name string) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.resolveErr[name]; err != nil {
		return 0, err
	}
	if idx, ok := k.idx[name]; ok && idx > 0 {
		return idx, nil
	}
	return 0, errors.New("no such device: " + name)
}

func (k *hnc07Kernel) dump(ifidx int) (map[string]HTBClassStat, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.dumpErr[ifidx]; err != nil {
		return nil, err
	}
	out := make(map[string]HTBClassStat, len(k.rates[ifidx]))
	for minor, rate := range k.rates[ifidx] {
		id := fmt.Sprintf("1:%x", minor)
		ticks := tcCalcXmitTime(rate, hncBurstBytesForRate(rate, false), readPschedTickInUsec())
		out[id] = HTBClassStat{ClassID: id, RateBps: rate, CeilBps: rate, Buffer: ticks, CBuffer: ticks}
	}
	return out, nil
}

func hnc07Install(t *testing.T, k *hnc07Kernel) {
	t.Helper()
	origDump := nlDumpClassesForRuleFn
	origOpen := nlOpenRuleSocketFn
	origSend := nlSendSingleRtnlAckFn
	t.Cleanup(func() {
		nlDumpClassesForRuleFn = origDump
		nlOpenRuleSocketFn = origOpen
		nlSendSingleRtnlAckFn = origSend
	})
	nlDumpClassesForRuleFn = k.dump
	nlOpenRuleSocketFn = func() (int, error) { return -1, nil }
	nlSendSingleRtnlAckFn = func(_ int, _ []byte, _ uint32) error { return nil }
	// ifindex 解析走 Actor 的 tier hooks(与真实下发路径一致)。
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(name string) (int, error) { return k.resolve(name) }
	})
}

func hnc07WriteRules(t *testing.T, dir string, enabled bool, down, up string) {
	t.Helper()
	raw := fmt.Sprintf(`{"global_shaper_enabled":%v,"global_shaper_down":%q,"global_shaper_up":%q}`, enabled, down, up)
	if err := os.WriteFile(filepath.Join(dir, "data", "rules.json"), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
}

func hnc07Env(t *testing.T, enabled bool, down, up string) string {
	t.Helper()
	dir := setupNativeTierTestEnv(t, hnc07Iface)
	_ = os.MkdirAll(filepath.Join(dir, "etc", "dpi_rules.d"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "run", "iface_detect.json"), []byte(`{"iface":"wlan2"}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "run", "devices.json"), []byte(`{"devices":[]}`), 0o644)
	hnc07WriteRules(t, dir, enabled, down, up)
	return dir
}

// hnc07HookArbiter 用假内核接管仲裁器下发(生产路径走 executeRootShaperDataplane)。
func hnc07HookArbiter(arb *RootShaperArbiter, k *hnc07Kernel, applyErr error) {
	arb.mu.Lock()
	arb.applyHook = func(iface string, active bool, downKbps, upKbps int, _ bool) error {
		if applyErr != nil {
			return applyErr
		}
		// 必须写到「当前」接口的 ifindex 上(接口可能被重建)。
		downIdx, dErr := k.resolve(iface)
		if dErr != nil || downIdx <= 0 {
			return fmt.Errorf("resolve %s: %v", iface, dErr)
		}
		upIdx, _ := k.resolve("ifb0")
		if !active {
			k.put(downIdx, 1, DefaultHTBRootRateBps)
			if upIdx > 0 {
				k.put(upIdx, 1, DefaultHTBRootRateBps)
			}
			return nil
		}
		if downKbps > 0 {
			k.put(downIdx, 1, kbpsToBytesPerSec(downKbps))
		}
		if upKbps > 0 && upIdx > 0 {
			k.put(upIdx, 1, kbpsToBytesPerSec(upKbps))
		}
		return nil
	}
	arb.mu.Unlock()
}

// hnc07ScriptRestore 模拟「脚本从持久配置恢复静态上限」: 把静态值写回内核。
func hnc07ScriptRestoreStatic(k *hnc07Kernel, downKbps, upKbps int) {
	k.put(hnc07Down, 1, kbpsToBytesPerSec(downKbps))
	k.put(hnc07Up, 1, kbpsToBytesPerSec(upKbps))
}

const repairReceipt620 = "echo 'RESTORE_VERIFY=verified iface=wlan2 ifindex=11'\n"

func repairGuardReceipt620(idx int) string {
	return fmt.Sprintf("echo '{\"mode\":\"off\",\"offload_state\":\"SKIPPED\",\"reason_code\":\"ok\",\"iface\":\"wlan2\",\"ifindex\":%d,\"last_check\":'$(date +%%s)'}'\n", idx)
}

func hnc07FakeTCManager(t *testing.T, dir string, rc int) {
	t.Helper()
	script := "#!/bin/sh\n" + repairReceipt620 + "exit " + fmt.Sprintf("%d", rc) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "bin", "tc_manager.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// HNC-07-1: 静态 100 + 动态 40 —— 原生恢复 / 一键修复 / Watchdog 三条路径都必须把 40 压回去,
// 且静态配置保持 100 不被改写。
func TestHNC07DynamicBandwidthReplayedOnAllRestorePaths(t *testing.T) {
	dir := hnc07Env(t, true, "100mbit", "50mbit")
	srv := newServer(dir)
	k := newHNC07Kernel()
	hnc07Install(t, k)
	arb := srv.shaperArbiter()
	hnc07HookArbiter(arb, k, nil)

	now := time.Unix(1771005000, 0)
	if _, err := arb.UpdateAutorate(now, hnc07Iface, true, 40, 20, false); err != nil {
		t.Fatalf("UpdateAutorate: %v", err)
	}
	if got := arb.Snapshot().EffectiveDownMbps; got != 40 {
		t.Fatalf("仲裁结果应为 min(静态100, 动态40)=40, got %.2f", got)
	}
	wantBps := kbpsToBytesPerSec(40000)

	// 路径 A: 原生全量恢复后的统一收尾。
	hnc07ScriptRestoreStatic(k, 100000, 50000)
	fin := finalizeDataplaneRestore(srv, dir, hnc07Iface, hnc07Down)
	if !fin.OK || fin.Status != actionStatusVerified {
		t.Fatalf("原生恢复收尾应成功并已核验: %+v", fin)
	}
	if got := k.rate(hnc07Down, 1); got != wantBps {
		t.Fatalf("有效上限必须回到仲裁结果 40Mbps, got=%d want=%d", got, wantBps)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "data", "rules.json")); !strings.Contains(string(raw), "100mbit") {
		t.Fatalf("静态配置必须保持 100mbit: %s", string(raw))
	}

	// 路径 B: 一键修复(tc_manager.sh restore + 统一收尾) —— 直接验证其调用的收尾函数。
	hnc07ScriptRestoreStatic(k, 100000, 50000)
	finB := finalizeDataplaneRestore(srv, dir, hnc07Iface, hnc07Down)
	if !finB.OK {
		t.Fatalf("一键修复收尾应成功: %+v", finB)
	}
	if got := k.rate(hnc07Down, 1); got != wantBps {
		t.Fatalf("一键修复后有效上限必须仍是 40Mbps, got=%d", got)
	}

	// 路径 C: Watchdog / 脚本恢复完成标记 → 低频轮询消费一次并收尾。
	hnc07ScriptRestoreStatic(k, 100000, 50000)
	if err := writeRestoreDoneMarker(dir, hnc07Iface, hnc07Down, 0); err != nil {
		t.Fatalf("writeRestoreDoneMarker: %v", err)
	}
	srv.consumeRestoreDoneOnce()
	if got := k.rate(hnc07Down, 1); got != wantBps {
		t.Fatalf("Watchdog 恢复后有效上限必须仍是 40Mbps, got=%d", got)
	}
	if _, err := os.Stat(restoreMarkerPath(dir, restoreDoneMarkerName)); err == nil {
		t.Fatal("标记必须被消费一次, 不得重复触发")
	}

	// 连续修复两次必须幂等: 终态一致。
	hnc07ScriptRestoreStatic(k, 100000, 50000)
	if fin2 := finalizeDataplaneRestore(srv, dir, hnc07Iface, hnc07Down); !fin2.OK {
		t.Fatalf("第二次修复应同样成功: %+v", fin2)
	}
	if got := k.rate(hnc07Down, 1); got != wantBps {
		t.Fatalf("连续修复后终态必须仍是 40Mbps, got=%d", got)
	}
}

// HNC-07-2: 无静态上限 / 关闭动态策略 / 热点中途关闭 / ifindex 变化。
func TestHNC07EdgeCasesNoStaticDynamicOffHotspotClosedIfindexChanged(t *testing.T) {
	// a) 无静态上限 + 动态 40 → 收尾后仍是 40。
	{
		dir := hnc07Env(t, false, "0", "0")
		srv := newServer(dir)
		k := newHNC07Kernel()
		hnc07Install(t, k)
		arb := srv.shaperArbiter()
		hnc07HookArbiter(arb, k, nil)
		if _, err := arb.UpdateAutorate(time.Unix(1771005000, 0), hnc07Iface, true, 40, 20, false); err != nil {
			t.Fatalf("UpdateAutorate: %v", err)
		}
		k.put(hnc07Down, 1, DefaultHTBRootRateBps)
		fin := finalizeDataplaneRestore(srv, dir, hnc07Iface, hnc07Down)
		if !fin.OK {
			t.Fatalf("无静态上限时收尾应成功: %+v", fin)
		}
		if got := k.rate(hnc07Down, 1); got != kbpsToBytesPerSec(40000) {
			t.Fatalf("无静态上限时有效上限必须是动态 40Mbps, got=%d", got)
		}
	}

	// b) 关闭动态策略 → 收尾后回到静态 100, 不做任何多余限速。
	{
		dir := hnc07Env(t, true, "100mbit", "50mbit")
		srv := newServer(dir)
		k := newHNC07Kernel()
		hnc07Install(t, k)
		arb := srv.shaperArbiter()
		hnc07HookArbiter(arb, k, nil)
		hnc07ScriptRestoreStatic(k, 100000, 50000)
		fin := finalizeDataplaneRestore(srv, dir, hnc07Iface, hnc07Down)
		if !fin.OK {
			t.Fatalf("关闭动态策略时收尾应成功: %+v", fin)
		}
		if got := k.rate(hnc07Down, 1); got != kbpsToBytesPerSec(100000) {
			t.Fatalf("关闭动态策略时应保持静态 100Mbps, got=%d", got)
		}
	}

	// c) 热点中途关闭 → 不写任何规则, 保留待重试。
	{
		dir := hnc07Env(t, true, "100mbit", "50mbit")
		srv := newServer(dir)
		k := newHNC07Kernel()
		hnc07Install(t, k)
		arb := srv.shaperArbiter()
		hnc07HookArbiter(arb, k, nil)
		k.resolveErr[hnc07Iface] = errors.New("no such device")
		before := k.writeCount()
		fin := finalizeDataplaneRestore(srv, dir, hnc07Iface, hnc07Down)
		if fin.OK || fin.Status != actionStatusPendingSync || !fin.Retryable {
			t.Fatalf("热点关闭时应待重试且不写入: %+v", fin)
		}
		if k.writeCount() != before {
			t.Fatal("热点关闭时不得写入任何内核状态")
		}
	}

	// d) 接口名相同但 ifindex 变化 → 在当前接口上重放并核验, 明确记录变化。
	{
		dir := hnc07Env(t, true, "100mbit", "50mbit")
		srv := newServer(dir)
		k := newHNC07Kernel()
		hnc07Install(t, k)
		arb := srv.shaperArbiter()
		hnc07HookArbiter(arb, k, nil)
		if _, err := arb.UpdateAutorate(time.Unix(1771005000, 0), hnc07Iface, true, 40, 20, false); err != nil {
			t.Fatalf("UpdateAutorate: %v", err)
		}
		k.idx[hnc07Iface] = hnc07NewIdx
		k.rates[hnc07NewIdx] = map[uint16]uint64{1: kbpsToBytesPerSec(100000)}
		// 收尾前旧 ifindex 上的状态(来自此前的仲裁下发), 收尾不得再改它。
		oldBefore := k.rate(hnc07Down, 1)
		fin := finalizeDataplaneRestore(srv, dir, hnc07Iface, hnc07Down)
		if !fin.OK {
			t.Fatalf("ifindex 变化时仍应在当前接口上重放并核验: %+v", fin)
		}
		if !fin.IfindexChanged || fin.Ifindex != hnc07NewIdx {
			t.Fatalf("必须记录 ifindex 变化: %+v", fin)
		}
		if got := k.rate(hnc07NewIdx, 1); got != kbpsToBytesPerSec(40000) {
			t.Fatalf("新接口上的有效上限必须是 40Mbps, got=%d", got)
		}
		if k.rate(hnc07Down, 1) != oldBefore {
			t.Fatal("不得沿用旧 ifindex 写入")
		}
	}
}

// HNC-07-3: 注入重放错误不得提示完整成功; 一键修复必须回报 partial。
func TestHNC07ReplayErrorNeverReportsFullSuccess(t *testing.T) {
	dir := hnc07Env(t, true, "100mbit", "50mbit")
	srv := newServer(dir)
	k := newHNC07Kernel()
	hnc07Install(t, k)
	arb := srv.shaperArbiter()
	hnc07HookArbiter(arb, k, errors.New("simulated global_shaper failure"))
	// 注入的下发错误会让 UpdateAutorate 也返回错误; 仲裁状态仍已更新, 这里只关心后续收尾。
	_, _ = arb.UpdateAutorate(time.Unix(1771005000, 0), hnc07Iface, true, 40, 20, false)
	hnc07FakeTCManager(t, dir, 0)

	fin := finalizeDataplaneRestore(srv, dir, hnc07Iface, hnc07Down)
	if fin.OK {
		t.Fatalf("重放失败时不得报成功: %+v", fin)
	}
	if !strings.Contains(fin.Detail, "simulated global_shaper failure") {
		t.Fatalf("必须传播重放错误: %q", fin.Detail)
	}

	resp, handled := dispatchDataplaneVerifyAction(srv, "dataplane_verify_run", map[string]string{"resync": "1"})
	if !handled {
		t.Fatal("dataplane_verify_run 必须被处理")
	}
	if resp.OK {
		t.Fatalf("一键修复重放失败时不得报完整成功: %+v", resp)
	}
	if resp.Error != "restore partial" || resp.Status != actionStatusPartial {
		t.Fatalf("期望 error=restore partial status=partial, got error=%q status=%q", resp.Error, resp.Status)
	}
	if _, err := os.Stat(restoreMarkerPath(dir, restoreDoneMarkerName)); err == nil {
		t.Fatal("一键修复已自行收尾, 标记必须被清理以免重复重放")
	}
}

// HNC-07: Watchdog 标记重试有上限 —— 热点关闭时重排标记, 超过上限后不再重排。
func TestHNC07MarkerRetryIsBounded(t *testing.T) {
	dir := hnc07Env(t, true, "100mbit", "50mbit")
	srv := newServer(dir)
	k := newHNC07Kernel()
	hnc07Install(t, k)
	arb := srv.shaperArbiter()
	hnc07HookArbiter(arb, k, nil)
	k.resolveErr[hnc07Iface] = errors.New("no such device")

	if err := writeRestoreDoneMarker(dir, hnc07Iface, hnc07Down, 0); err != nil {
		t.Fatalf("writeRestoreDoneMarker: %v", err)
	}
	srv.consumeRestoreDoneOnce()
	if _, err := os.Stat(restoreMarkerPath(dir, restoreDoneMarkerName)); err != nil {
		t.Fatal("可重试失败应重排标记, 等下一轮再试")
	}
	b, _ := os.ReadFile(restoreMarkerPath(dir, restoreDoneMarkerName))
	_, _, attempt := parseRestoreMarker(b)
	if attempt != 1 {
		t.Fatalf("重排标记的 attempt 应为 1, got %d", attempt)
	}

	// 已到上限: 不再重排。
	if err := writeRestoreDoneMarker(dir, hnc07Iface, hnc07Down, restoreMaxAttempts-1); err != nil {
		t.Fatalf("writeRestoreDoneMarker: %v", err)
	}
	srv.consumeRestoreDoneOnce()
	if _, err := os.Stat(restoreMarkerPath(dir, restoreDoneMarkerName)); err == nil {
		t.Fatal("超过重试上限后不得继续重排标记")
	}
}

func TestHNC07ExpressReplayInactiveIsNoop(t *testing.T) {
	dir := hnc07Env(t, true, "100mbit", "50mbit")
	srv := newServer(dir)
	active, err := replayVectorExpressIfActive(srv, dir)
	if err != nil {
		t.Fatalf("Express 未激活时不应报错: %v", err)
	}
	if active {
		t.Fatal("本用例环境 Express 不应处于活跃态")
	}
}

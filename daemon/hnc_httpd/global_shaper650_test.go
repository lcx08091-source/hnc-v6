//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 从保存档位一直走到实际生成的消息或批处理命令，替换内核写入和进程执行。
func TestGlobalShaper650NativeAndBatch(t *testing.T) {
	for _, backend := range []string{"netlink_htb", "tc_batch"} {
		t.Run(backend, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, hnc07Iface)
			writeFileT(t, filepath.Join(dir, "run", "tc_qos_fallback"), "root_htb wlan2 11\n")
			k := newHNC07Kernel()
			var batches []string
			var messages [][]byte
			var reject bool
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				h.ifaceIndex = k.resolve
				h.openSocket = func() (int, error) {
					if backend == "tc_batch" {
						return -1, errors.New("原生不可用")
					}
					return 42, nil
				}
				h.closeSocket = func(int) {}
				h.resolveBin = func(bin string) string { return "/mock/" + bin }
				h.runTier3Cmd = func(_ string, _ []string, stdin []byte) error {
					batches = append(batches, string(stdin))
					if reject {
						return errors.New("批处理失败")
					}
					return nil
				}
			})
			send, ensure := nlShaperSendAndWaitAckFn, nlShaperEnsureHTBRootFn
			t.Cleanup(func() { nlShaperSendAndWaitAckFn, nlShaperEnsureHTBRootFn = send, ensure })
			nlShaperSendAndWaitAckFn = func(_ int, msg []byte, _ uint32) error {
				messages = append(messages, msg)
				if reject && len(messages)%2 == 0 {
					return errors.New("上行未写入")
				}
				return nil
			}
			nlShaperEnsureHTBRootFn = func(globalShaperProfile, int, int, uint16, uint64) error { return errors.New("修复失败") }
			actor := NewDataplaneActor()
			defer actor.Close()
			save := func(mode string) {
				t.Helper()
				r := actionQosSet(dir, map[string]string{"mode": mode, "scale": "50"})
				if !r.OK || r.Status != actionStatusPendingSync || r.Steps["runtime"] != actionStepPending {
					t.Fatalf("保存应明确待下次应用 %+v", r)
				}
			}
			apply := func(d, u, bd, bu int) {
				t.Helper()
				batches, messages = nil, nil
				var err error
				if d == 0 && u == 0 {
					err = resetGlobalShaperOnActor(actor, dir)
				} else {
					err = tuneGlobalShaperOnActor(actor, dir, d, u)
				}
				if err != nil || actor.Status().ShaperBackend != backend {
					t.Fatalf("执行 %d/%d 失败 %v %+v", d, u, err, actor.Status())
				}
				if backend == "tc_batch" && (len(batches) != 1 || len(messages) != 0) ||
					backend == "netlink_htb" && (len(messages) != 2 || len(batches) != 0) {
					t.Fatalf("意外提交次数 %d/%d", len(messages), len(batches))
				}
				for i, tt := range []struct {
					dev               string
					idx, kbps, burstK int
				}{
					{hnc07Iface, hnc07Down, d, bd}, {"ifb0", hnc07Up, u, bu},
				} {
					if tt.kbps == 0 {
						tt.kbps = 1000000
					}
					if backend == "tc_batch" {
						line := fmt.Sprintf("class replace dev %s parent 1: classid 1:1 htb rate %dkbit ceil %dkbit burst %dk cburst %dk", tt.dev, tt.kbps, tt.kbps, tt.burstK, tt.burstK)
						if !strings.Contains(batches[0], line) || strings.Count(batches[0], "class replace") != 2 {
							t.Fatalf("批处理与目标不符 %s，期望 %s", batches[0], line)
						}
						continue
					}
					dump, e := parseTCClassDumpMsgs(messages[i], tt.idx)
					c := dump["1:1"]
					rate := uint64(tt.kbps) * 125
					ticks := tcCalcXmitTime(rate, uint32(tt.burstK*1024), readPschedTickInUsec())
					if e != nil || c.RateBps != rate || c.CeilBps != rate || c.Buffer != ticks || c.CBuffer != ticks {
						t.Fatalf("%s 应为 %d kbit/s、%d KiB，消息 %+v，%v", tt.dev, tt.kbps, tt.burstK, c, e)
					}
				}
			}
			save("compat")
			apply(10000, 20000, 25, 50)
			save("precise")
			writeFileT(t, filepath.Join(dir, "run", "tc_qos_mode"), "compat\n")
			apply(10000, 20000, 10, 20)
			n, b := len(messages), len(batches)
			if err := tuneGlobalShaperOnActor(actor, dir, 10000, 20000); err != nil || len(messages) != n || len(batches) != b || actor.Status().DedupHits != 1 {
				t.Fatalf("同档同速未去重 %v %+v", err, actor.Status())
			}
			save("compat")
			reject = true
			if err := tuneGlobalShaperOnActor(actor, dir, 10000, 20000); err == nil {
				t.Fatal("部分写入被报告为成功")
			}
			reject = false
			save("precise")
			apply(10000, 20000, 10, 20)
			apply(10000, 0, 10, 200)
			apply(0, 10000, 200, 10)
			apply(0, 0, 200, 200)
			save("compat")
			apply(10000, 20000, 25, 50)
		})
	}
}

// 持久配置和速率相同但档位变化时，动态仲裁器也应重新应用。
func TestGlobalShaper650ArbiterAndReadback(t *testing.T) {
	dir := hnc07Env(t, true, "10mbit", "10mbit")
	s := &server{hncDir: dir}
	t.Cleanup(func() { rootShaperArbiterRegistry.Delete(s) })
	k := newHNC07Kernel()
	hnc07Install(t, k)
	a := s.shaperArbiter()
	hnc07HookArbiter(a, k, nil)
	notifications := 0
	a.expressNotifyFn = func(int, int) { notifications++ }
	apply := func(writes int) {
		t.Helper()
		_, err := a.UpdateAutorate(time.Unix(1000, 0), hnc07Iface, true, 10, 10, false)
		if err != nil || k.writeCount() != writes {
			t.Fatalf("仲裁下发次数 %d，期望 %d，%v", k.writeCount(), writes, err)
		}
	}
	apply(2)
	apply(2)
	writeFileT(t, filepath.Join(dir, "run", "tc_qos_mode"), "strict\n")
	apply(4)
	apply(4)
	if r := actionQosSet(dir, map[string]string{"mode": "compat"}); !r.OK {
		t.Fatal(r)
	}
	apply(6)
	if r := actionQosSet(dir, map[string]string{"mode": "precise"}); !r.OK {
		t.Fatal(r)
	}
	apply(8)
	if r := actionQosSet(dir, map[string]string{"scale": "80"}); !r.OK {
		t.Fatal(r)
	}
	apply(8)
	if notifications != 1 {
		t.Fatalf("仅切档或修改校准比例不应反复重算关联队列，通知 %d 次", notifications)
	}
	tick := readPschedTickInUsec()
	precise, compat := tcCalcXmitTime(1250000, 10240, tick), tcCalcXmitTime(1250000, 25600, tick)
	want := HTBClassStat{RateBps: 1250000, CeilBps: 1250000, Buffer: precise, CBuffer: precise}
	states := map[int]HTBClassStat{hnc07Down: want, hnc07Up: want}
	nlDumpClassesForRuleFn = func(idx int) (map[string]HTBClassStat, error) {
		return map[string]HTBClassStat{"1:1": states[idx]}, nil
	}
	if r, err := a.inspectApplied(hnc07Iface); err != nil || r.Status != actionStatusVerified {
		t.Fatalf("双向读回 %v %v", r, err)
	}
	if r := finalizeDataplaneRestore(s, dir, hnc07Iface, hnc07Down); !r.RootVerified || !r.OK {
		t.Fatalf("重放未沿用档位 %+v", r)
	}
	for idx, dirName := range map[int]string{hnc07Down: "下行", hnc07Up: "上行"} {
		for _, field := range []string{"burst", "cburst", "rate", "ceil", "missing"} {
			bad := want
			switch field {
			case "burst":
				bad.Buffer = compat
			case "cburst":
				bad.CBuffer = compat
			case "rate":
				bad.RateBps /= 2
			case "ceil":
				bad.CeilBps /= 2
			case "missing":
				bad.CBuffer = 0
			}
			states[idx] = bad
			r, err := a.inspectApplied(hnc07Iface)
			if field == "missing" {
				if err != nil || r.Status != actionStatusApplied {
					t.Fatalf("桶不可读时应仅标为已下发，得到 %v %v", r, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), dirName) {
				t.Fatalf("%s %s 未核对：%v %v", dirName, field, r, err)
			}
		}
		states[idx] = want
	}
	nlDumpClassesForRuleFn = func(idx int) (map[string]HTBClassStat, error) {
		if idx == hnc07Up {
			return map[string]HTBClassStat{}, nil
		}
		return map[string]HTBClassStat{"1:1": want}, nil
	}
	if _, err := a.inspectApplied(hnc07Iface); err == nil || !strings.Contains(err.Error(), "上行") {
		t.Fatalf("完整快照中缺失上行根类应报错 %v", err)
	}
}

func TestGlobalShaper650SameRateRepair(t *testing.T) {
	dir := mockOwnedHTBLinks(t, 9)
	q, c, s := nlBatchDumpQdiscsFn, nlBatchDumpClassesFn, nlBatchSendAckFn
	t.Cleanup(func() { nlBatchDumpQdiscsFn, nlBatchDumpClassesFn, nlBatchSendAckFn = q, c, s })
	nlBatchDumpQdiscsFn = func(_ int, idx int) ([]rtnlQdiscBrief, error) {
		return append(mockHTBRootQdiscs(idx), rtnlQdiscBrief{ifIndex: idx, kind: "fq_codel", parent: 0x19999, handle: 0x99990000}), nil
	}
	cs := mockHTBRootClasses()
	for _, id := range []string{"1:1", "1:9999"} {
		st := cs[id]
		st.Buffer = tcCalcXmitTime(st.RateBps, hncBurstBytesForRate(st.RateBps, false), readPschedTickInUsec())
		st.CBuffer = st.Buffer
		cs[id] = st
	}
	originalDefault := cs["1:9999"]
	nlBatchDumpClassesFn = func(int, int) (map[string]HTBClassStat, error) { return cs, nil }
	writes := 0
	nlBatchSendAckFn = func(_ int, msg []byte, _ uint32) error {
		writes++
		got, err := parseTCClassDumpMsgs(msg, 9)
		if err != nil {
			return err
		}
		if writes > 1 {
			for key, st := range got {
				cs[key] = st
			}
		}
		return nil
	}
	p := globalShaperProfile{dir: dir, precise: true}
	repair := func() error { return nlEnsureHTBRootOnSocket(p, -1, 9, rtnlDefMinor, 1250000) }
	if err := repair(); err == nil || writes != 1 {
		t.Fatalf("仅回执未改桶不应视为成功，%v 写入 %d 次", err, writes)
	}
	if err := repair(); err != nil || writes != 2 || cs["1:9999"] != originalDefault || !p.matchesBurst(cs["1:1"], 1250000) {
		t.Fatalf("修复失败 %v 次数 %d 结果 %v", err, writes, cs)
	}
	if err := repair(); err != nil || writes != 2 {
		t.Fatalf("重复修复 %v 次数 %d", err, writes)
	}
}

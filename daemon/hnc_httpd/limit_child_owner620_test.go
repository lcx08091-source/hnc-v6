//go:build linux || android

package main

import (
	"fmt"
	"path/filepath"
	"testing"
)

// 真实回读会包含句柄、父类和兜底分类器。替身也必须提供这些证据。
func mockLimitChild620(t *testing.T, mid int) {
	t.Helper()
	parent := rtnlHtbRootMaj | uint32(hnc08Minor(t, mid))
	child := v6AppLimitDefBase + uint16(mid)
	id := fmt.Sprintf("1:%x", child)
	orig, filters := nlDumpClassesForRuleFn, nlBatchDumpFiltersFn
	t.Cleanup(func() { nlDumpClassesForRuleFn, nlBatchDumpFiltersFn = orig, filters })
	nlDumpClassesForRuleFn = func(idx int) (map[string]HTBClassStat, error) {
		m, err := orig(idx)
		if c, ok := m[id]; ok {
			c.HandleRaw = rtnlHtbRootMaj | uint32(child)
			c.ParentRaw = parent
			m[id] = c
		}
		return m, err
	}
	nlBatchDumpFiltersFn = func(_, idx int, p uint32) ([]tcIngressFilter, error) {
		if idx != hnc08Down || p != parent {
			return nil, fmt.Errorf("意外的子树 %d/%x", idx, p)
		}
		return []tcIngressFilter{{classID: rtnlHtbRootMaj | uint32(child), kind: "u32", matchAny: true, handle: 1, priority: v6InnerPrioDefAll, protocol: rtnlEthPAll}}, nil
	}
}

func TestLimitChildOwner620(t *testing.T) {
	for _, mode := range []string{"parent", "zero", "handle", "filter", "action", "reparented", "stolen", "readback", "control"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, m := hnc08Env(t)
			child := v6AppLimitDefBase + 9
			k.put(hnc08Down, child, hnc08Bps(t, "10"))
			writeFileT(t, filepath.Join(dir, "run", "app_limits.devs"), "wlan2 9\n")
			mockLimitChild620(t, 9)
			orig, filters := nlDumpClassesForRuleFn, nlBatchDumpFiltersFn
			sent := 0
			changed := false
			k.upsertHook = func(_ int, _ hnc08Call) error { changed = true; return nil }
			nlDumpClassesForRuleFn = func(idx int) (map[string]HTBClassStat, error) {
				m, err := orig(idx)
				id := fmt.Sprintf("1:%x", child)
				if c, ok := m[id]; ok {
					if mode == "zero" {
						c.ParentRaw = 0
					}
					if mode == "handle" {
						c.HandleRaw++
					}
					if mode == "parent" || mode == "reparented" && changed || mode == "readback" && sent > 0 {
						c.ParentRaw = rtnlHtbRootMaj | 0x32
					}
					m[id] = c
				}
				return m, err
			}
			nlBatchDumpFiltersFn = func(fd, idx int, p uint32) ([]tcIngressFilter, error) {
				f, e := filters(fd, idx, p)
				if e != nil {
					return f, e
				}
				if mode == "filter" || mode == "stolen" && changed {
					return nil, nil
				}
				if mode == "action" {
					f[0].hasActions = true
				}
				return f, nil
			}
			// 仅模拟本次 ACK，变更发生后任何再次覆盖都应被拒绝。
			nlSendSingleRtnlAckFn = func(_ int, msg []byte, _ uint32) error {
				sent++
				out, err := parseTCClassDumpMsgs(msg, hnc08Down)
				if err != nil {
					return err
				}
				c := out[fmt.Sprintf("1:%x", child)]
				if c.ParentRaw != rtnlHtbRootMaj|uint32(m) {
					return fmt.Errorf("写入了错误父类 %x", c.ParentRaw)
				}
				k.put(hnc08Down, child, c.CeilBps)
				return nil
			}
			r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
			if mode == "control" {
				if !r.OK || sent != 1 {
					t.Fatalf("合法变更未成功 %+v %d", r, sent)
				}
				return
			}
			want := 0
			if mode == "readback" {
				want = 1
			}
			if r.OK || !r.PendingRepair || sent != want {
				t.Fatalf("归属异常后继续写入或误报成功 sent=%d %+v", sent, r)
			}
			if d, u := hnc08Cfg(t, dir); d != "10" || u != "2" {
				t.Errorf("错误提交 %s/%s", d, u)
			}
		})
	}
}

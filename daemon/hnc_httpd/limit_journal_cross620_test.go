//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// 已知还有别的下游时，在任何原生写操作之前交给能逐口核验的兼容路径。
func TestLimitJournalCross620Extra(t *testing.T) {
	for _, op := range []string{"set", "clear"} {
		t.Run(op, func(t *testing.T) {
			k, dir, m := hnc08Env(t)
			k.idx["wlan3"] = 13
			k.put(13, m, hnc08Bps(t, "10"))
			for name, body := range map[string]string{"tc_class_owned_wlan3.13.9": "9", "tc_ifindex_wlan3": "13", "tc_root_owned_wlan3": "wlan3"} {
				writeFileT(t, filepath.Join(dir, "run", name), body+"\n")
			}
			fw := 0
			nlPipeFirewallOnlyFn = func(_, _, _, _ string, _ int, _, _ bool) error { fw++; return nil }
			log := hnc08Script(t, dir, 1)
			p := map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"}
			var r actionResp
			if op == "set" {
				r = actionRuleSet(dir, p)
			} else {
				r = actionRuleClear(dir, p)
			}
			if r.OK || hnc08ScriptCalls(log) == "" || fw != 0 || len(k.upserts)+len(k.deletes) != 0 {
				t.Fatalf("只改一个口或误报成功 %+v FW=%d", r, fw)
			}
			if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
				t.Fatalf("兼容分支失败后仍改配置 %s/%s", dn, up)
			}
			if _, err := os.Stat(limitRepairPath(dir, 9)); !os.IsNotExist(err) {
				t.Fatal("无变更时不应阻断脚本", err)
			}
		})
	}
}

func TestLimitJournalCross620Snapshot(t *testing.T) {
	for _, mode := range []string{"target", "pending", "unchanged"} {
		t.Run(mode, func(t *testing.T) {
			_, dir, _ := hnc08Env(t)
			old, _, err := rulesStore.limitDeviceAndSlot(dir, hnc08MAC)
			if err != nil {
				t.Fatal(err)
			}
			w := limitWrite{enabled: true, pending: mode == "pending"}
			if mode == "target" {
				w.targetUp = "8"
			}
			if _, err = rulesStore.writeDeviceLimit(dir, hnc08MAC, hnc08IP, "20", "0", w); err != nil {
				t.Fatal(err)
			}
			r := repairScriptLimit(dir, hnc08MAC, old, scriptLimitIntent{mid: 9, down: "20", up: "0", enabled: true}, actionResp{Error: "verify failed", Status: actionStatusPartial})
			dm, _, err := rulesStore.limitDeviceAndSlot(dir, hnc08MAC)
			if err != nil || r.OK || mode == "unchanged" && anyToRuleInt(dm["down_mbps"]) != 10 ||
				mode == "target" && anyToRuleInt(dm["limit_target_up_mbps"]) != 8 ||
				mode == "pending" && !anyToRuleBool(dm["limit_pending_sync"]) {
				t.Errorf("处理旧请求时覆盖了后续设置 %+v %+v %v", dm, r, err)
			}
		})
	}
}

func TestLimitJournalCross620Drift(t *testing.T) {
	for _, mode := range []string{"down", "up", "unchanged"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, m := hnc08Env(t)
			dn, up := "10", "2"
			if mode == "down" {
				dn = "3"
			}
			if mode == "up" {
				up = "1"
			}
			k.put(hnc08Down, m, hnc08Bps(t, dn))
			k.put(hnc08Up, m, hnc08Bps(t, up))
			k.upsertErr[hnc08Up] = errors.New("ifb denied")
			r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
			if r.OK || !r.Verified || !r.Compensated || r.PendingRepair != (mode != "unchanged") {
				t.Errorf("补偿与核验原设置的结果不符 %+v", r)
			}
			if k.rates[hnc08Down][m] != hnc08Bps(t, dn) || k.rates[hnc08Up][m] != hnc08Bps(t, up) {
				t.Fatal("未按真实基线补偿")
			}
			for _, p := range []string{limitRepairPath(dir, 9), filepath.Join(dir, "run", "tc_restore_pending")} {
				if _, err := os.Stat(p); (err == nil) != (mode != "unchanged") {
					t.Errorf("核验依据 %s %v", p, err)
				}
			}
		})
	}
}

func TestLimitJournalCross620Lease(t *testing.T) {
	for _, mode := range []string{"lock", "owner", "iface"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			lock := filepath.Join(dir, "run", "tc_action.lock")
			replace := func() error {
				if mode == "iface" {
					return os.WriteFile(filepath.Join(dir, "run", "hnc_state"), []byte("ACTIVE:wlan3\n"), 0600)
				}
				if mode == "lock" {
					if err := os.Rename(lock, lock+".old"); err != nil {
						return err
					}
					if err := os.Mkdir(lock, 0700); err != nil {
						return err
					}
				}
				return os.WriteFile(filepath.Join(lock, "owner"), []byte("1 other 123\n"), 0600)
			}
			k.upsertHook = func(n int, _ hnc08Call) error {
				if n == 1 {
					return replace()
				}
				return nil
			}
			r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
			if r.OK || !r.PendingRepair || k.countUpserts(hnc08Up) != 0 || k.countUpserts(hnc08Down) != 1 {
				t.Errorf("原事务失去归属后还在下发 %+v %+v", r, k.upserts)
			}
			if _, err := os.Stat(limitRepairPath(dir, 9)); err != nil {
				t.Errorf("恢复记录丢失 %v", err)
			}
			if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
				t.Errorf("失去归属后写入配置 %s/%s", dn, up)
			}
			if mode != "iface" {
				if b, err := os.ReadFile(filepath.Join(lock, "owner")); err != nil || string(b) != "1 other 123\n" {
					t.Errorf("误删后来写者 %q %v", b, err)
				}
			}
		})
	}
}

func TestLimitJournalCross620NoWrites(t *testing.T) {
	d := setupNativeTierTestEnv(t, hnc08Iface)
	k := newHNC08Kernel()
	hnc08Install(t, k)
	hnc08Online(t, d)
	k.dumpErr[hnc08Down] = errors.New("permission denied")
	r := tryNativeRuleSetEx(d, hnc08MAC, "20", "5")
	if r.OK || !r.PendingRepair || r.DownTouched || r.UpTouched {
		t.Fatal(r)
	}
	dm, found, err := rulesStore.limitDeviceAndSlot(d, hnc08MAC)
	if err != nil || found && anyToRuleInt(dm["mark_id"]) > 0 {
		t.Fatalf("预检失败遗留编号 %+v %v", dm, err)
	}
	if _, e := os.Lstat(limitRepairPath(d, 9)); !os.IsNotExist(e) {
		t.Fatal(e)
	}
}

func TestLimitJournalCross620SlotReceipt(t *testing.T) {
	for _, tc := range []struct {
		out  string
		want int
	}{
		{"ok limit_mid=9 limit_verified=1", 9}, {"ok limit_mid=5", -1},
		{"ok limit_mid=09", -1}, {"ok limit_mid=9 limit_mid=9", -1},
		{"ok limit_mid=9\nok limit_verified=1", -1}, {"warning: limit_mid=9", -1},
		{"ok limit_verified=1", 9}, {"ok limit_mid=100", -1},
	} {
		if n := scriptLimitSlot(tc.out, map[string]any{"mark_id": 9}); n != tc.want {
			t.Errorf("槽位回执 %q = %d", tc.out, n)
		}
	}
}

func TestLimitJournalCross620FinalIdentity(t *testing.T) {
	for _, name := range []string{"wlan2", "ifb0"} {
		t.Run(name, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			// 上行最后一次读回时同名接口换代。禁止写回配置或操作后来的接口。
			dump := nlDumpClassesForRuleFn
			seen := 0
			nlDumpClassesForRuleFn = func(idx int) (map[string]HTBClassStat, error) {
				m, e := dump(idx)
				if idx == hnc08Up {
					seen++
					if seen == 3 {
						k.idx[name] = hnc08NewIf
					}
				}
				return m, e
			}
			r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
			if seen < 3 || r.OK || !r.PendingRepair || k.countUpserts(hnc08NewIf) > 0 {
				t.Errorf("读回期间未识别接口换代 %+v reads=%d", r, seen)
			}
			if d, u := hnc08Cfg(t, dir); d != "10" || u != "2" {
				t.Errorf("接口换代后仍提交 %s/%s", d, u)
			}
		})
	}
}

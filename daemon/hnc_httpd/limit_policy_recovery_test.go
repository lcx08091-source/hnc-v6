package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 使用独立数据目录，apply 替身只改临时 rules.json。系统网络与真实时间都不参与。
func policyNight(t *testing.T, online bool) *ctlFixture {
	t.Helper()
	f := scheduledFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000, UpKbit: 5000}
	f.writeRules()
	if online {
		f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	} else {
		f.writeDevices(nil)
	}
	if r := f.c.actionScheduleSet(map[string]string{
		"mac": tMAC, "windows": `[{"start":"22:00","end":"07:00","down_mbps":2,"up_mbps":1}]`,
	}); !r.OK {
		t.Fatal(r)
	}
	f.tickExpect(at(28, 21, 59), 0, "时段外采纳基线")
	return f
}

func TestPolicyManualFieldsSurviveTemporaryOverrides(t *testing.T) {
	t.Run("临时限速期间拉黑", func(t *testing.T) {
		f := policyNight(t, true)
		f.tickExpect(at(28, 22, 0), 1, "进入限速时段")
		r := f.rules[tMAC]
		r.Blocked = true
		f.rules[tMAC] = r
		f.writeRules()
		f.tickAt(at(28, 22, 1))
		f.newCtl()
		f.tickAt(at(29, 7, 0))
		if !f.rules[tMAC].Blocked {
			t.Fatal("手动拉黑必须跨越时段结束")
		}
		r = f.rules[tMAC]
		r.Blocked = false
		f.rules[tMAC] = r
		f.writeRules()
		f.tickAt(at(29, 7, 1))
		if got := f.rules[tMAC]; got != (limitRule{DownKbit: 10000, UpKbit: 5000}) {
			t.Fatalf("解除手动封锁后应恢复原速率，实际 %+v", got)
		}
	})
	t.Run("超额断网期间只改速率", func(t *testing.T) {
		f := scheduledFixture(t)
		f.rules[tMAC] = limitRule{DownKbit: 10000, UpKbit: 5000}
		f.writeRules()
		f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
		if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "block"}); !r.OK {
			t.Fatal(r)
		}
		f.tickExpect(at(28, 21, 59), 0, "建立计数器基线")
		f.writeDevices(map[string][2]int64{tMAC: {2 * bytesPerGB, 0}})
		f.tickExpect(at(28, 22, 0), 1, "当天超额封锁")
		r := f.rules[tMAC]
		r.DownKbit = 6700
		f.rules[tMAC] = r
		f.writeRules()
		f.tickExpect(at(28, 22, 1), 0, "只调整速率，保持临时封锁")
		f.newCtl()
		f.tickAt(at(29, 0, 0))
		eff, q := hnc04View(t, f.c, tMAC)
		if q["state"] != "ok" || eff["blocked"] != false || f.rules[tMAC] != (limitRule{DownKbit: 6700, UpKbit: 5000}) {
			t.Fatalf("日配额恢复后必须解除临时封锁且保留手动速率，实际 %+v，视图 %+v", f.rules[tMAC], eff)
		}
	})
}

func TestPolicyExplicitSameValueIsManualIntent(t *testing.T) {
	// 使用实际 dispatchAction、规则文件和限速执行逻辑，只替换底层 Netlink/防火墙。
	_, dir, _ := hnc08Env(t)
	s := newServer(dir)
	if r := s.limitCtl.actionScheduleSet(map[string]string{"mac": hnc08MAC, "windows": `[{"start":"22:00","end":"07:00","down_mbps":2,"up_mbps":1}]`}); !r.OK {
		t.Fatal(r)
	}
	mono := fakeMono(t)
	s.limitCtl.tick(at(28, 22, 0))
	if down, up := hnc08Cfg(t, dir); down != "2" || up != "1" {
		t.Fatalf("进入窗口失败 %s/%s", down, up)
	}
	s.actionMu.Lock()
	r := dispatchAction(s, "rule_set", map[string]string{"mac": hnc08MAC, "rate_down": "2mbit", "rate_up": "1mbit"}, true)
	s.actionMu.Unlock()
	if !r.OK {
		t.Fatal(r)
	}
	// 操作成功即重启，不给下一轮 tick 依靠值变化猜测的机会。
	s = newServer(dir)
	*mono += at(29, 7, 0).Sub(at(28, 22, 0))
	s.limitCtl.tick(at(29, 7, 0))
	if down, up := hnc08Cfg(t, dir); down != "2" || up != "1" {
		t.Fatalf("与时段相同的手动设置也应保留，实际 %s/%s", down, up)
	}
}

func TestPolicyPrewriteFailurePreventsOverride(t *testing.T) {
	f := policyNight(t, true)
	p := f.c.statePath()
	if err := os.Rename(p, p+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	f.tickExpect(at(28, 22, 0), 0, "预写失败不得改动规则")
	if f.rules[tMAC] != (limitRule{DownKbit: 10000, UpKbit: 5000}) {
		t.Fatal("预写失败仍改变了手动配置")
	}
	if eff, _ := hnc04View(t, f.c, tMAC); eff["applied"] != false || eff["apply_state"] != "failed" || eff["apply_error"] == nil {
		t.Fatalf("预写失败必须可见 %+v", eff)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p+".saved", p); err != nil {
		t.Fatal(err)
	}
	f.newCtl()
	f.tickExpect(at(28, 22, 1), 1, "故障解除后可重新进入时段")
	f.tickExpect(at(29, 7, 0), 1, "时段结束时恢复原速率")
	if f.rules[tMAC] != (limitRule{DownKbit: 10000, UpKbit: 5000}) {
		t.Fatal(f.rules[tMAC])
	}
}

func TestPolicyRestartAfterPartialWrite(t *testing.T) {
	f := policyNight(t, true)
	// 在预写完成后截取控制器持久数据。仅下行写入成功，模拟首次执行中断。
	var image []byte
	f.c.apply = func(mac string, from, to limitRule) applyResult {
		var err error
		image, err = os.ReadFile(f.c.statePath())
		if err != nil {
			t.Fatal(err)
		}
		f.rules[mac] = limitRule{DownKbit: to.DownKbit}
		f.writeRules()
		return applyResult{Status: actionStatusPartial, Steps: map[string]string{"down": actionStepApplied, "up": actionStepUnsupported}}
	}
	f.tickAt(at(28, 22, 0))
	if len(image) == 0 {
		t.Fatal("未在执行前保存恢复点")
	}
	if err := os.WriteFile(f.c.statePath(), image, 0600); err != nil {
		t.Fatal(err)
	}
	f.newCtl()
	f.tickAt(at(29, 7, 1))
	if got := f.rules[tMAC]; got != (limitRule{DownKbit: 10000, UpKbit: 5000}) {
		t.Fatalf("进程中断后的部分写入不能被当作手动基线，实际 %+v", got)
	}
}

func TestPolicyIdlePendingNoRepeatedWritesOrStaleStatus(t *testing.T) {
	f := policyNight(t, false)
	f.tickExpect(at(28, 22, 0), 0, "离线等待")
	path := f.c.statePath()
	// 保留系统写入时间的哨兵，避免 inode 回收复用使测试漏报。
	marker := time.Unix(1700000000, 0)
	if err := os.Chtimes(path, marker, marker); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 10; i++ {
		f.tickExpect(at(28, 22, i), 0, "无变化的离线目标")
	}
	if st, err := os.Stat(path); err != nil || !st.ModTime().Equal(marker) {
		t.Fatalf("无变化的离线目标重复落盘 %v %v", st, err)
	}
	f.tickExpect(at(29, 7, 0), 0, "离线目标已过期")
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	f.tickExpect(at(29, 7, 1), 0, "不补挂过期目标")
	if eff, _ := hnc04View(t, f.c, tMAC); eff["pending_sync"] != false || eff["down_mbps"] != 10.0 {
		t.Fatalf("仍展示过期待同步 %+v", eff)
	}
}

func TestPolicyRuleReadbackMismatchNeverSucceeds(t *testing.T) {
	for _, mode := range []string{"未写入", "写入后无法读回"} {
		t.Run(mode, func(t *testing.T) {
			f := policyNight(t, true)
			save := f.c.apply
			f.c.apply = func(mac string, from, to limitRule) applyResult {
				if mode == "写入后无法读回" {
					f.rules[mac] = to
					if err := os.WriteFile(filepath.Join(f.dir, "data", "rules.json"), []byte("{broken"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return applyResult{Status: actionStatusVerified}
			}
			f.tickAt(at(28, 22, 0))
			eff, _ := hnc04View(t, f.c, tMAC)
			if eff["applied"] != false || eff["verified"] != false || eff["apply_error"] == nil {
				t.Fatalf("无有效读回仍宣称已核验 %+v", eff)
			}
			f.writeRules()
			f.c.apply = save
			f.tickAt(at(28, 22, 1))
			f.tickAt(at(29, 7, 1))
			if got := f.rules[tMAC]; got != (limitRule{DownKbit: 10000, UpKbit: 5000}) {
				t.Fatalf("读回异常后手动基线丢失 %+v", got)
			}
		})
	}
}

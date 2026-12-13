package main

import (
	"math/rand"
	"sync"
	"testing"
	"time"
)

// 隔离临时目录，注入执行器模拟成功的规则变更。独立维护用户最近确认的
// 上下行和拉黑意图；主动撤销时段后，必须精确恢复，不从策略状态推断答案。
func TestPolicyUserSequence(t *testing.T) {
	const seed = 620410
	r := rand.New(rand.NewSource(seed))
	f := policyNight(t, true)
	manual := f.rules[tMAC]
	start := at(28, 22, 0)
	for i := 0; i < 144; i++ {
		now := start.Add(time.Duration(i) * time.Minute)
		op := r.Intn(10)
		var res actionResp
		active := f.rules[tMAC]
		switch op {
		case 0, 1:
			windows := `[{"start":"00:00","end":"00:00","down_mbps":2,"up_mbps":1}]`
			if op == 1 {
				windows = `[{"start":"00:00","end":"00:00","block":true}]`
			}
			res = f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": windows})
		case 2, 3, 4:
			rate := []limitRule{{DownKbit: 10000, UpKbit: 5000}, {DownKbit: 2000, UpKbit: 1000}, {}}[op-2]
			manual.DownKbit, manual.UpKbit = rate.DownKbit, rate.UpKbit
			active.DownKbit, active.UpKbit = rate.DownKbit, rate.UpKbit
			f.rules[tMAC] = active
			f.writeRules()
			action := "rule_set"
			if op == 4 {
				action = "rule_clear"
			}
			res = f.c.manualResult(action, map[string]string{"mac": tMAC}, actionResp{OK: true})
		case 5, 6:
			manual.Blocked = op == 5
			active.Blocked = manual.Blocked
			f.rules[tMAC] = active
			f.writeRules()
			action := "bl_add"
			if op == 6 {
				action = "bl_del"
			}
			res = f.c.manualResult(action, map[string]string{"mac": tMAC}, actionResp{OK: true})
		case 7:
			f.newCtl()
			res.OK = true
		case 8:
			f.writeDevices(map[string][2]int64{})
			f.c.tick(now.Add(-10 * time.Second))
			f.newCtl()
			f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
			res.OK = true
		case 9:
			res = f.c.actionScheduleClear(map[string]string{"mac": tMAC})
		}
		if !res.OK {
			t.Fatalf("seed=%d step=%d op=%d %+v", seed, i, op, res)
		}
		f.c.tick(now)
		if manual.Blocked && !f.rules[tMAC].Blocked {
			t.Fatalf("seed=%d step=%d op=%d 意外解封", seed, i, op)
		}
		if op == 9 || i%12 == 11 {
			if r := f.c.actionScheduleClear(map[string]string{"mac": tMAC}); !r.OK {
				t.Fatal(r)
			}
			f.newCtl()
			f.c.tick(now.Add(time.Second))
			if got := f.rules[tMAC]; got != manual {
				t.Fatalf("seed=%d step=%d op=%d 期望手动 %+v 实际 %+v", seed, i, op, manual, got)
			}
		}
	}
}

// 压力触发请求与重算争抢，但只有一个写者触及临时文件。适用于 -race。
func TestPolicyViewConcurrentReaders(t *testing.T) {
	f := policyNight(t, true)
	c := f.c
	var wg sync.WaitGroup
	start := make(chan struct{})
	for k := 0; k < 3; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 120; i++ {
				row := map[string]any{"mac": tMAC, "online": true, "status": "allowed"}
				c.annotateDevices([]map[string]any{row})
				if row["effective"] == nil {
					t.Error("设备快照丢失")
					return
				}
				c.MonthUsage()
				c.MonthUsageSplit()
				c.Poke()
			}
		}()
	}
	close(start)
	for i := 0; i < 20; i++ {
		var res actionResp
		if i%2 == 0 {
			res = c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"00:00","end":"00:00","down_mbps":2,"up_mbps":1}]`})
		} else {
			res = c.actionScheduleClear(map[string]string{"mac": tMAC})
		}
		if !res.OK {
			t.Error(res)
			break
		}
		c.tick(at(28, 22, i))
	}
	wg.Wait()
	if got := f.rules[tMAC]; got != (limitRule{DownKbit: 10000, UpKbit: 5000}) {
		t.Fatalf("读请求污染手动配置 %+v", got)
	}
}

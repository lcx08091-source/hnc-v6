package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPolicyMissingHistoryDoesNotReopenQuota(t *testing.T) {
	for _, period := range []string{"daily", "monthly"} {
		t.Run(period, func(t *testing.T) {
			f := newFixture(t)
			if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, period + "_gb": "1", "action": "block"}); !r.OK {
				t.Fatal(r)
			}
			mid := nowBase()
			path := filepath.Join(f.dir, "run", "stats."+mid.Format("20060102")+".jsonl")
			writeFileT(t, path, fmt.Sprintf(`{"t":%d,"mac":"%s","rx":1500000000,"tx":300000000}`+"\n", mid.Unix()-60, tMAC))
			f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
			f.tickExpect(mid, 1, "DPI 历史已超额")
			if !f.rules[tMAC].Blocked {
				t.Fatal("未封锁")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= 2; i++ {
				if i == 2 {
					f.newCtl()
				}
				f.tickExpect(mid.Add(time.Duration(i)*16*time.Minute), 0, "同周期统计文件缺失不能自动解封")
				_, q := hnc04View(t, f.c, tMAC)
				total := f.c.MonthUsage()
				split, _, _, ok := f.c.MonthUsageSplit()
				if !ok || q["state"] != "exceeded" || q["used_month"] != uint64(1800000000) || total[tMAC] != 1800000000 || split[tMAC] != (rxTxPair{RX: 1500000000, TX: 300000000}) {
					t.Fatalf("周期统计丢失 %+v %+v %+v", q, total, split)
				}
			}
			next := mid.AddDate(0, 0, 1)
			if period == "monthly" {
				next = time.Date(mid.Year(), mid.Month()+1, 1, 0, 0, 0, 0, mid.Location())
			}
			f.tickExpect(next, 1, "新周期恢复手动规则")
			if f.rules[tMAC].Blocked {
				t.Fatal("新周期仍被封锁")
			}
		})
	}
}

func TestPolicyBillingReadFailureDoesNotResetQuota(t *testing.T) {
	for _, name := range []string{"rules", "billing"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1", "action": "block"}); !r.OK {
				t.Fatal(r)
			}
			path := puConfigPath(f.dir)
			if name == "rules" {
				path = filepath.Join(f.dir, "data", "rules.json")
			}
			writeFileT(t, path, `{"billing_day":15,"devices":{},"blacklist":[]}`)
			gqFeed(f, tMAC, 0, 2*bytesPerGB, at(28, 21, 50))
			if !f.rules[tMAC].Blocked {
				t.Fatal("应已封锁")
			}
			// fixture 下发时重新生成 rules.json，在此保留同一结算日与实际封锁。
			good := `{"billing_day":15}`
			if name == "rules" {
				good = `{"billing_day":15,"devices":{},"blacklist":["` + tMAC + `"]}`
			}
			writeFileT(t, path, "{")
			f.tickExpect(at(28, 21, 52), 0, "结算日不可读时不得按默认月清零")
			writeFileT(t, path, good)
			f.tickExpect(at(28, 21, 53), 0, "修复后仍保留本月超额")
			_, q := hnc04View(t, f.c, tMAC)
			if q["used_month"] != uint64(2*bytesPerGB) || q["state"] != "exceeded" || !f.rules[tMAC].Blocked {
				t.Fatalf("结算日故障导致用量重置 %+v", q)
			}
		})
	}
}

func TestPolicyQuotaNotificationsBounded(t *testing.T) {
	const count = 48
	started, done := make(chan struct{}, count), make(chan struct{}, count)
	release := make(chan struct{})
	reset := setQuotaNotifyExecFn(func(ctx context.Context, _, _ string) error {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		done <- struct{}{}
		return nil
	})
	defer reset()
	items := make([]quotaAsyncNotif, count/2)
	dispatchQuotaNotificationsAsync(items)
	dispatchQuotaNotificationsAsync(items)
	overflow := false
	timeout := time.NewTimer(120 * time.Millisecond)
	observed := 0
waitLoop:
	for {
		select {
		case <-started:
			observed++
			if observed > 2 {
				overflow = true
				break waitLoop
			}
		case <-timeout.C:
			break waitLoop
		}
	}
	timeout.Stop()
	close(release)
	stop := time.NewTimer(2 * time.Second)
	defer stop.Stop()
	for i := 0; i < count; i++ {
		select {
		case <-done:
		case <-stop.C:
			t.Fatalf("通知丢失，完成 %d/%d", i, count)
		}
	}
	if overflow {
		t.Fatal("多个设备同时超额不应启动无界的通知进程")
	}
}

func TestPolicyQuotaActivationAndAliasChangeRefresh(t *testing.T) {
	f := newFixture(t)
	mid := nowBase()
	old := "aa:bb:cc:dd:ee:08"
	path := filepath.Join(f.dir, "run", "stats."+mid.Format("20060102")+".jsonl")
	writeFileT(t, path, fmt.Sprintf(`{"t":%d,"mac":"%s","rx":1500000000,"tx":300000000}`+"\n", mid.Unix()-60, strings.ToUpper(old)))
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if err := saveMACAliases(f.dir, map[string]string{old: tMAC}); err != nil {
		t.Fatal(err)
	}
	f.tickExpect(mid, 0, "无策略不下发")
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1", "action": "block"}); !r.OK {
		t.Fatal(r)
	}
	f.tickExpect(mid.Add(time.Minute), 1, "首次启用立即计入已合并设备，不能等待 15 分钟")
	if !f.rules[tMAC].Blocked {
		t.Fatal("已超额应断网")
	}
	if err := saveMACAliases(f.dir, nil); err != nil {
		t.Fatal(err)
	}
	f.tickExpect(mid.Add(2*time.Minute), 1, "撤销误合并立即移除相应流量")
	if f.rules[tMAC].Blocked {
		t.Fatal("沿用旧设备统计误封")
	}
	all := f.c.MonthUsage()
	if all[tMAC] != 0 || all[old] != 1800000000 {
		t.Fatalf("归属异常 %+v", all)
	}
}

func TestPolicyQuotaAppendFailureRetries(t *testing.T) {
	f := newFixture(t)
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "block"}); !r.OK {
		t.Fatal(r)
	}
	path := filepath.Join(f.dir, "run", "alerts.jsonl")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	now := nowBase()
	gqFeed(f, tMAC, 0, 2*bytesPerGB, now)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f.newCtl()
	f.tickExpect(now.Add(2*time.Minute), 0, "告警补写不应重复下发")
	f.tickExpect(now.Add(3*time.Minute), 0, "已补写不再重复")
	b, err := os.ReadFile(path)
	if err != nil || strings.Count(string(b), "\"kind\":\"device_quota\"") != 1 {
		t.Fatalf("应仅补写一次告警 %q %v", b, err)
	}
}

func TestPolicyUsageMonthInvalidDay(t *testing.T) {
	f := newFixture(t)
	s := &server{hncDir: f.dir, limitCtl: f.c}
	serve := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.apiUsageMonth(rec, httptest.NewRequest(http.MethodGet, "/api/usage_month", nil))
		return rec
	}
	if rec := serve(); rec.Code != http.StatusOK {
		t.Fatalf("可选配置缺省不应报错 %d %s", rec.Code, rec.Body)
	}
	for _, cfg := range []string{`{`, `null`, `{"billing_day":"n/a"}`, `{"billing_day":2.5}`} {
		writeFileT(t, puConfigPath(f.dir), cfg)
		if rec := serve(); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "billing_unavailable") {
			t.Fatalf("错误配置 %q 被缓存掩盖 %d %s", cfg, rec.Code, rec.Body)
		}
	}
	writeFileT(t, puConfigPath(f.dir), `{"billing_day":2}`)
	if rec := serve(); rec.Code != http.StatusOK {
		t.Fatalf("修正后未恢复 %d %s", rec.Code, rec.Body)
	}
}

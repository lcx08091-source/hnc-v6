package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func quotaInput620(t *testing.T, day time.Time) (*ctlFixture, string) {
	t.Helper()
	f := newFixture(t)
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if v := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1", "action": "block"}); !v.OK {
		t.Fatal(v)
	}
	return f, filepath.Join(f.dir, "data", "dpi_history", "stats."+day.UTC().Format("20060102")+".jsonl")
}

func usageRow620(when time.Time, mac string, rx, tx uint64) string {
	return fmt.Sprintf("{\"t\":%d,\"mac\":%q,\"rx\":%d,\"tx\":%d}\n", when.Unix(), mac, rx, tx)
}

func checkMonth620(t *testing.T, f *ctlFixture, status int, health string, rx, tx uint64) {
	t.Helper()
	s := &server{hncDir: f.dir, limitCtl: f.c}
	defer simStores.Delete(f.dir)
	rec := httptest.NewRecorder()
	s.apiUsageMonth(rec, httptest.NewRequest("GET", "/api/usage_month", nil))
	var body struct {
		OK        bool                         `json:"ok"`
		Available bool                         `json:"available"`
		Status    string                       `json:"data_status"`
		Devices   map[string]map[string]uint64 `json:"devices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if status != rec.Code || body.Status != health || body.OK != (status == 200) || body.Available != body.OK {
		t.Errorf("本期用量期望 %d %s，得到 %d %s", status, health, rec.Code, rec.Body.String())
	}
	if status != 200 && body.Devices != nil {
		t.Error("不可用时仍返回数据")
	}
	if status == 200 && health != "empty" {
		got := body.Devices[tMAC]
		r, rok := got["rx"]
		x, xok := got["tx"]
		if !rok || !xok || r != rx || x != tx {
			t.Errorf("页面按小写读取应得到 %d/%d，实际 %v", rx, tx, got)
		}
	}
}

func TestPolicyHistory620ColdAndWarmContract(t *testing.T) {
	now := time.Now()
	f, path := quotaInput620(t, now)
	checkMonth620(t, f, 200, "empty", 0, 0)
	row := usageRow620(now, strings.ToUpper(tMAC), 56, 21)
	writeFileT(t, path, row)
	checkMonth620(t, f, 200, "ok", 56, 21)
	f.tickExpect(now, 0, "未达配额")
	checkMonth620(t, f, 200, "ok", 56, 21)
}

func TestPolicyHistory620UncommittedBytes(t *testing.T) {
	now := nowBase()
	f, path := quotaInput620(t, now)
	writeFileT(t, path, usageRow620(now, tMAC, 1600000000, 20))
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	checkMonth620(t, f, 503, "unavailable", 0, 0)
	f.tickExpect(now, 0, "写锁内新增的未提交字节不能触发封锁")
	if err = file.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if err = syscall.Flock(int(file.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	f.tickExpect(now.Add(90*time.Second), 0, "写入回滚后配额不应抬高")
	if got := f.c.MonthUsage()[tMAC]; got != 0 {
		t.Fatalf("保留了未提交的用量 %d", got)
	}
	writeFileT(t, path, usageRow620(now, tMAC, 1700000000, 30))
	f.tickExpect(now.Add(20*time.Minute), 1, "真实提交后重新判断")
}

func TestPolicyHistory620ColdReadFailureRetries(t *testing.T) {
	now := nowBase()
	f, path := quotaInput620(t, now)
	writeFileT(t, path, "{\n")
	checkMonth620(t, f, 503, "unavailable", 0, 0)
	f.tickExpect(now, 0, "损坏历史不能触发策略")
	writeFileT(t, path, usageRow620(now, tMAC, 1700000000, 30))
	f.tickExpect(now.Add(90*time.Second), 1, "暂时读失败不得把零值当成十五分钟有效缓存")
	if !f.rules[tMAC].Blocked {
		t.Fatal("恢复后未生效")
	}
	writeFileT(t, path, "{\n")
	f.tickExpect(now.Add(20*time.Minute), 0, "同周期已确认下限保留")
	checkMonth620(t, f, 200, "partial", 1700000000, 30)
}

func TestPolicyHistory620BadAliasPreservesLastFloor(t *testing.T) {
	now := nowBase()
	const old = "aa:bb:cc:dd:ee:09"
	f, path := quotaInput620(t, now)
	if err := saveMACAliases(f.dir, map[string]string{old: tMAC}); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, path, usageRow620(now, old, 1600000000, 11))
	f.tickExpect(now, 1, "合并后有效记录应触发配额")
	for i, raw := range []string{"{", fmt.Sprintf(`{"%s":"%s","%s":"aa:bb:cc:dd:ee:04"}`, old, tMAC, old)} {
		writeFileT(t, macAliasesPath(f.dir), raw)
		if i == 1 {
			f.newCtl()
		}
		f.tickExpect(now.Add(time.Duration(i+1)*time.Minute), 0, "别名损坏不能解释成已解除绑定")
		if !f.rules[tMAC].Blocked || f.c.MonthUsage()[tMAC] != 1600000011 {
			t.Fatal("本期下限丢失")
		}
	}
	writeFileT(t, macAliasesPath(f.dir), "{}")
	f.tickExpect(now.Add(3*time.Minute), 1, "已确认解除合并，按实际归属重算")
	if f.rules[tMAC].Blocked {
		t.Fatal("误沿用合并前的配额")
	}
}

func TestPolicyHistory620BadRowsAndOverflow(t *testing.T) {
	now := time.Now()
	f, path := quotaInput620(t, now)
	good := usageRow620(now, tMAC, 80, 20)
	overflow := usageRow620(now, tMAC, ^uint64(0)-60, 0)
	duplicate := strings.Replace(good, `"rx":80`, `"rx":80,"rx":1500000000`, 1)
	writeFileT(t, path, good+overflow+duplicate)
	checkMonth620(t, f, 200, "partial", 80, 20)
	f.tickExpect(now, 0, "溢出与重复字段不能抬高已核实下限")
	if got := f.c.MonthUsage()[tMAC]; got != 100 {
		t.Fatalf("错误下限 %d", got)
	}
	checkMonth620(t, f, 200, "partial", 80, 20)
}

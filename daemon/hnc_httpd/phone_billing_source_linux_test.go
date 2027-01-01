package main

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// 设备与本机共享旧规则中的结算日。跨过 15 日再让规则暂时不可读，
// 不能把上期 2 GiB 加到本期 8 MiB，或把校准写到错误账期。
func TestPhoneInheritedBillingDay(t *testing.T) {
	for _, fault := range []string{"损坏", "消失", "丢失计费日", "独立计费日", "重复计费日", "大小写冲突"} {
		t.Run(fault, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 9, 14, 23, 57, 0, 0, time.UTC))
			path := rulesFilePath(r.dir)
			const rules = `{"devices":{},"blacklist":[],"billing_day":15}`
			writeFileT(t, path, rules)
			params := map[string]string{"plan_sim1_gb": "1"}
			if fault == "独立计费日" {
				params["billing_day"] = "15"
			}
			if res := actionPhoneUsageSetAt(r.dir, params, r.now); !res.OK {
				t.Fatal(res)
			}
			f := ledgerPhone()
			e := newPuEngine(r.dir, f.env())
			for _, v := range []uint64{0, 2 * puGiB, 2 * puGiB, 2 * puGiB, 2*puGiB + 8*mib} {
				f.ctr[f.route] = [2]uint64{v + 10, 7}
				if e.tick(r.now) == nil {
					t.Fatal(e.lastErr)
				}
				if err := e.persist(r.now); err != nil {
					t.Fatal(err)
				}
				r.sample(0, 0)
			}
			e = newPuEngine(r.dir, f.env())
			check := func() {
				t.Helper()
				out := e.report("cycle", r.now)
				if out["billing_day"] != 15 || out["totals"].(map[string]puRxTx)["cellular"].Total != 8*mib || e.checkAlerts(r.now) != 0 {
					t.Fatalf("本期只有 8 MiB，实际账期 %v，总量 %v，提醒 %+v", out["billing_day"], out["totals"], f.alrts)
				}
			}
			check()
			original := readFileStr(puConfigPath(r.dir))
			switch fault {
			case "重复计费日":
				writeFileT(t, puConfigPath(r.dir), `{"billing_day":15,"billing_day":1,"plan_gb":{"1":1}}`)
			case "大小写冲突":
				writeFileT(t, puConfigPath(r.dir), `{"billing_day":15,"BILLING_DAY":1,"plan_gb":{"1":1}}`)
			case "消失":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "丢失计费日":
				writeFileT(t, path, `{"devices":{},"blacklist":[]}`)
			default:
				writeFileT(t, path, `{"devices":`)
			}
			r.newCtl()
			if fault == "消失" {
				// 服务已在运行，读取控制器确认过的来源，其他分支走启动时的持久记录。
				e.env.billingSource = r.c.billingSource
				prior := puEng.Swap(e)
				defer puEng.Store(prior)
			}
			r.sample(0, 0)
			if fault == "独立计费日" {
				check()
				return
			}
			out := e.report("cycle", r.now)
			if n := e.checkAlerts(r.now); out["error"] != "config_unavailable" || out["totals"] != nil || n != 0 || r.c.readBillingDay() != 0 {
				t.Errorf("账期不明，实际计费日 %v，总量 %v，提醒 %+v", out["billing_day"], out["totals"], f.alrts)
			}
			before := readFileStr(puConfigPath(r.dir))
			if res := actionPhoneUsageSetAt(r.dir, map[string]string{"anchor_sim1_gb": "0.2"}, r.now); res.Error != "config_unavailable" || readFileStr(puConfigPath(r.dir)) != before {
				t.Errorf("无法确认计费日时不得更改校准 %+v", res)
			}
			writeFileT(t, path, rules)
			writeFileT(t, puConfigPath(r.dir), original)
			r.sample(0, 0)
			check()
			f.ctr[f.route] = [2]uint64{2*puGiB + 8*mib + 10, puGiB - 8*mib + 7}
			if e.tick(r.now) == nil || e.checkAlerts(r.now) != 1 || f.alrts[len(f.alrts)-1].Extra["used_bytes"] != uint64(puGiB) {
				t.Fatalf("恢复后真正达到 1 GiB 应收到提醒 %+v", f.alrts)
			}
		})
	}
}

func TestPhoneBillingSourceRecovery(t *testing.T) {
	dir := clockTestDir(t)
	e := newPuEngine(dir, ledgerPhone().env())
	if out := e.report("cycle", calNow); out["billing_day"] != 1 {
		t.Fatalf("首次安装应从 1 日开始 %v", out)
	}
	writeFileT(t, rulesFilePath(dir), `{"billing_day":`)
	c := calInstall(dir, calEnv{run: func(_ time.Duration, _ string, _ ...string) (string, error) {
		return "", nil
	}})
	t.Cleanup(func() {
		calReg.mu.Lock()
		delete(calReg.m, dir)
		calReg.mu.Unlock()
	})
	c.check(calNow, e)
	if out := c.result(); out.Reason != "config_unavailable" || out.CycleStart != 0 {
		t.Errorf("无法确认账期应暂停系统对账，实际原因 %q，账期 %d", out.Reason, out.CycleStart)
	}
	health := statsHealth(dir, shEnv{}, &shState{}, calNow)
	if ids := shIDs(health["issues"].([]shIssue)); !strings.Contains(ids, "config_unavailable") {
		t.Errorf("统计健康页未提示配置故障 %s", ids)
	}
	if res := actionPhoneUsageSetAt(dir, map[string]string{"billing_day": "16"}, calNow); !res.OK {
		t.Fatal(res)
	}
	if out := e.report("cycle", calNow); out["billing_day"] != 16 {
		t.Fatalf("明确设置新计费日后应恢复 %v", out)
	}
	health = statsHealth(dir, shEnv{}, &shState{}, calNow)
	if ids := shIDs(health["issues"].([]shIssue)); strings.Contains(ids, "config_unavailable") {
		t.Errorf("配置已恢复，不应继续显示上一次对账的故障 %s", ids)
	}
}

// 旧配置允许用大小写不同的套餐字段。它们在保存时不能重新变成扩展字段。
func TestPhoneAnchorAliasClear(t *testing.T) {
	now := time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, fields string
		conflict     bool
	}{
		{"canonical", `"anchor_gb":{"1":2}`, false},
		{"mixed", `"AnchOR_GB":{"1":2},"ANCHOR_Base":{"1":0}`, false},
		{"alias_pair", `"ANCHOR_GB":{"1":2},"Anchor_gb":{"1":3}`, true},
		{"anchor_conflict", `"anchor_gb":{"1":2},"ANCHOR_GB":{"1":0}`, true},
		{"plan_conflict", `"PLAN_GB":{"1":3}`, true},
		{"null_threshold", `"WARN_PERCENT":null`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := clockTestDir(t)
			path := puConfigPath(dir)
			raw := `{"billing_day":15,"plan_gb":{"1":1},"anchor_cycle":"20260915","VendorFlag":123,` + tc.fields + `}`
			writeFileT(t, path, raw)
			before := puLoadConfig(dir)
			resp := actionPhoneUsageSetAt(dir, map[string]string{"anchor_sim1_gb": "clear"}, now)
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.conflict {
				if resp.OK || before.BillingDay != 0 || string(b) != raw {
					t.Fatalf("不可确认的设置必须原样保留 %v", resp)
				}
				return
			}
			if before.AnchorGB["1"] != 2 || !resp.OK {
				t.Fatalf("应能读取并清除原有校准 %v", resp)
			}
			after, fields, err := decodePhoneConfig(b)
			if err != nil || len(after.AnchorGB) > 0 || len(after.AnchorBase) > 0 || string(fields["VendorFlag"]) != "123" || after.BillingDay != 15 || after.PlanGB["1"] != 1 {
				t.Fatalf("清除后重读 %s %v", b, err)
			}
			start := puCycleStart(now, 15)
			bill := puCalPreferUsed(nil, after, start, now, map[int]*puSimAgg{1: {Rx: 8 << 20}})
			if bill[1].billable() != 8<<20 || len(puAlertDecision(start, bill, after, nil)) != 0 {
				t.Fatal("清除后套餐仍使用旧锚点")
			}
		})
	}
}

// 旧版局部保存会把识别过的大小写变体保留为额外字段，甚至给套餐补上未配置的另一卡。
func TestPhoneBackupLegacyAliases(t *testing.T) {
	typ := reflect.TypeOf(puConfig{})
	for i := 0; i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if phoneConfigField(name) != name || phoneConfigField(strings.ToUpper(name)) != name {
			t.Errorf("未覆盖配置字段 %q", name)
		}
	}
	for _, tc := range []struct {
		name, extra string
		reject      bool
	}{
		{"one_slot", `"PLAN_GB":{"1":1},"plan_gb":{"2":0,"1":1}`, false},
		{"two_slots", `"plan_gb":{"2":0,"1":1},"PLAN_GB":{"1":1.0,"2":0}`, false},
		{"anchor", `"anchor_cycle":"20260915","anchor_gb":{"1":1},"ANCHOR_GB":{"1":1.0}`, false},
		{"uint64", `"ANCHOR_BASE":{"1":9007199254740993},"anchor_base":{"1":9007199254740992}`, true},
		{"conflict", `"PLAN_GB":{"1":1},"plan_gb":{"1":2}`, true},
		{"anchor_zero", `"ANCHOR_GB":{"1":1},"anchor_gb":{"1":1,"2":0}`, true},
		{"null", `"WARN_PERCENT":null`, true},
		{"strict_day", `"BILLING_DAY":15`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := newFixture(t).dir
			raw := `{"billing_day":15,"vendor_mode":"keep",` + tc.extra + `}`
			writeFileT(t, puConfigPath(dir), raw)
			bundle, err := ExportBackupBundle(dir)
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), billingPhone) || len(bundle.Files) != 0 || puLoadConfig(dir).BillingDay != 0 {
					t.Fatalf("不应导出不可恢复的套餐 %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			dst := newFixture(t).dir
			if _, err := RestoreBackupBundle(dst, bundle); err != nil {
				t.Fatal(err)
			}
			if r := actionPhoneUsageSetAt(dst, map[string]string{"warn_percent": "85"}, time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)); !r.OK {
				t.Fatal(r)
			}
			cfg := puLoadConfig(dst)
			saved := readFileStr(puConfigPath(dst))
			if cfg.BillingDay != 15 || cfg.WarnPercent != 85 || strings.Contains(saved, "PLAN_GB") || strings.Contains(saved, "ANCHOR_GB") || !strings.Contains(saved, `"keep"`) {
				t.Fatal(saved)
			}
			if tc.name == "anchor" {
				if cfg.AnchorGB["1"] != 1 {
					t.Fatal(saved)
				}
			} else if cfg.PlanGB["1"] != 1 || cfg.PlanGB["2"] != 0 {
				t.Fatal(saved)
			}
		})
	}
}

func TestBillingRejectsUnreadableRuleExport(t *testing.T) {
	for _, bad := range []string{`"BILLING_DAY":15`, `"billing_day":32`, `"billing_day":15,"BILLING_DAY":15`} {
		f := newFixture(t)
		path := rulesFilePath(f.dir)
		raw := `{"devices":{},"blacklist":[],` + bad + `}`
		writeFileT(t, path, raw)
		if err := validateBackupFileSemantics(billingRules, []byte(raw)); err == nil {
			t.Errorf("恢复不能接受无效的继承账期 %s", raw)
		}
		bundle, err := ExportBackupBundle(f.dir)
		if err == nil || len(bundle.Files) != 0 || readFileStr(path) != raw {
			t.Errorf("不应导出或改写无效的继承账期 %s", raw)
		}
	}
}

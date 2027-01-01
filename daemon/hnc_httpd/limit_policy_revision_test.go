package main

import (
	"os"
	"testing"
)

func policyEditorRow(c *limitCtl) map[string]any {
	row := map[string]any{"mac": tMAC, "status": "allowed", "online": true, "limit_enabled": true, "down_mbps": 10.0, "up_mbps": 5.0}
	c.annotateDevices([]map[string]any{row}, true)
	return row
}

func TestPolicyRevisionReadYourWrites(t *testing.T) {
	f := policyNight(t, true)
	read := func() map[string]any { return policyEditorRow(f.c) }
	old := read()
	s0, q0 := asString(old["schedule_revision"]), asString(old["quota_revision"])
	if s0 == "" || q0 == "" {
		t.Fatalf("缺少初始版本，包括未设置的配额 %+v", old)
	}
	set := func(rev, end string) actionResp {
		return f.c.actionScheduleSet(map[string]string{"mac": tMAC, "revision": rev,
			"windows": `[{"start":"22:00","end":"` + end + `","down_mbps":2,"up_mbps":1}]`})
	}
	quota := func(rev, daily string) actionResp {
		return f.c.actionQuotaSet(map[string]string{"mac": tMAC, "revision": rev, "daily_gb": daily, "action": "block"})
	}
	conflict := func(r actionResp) {
		t.Helper()
		if r.OK || r.Error != "conflict" || actionHTTPStatus(r) != 409 {
			t.Fatalf("旧版本写回未被拒绝 %+v", r)
		}
	}
	if r := set(s0, "06:30"); !r.OK {
		t.Fatal(r)
	}
	if r := quota(q0, "2"); !r.OK {
		t.Fatal(r)
	}
	saved := read()
	s1, q1 := asString(saved["schedule_revision"]), asString(saved["quota_revision"])
	if s1 == "" || q1 == "" || s1 == s0 || q1 == q0 {
		t.Fatalf("版本未更新 %+v", saved)
	}
	check := func(pending bool) {
		t.Helper()
		row := read()
		if row["schedule_revision"] != s1 || row["quota_revision"] != q1 ||
			row["schedule"].(map[string]any)["windows"].([]schedWindow)[0].End != "06:30" ||
			row["quota"].(map[string]any)["daily_gb"] != 2.0 {
			t.Fatalf("设备定义与版本不一致 %+v", row)
		}
		e := row["effective"].(map[string]any)
		if (e["policy_pending"] == true) != pending || pending && (e["applied"] == true || e["verified"] == true) {
			t.Fatalf("重算状态与定义混用 %+v", row)
		}
	}
	check(true)
	conflict(set(s0, "07:00"))
	conflict(quota(q0, "1"))
	conflict(quota("", "3"))
	f.c.tick(at(28, 22, 0))
	check(false)
	conflict(f.c.actionQuotaClear(map[string]string{"mac": tMAC, "revision": q0}))
	conflict(f.c.actionScheduleClear(map[string]string{"mac": tMAC, "revision": s0}))
	f.newCtl()
	// 冷启动首轮校时前没有可编辑的配额视图，仍须拒绝按空配置写回。
	conflict(quota(q0, "3"))
	f.c.tick(at(28, 22, 1))
	check(false)
	if r := f.c.actionQuotaClear(map[string]string{"mac": tMAC, "revision": q1}); !r.OK {
		t.Fatal(r)
	}
	if r := f.c.actionScheduleClear(map[string]string{"mac": tMAC, "revision": s1}); !r.OK {
		t.Fatal(r)
	}
	row := read()
	if row["quota"] != nil || row["schedule"] != nil || row["quota_revision"] != q0 || row["effective"].(map[string]any)["policy_pending"] != true {
		t.Fatal(row)
	}
	conflict(set(s1, "07:00"))
	conflict(f.c.actionQuotaClear(map[string]string{"mac": tMAC, "revision": q1}))
	if saved["quota"].(map[string]any)["daily_gb"] != 2.0 || old["schedule"].(map[string]any)["windows"].([]schedWindow)[0].End != "07:00" {
		t.Fatal("历史回读内容被原地修改")
	}
}

func TestPolicyRevisionFailedSave(t *testing.T) {
	f := policyNight(t, true)
	before := policyEditorRow(f.c)
	if err := os.Remove(f.c.policyPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.c.policyPath(), 0700); err != nil {
		t.Fatal(err)
	}
	r := f.c.actionScheduleClear(map[string]string{"mac": tMAC, "revision": asString(before["schedule_revision"])})
	after := policyEditorRow(f.c)
	if r.OK || r.Error != "write failed" || after["schedule"] == nil || after["schedule_revision"] != before["schedule_revision"] ||
		after["effective"].(map[string]any)["policy_pending"] == true {
		t.Fatal(r, after)
	}
}

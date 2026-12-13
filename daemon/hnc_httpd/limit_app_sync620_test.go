//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestLimitRepair620SkipSlot(t *testing.T) {
	for _, op := range []string{"reserve", "offline", "qos", "restore", "merge", "all"} {
		t.Run(op, func(t *testing.T) {
			dir, p := limitSlotEnv(t, `{"devices":{}}`)
			ticket := func(n int) string { return filepath.Join(dir, "run", "tc_limit_repair_"+strconv.Itoa(n)) }
			writeFileT(t, ticket(5), "aa:bb:cc:dd:ee:08 5\n")
			if err := os.Symlink("missing", ticket(6)); err != nil {
				t.Fatal(err)
			}
			var err error
			switch op {
			case "reserve":
				_, err = rulesStore.AllocMarkID(dir, slotMAC1)
			case "offline":
				_, err = rulesStore.UpdateDeviceLimit(dir, slotMAC1, "", "10", "5", true)
			case "qos":
				_, err = rulesStore.SetDeviceAppQoS(dir, slotMAC1, true)
			case "merge":
				err = (realMergeOps{&server{hncDir: dir}}).persistOfflineRule(slotMAC1, ruleState{limit: true, down: 1500})
			case "restore":
				writeFileT(t, filepath.Join(dir, "data", "app_limits.json"), `{"version":1,"items":[{"mac":"`+slotMAC1+`","app_id":"bilibili","down_mbps":4}]}`)
				_, _, _, err = readRestoreInputs(dir)
			case "all":
				for id := 1; id <= 99; id++ {
					if id != 6 {
						writeFileT(t, ticket(id), "reserved")
					}
				}
				if _, e := rulesStore.AllocMarkID(dir, slotMAC1); !errors.Is(e, errMarkIDExhausted) {
					t.Errorf("未拒绝占用全部待核验的槽位: %v", e)
				}
				if b, e := os.ReadFile(p); e != nil || string(b) != `{"devices":{}}` {
					t.Fatalf("分配失败仍修改规则 %s %v", b, e)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			dm, found, err := rulesStore.limitDeviceAndSlot(dir, slotMAC1)
			if err != nil || !found || anyToRuleInt(dm["mark_id"]) != 7 {
				t.Fatalf("未保留待核验槽位 %+v %v", dm, err)
			}
			writeFileT(t, ticket(7), slotMAC1+" 7\n")
			if got, err := rulesStore.AllocMarkID(dir, slotMAC1); err != nil || got != 7 {
				t.Fatalf("丢失已有设备的编号 %d %v", got, err)
			}
		})
	}
}

func TestLimitAppSync620(t *testing.T) {
	for _, mode := range []string{"configured", "qos", "owned", "other", "clear", "failed"} {
		t.Run(mode, func(t *testing.T) {
			_, dir, _ := hnc08Env(t)
			wait := nativeSideEffectBarrier(t, dir)
			switch mode {
			case "owned":
				writeFileT(t, filepath.Join(dir, "run", "app_limits.devs"), "wlan2 9\n")
			case "qos":
				if err := rulesStore.SetDeviceField(dir, hnc08MAC, "app_qos", true); err != nil {
					t.Fatal(err)
				}
			default:
				mac := hnc08MAC
				if mode == "other" {
					mac = slotMAC2
				}
				writeFileT(t, filepath.Join(dir, "data", "app_limits.json"), `{"version":1,"items":[{"mac":"`+mac+`","app_id":"bilibili","down_mbps":4}]}`)
			}
			dirty := filepath.Join(dir, "run", "app_limit.dirty")
			if mode == "failed" {
				if err := os.Mkdir(dirty, 0700); err != nil {
					t.Fatal(err)
				}
			}
			p := map[string]string{"mac": hnc08MAC, "rate_down": "15mbit", "rate_up": "2mbit"}
			var r actionResp
			if mode == "clear" {
				r = actionRuleClear(dir, p)
			} else {
				r = actionRuleSet(dir, p)
			}
			if mode == "failed" {
				if r.OK || r.Status != actionStatusPartial || r.Steps["app_limits"] != actionStepFailed || r.Steps["readback"] != actionStepVerified {
					t.Errorf("未反映通知失败 %+v", r)
				}
				if _, err := os.Stat(filepath.Join(dir, "run", "tc_limit_repair_9")); err != nil {
					t.Errorf("通知待修复记录丢失 %v", err)
				}
			} else if mode == "other" {
				if !r.OK || r.Steps["app_limits"] != "" {
					t.Errorf("错误归属 %+v", r)
				}
			} else {
				if !r.OK || r.Steps["app_limits"] != actionStepPending || r.Steps["down"] == actionStepPending {
					t.Errorf("未分开设备和应用结果 %+v", r)
				}
				if f, err := os.Lstat(dirty); err != nil || !f.Mode().IsRegular() {
					t.Errorf("回包前通知未落地 %v", err)
				}
			}
			wait()
		})
	}
}

func TestQuickHealthAppSync620(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2")
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{}}`)
	for _, name := range []string{"app_limit.dirty", "app_limit.dirty.applying", "app_limit.dirty.processing"} {
		file := filepath.Join(dir, "run", name)
		writeFileT(t, file, "")
		card := (&server{}).evalShapingOffloadCard(dir, true)
		if card.Metrics["app_limits_pending"] != true || card.Status == qhStatusOK || card.ReasonCode != "app_limits_pending" {
			t.Errorf("%s %+v", name, card)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		card = (&server{}).evalShapingOffloadCard(dir, true)
		if card.Metrics["app_limits_pending"] != false || card.ReasonCode == "app_limits_pending" {
			t.Fatal(card)
		}
	}
}

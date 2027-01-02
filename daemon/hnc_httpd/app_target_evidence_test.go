//go:build unix

package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 限时和类别页应只确认当前目标，纠正前的同步回执不能证明纠正后的规则已执行。
func TestAppControlTargetChanges(t *testing.T) {
	for _, kind := range []string{"app_time_limits", "category_blocks"} {
		t.Run(kind, func(t *testing.T) {
			dir, s := period620Setup(t)
			dpiUserRulesReset()
			t.Cleanup(dpiUserRulesReset)
			const mac, host = period620Dev, "courses.classroom.example"
			now := time.Now()
			if kind == "app_time_limits" {
				if err := saveAppUsageDay(dir, period620Day(now, mac)); err != nil {
					t.Fatal(err)
				}
				period620Set(t, s)
			} else if r := actionCategoryBlockSet(s, map[string]string{"mac": mac, "category": "video", "enabled": "true"}); !r.OK {
				t.Fatal(r)
			}
			check := func(stage string, desired, onDisk, pending bool) {
				t.Helper()
				rows, ok, wait := s.blocksForAPI(mac, now)
				matched := false
				for _, row := range rows {
					if row.Kind == "domain" && row.Value == host {
						matched = true
					}
				}
				saved := strings.Contains(readFileStr(connBlocksDNS(dir)), mac+" "+host+"\n")
				if !ok || wait != pending || matched != desired || saved != onDisk {
					t.Fatalf("%s 连接页或落盘错误，可读=%t 待同步=%t 期望目标=%t 已写入=%t", stage, ok, wait, matched, saved)
				}
				body := period620Get(t, s, "app_time?days=1&mac="+mac)
				entries, _ := body[kind].([]any)
				if len(entries) != 1 {
					t.Fatalf("%s 规则数量 %d", stage, len(entries))
				}
				entry := entries[0].(map[string]any)
				if body["app_controls_sync_pending"] != pending || entry["enforced"] != !pending {
					t.Errorf("%s 连接待同步=%t 时长待同步=%v 已执行=%v", stage, wait, body["app_controls_sync_pending"], entry["enforced"])
				}
			}
			check("原规则", false, false, false)
			correctForTest(t, s, map[string]string{"app_id": "douyin", "name": host, "kinds": "domain"})
			check("纠正后", true, false, true)
			writeStub(t, dir, "connblock_sync.sh", "exit 1\n")
			s.connBlockRefresh()
			check("已写入但执行失败", true, true, true)
			filterStubConn(t, dir)
			if r := s.connBlockApplyLocked(true); !r.OK {
				t.Fatal(r)
			}
			check("重试成功", true, true, false)
			if r := actionDPICorrectDel(s, map[string]string{"all": "true"}); !r.OK {
				t.Fatal(r)
			}
			check("撤销后", false, true, true)
			s.connBlockRefresh()
			check("撤销已执行", false, false, false)
			filterWrite(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
			check("切换接口", false, false, true)
		})
	}
}

// 两条策略可以展开为完全相同的地址。合并后的地址摘要不代表每条策略仍有目标。
func TestAppControlEvidenceRequiresCurrentSource(t *testing.T) {
	dir, s := period620Setup(t)
	now := time.Now()
	if err := saveAppUsageDay(dir, period620Day(now, period620Dev)); err != nil {
		t.Fatal(err)
	}
	period620Set(t, s)
	prev := lastFilterSync(dir, connSyncFile)
	x, err := s.readConnSources(prev)
	if err != nil {
		t.Fatal(err)
	}
	all, err := s.effectiveBlocks(x, now)
	if err != nil || len(all.Items) == 0 || !s.matchesConnTargets(prev, all) {
		t.Fatalf("原策略应已同步，条目=%d 错误=%v", len(all.Items), err)
	}
	for i := range all.Items {
		all.Items[i].Source = connBlockSrcCategory
		all.Items[i].Ref = "video"
	}
	if s.matchesConnTargets(prev, all) {
		t.Fatal("相同地址下把应用限时的回执复用给了类别封锁")
	}
}

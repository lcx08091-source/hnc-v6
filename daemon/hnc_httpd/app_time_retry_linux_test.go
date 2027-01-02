//go:build linux

package main

import (
	"os"
	"testing"
	"time"
)

func TestAppTimeVerifiedRetryAfterFailure(t *testing.T) {
	for _, mode := range []string{"success", "retry_failure", "never_confirmed", "raised", "deleted"} {
		t.Run(mode, func(t *testing.T) {
			dir, s := period620Setup(t)
			dpiUserRulesReset()
			t.Cleanup(dpiUserRulesReset)
			now := time.Now()
			d := period620Day(now, period620Dev)
			d.Active["8"][period620Dev+"|douyin"] = 50
			if err := saveAppUsageDay(dir, d); err != nil {
				t.Fatal(err)
			}
			period620Set(t, s)
			setTodayActive(now, period620Dev+"|douyin", 60)
			if mode == "never_confirmed" {
				writeStub(t, dir, "connblock_sync.sh", "exit 1\n")
			}
			s.connBlockRefresh()
			if err := commitAppDay(dir, d.Date, nil, os.ErrPermission); err == nil {
				t.Fatal("写入成功")
			}
			resetAppTimeGlobals(t)
			s = newServer(dir)
			check := func(stage string) {
				t.Helper()
				tk := s.dnsTK()
				tk.refreshBlocklist(time.Now())
				hit := tk.blk.match(period620Dev, "douyin.com")
				a := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
				lim := a["app_time_limits"].([]any)[0].(map[string]any)
				t.Logf("%s 同步=%s 内存DNS=%t 文件DNS=%t 时长=%v 已执行=%v", stage, lastFilterSync(dir, connSyncFile).State, hit, testFlowDNS(dir), lim["used_sec"], lim["enforced"])
				if hit != (mode != "never_confirmed") || lim["enforced"] != false || a["app_controls_sync_pending"] != true {
					t.Error("已确认限时应保留，未确认的目标不得新增")
				}
			}
			check("重载")
			if mode == "never_confirmed" {
				return
			}
			correctForTest(t, s, map[string]string{"app_id": "douyin", "name": "lesson.classroom.example", "kinds": "domain"})
			if mode != "success" {
				writeStub(t, dir, "connblock_sync.sh", "exit 1\n")
			}
			s.connBlockRefresh()
			check("更新目标")
			s = newServer(dir)
			check("再次重载")
			if len(s.connBlockDerived(nextLocalMidnight(now))) != 0 {
				t.Fatal("旧日限制延至次日")
			}
			filterStubConn(t, dir)
			if mode == "raised" || mode == "deleted" {
				minutes := "2"
				if mode == "deleted" {
					minutes = "0"
				}
				r := actionAppTimeLimitSet(s, map[string]string{"mac": period620Dev, "app_id": "douyin", "minutes": minutes})
				tk := s.dnsTK()
				tk.refreshBlocklist(time.Now())
				if !r.OK || testFlowDNS(dir) || tk.blk.match(period620Dev, "douyin.com") {
					t.Fatalf("已调高或删除的限额仍在执行 %v", r)
				}
				return
			}
			if r := s.connBlockApplyLocked(true); !r.OK {
				t.Fatal(r)
			}
			check("再次执行")
			if !testFlowDNS(dir) {
				t.Error("重试丢失达限规则")
			}
		})
	}
}

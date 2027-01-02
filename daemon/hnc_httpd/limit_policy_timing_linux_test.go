package main

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func TestGlobalQuotaEnabledAfterZero(t *testing.T) {
	for _, mode := range []string{"same_table", "fresh_table", "master", "unsaved_sample", "shutdown_before_tick", "action_before_tick", "write_retry"} {
		t.Run(mode, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2027, 1, 12, 16, 20, 0, 0, time.UTC))
			monthly := map[string]string{"section": "monthly_quota", "enabled": "true", "limit_gb": "0.0625"}
			set := func(p map[string]string) {
				t.Helper()
				if v := actionAlertConfigSet(r.dir, p); !v.OK {
					t.Fatal(v)
				}
			}
			if mode == "master" {
				set(map[string]string{"section": "master", "enabled": "false"})
				set(monthly)
			}
			if mode == "unsaved_sample" {
				r.snapshot([]byte("{}"), true)
			}
			r.sample(0, 0)
			switch mode {
			case "master":
				set(map[string]string{"section": "master", "enabled": "true"})
				r.c.tick(r.now)
			case "same_table", "unsaved_sample":
				set(monthly)
				r.c.tick(r.now)
			case "fresh_table":
				set(monthly)
				r.sample(0, 0)
			case "shutdown_before_tick":
				set(monthly)
				r.c.flushUsage(r.now, true)
			case "action_before_tick", "write_retry":
				path := r.c.statePath()
				if mode == "write_retry" {
					if err := os.Rename(path, path+".saved"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				}
				v := dispatchAction(&server{hncDir: r.dir, limitCtl: r.c}, "alert_config_set", monthly, true)
				if !v.OK {
					t.Fatal(v)
				}
				if mode == "write_retry" {
					if v.Status != actionStatusPartial || v.Steps["config"] != actionStepApplied || v.Steps["quota_baseline"] != actionStepPending {
						t.Errorf("配置已保存但计量起点待重试，实际回执 %+v", v)
					}
					r.c.tick(r.now)
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(path+".saved", path); err != nil {
						t.Fatal(err)
					}
					r.jump(time.Minute)
					r.c.tick(r.now)
				}
			}

			r.newCtl()
			var notified int
			r.c.emitNotify = func(_, kind string) {
				if kind != "quota" {
					t.Fatal(kind)
				}
				notified++
			}
			r.sample(80<<20, 0)
			r.sample(80<<20, 0)
			if m, status := r.month(1); m.RX != 80<<20 || status != "ok" || len(gqAlerts(r.ctlFixture)) != 1 || notified != 1 {
				t.Fatalf("重启后本月应计 80 MiB 并只告警一次，实际 %+v %s，告警 %d，通知 %d", m, status, len(gqAlerts(r.ctlFixture)), notified)
			}
		})
	}
}

func TestPolicyRetryAfterClockCorrection(t *testing.T) {
	for _, mode := range []string{"rollback", "restart", "forward"} {
		t.Run(mode, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2027, 1, 12, 14, 0, 0, 0, time.UTC))
			old := clockAutoTime
			clockAutoTime = func() (bool, bool) { return true, true }
			t.Cleanup(func() { clockAutoTime = old })
			if v := r.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"00:00","end":"00:00","block":true}]`}); !v.OK {
				t.Fatal(v)
			}
			r.sample(0, 0)
			if !r.rules[tMAC].Blocked {
				t.Fatal("时段未生效")
			}
			if v := r.c.actionScheduleClear(map[string]string{"mac": tMAC}); !v.OK {
				t.Fatal(v)
			}
			apply := r.c.apply
			r.c.apply = func(mac string, _, _ limitRule) applyResult {
				r.calls = append(r.calls, mac)
				return applyResult{Status: actionStatusFailed, Err: os.ErrDeadlineExceeded}
			}
			r.c.tick(r.now)
			r.c.apply = apply
			if len(r.calls) != 2 || !r.rules[tMAC].Blocked {
				t.Fatal("首次解除失败未生效")
			}
			r.calls = nil
			if mode == "forward" {
				r.now = r.now.Add(5 * time.Minute)
			} else {
				r.now = r.now.Add(-2 * time.Hour)
			}
			if mode == "restart" {
				clockForget(r.dir)
				r.newCtl()
			}
			r.c.tick(r.now)
			r.jump(29 * time.Second)
			if mode == "restart" {
				clockForget(r.dir)
				r.newCtl()
			}
			r.c.tick(r.now)
			if len(r.calls) != 0 || !r.rules[tMAC].Blocked {
				t.Fatal("校时不得跳过首次退避")
			}
			r.jump(time.Second)
			r.c.tick(r.now)
			if len(r.calls) != 1 || r.rules[tMAC].Blocked {
				t.Fatalf("首次退避 30 秒后应解除断网，调用 %v，规则 %+v", r.calls, r.rules[tMAC])
			}
			r.jump(time.Minute)
			r.c.tick(r.now)
			if len(r.calls) != 1 || r.rules[tMAC].Blocked {
				t.Fatalf("校时后应重试一次并解除断网，调用 %v，规则 %+v", r.calls, r.rules[tMAC])
			}
		})
	}
}

func TestPolicyLateTableAcrossMonth(t *testing.T) {
	for _, tc := range []struct {
		seconds int
		legacy  bool
	}{{5, false}, {6, false}, {10, false}, {120, false}, {6, true}, {90, true}, {91, true}, {300, true}} {
		t.Run(fmt.Sprintf("%ds/legacy=%t", tc.seconds, tc.legacy), func(t *testing.T) {
			base := time.Date(2028, time.February, 29, 23, 59, 55, 0, time.FixedZone("NPT", 20700))
			r := quotaLabStart(t, base)
			r.quota(tMAC, "daily_gb", "0.006")
			row := ""
			if tc.legacy && tc.seconds == 300 {
				row = `,"last_seen":0`
			} else if !tc.legacy {
				row = fmt.Sprintf(`,"last_seen":%d,"stats_binding":"fixture"`, base.Unix())
			}
			publish := func(rx int64) {
				r.snapshotWithStep(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.5","rx_bytes":%d,"tx_bytes":0%s}}`, tMAC, rx, row), false, 0)
			}
			check := func(want uint64, alerts int) {
				t.Helper()
				_, q := hnc04View(t, r.c, tMAC)
				if q["used_today"] != want || q["used_month"] != want || r.rules[tMAC].Blocked != (want > 0) || r.alerts() != alerts {
					t.Fatalf("期望日月各 %d 字节和 %d 条告警，实际日 %v 月 %v 断网 %t 告警 %d", want, alerts, q["used_today"], q["used_month"], r.rules[tMAC].Blocked, r.alerts())
				}
			}
			publish(0)
			r.c.tick(base)
			r.jump(4 * time.Second)
			entry := r.now
			r.jump(time.Duration(tc.seconds) * time.Second)
			publish(8 << 20)
			r.c.tick(entry)
			check(0, 0)
			if tc.seconds == 10 || tc.seconds == 300 {
				r.newCtl()
			}
			r.c.tick(r.now)
			check(8<<20, 1)
			r.jump(time.Minute)
			r.c.tick(r.now)
			check(8<<20, 1)
		})
	}
}

func TestBackupPreservesLocalQuotaBaseline(t *testing.T) {
	for _, mode := range []string{"monthly", "device", "failed_snapshot"} {
		t.Run(mode, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2027, 1, 12, 16, 20, 0, 0, time.UTC))
			s := newServer(r.dir)
			t.Cleanup(s.dnsTK().Shutdown)
			s.limitCtl = r.c
			mmWrite(t, r.dir, "bin/webui_guard.sh", "echo WEBUI_GUARD=applied mode=all entries=0 v6=1\n")
			r.sample(0, 0)
			src := newFixture(t)
			device := mode == "device"
			if device {
				if v := src.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "0.0625", "action": "block"}); !v.OK {
					t.Fatal(v)
				}
			} else if v := actionAlertConfigSet(src.dir, map[string]string{"section": "monthly_quota", "enabled": "true", "limit_gb": "0.0625"}); !v.OK {
				t.Fatal(v)
			}
			b := policyBundle(t, src.dir)
			if mode == "failed_snapshot" {
				path := r.c.statePath()
				if err := os.Rename(path, path+".prev"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				canon, err := validateBackupBundleWithDir(r.dir, b)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := restoreValidatedBackupBundle(r.dir, canon, s); err == nil || restoreCommitted(err) {
					t.Fatalf("计量起点写入失败时不能提交配置，实际 %v", err)
				}
				if _, err := os.Stat(alertConfigPath(r.dir)); !os.IsNotExist(err) {
					t.Fatalf("失败后留下了新告警配置 %v", err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".prev", path); err != nil {
					t.Fatal(err)
				}
			}
			if res := policyBackupPost(t, s, b); res["status"] != "applied" {
				t.Fatal(res)
			}
			// 配置已提交，下一轮调度尚未运行，模拟进程重建。
			r.newCtl()
			r.sample(80<<20, 0)
			r.sample(80<<20, 0)
			alerts := len(gqAlerts(r.ctlFixture))
			if device {
				alerts = r.alerts()
			}
			if m, status := r.month(1); m.RX != 80<<20 || status != "ok" || alerts != 1 || r.rules[tMAC].Blocked != device {
				t.Fatalf("重启后本月应计 80 MiB，新告警一次，仅设备配额断网，实际 %+v %s 告警 %d 断网 %t", m, status, alerts, r.rules[tMAC].Blocked)
			}
		})
	}
}

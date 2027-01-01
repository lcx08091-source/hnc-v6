package main

import (
	"strings"
	"testing"
	"time"
)

// mmFixture 只操作临时目录和假规则。用不同的观测时间模拟等待动作锁，
// 无需睡眠。设备表来自当前时刻，新 MAC 仍沿用本轮开始时的活动记录。
func TestRMAC620ReconnectBeforeAutoInherit(t *testing.T) {
	for _, tc := range []struct {
		name             string
		seen             int64
		ip               string
		offline, inherit bool
	}{
		{"old_rejoined_after_five_seconds", 5, "192.168.43.20", false, false},
		{"old_rejoined_after_six_seconds", 6, "192.168.43.20", false, false},
		{"old_address_withdrawn", 0, "", false, false},
		{"old_address_withdrawn_and_expired", -121, "", false, true},
		{"old_last_live_second", -120, "192.168.43.20", false, false},
		{"old_expired", -121, "192.168.43.20", false, true},
		{"old_explicitly_offline", 0, "192.168.43.20", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, ops := mmFixture(t)
			start := time.Now().Add(-6 * time.Second)
			seedAuto620(t, dir, start)
			devs := mmRead(t, dir, "data/devices.json")
			devs[mmNew].(map[string]any)["last_seen"] = start.Unix()
			old := map[string]any{"mac": mmOld, "ip": tc.ip, "iface": "wlan1", "last_seen": start.Unix() + tc.seen}
			if tc.offline {
				old["online"] = false
			}
			devs[mmOld] = old
			mmWrite(t, dir, "data/devices.json", devs)
			before := filterRead(t, rulesFilePath(dir))
			s.rmacReconcile(start)
			alias := loadMACAliases(dir)[mmOld]
			inherited := loadRMACState(dir).AutoInherited[mmNew].OldMAC
			if tc.inherit {
				if alias != mmNew || inherited != mmOld || len(ops.calls) == 0 {
					t.Fatal("offline source did not transfer its settings", ops.calls, alias, inherited)
				}
			} else if alias != "" || inherited != "" || len(ops.calls) != 0 || filterRead(t, rulesFilePath(dir)) != before {
				t.Fatal("transferred settings without confirming the old device was offline", ops.calls, alias, inherited)
			}
		})
	}
}

// 时钟异常或地址撤回可以随下一份快照恢复，不应永久禁止自动继承。
func TestRMAC620ReconnectRechecksEvidence(t *testing.T) {
	for _, name := range []string{"old_without_time", "old_time_invalid", "old_unknown", "old_case_conflict", "new_future", "new_expired"} {
		t.Run(name, func(t *testing.T) {
			dir, s, ops := mmFixture(t)
			now := time.Now()
			seedAuto620(t, dir, now)
			path := "data/devices.json"
			current := mmRead(t, dir, path)
			devs := mmRead(t, dir, path)
			switch name {
			case "old_without_time":
				devs[mmOld] = map[string]any{"ip": ""}
			case "old_time_invalid":
				devs[mmOld] = map[string]any{"ip": "", "last_seen": "unknown"}
			case "old_unknown":
				devs[mmOld] = nil
			case "old_case_conflict":
				devs[mmOld] = map[string]any{"online": false}
				devs[strings.ToUpper(mmOld)] = map[string]any{"ip": "", "last_seen": now.Unix()}
			case "new_future":
				devs[mmNew].(map[string]any)["last_seen"] = now.Unix() + 6
			case "new_expired":
				devs[mmNew].(map[string]any)["last_seen"] = now.Unix() - 121
			}
			mmWrite(t, dir, path, devs)
			s.rmacReconcile(now)
			if len(ops.calls) != 0 || loadMACAliases(dir)[mmOld] != "" {
				t.Fatal("ambiguous device evidence caused inheritance", ops.calls)
			}
			mmWrite(t, dir, path, current)
			s.rmacReconcile(now.Add(time.Second))
			if loadMACAliases(dir)[mmOld] != mmNew || loadRMACState(dir).AutoInherited[mmNew].OldMAC != mmOld {
				t.Fatal("fresh evidence failed to resume inheritance", ops.calls)
			}
		})
	}
}

// 第一对设备开始迁移时，第二对的旧 MAC 在设备表上重新出现。
// 本轮初筛看不到它，必须依靠第二对取得 actionMu 后的重读来阻止误并。
func TestRMAC620ReconnectBetweenCandidates(t *testing.T) {
	const firstOld, firstNew = "00:1a:11:22:33:45", "0a:a1:19:5b:00:08"
	dir, s, ops := mmFixture(t)
	start := time.Now().Add(-6 * time.Second)
	seedAuto620(t, dir, start)
	f := loadMacMergeFile(dir)
	// 两对地址各自有独立证据，避免同分歧义先于重连检查拦住本用例。
	f.Profiles[firstOld], f.Profiles[firstNew] = cloneMacProfile(f.Profiles[mmOld]), cloneMacProfile(f.Profiles[mmNew])
	for _, mac := range []string{firstOld, firstNew} {
		f.Profiles[mac].DHCPName, f.Profiles[mac].MDNSName = "Living-Room-Tablet", "Tablet-Living-Room"
	}
	f.Suggestions[firstNew] = []macMergeCand{{OldMAC: firstOld, Score: 93, Ts: start.Unix()}}
	if err := saveMacMergeFile(dir, f); err != nil {
		t.Fatal(err)
	}
	path := "data/devices.json"
	devs := mmRead(t, dir, path)
	devs[mmNew].(map[string]any)["last_seen"] = start.Unix()
	devs[firstNew] = map[string]any{"mac": firstNew, "ip": "192.168.43.32", "last_seen": start.Unix()}
	mmWrite(t, dir, path, devs)
	fixture := macMergeOpsFor
	macMergeOpsFor = func(*server) mergeOps {
		macMergeOpsFor = fixture
		devs[mmOld] = map[string]any{"mac": mmOld, "ip": "192.168.43.20", "last_seen": start.Unix() + 6}
		mmWrite(t, dir, path, devs)
		return ops
	}
	s.rmacReconcile(start)
	aliases := loadMACAliases(dir)
	if aliases[firstOld] != firstNew || aliases[mmOld] != "" || loadRMACState(dir).AutoInherited[mmNew].OldMAC != "" {
		t.Fatal("reconnect during another migration was ignored", aliases, ops.calls)
	}
	delete(devs, mmOld)
	mmWrite(t, dir, path, devs)
	s.rmacReconcile(start.Add(7 * time.Second))
	if loadMACAliases(dir)[mmOld] != mmNew {
		t.Fatal("second candidate did not recover after the old device left")
	}
}

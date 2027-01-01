package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 与计数写者的契约一致，IPv4 按 IP 计，IPv6 按 MAC 归并。
// 换址后首份总数可能下降（仅余原 IPv6）或升高（接手旧 IPv4）。
func TestUsageAddressRC2(t *testing.T) {
	const gib = int64(1 << 30)
	for _, tc := range []struct {
		name, ip, iface string
		next            int64
	}{
		{"保留双栈历史", "192.0.2.11", "wlan2", gib / 2},
		{"新地址已有较大计数", "192.0.2.11", "wlan2", 4 * gib},
		{"同地址更换接口", "192.0.2.10", "wlan3", 4 * gib},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "2", "action": "block"}); !r.OK {
				t.Fatal(r)
			}
			now := nowBase()
			path := filepath.Join(f.dir, "data", "devices.json")
			feed := func(minute int, ip, iface string, rx, tx int64) {
				t.Helper()
				at := now.Add(time.Duration(minute) * time.Minute)
				counters := ""
				if rx >= 0 {
					// 换址前后保留一部分 IPv6 计数，最后一帧两栈均确实复位。
					v6 := min(gib/2, rx)
					counters = fmt.Sprintf(`,"rx_bytes":%d,"tx_bytes":%d,"stats_families":[%d,%d,%d,0]`, rx, tx, rx-v6, tx, v6)
				}
				writeFileT(t, path, fmt.Sprintf(`{"%s":{"ip":"%s","iface":"%s","last_seen":%d%s}}`, tMAC, ip, iface, at.Unix(), counters))
				if err := os.Chtimes(path, at, at); err != nil {
					t.Fatal(err)
				}
				f.tickExpect(at, 0, "换址不能误判达到配额")
			}
			check := func(rx, tx uint64) {
				t.Helper()
				u := f.c.st.Devices[tMAC].Usage
				if u.MonthRx != rx || u.MonthTx != tx || u.MonthBytes != rx+tx || u.DayBytes != rx+tx || f.c.MonthUsage()[tMAC] != rx+tx || f.alerts() != 0 {
					t.Fatalf("预期日/月用量 %d+%d，无超额告警，实际 %+v", rx, tx, u)
				}
			}
			const before = 3 * (1 << 29)
			feed(0, "192.0.2.10", "wlan2", 0, 0)
			feed(1, "192.0.2.10", "wlan2", before, 4)
			check(before, 4)
			if err := f.c.saveStateLocked(now.Add(time.Minute), true); err != nil {
				t.Fatal(err)
			}
			f.newCtl()
			feed(2, tc.ip, tc.iface, -1, 0) // 尚未采到新归属计数
			feed(3, tc.ip, tc.iface, tc.next, 8)
			check(before, 4)
			feed(4, tc.ip, tc.iface, tc.next+100, 24)
			check(before+100, 20)
			feed(5, tc.ip, tc.iface, 100, 21) // 同一归属内两个方向正常回卷
			check(before+200, 41)
		})
	}
}

func TestUsageAddressHistoryRC2(t *testing.T) {
	f := newFixture(t)
	now := nowBase()
	writeFileT(t, filepath.Join(f.dir, "run", "stats."+now.Format("20060102")+".jsonl"),
		fmt.Sprintf(`{"t":%d,"mac":"%s","rx":800,"tx":100}`+"\n", now.Add(-time.Minute).Unix(), tMAC))
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "monthly_gb": "1"}); !r.OK {
		t.Fatal(r)
	}
	for i, row := range []string{
		`"rx_bytes":0,"tx_bytes":0`, // 无 IP、接口的老版设备表
		`"ip":"192.0.2.1","iface":"wlan1","rx_bytes":500,"tx_bytes":100`,
		`"ip":"192.0.2.2","iface":"wlan1","rx_bytes":2500,"tx_bytes":0`,
	} {
		writeFileT(t, filepath.Join(f.dir, "data", "devices.json"), `{"`+tMAC+`":{`+row+`}}`)
		f.tickExpect(now.Add(time.Duration(i)*time.Minute), 0, "计费下限")
	}
	_, q := hnc04View(t, f.c, tMAC)
	if u := f.c.st.Devices[tMAC].Usage; u.MonthBytes != 600 || q["used_month"] != uint64(900) || q["used_today"] != uint64(900) || f.c.MonthUsage()[tMAC] != 900 {
		t.Fatalf("升级后应保留原增量与更大的 DPI 下限 %+v %+v", u, q)
	}
}

func TestOfflinePolicyRowsRC2(t *testing.T) {
	resetAppTimeGlobals(t)
	f := newFixture(t)
	s := newServer(f.dir)
	defer simStores.Delete(f.dir)
	s.limitCtl = f.c
	now := nowBase()
	const schedule = "aa:bb:cc:dd:ee:02"
	const app = "aa:bb:cc:dd:ee:03"
	const category = "aa:bb:cc:dd:ee:04"
	const transient = "aa:bb:cc:dd:ee:05"
	const preview = "02:5e:00:00:00:06"
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1"}); !r.OK {
		t.Fatal(r)
	}
	if r := f.c.actionScheduleSet(map[string]string{"mac": schedule, "windows": `[{"start":"22:00","end":"23:00","down_mbps":2}]`}); !r.OK {
		t.Fatal(r)
	}
	if r := f.c.actionQuotaSet(map[string]string{"mac": preview, "monthly_gb": "1"}); !r.OK {
		t.Fatal(r)
	}
	if err := saveAppControls(f.dir, appControlsFile{
		TimeLimits:     []appTimeLimit{{MAC: app, AppID: "video", Minutes: 15}, {MAC: preview, AppID: "video", Minutes: 10}},
		CategoryBlocks: []categoryBlock{{MAC: category, Category: "video"}},
	}); err != nil {
		t.Fatal(err)
	}
	gqFeed(f, transient, 0, 100, now)
	f.writeDevices(nil)
	f.tickExpect(now.Add(2*time.Minute), 0, "离线保留配置")
	if f.c.st.Devices[transient] == nil {
		t.Fatal("未建立过客账目")
	}
	read := func() map[string]map[string]any {
		t.Helper()
		_, out := s.buildDevicesPayload()
		rows := map[string]map[string]any{}
		for _, row := range out["devices"].([]map[string]any) {
			mac := row["mac"].(string)
			if rows[mac] != nil || row["sim"] == true || isSimMAC(mac) || mac == transient {
				t.Fatalf("重复或额外名册项 %v", row)
			}
			rows[mac] = row
		}
		return rows
	}
	rows := read()
	for mac, field := range map[string]string{tMAC: "quota", schedule: "schedule", app: "app_time_limits", category: "category_blocks"} {
		if row := rows[mac]; row["online"] != false || row[field] == nil || row["cleanup_has_entry"] != false {
			t.Errorf("离线策略缺失或误当作普通规则 %s %s %+v", mac, field, row)
		}
	}
	if len(rows) != 4 {
		t.Fatalf("期望保留四台设备，实际 %d", len(rows))
	}
	f.writeDevices(map[string][2]int64{tMAC: {100, 10}})
	if rows = read(); len(rows) != 4 || rows[tMAC]["online"] != true || rows[tMAC]["quota"] == nil {
		t.Fatalf("重连覆盖异常 %v", rows)
	}
	if r := f.c.actionQuotaClear(map[string]string{"mac": tMAC}); !r.OK {
		t.Fatal(r)
	}
	if r := f.c.actionScheduleClear(map[string]string{"mac": schedule}); !r.OK {
		t.Fatal(r)
	}
	if err := saveAppControls(f.dir, appControlsFile{}); err != nil {
		t.Fatal(err)
	}
	f.writeDevices(nil)
	f.tickExpect(now.Add(3*time.Minute), 0, "删除最后一项策略")
	if rows = read(); len(rows) != 0 {
		t.Fatalf("无配置设备不应留在名册 %v", rows)
	}
}

func TestDeviceOfflineRatesRC2(t *testing.T) {
	f := newFixture(t)
	s := newServer(f.dir)
	defer simStores.Delete(f.dir)
	path := filepath.Join(f.dir, "data", "devices.json")
	f.writeDevices(map[string][2]int64{tMAC: {10, 20}})
	s.sampleRatesOnce()
	f.writeDevices(map[string][2]int64{tMAC: {1000, 2000}})
	s.sampleRatesOnce()
	if s.rates[tMAC].rxBps <= 0 || s.rates[tMAC].txBps <= 0 {
		t.Fatal("未生成在线速率")
	}
	writeFileT(t, path, `{"`+tMAC+`":{"ip":"192.168.43.10","online":false,"rx_bytes":1000,"tx_bytes":2000}}`)
	_, out := s.buildDevicesPayload()
	rows := out["devices"].([]map[string]any)
	if len(rows) != 1 {
		t.Fatalf("设备缺失 %v", rows)
	}
	row := rows[0]
	if row["online"] != false || row["rx_bps"] != int64(0) || row["tx_bps"] != int64(0) || fmt.Sprint(row["rx_bytes"]) != "1000" || fmt.Sprint(row["tx_bytes"]) != "2000" {
		t.Fatalf("离线仅清除速率，保留计量历史 %v", row)
	}
}

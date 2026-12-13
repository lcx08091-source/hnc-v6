package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 时间和来源都在临时目录内控制。应用脚本由 withQosWorld 记录，
// 健康检查使用 newNatTestEnv 的独立接口、内核队列和命令替身。
func putWDTable620(t *testing.T, path string, stamp time.Time, data string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func TestWatchdogFresh620Online(t *testing.T) {
	t0 := time.Date(2026, 10, 7, 10, 0, 0, 0, cst)
	for _, tc := range []struct {
		delta int
		first int
	}{
		{-91, 0}, {-90, 5}, {5, 5}, {6, 0},
	} {
		t.Run(fmt.Sprint(tc.delta), func(t *testing.T) {
			a := withTempOnlineAcc(t)
			const row = `{"aa:bb:cc:dd:ee:01":{"online":true},"aa:bb:cc:dd:ee:02":{"ip":"192.0.2.8"}}`
			putWDTable620(t, a.devices, t0.Add(time.Duration(tc.delta)*time.Second), row)
			a.sample(t0)
			a.sample(t0.Add(5 * time.Minute))
			a.sample(t0.Add(10 * time.Minute))
			if got := a.pending[onlineKey{"20261007", macA}]; got != tc.first || len(a.pending) != tc.first/5 {
				t.Errorf("同一份旧表不能持续计时，得到 %v，期望只计 %d 分钟", a.pending, tc.first)
			}
			// 相同内容原子换代。重新观测只补本轮，既不追记故障期也不重复结算。
			t1 := t0.Add(15 * time.Minute)
			putWDTable620(t, a.devices, t1, row)
			a.sample(t1)
			a.sample(t1)
			a.flush(t1)
			a.flush(t1)
			lines := readLines(t, a.file)
			if len(lines) != 1 || !strings.HasSuffix(lines[0], fmt.Sprintf(`"mac":"%s","m":%d}`, macA, tc.first+5)) {
				t.Errorf("恢复后累计有误 %v", lines)
			}
		})
	}
}

func TestWatchdogFresh620Mixed(t *testing.T) {
	now := time.Date(2026, 10, 7, 10, 0, 0, 0, cst)
	a := withTempOnlineAcc(t)
	putWDTable620(t, a.devices, now.Add(-time.Hour), fmt.Sprintf(`{
        "aa:bb:cc:dd:ee:01":{"online":true},
        "aa:bb:cc:dd:ee:02":{"last_seen":"%d"},
        "aa:bb:cc:dd:ee:03":{"online":false,"last_seen":%d},
        "aa:bb:cc:dd:ee:04":{"online":true,"last_seen":%d}
    }`, now.Unix()-90, now.Unix(), now.Unix()+6))
	a.sample(now)
	if len(a.pending) != 1 || a.pending[onlineKey{"20261007", macB}] != 5 {
		t.Errorf("文件时间不能覆盖独立观测或令旧状态续期 %v", a.pending)
	}
}

func TestWatchdogFresh620QoS(t *testing.T) {
	w := withQosWorld(t)
	old := nowFn
	now := time.Now().Truncate(time.Second)
	nowFn = func() time.Time { return now }
	t.Cleanup(func() { nowFn = old })
	putWDTable620(t, filepath.Join(w.data, "rules.json"), now, qosRules)
	putWDTable620(t, filepath.Join(w.run, "ip_app_map.json"), now,
		fmt.Sprintf(`{"generated_ts":%d,"entries":[{"last_seen":%d,"ip":"1.1.1.1","category":"game"}]}`, now.Unix(), now.Unix()))
	const remote = "\nip 1 1.1.1.1\n"
	const head = "iface wlan2\ndev 5 aa:bb:cc:00:00:05"
	const tail = "\ndev 7 aa:bb:cc:00:00:07"
	const ip = " 192.168.43.5"
	for _, tc := range []struct {
		name, fields string
		stamp        int
		want         string
	}{
		{"地址临界", "", -90, head + ip + tail},
		{"旧接口", `,"iface":"wlan1"`, 0, head + tail},
		{"旧用户", `,"mac":"aa:bb:cc:00:00:07"`, 0, head + tail},
		{"原用户兼容大写", `,"mac":"AA:BB:CC:00:00:05","iface":"wlan2"`, 0, head + ip + tail},
		{"模拟设备", `,"sim":true`, 0, head + tail},
		{"受限设备", `,"status":"blocked"`, 0, head + tail},
		{"地址过期", "", -91, head + tail},
		{"在线临界", `,"online":true`, 5, head + ip + tail},
		{"在线前跳", `,"online":true`, 6, head + tail},
		{"在线过期", `,"online":"true"`, -91, head + tail},
		{"明确离线", fmt.Sprintf(`,"online":"false","last_seen":%d`, now.Unix()), 0, head + tail},
		{"畸形时间", fmt.Sprintf(`,"last_seen":%d.5`, now.Unix()), 0, head + tail},
		{"逐条临界", fmt.Sprintf(`,"last_seen":"%d"`, now.Unix()-90), -300, head + ip + tail},
		{"逐条前跳", fmt.Sprintf(`,"last_seen":%d`, now.Unix()+6), 0, head + tail},
		{"逐条前跳临界", fmt.Sprintf(`,"last_seen":%d`, now.Unix()+5), 20, head + ip + tail},
		{"逐条过期", fmt.Sprintf(`,"last_seen":%d`, now.Unix()-91), 0, head + tail},
		{"恢复", `,"online":1`, 0, head + ip + tail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			putWDTable620(t, filepath.Join(w.data, "devices.json"), now.Add(time.Duration(tc.stamp)*time.Second),
				`{"aa:bb:cc:00:00:05":{"ip":"192.168.43.5"`+tc.fields+`}}`)
			if err := appQosTick("wlan2"); err != nil {
				t.Fatal(err)
			}
			want := tc.want + remote
			if (tc.stamp < -90 || tc.stamp > 5) && tc.want == head+tail {
				// 无任何本地地址证据的旧表只能按槽位撤回，不能混入远端分类。
				want = tc.want + "\n"
			}
			if raw, err := os.ReadFile(filepath.Join(w.run, "app_qos.plan")); err != nil || string(raw) != want {
				t.Errorf("应保留两台队列并仅使用新鲜地址，得到 %q，期望 %q err=%v", raw, want, err)
			}
		})
	}
	// 旧设备地址已被另一台真实观测的设备接手，旧的 online 不能再占用。
	putWDTable620(t, filepath.Join(w.data, "devices.json"), now.Add(-time.Hour),
		fmt.Sprintf(`{"aa:bb:cc:00:00:05":{"ip":"192.168.43.5","online":true},"aa:bb:cc:00:00:07":{"ip":"192.168.43.5","last_seen":%d}}`, now.Unix()))
	if err := appQosTick("wlan2"); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(w.run, "app_qos.plan")); err != nil || string(raw) != head+tail+ip+remote {
		t.Fatalf("过期记录挤占了已换主的地址 %q err=%v", raw, err)
	}
}

func TestWatchdogFresh620Health(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	now := time.Unix(1800000000, 0)
	old := nowFn
	nowFn = func() time.Time { return now }
	t.Cleanup(func() { nowFn = old })
	putWDTable620(t, filepath.Join(e.dataDir, "rules.json"), now, `{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":5,"down_mbps":3,"limit_enabled":true}}}`)
	for _, tc := range []struct {
		fields string
		want   int
	}{
		{`"last_seen":1800000000,"online":false`, natHealthOK},
		{`"last_seen":1800000000,"online":"false"`, natHealthOK},
		{`"last_seen":1800000000,"online":null`, natHealthOK},
		{`"last_seen":1800000000,"mac":"aa:bb:cc:dd:ee:02"`, natHealthOK},
		{`"last_seen":1800000000,"status":"blocked"`, natHealthOK},
		{`"last_seen":1800000000,"sim":true`, natHealthOK},
		{`"last_seen":1800000000,"online":true`, natHealthDeviceClassLost},
		{`"last_seen":1799999909,"online":true`, natHealthOK},
		{`"last_seen":1800000005`, natHealthDeviceClassLost},
		{`"last_seen":1800000006`, natHealthOK},
		{`"online":true`, natHealthOK},
		{`"last_seen":"invalid"`, natHealthUnknown},
	} {
		putWDTable620(t, filepath.Join(e.dataDir, "devices.json"), now.Add(-time.Hour),
			`{"aa:bb:cc:dd:ee:01":{"iface":"wlan2",`+tc.fields+`}}`)
		if got := checkOnlineDownlinkClasses("wlan2"); got != tc.want {
			t.Errorf("下行队列检查 %s 得到 %d 期望 %d", tc.fields, got, tc.want)
		}
	}
	// 在内核读回时收到设备离线事件，原缺失不应再触发重放。
	path := filepath.Join(e.dataDir, "devices.json")
	putWDTable620(t, path, now, `{"aa:bb:cc:dd:ee:01":{"iface":"wlan2","last_seen":1800000000}}`)
	nlHTBClassesFn = func(int) (map[uint32]bool, error) {
		putWDTable620(t, path, now, "{}")
		return map[uint32]bool{0x10001: true}, nil
	}
	if got := checkOnlineDownlinkClasses("wlan2"); got != natHealthUnknown {
		t.Errorf("失效队列证据仍触发恢复 %d", got)
	}
	if got := checkOnlineDownlinkClasses("wlan2"); got != natHealthOK {
		t.Errorf("新设备表未生效 %d", got)
	}
}

func TestWatchdogFresh620Retry(t *testing.T) {
	newNatTestEnv(t).inject(t, "wlan2", htbRoot(), nil)
	w := withQosWorld(t)
	old := nowFn
	now := time.Now().Truncate(time.Second)
	nowFn = func() time.Time { return now }
	t.Cleanup(func() { nowFn = old })
	plan := filepath.Join(w.run, "app_qos.plan")
	devs := filepath.Join(w.data, "devices.json")
	rules := filepath.Join(w.data, "rules.json")
	dirty := filepath.Join(w.run, "app_limit.dirty")
	putWDTable620(t, rules, now, qosRules)
	const saved = "iface wlan2\ndev 5 aa:bb:cc:00:00:05 192.168.43.4\ndev 7 aa:bb:cc:00:00:07\n"
	putWDTable620(t, plan, now, saved)
	putWDTable620(t, dirty, now, "")
	// encoding/json 遇到类型错误时可能已填入部分地址，不得作为完整计划发布。
	putWDTable620(t, devs, now, `{"aa:bb:cc:00:00:05":{"ip":"192.168.43.99"},"other":42}`)
	var retry appLimitRetry
	var last time.Time
	step := func() { retry.step(filepath.Join(w.bin, "apply_app_limits.sh"), dirty, w.data, w.run, &last) }
	step()
	if _, err := os.Lstat(dirty); err != nil || !last.IsZero() || retry.delay <= 0 || len(w.scripts) != 1 {
		t.Fatalf("损坏表不能消费通知 %v %v %v", err, retry, w.scripts)
	}
	if raw, err := os.ReadFile(plan); err != nil || string(raw) != saved {
		t.Fatalf("损坏设备表影响已存在计划 %q %v", raw, err)
	}
	putWDTable620(t, devs, now, qosDevices)
	step()
	if len(w.scripts) != 1 {
		t.Fatal("退避期间重复下发")
	}
	now = now.Add(retry.delay)
	step()
	step()
	if _, err := os.Lstat(dirty); !os.IsNotExist(err) || !last.Equal(now) || len(w.scripts) != 3 || w.scripts[2] != "apply_app_qos.sh" {
		t.Fatalf("恢复后没有完成一次重试 %v %v %v", err, last, w.scripts)
	}
	if raw, err := os.ReadFile(plan); err != nil || !strings.HasPrefix(string(raw), strings.Replace(saved, ".4\n", ".5\n", 1)) {
		t.Fatalf("恢复未使用新地址 %q %v", raw, err)
	}
	// 显式清空仍须撤回自己留下的队列，不依赖在线表。
	putWDTable620(t, rules, now, `{"devices":{}}`)
	putWDTable620(t, devs, now, `null`)
	putWDTable620(t, filepath.Join(w.run, "app_qos.state"), now, "wlan2 5\n")
	if err := appQosTick("wlan2"); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(plan); err != nil || len(raw) != 0 || len(w.scripts) != 4 || w.scripts[3] != "apply_app_qos.sh" {
		t.Fatalf("在线表不可读阻止显式关闭 %q %v %v", raw, err, w.scripts)
	}
}

func TestWatchdogFresh620Replaced(t *testing.T) {
	for _, name := range []string{"devices.json", "rules.json"} {
		t.Run(name, func(t *testing.T) {
			w := withQosWorld(t)
			now := time.Now().Truncate(time.Second)
			putWDTable620(t, filepath.Join(w.data, "rules.json"), now, qosRules)
			putWDTable620(t, filepath.Join(w.data, "devices.json"), now, qosDevices)
			// 取本轮时钟时让源表换代。新文件长度和 mtime 都不变，靠 inode 区分。
			old := nowFn
			t.Cleanup(func() { nowFn = old })
			nowFn = func() time.Time {
				nowFn = old
				data := strings.Replace(qosDevices, "43.5", "43.6", 1)
				if name == "rules.json" {
					data = strings.Replace(qosRules, `"mark_id":5`, `"mark_id":6`, 1)
				}
				putWDTable620(t, filepath.Join(w.data, name), now, data)
				return now
			}
			if err := appQosTick("wlan2"); err == nil || len(w.scripts) != 0 {
				t.Errorf("已换代的表仍然下发 %v %v", err, w.scripts)
			}
			if _, err := os.Lstat(filepath.Join(w.run, "app_qos.plan")); !os.IsNotExist(err) {
				t.Errorf("已发布失效计划 %v", err)
			}
			if err := appQosTick("wlan2"); err != nil || len(w.scripts) != 1 {
				t.Fatalf("新代次无法重试 %v %v", err, w.scripts)
			}
		})
	}
}

func TestWatchdogFresh620Input(t *testing.T) {
	for _, name := range []string{"devices.json", "rules.json"} {
		for _, kind := range []string{"symlink", "hardlink", "over_budget"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				w := withQosWorld(t)
				now := time.Now()
				putWDTable620(t, filepath.Join(w.data, "rules.json"), now, qosRules)
				src := filepath.Join(w.data, name)
				saved := src + ".saved"
				if err := os.Rename(src, saved); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "symlink":
					if err := os.Symlink(saved, src); err != nil {
						t.Fatal(err)
					}
				case "hardlink":
					if err := os.Link(saved, src); err != nil {
						t.Fatal(err)
					}
				case "over_budget":
					putWDTable620(t, src, now, "{}")
					if err := os.Truncate(src, 16<<20+1); err != nil {
						t.Fatal(err)
					}
				}
				if err := appQosTick("wlan2"); err == nil || len(w.scripts) != 0 {
					t.Errorf("不可靠输入意外下发 %v %v", err, w.scripts)
				}
				if err := os.Remove(src); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(saved, src); err != nil {
					t.Fatal(err)
				}
				if err := appQosTick("wlan2"); err != nil || len(w.scripts) != 1 {
					t.Fatalf("还原后未恢复 %v %v", err, w.scripts)
				}
			})
		}
	}
}

func TestWatchdogFresh620Ambiguous(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	w := withQosWorld(t)
	now := time.Now().Truncate(time.Second)
	stamp := now.Unix()
	const mac = "aa:bb:cc:00:00:05"
	const simulated = "02:5e:00:00:00:01"
	const head = `{"iface":"wlan2","ip":"192.168.43.5","last_seen":`
	live := fmt.Sprintf(`%s%d,"online":true}`, head, stamp)
	for _, tc := range []struct {
		name, id, data string
		want           int
	}{
		{"重复设备", mac, fmt.Sprintf(`{"%s":{"online":false},"%s":%s}`, mac, mac, live), natHealthUnknown},
		{"重复在线", mac, fmt.Sprintf(`{"%s":%s%d,"online":false,"online":true}}`, mac, head, stamp), natHealthUnknown},
		{"转义重名", mac, fmt.Sprintf(`{"%s":%s%d,"online":false,"on\u006cine":true}}`, mac, head, stamp), natHealthUnknown},
		{"保留前缀", simulated, fmt.Sprintf(`{"%s":%s}`, simulated, live), natHealthOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			putWDTable620(t, filepath.Join(e.dataDir, "rules.json"), now, fmt.Sprintf(`{"devices":{"%s":{"mark_id":5,"down_mbps":3,"limit_enabled":true}}}`, tc.id))
			putWDTable620(t, filepath.Join(e.dataDir, "devices.json"), now, tc.data)
			if got := checkOnlineDownlinkClasses("wlan2"); got != tc.want {
				t.Errorf("错误触发重放 %d", got)
			}
			if got := onlineMACs([]byte(tc.data), stamp); len(got) != 0 {
				t.Errorf("错误累计时间 %v", got)
			}
			putWDTable620(t, filepath.Join(w.data, "rules.json"), now, qosRules)
			putWDTable620(t, filepath.Join(w.data, "devices.json"), now, tc.data)
			putWDTable620(t, filepath.Join(w.run, "app_qos.plan"), now, "保留上一份")
			err := appQosTick("wlan2")
			b, _ := os.ReadFile(filepath.Join(w.run, "app_qos.plan"))
			if tc.id == mac && (err == nil || string(b) != "保留上一份") {
				t.Errorf("二义性输入覆盖原计划 %v %s", err, b)
			}
			if tc.id == simulated && (err != nil || strings.Contains(string(b), "192.168.43.5")) {
				t.Errorf("保留地址被误用 %v %s", err, b)
			}
		})
	}
}

func TestWatchdogFresh620State(t *testing.T) {
	w := withQosWorld(t)
	now := time.Now().Truncate(time.Second)
	rules := filepath.Join(w.data, "rules.json")
	plan := filepath.Join(w.run, "app_qos.plan")
	putWDTable620(t, rules, now, qosRules)
	putWDTable620(t, filepath.Join(w.run, "app_qos.state"), now, "wlan2 5\n")
	once := func() error { return appApplyOnce(filepath.Join(w.bin, "apply_app_limits.sh")) }
	current := w.state
	for _, tc := range []struct {
		name          string
		before, after wdState
	}{
		{"缺失", wdState{kind: stateUnavailable}, wdState{kind: stateUnavailable}},
		{"重连", current, wdState{kind: stateActive, iface: "wlan1"}},
		{"中断", current, wdState{kind: stateUnavailable}},
	} {
		putWDTable620(t, plan, now, "保留上一份")
		w.scripts = nil
		w.state = tc.before
		runAppScriptFn = func(path string) error {
			w.scripts = append(w.scripts, filepath.Base(path))
			w.state = tc.after
			return nil
		}
		err := once()
		b, _ := os.ReadFile(plan)
		if err == nil || string(b) != "保留上一份" || len(w.scripts) != 1 {
			t.Errorf("%s不应清空或覆盖旧计划 err=%v plan=%q calls=%v", tc.name, err, b, w.scripts)
		}
	}
	runAppScriptFn = func(path string) error { w.scripts = append(w.scripts, filepath.Base(path)); return nil }
	w.state = current
	w.scripts = nil
	if err := once(); err != nil || len(w.scripts) != 2 {
		t.Fatalf("恢复后未同步 err=%v calls=%v", err, w.scripts)
	}
	w.state = wdState{kind: stateUnavailable}
	putWDTable620(t, rules, now, `{"devices":{}}`)
	err := once()
	b, readErr := os.ReadFile(plan)
	if err != nil || readErr != nil || len(b) != 0 || len(w.scripts) != 4 {
		t.Fatalf("显式关闭未撤销 err=%v read=%v plan=%q calls=%v", err, readErr, b, w.scripts)
	}
}

func TestWatchdogFresh620EmptyConfig(t *testing.T) {
	w := withQosWorld(t)
	now := time.Now().Truncate(time.Second)
	rules := filepath.Join(w.data, "rules.json")
	plan := filepath.Join(w.run, "app_qos.plan")
	putWDTable620(t, filepath.Join(w.run, "app_qos.state"), now, "wlan2 5\n")
	for _, body := range []string{`{"devices":null}`, `{"devices":{"aa:bb:cc:00:00:05":null}}`, `{"devices":{},"devices":{}}`, `{"blacklist":null}`, `{"whitelist":{}}`} {
		putWDTable620(t, rules, now, body)
		putWDTable620(t, plan, now, "保留")
		w.scripts = nil
		err := appQosTick("wlan2")
		b, _ := os.ReadFile(plan)
		if err == nil || string(b) != "保留" || len(w.scripts) > 0 {
			t.Errorf("损坏规则 %s 意外触发清理 err=%v plan=%q scripts=%v", body, err, b, w.scripts)
		}
	}
	for _, body := range []string{`{}`, `{"blacklist":[],"whitelist":[]}`, `{"devices":{}}`, `{"devices":{"aa:bb:cc:00:00:05":{"app_qos":false}}}`} {
		putWDTable620(t, rules, now, body)
		putWDTable620(t, plan, now, "待撤回")
		w.scripts = nil
		err := appQosTick("wlan2")
		b, readErr := os.ReadFile(plan)
		if err != nil || readErr != nil || len(b) != 0 || len(w.scripts) != 1 {
			t.Errorf("兼容关闭 %s err=%v readErr=%v plan=%q scripts=%v", body, err, readErr, b, w.scripts)
		}
	}
}

func TestWatchdogFresh620SlotPlan(t *testing.T) {
	w := withQosWorld(t)
	now := time.Now().Truncate(time.Second)
	putWDTable620(t, filepath.Join(w.data, "rules.json"), now, qosRules)
	path := filepath.Join(w.data, "devices.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"", "0.0.0.0", "127.0.0.2", "224.0.0.1", "::ffff:192.168.43.5", "fe80::1"} {
		if ip != "" {
			putWDTable620(t, path, now.Add(-time.Hour), fmt.Sprintf(`{"aa:bb:cc:00:00:05":{"ip":"%s","last_seen":%d}}`, ip, now.Unix()))
		}
		if err := appQosTick("wlan2"); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(w.run, "app_qos.plan"))
		if err != nil || string(raw) != "iface wlan2\ndev 5 aa:bb:cc:00:00:05\ndev 7 aa:bb:cc:00:00:07\n" {
			t.Errorf("无可下发 IPv4 时仍附带地址 %s plan=%q err=%v", ip, raw, err)
		}
	}
}

// 空计划会令脚本回收整套队列。这里通过真实生产入口核对文件与脚本调用，
// 区别空模板、主动关闭、其它队列策略接管和无法确认开关的损坏配置。
func TestWatchdogFresh620Retirement(t *testing.T) {
	w := withQosWorld(t)
	now := time.Now().Truncate(time.Second)
	rules := filepath.Join(w.data, "rules.json")
	path := filepath.Join(w.run, "app_qos.plan")
	const previous = "iface wlan2\ndev 5 aa:bb:cc:00:00:05 192.168.43.5\n"
	const retained = "iface wlan2\ndev 7 aa:bb:cc:00:00:07\n"
	const primary = `"aa:bb:cc:00:00:05":`
	const conflict = primary + `{"mark_id":5,"app_qos":true},"aa:bb:cc:00:00:06":{"mark_id":5,"app_qos":true}`
	const valid = `"aa:bb:cc:00:00:07":{"mark_id":7,"app_qos":true}`
	putWDTable620(t, filepath.Join(w.run, "app_qos.state"), now, "wlan2 5\n")
	putWDTable620(t, filepath.Join(w.run, "ip_app_map.json"), now, `{}`)
	for _, tc := range []struct{ name, rows, want string }{
		{"仅余相互冲突的槽位", conflict, previous},
		{"未分配槽位", primary + `{"mark_id":0,"app_qos":true}`, previous},
		{"缺少槽位", primary + `{"app_qos":true}`, previous},
		{"损坏开关", primary + `{"mark_id":5,"app_qos":"unknown"}`, previous},
		{"开关为空", primary + `{"mark_id":5,"app_qos":null}`, previous},
		{"损坏接管状态", primary + `{"mark_id":5,"app_qos":true,"sqm_enabled":2}`, previous},
		{"弱网开关无效", primary + `{"mark_id":5,"app_qos":true,"delay_ms":10,"delay_enabled":"unknown"}`, previous},
		{"丢包率越界", primary + `{"mark_id":5,"app_qos":true,"loss_pct":101}`, previous},
		{"延迟精度损坏", primary + `{"mark_id":5,"app_qos":true,"delay_ms":1.5}`, previous},
		{"抖动越界", primary + `{"mark_id":5,"app_qos":true,"jitter_ms":"5001"}`, previous},
		{"关闭弱网不能当接管", primary + `{"mark_id":0,"app_qos":true,"delay_enabled":false,"jitter_ms":40}`, previous},
		{"开关明确关闭", primary + `{"app_qos":false}`, ""},
		{"旧开关明确关闭", primary + `{"app_qos":"off"}`, ""},
		{"零明确关闭", primary + `{"app_qos":0}`, ""},
		{"无开关兼容", primary + `{"mark_id":5}`, ""},
		{"忽略模拟地址", `"02:5E:00:00:00:01":{"mark_id":5,"app_qos":true}`, ""},
		{"弱网合法上限", primary + `{"mark_id":5,"app_qos":true,"delay_ms":"10000","jitter_ms":"5000","loss_pct":"100"}`, ""},
		{"SQM接管", primary + `{"mark_id":5,"app_qos":true,"sqm_enabled":"true"}`, ""},
		{"旧弱网接管", primary + `{"mark_id":5,"app_qos":true,"jitter_ms":20}`, ""},
		{"丢包接管", primary + `{"mark_id":5,"app_qos":true,"delay_enabled":true,"loss_pct":"0.5"}`, ""},
		{"冲突外有效用户", conflict + "," + valid, retained},
		{"转交外有效用户", primary + `{"mark_id":5,"app_qos":true,"sqm_enabled":true},` + valid, retained},
	} {
		t.Run(tc.name, func(t *testing.T) {
			putWDTable620(t, rules, now, `{"devices":{`+tc.rows+`}}`)
			putWDTable620(t, path, now, previous)
			w.scripts = nil
			err := appQosTick("wlan2")
			b, readErr := os.ReadFile(path)
			if (err != nil) != (tc.want == previous) || readErr != nil || string(b) != tc.want ||
				(tc.want == previous && len(w.scripts) != 0) || (tc.want != previous && strings.Join(w.scripts, ",") != "apply_app_qos.sh") {
				t.Errorf("调度撤销边界 err=%v read=%v plan=%q calls=%v", err, readErr, b, w.scripts)
			}
		})
	}
}

// 从实际通知领取入口验证损坏不会消费事件，修复后只撤回一次。
func TestWatchdogFresh620RetirementRetry(t *testing.T) {
	newNatTestEnv(t).inject(t, "wlan2", htbRoot(), nil)
	w := withQosWorld(t)
	now := time.Now().Truncate(time.Second)
	old := nowFn
	nowFn = func() time.Time { return now }
	t.Cleanup(func() { nowFn = old })
	rules := filepath.Join(w.data, "rules.json")
	plan := filepath.Join(w.run, "app_qos.plan")
	dirty := filepath.Join(w.run, "app_limit.dirty")
	state := filepath.Join(w.run, "app_qos.state")
	const previous = "iface wlan2\ndev 5 aa:bb:cc:00:00:05\n"
	putWDTable620(t, state, now, "wlan2 5\n")
	putWDTable620(t, plan, now, previous)
	putWDTable620(t, dirty, now, "")
	putWDTable620(t, rules, now, `{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5,"app_qos":null}}}`)
	var retry appLimitRetry
	var last time.Time
	step := func() { retry.step(filepath.Join(w.bin, "apply_app_limits.sh"), dirty, w.data, w.run, &last) }
	step()
	if b, err := os.ReadFile(plan); err != nil || string(b) != previous || !last.IsZero() || retry.delay <= 0 || len(w.scripts) != 1 {
		t.Fatalf("无法确认关闭时旧计划或重试状态丢失 plan=%q err=%v retry=%v calls=%v", b, err, retry, w.scripts)
	}
	if _, err := os.Stat(dirty); err != nil {
		t.Fatalf("未保留通知 %v", err)
	}
	putWDTable620(t, rules, now, `{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5,"app_qos":false}}}`)
	step()
	if len(w.scripts) != 1 {
		t.Fatal("通知绕过退避")
	}
	now = now.Add(retry.delay)
	step()
	step()
	if b, err := os.ReadFile(plan); err != nil || len(b) > 0 || !last.Equal(now) || retry.delay != 0 || strings.Join(w.scripts, ",") != "apply_app_limits.sh,apply_app_limits.sh,apply_app_qos.sh" {
		t.Fatalf("确认关闭后未执行一次撤销 plan=%q err=%v retry=%v calls=%v", b, err, retry, w.scripts)
	}
	for _, p := range []string{dirty, dirty + ".applying"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("已确认的通知未消费 %s %v", p, err)
		}
	}
}

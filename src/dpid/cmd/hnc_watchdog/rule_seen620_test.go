package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
	"hnc.io/dpid/ruleseen"
)

const seenMAC620 = "02:5a:00:00:00:01"

func TestRuleSeen620LiveThenOffline(t *testing.T) {
	dir := m4TestEnv(t)
	r := newM4GoRunner("wlan2")
	defer r.Stop()
	r.statsCmdFn = func() (map[string][2]int64, error) { return nil, nil }
	r.blacklistFn = func() map[string]bool { return nil }
	r.applyHooks()
	r.table.Fast = func(string) (string, string) { return "name", "manual" }
	now := time.Now().Truncate(time.Second)
	rules := fmt.Sprintf(`{"devices":{"%s":{"mark_id":1,"last_seen_persist":%d}}}`,
		strings.ToUpper(seenMAC620), now.Add(-40*24*time.Hour).Unix())
	if err := os.WriteFile(rulesJSONPath, []byte(rules), 0600); err != nil {
		t.Fatal(err)
	}
	for i, mac := range []string{seenMAC620, "02:5a:00:00:00:02"} {
		if !r.table.Apply(neigh.Entry{IfIndex: 7, IP: net.ParseIP(fmt.Sprintf("192.168.43.%d", 101+i)), MAC: mac, State: neigh.NUDReachable}, now) {
			t.Fatal("未写入新设备")
		}
	}
	var statsAt time.Time
	var stats map[string][2]int64
	b, err := r.writeOutErr(nil, &statsAt, &stats, true)
	if err != nil {
		t.Fatal(err)
	}
	if r.table.EvictOffline(now.Add(2*time.Minute)) != 2 {
		t.Fatal("未从在线表移除")
	}
	if _, err = r.writeOutErr(b, &statsAt, &stats, false); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "rule_seen.v1"))
	if err != nil || !bytes.Contains(got, []byte(fmt.Sprintf("%s\t%d\n", seenMAC620, now.Unix()))) {
		t.Fatalf("设备已离线，未保留最后一次真实观测 %s, %v", got, err)
	}
	if bytes.Contains(got, []byte("02:5a:00:00:00:02")) {
		t.Fatal("不得为无规则设备保留记录")
	}
	if saved, err := os.ReadFile(rulesJSONPath); err != nil || string(saved) != rules {
		t.Fatal("在线观测不得改写规则")
	}
}

func seenSetup620(t *testing.T) (*seenGuard, string) {
	t.Helper()
	root := cleanupRoot620(t)
	data := filepath.Join(root, "data")
	g := &seenGuard{}
	g.paths(data, filepath.Join(root, "run"))
	if err := os.WriteFile(filepath.Join(data, "rules.json"), []byte(fmt.Sprintf(`{"devices":{"%s":{"last_seen_persist":1755000000}}}`, seenMAC620)), 0600); err != nil {
		t.Fatal(err)
	}
	return g, root
}

func TestRuleSeen620HourlyAndRestart(t *testing.T) {
	g, _ := seenSetup620(t)
	const base = 1797000000
	path := filepath.Join(g.data, ruleseen.Name)
	// 伪时钟推进三小时，每 5 秒记录一次，无需常驻轮询。只有首笔及三个整点应换文件。
	writes := 0
	var prev os.FileInfo
	for sec := int64(0); sec <= 10800; sec += 5 {
		if sec == 2400 {
			r := &seenGuard{}
			r.paths(g.data, g.run)
			g = r
		}
		if err := g.update(base+sec, 100+sec, map[string]int64{seenMAC620: base + sec}, false); err != nil {
			t.Fatal(err)
		}
		st, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if prev == nil || !os.SameFile(prev, st) {
			writes++
			if st.Mode().Perm() != 0600 {
				t.Fatalf("权限 %o", st.Mode().Perm())
			}
		}
		prev = st
	}
	s, err := ruleseen.Load(g.data)
	if err != nil || writes != 4 || s.Since != base || s.Last[seenMAC620] != base+10800 {
		t.Fatalf("3小时 2161 次观测，写入 %d 次，结果 %+v %v", writes, s, err)
	}
	if err = os.WriteFile(filepath.Join(g.data, "rules.json"), []byte(`{"devices":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err = g.update(base+10801, 10901, nil, true); err != nil {
		t.Fatal(err)
	}
	s, err = ruleseen.Load(g.data)
	if err != nil || len(s.Last) != 0 {
		t.Fatal("规则撤销后仍有设备历史")
	}
}

func TestRuleSeen620ProtectClockAndResume(t *testing.T) {
	const base = 1797000000
	for _, tc := range []struct {
		name              string
		wall, boot, since int64
	}{
		{"长休眠", 40 * 86400, 40 * 86400, base},
		{"向前跳", 40 * 86400, 100, base + 40*86400},
		{"回拨", -900, 10, base - 900},
		{"容差", 700, 100, base},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, _ := seenSetup620(t)
			if err := g.update(base, 100, map[string]int64{seenMAC620: base}, false); err != nil {
				t.Fatal(err)
			}
			if err := g.update(base+tc.wall, 100+tc.boot, nil, true); err != nil {
				t.Fatal(err)
			}
			s, err := ruleseen.Load(g.data)
			if err != nil || s.Since != tc.since || s.Last[seenMAC620] > base+tc.wall {
				t.Fatalf("意外重置或沿用旧起点 %+v %v", s, err)
			}
		})
	}
}

func TestRuleSeen620FailurePersistsUntilVerified(t *testing.T) {
	const base = 1797000000
	g, _ := seenSetup620(t)
	if err := g.update(base, 100, nil, true); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(g.data, ruleseen.Name)
	marker := filepath.Join(g.run, ruleseen.Pending)
	old, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Link(record, record+".alias"); err != nil {
		t.Fatal(err)
	}
	if err = g.update(base+1, 101, map[string]int64{seenMAC620: base + 1}, false); err == nil {
		t.Fatal("硬链文件不应可写")
	}
	if b, err := os.ReadFile(record + ".alias"); err != nil || !bytes.Equal(b, old) {
		t.Fatal("改写了别名")
	}
	if _, err = os.Lstat(marker); err != nil {
		t.Fatalf("未保留失败标记 %v", err)
	}
	// 看门狗重启仍暂停，原有文件未被强行替换。
	r := &seenGuard{}
	r.paths(g.data, g.run)
	if err = r.update(base+2, 102, nil, true); err == nil {
		t.Fatal("失败未恢复却允许继续清理")
	}
	if err = os.Remove(record + ".alias"); err != nil {
		t.Fatal(err)
	}
	if err = r.update(base+3, 103, nil, true); err != nil {
		t.Fatal(err)
	}
	s, err := ruleseen.Load(g.data)
	if err != nil || s.Since != base+3 {
		t.Fatalf("恢复后未重新保护 %+v %v", s, err)
	}
	if _, err = os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("恢复后残留标记")
	}
	if err = os.WriteFile(record, []byte("v1\ttruncated"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = r.update(base+5, 105, nil, true); err != nil {
		t.Fatal(err)
	}
	s, err = ruleseen.Load(g.data)
	if err != nil || s.Since != base+5 {
		t.Fatalf("派生表重建未重新保护 %+v %v", s, err)
	}
	if err = os.WriteFile(marker, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = r.update(base+8, 108, nil, true); err == nil {
		t.Fatal("错误放行未知标记")
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "other" {
		t.Fatal("错误清除未知标记")
	}
}

func TestRuleSeen620RestartElapsed(t *testing.T) {
	const base = 1797000000
	for _, tc := range []struct {
		name           string
		elapsed, since int64
	}{
		{"休眠后进程重启", 40 * 86400, base},
		{"同次开机重启时前跳", 30, base + 40*86400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, _ := seenSetup620(t)
			if err := g.update(base, 100, map[string]int64{seenMAC620: base}, false); err != nil {
				t.Fatal(err)
			}
			const now = base + 40*86400
			if err := os.WriteFile(filepath.Join(g.data, "clock_hwm"), []byte(fmt.Sprintf("%d\n", now)), 0600); err != nil {
				t.Fatal(err)
			}
			after := &seenGuard{data: g.data, run: g.run}
			if err := after.update(now, 100+tc.elapsed, nil, true); err != nil {
				t.Fatal(err)
			}
			got, err := ruleseen.Load(g.data)
			if err != nil || got.Since != tc.since || got.Last[seenMAC620] != base {
				t.Errorf("墙钟 40 天，开机秒只过 %d 秒，保护起点预期 %d，得到 %+v %v", tc.elapsed, tc.since, got, err)
			}
		})
	}
}

func TestRuleSeen620RecoverBeforeReplace(t *testing.T) {
	for _, how := range []string{"关热点", "在线重扫", "已有旧记录", "模拟设备", "离线设备", "未来时间", "地址不符", "无设备"} {
		t.Run(how, func(t *testing.T) {
			dir := m4TestEnv(t)
			now := time.Now().Unix()
			old := now - 40*86400
			observed, want := now-23, now-23
			extra := ""
			mac := seenMAC620
			switch how {
			case "已有旧记录":
				observed, want = old, old
			case "模拟设备":
				extra, want = `,"sim":true`, old
			case "离线设备":
				extra, want = `,"online":false`, old
			case "未来时间":
				observed, want = now+3600, old
			case "地址不符":
				mac, want = "02:5a:00:00:00:02", old
			case "无设备":
				want = old
			}
			raw := fmt.Sprintf(`{"%s":{"mac":"%s","ip":"192.168.43.2","status":"allowed","last_seen":%d%s}}`, seenMAC620, mac, observed, extra)
			if how == "无设备" {
				raw = "{}"
			}
			for path, s := range map[string]string{
				rulesJSONPath:                     fmt.Sprintf(`{"devices":{"%s":{"last_seen_persist":%d}}}`, seenMAC620, old),
				filepath.Join(dir, ruleseen.Name): fmt.Sprintf("v1\t%d\t%d\t1\n%s\t%d\n", old, old, seenMAC620, old),
				m4DevicesJSON:                     raw,
			} {
				if err := os.WriteFile(path, []byte(s), 0600); err != nil {
					t.Fatal(err)
				}
			}
			// 模拟旧看门狗只写完权威设备表就退出。重启后的首笔可能立即清空，也可能直接重扫。
			m4Seen = seenGuard{}
			if how == "在线重扫" {
				r := newM4GoRunner("wlan2")
				defer r.Stop()
				if err := r.writeDevicesAtomic([]byte("{}")); err != nil {
					t.Fatal(err)
				}
			} else {
				clearOnlineDevicesIfNonEmpty()
			}
			current, err := os.ReadFile(m4DevicesJSON)
			if err != nil || string(current) != "{}" {
				t.Fatalf("未发布离线状态 %q %v", current, err)
			}
			got, err := ruleseen.Load(dir)
			if err != nil || got.Last[seenMAC620] != want || (how == "已有旧记录" && got.Since != old) {
				t.Errorf("权威表替换后，预期保留 %d，得到 %+v %v", want, got, err)
			}
		})
	}
}

func TestRuleSeen620PartialWriteNoAck(t *testing.T) {
	m4TestEnv(t)
	r := newM4GoRunner("wlan2")
	defer r.Stop()
	r.statsFn = func() (map[string][2]int64, error) { return nil, nil }
	r.blacklistFn = func() map[string]bool { return nil }
	r.applyHooks()
	r.table.Fast = func(string) (string, string) { return "phone", "manual" }
	var at time.Time
	var stats map[string][2]int64
	first, err := r.writeOutErr(nil, &at, &stats, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(m4DevicesFlat, m4DevicesFlat+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(m4DevicesFlat, 0700); err != nil {
		t.Fatal(err)
	}
	r.table.Apply(neigh.Entry{IfIndex: 7, IP: net.ParseIP("192.168.43.2"), MAC: seenMAC620, State: neigh.NUDReachable}, time.Now())
	last, err := r.writeOutErr(first, &at, &stats, true)
	if err == nil {
		t.Error("派生表提交失败，仍确认整轮成功")
	}
	if err = os.Remove(m4DevicesFlat); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(m4DevicesFlat+".old", m4DevicesFlat); err != nil {
		t.Fatal(err)
	}
	if _, err = r.writeOutErr(last, &at, &stats, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(m4DevicesFlat)
	if err != nil || !bytes.Contains(b, []byte(seenMAC620)) {
		t.Fatalf("解除故障后未恢复扁平表 %q %v", b, err)
	}
	if err = os.Remove(m4DevicesJSON); err != nil {
		t.Fatal(err)
	}
	if _, err = r.writeOutErr(r.table.RenderJSON(nil, nil), &at, &stats, false); err != nil {
		t.Fatal(err)
	}
	if b, err = os.ReadFile(m4DevicesJSON); err != nil || !bytes.Contains(b, []byte(seenMAC620)) {
		t.Fatalf("未恢复丢失的权威表 %q %v", b, err)
	}
}

func TestRuleSeen620ClockInterrupted(t *testing.T) {
	g, _ := seenSetup620(t)
	const start = 1797000000
	if err := g.update(start, 100, nil, true); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(g.run, seenClockFile)
	anchor, err := os.Lstat(path)
	if err != nil || anchor.Mode().Perm() != 0600 {
		t.Fatalf("双时钟不可用 %v", err)
	}
	for i := int64(1); i < 123; i++ {
		if err := g.update(start+i, 100+i, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	if got, e := os.Lstat(path); e != nil || !os.SameFile(got, anchor) {
		t.Fatal("热路径反复刷写时钟")
	}
	if err = os.WriteFile(path, []byte("v1\tinvalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	restart := &seenGuard{data: g.data, run: g.run}
	if err = restart.update(start+150, 250, nil, true); err != nil {
		t.Fatal(err)
	}
	if s, e := ruleseen.Load(g.data); e != nil || s.Since != start+150 {
		t.Fatalf("时钟损坏未重新保护 %+v %v", s, e)
	}
	if err = os.Link(path, path+".alias"); err != nil {
		t.Fatal(err)
	}
	restart = &seenGuard{data: g.data, run: g.run}
	if err = restart.update(start+200, 300, nil, true); err == nil {
		t.Fatal("硬链接不应更新")
	}
	if _, err = os.Stat(filepath.Join(g.run, ruleseen.Pending)); err != nil {
		t.Fatal("未保留失败标记")
	}
	if err = os.Remove(path + ".alias"); err != nil {
		t.Fatal(err)
	}
	if err = restart.update(start+201, 301, nil, true); err != nil {
		t.Fatal(err)
	}
	if s, e := ruleseen.Load(g.data); e != nil || s.Since != start+201 {
		t.Fatalf("恢复后保护起点不正确 %+v %v", s, e)
	}
}

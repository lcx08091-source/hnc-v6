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

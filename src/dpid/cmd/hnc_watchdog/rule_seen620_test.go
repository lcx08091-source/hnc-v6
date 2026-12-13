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

//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func holdDPISession620(t *testing.T, dir string) func(string, int64) {
	t.Helper()
	lock := filepath.Join(dir, "run", "dpid.lock")
	f, err := os.Create(lock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	return func(state string, n int64) {
		t.Helper()
		if _, err := f.WriteAt([]byte(fmt.Sprintf("HNC1 %s %d\n", state, n)), 0); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDPIReadSession620(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:01"
	const remote = "203.0.113.52"
	dir := fptDir(t)
	run := filepath.Join(dir, "run")
	set := holdDPISession620(t, dir)
	s := newServer(dir)
	now := time.Now()
	id := now.Add(-2 * time.Second).UnixNano()
	set("ready", id)
	writeFile(t, filepath.Join(run, "ip_app_map.flat"), remote+"\tvideo\t"+mac+"\n")
	writeFile(t, filepath.Join(run, "ip_app_map.json"), fmt.Sprintf(`{"entries":[{"ip":"%s","client":"%s","app_id":"video"}]}`, remote, mac))
	writeFile(t, filepath.Join(run, "dpi_ipname.json"), fmt.Sprintf(`{"entries":{"%s":{"client":"%s","name":"movie.hnc.test","exp":%d},"203.0.113.81":{"client":"%s","name":"phone.hnc.test","exp":%d}}}`, remote, mac, now.Unix()+3600, selfDPIClient, now.Unix()+3600))
	state := fmt.Sprintf(`{"hotspot_session_ns":"%d","generated_at":%d,"mode":"ok","interface":"wlan2","stats_sampled_at":%d,"last_capture_event_at":%d,"stats":{"packets":5},"clients":{"%s":{"client_mac":"%s","client_ip":"192.168.43.5","last_seen":%d}},"self":{"enabled":true}}`, id, now.Unix(), now.Unix(), now.Unix(), mac, mac, now.Unix())
	writeFile(t, filepath.Join(run, "dpi_state.json"), state)
	check := func(label string, usable bool) {
		t.Helper()
		apps, names, flat := s.loadIPApps(), s.loadIPNames(), loadIPAppFlat(dir)
		got := s.currentDeviceIPs(now)
		hub := s.dpiObservation()
		api := captureGETHandlerJSON(s.apiDPIState, "/api/dpi_state")
		if (apps[remote].ID != "") != usable || (names[remote].Name != "") != usable || (len(appLimitIPs(flat, mac, "video")) != 0) != usable || (len(got[mac]) != 0) != usable {
			t.Errorf("%s usable=%t got apps=%v names=%v flat=%v devices=%v", label, usable, apps, names, flat, got)
		}
		if names["203.0.113.81"].Name != "phone.hnc.test" || hub["self"] == nil {
			t.Errorf("%s 损失独立本机记录", label)
		}
		if hub["capture_available"] != usable || api["capture_available"] != usable || api["available"] != true || !usable && hub["hotspot_evidence_ready"] != false {
			t.Errorf("%s 观测性错误 hub=%v api=%v", label, hub["capture_status"], api["capture_status"])
		}
	}
	check("当前", true)
	set("reset", id+1)
	check("读缓存时换代失败", false)
	set("ready", id)
	check("补交后恢复", true)
	for _, name := range []string{"ip_app_map.json", "ip_app_map.flat", "dpi_ipname.json"} {
		p := filepath.Join(run, name)
		if err := os.Link(p, p+".alias"); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.loadIPApps()) != 0 || len(s.loadIPNames()) != 0 || len(loadIPAppFlat(dir)) != 0 {
		t.Error("缓存命中时采纳有外部硬链的证据")
	}
	set("ready", id+1)
	if s.dpiObservation()["capture_available"] == true || len(s.currentDeviceIPs(now)[mac]) != 0 {
		t.Fatal("旧状态不能补回前一代的 IP")
	}
}

func TestDPISessionFlowCache620(t *testing.T) {
	dir := fptDir(t)
	s := fpFor(dir)
	now := time.Now()
	id := now.Add(-2 * time.Second).UnixNano()
	set := holdDPISession620(t, dir)
	set("ready", id)
	row := fpFlowRec{MAC: fptMAC1, CIP: "192.168.43.5", DIP: "203.0.113.88", Sport: 40001, Dport: 443, Proto: "tcp", Seq: 1, Ts: now.Unix(), JA4: fptJA4A, SNI: "hello.hnc.test"}
	path := filepath.Join(dir, "run", "dpi_flows.json")
	write := func(session int64) {
		t.Helper()
		data, err := json.Marshal(fpFlowFile{Boot: now.Unix() - 7, Session: session, GeneratedAt: now.Unix(), Seq: 1, Flows: []fpFlowRec{row}})
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, string(data))
	}
	write(id)
	if got := s.tick(now, nil); len(got) != 1 || len(s.binds) != 1 {
		t.Fatalf("初代无指纹 %v %v", got, s.binds)
	}
	set("reset", id+1)
	if got := s.tick(now, nil); len(got) != 0 || len(s.binds) != 0 || len(s.pairs) != 0 {
		t.Errorf("失效文件仍产生连接归属 %v %v", s.binds, s.pairs)
	}
	set("ready", id+1)
	if got := s.tick(now, nil); len(got) != 0 || len(s.binds) != 0 {
		t.Errorf("新会话复用旧文件 %v", got)
	}
	write(id + 1)
	if got := s.tick(now, nil); len(got) != 1 || s.session != id+1 {
		t.Errorf("新代首条未恢复 %v", got)
	}
	// 即使尺寸和修改时间都相同，原子换入的损坏日志也要让之前的握手绑定失效。
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".new", make([]byte, fi.Size()), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path+".new", fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if len(s.tick(now, nil)) != 0 || len(s.binds) != 0 || len(s.pairs) != 0 {
		t.Error("复用了已替换文件的指纹绑定")
	}
}

func TestDPISessionSHM620(t *testing.T) {
	dir := fptDir(t)
	run := filepath.Join(dir, "run")
	s := newServer(dir)
	set := holdDPISession620(t, dir)
	id := time.Now().Add(-time.Second).UnixNano()
	set("ready", id)
	writeTestShmFrame(t, run, nil, 6, 0)
	check := func(live bool) {
		t.Helper()
		snap := s.readDpiShmSnapshotReadonly(time.Now())
		if snap.Valid != live || !live && snap.HotspotFlows != 0 {
			t.Errorf("SHM live=%t got=%+v", live, snap)
		}
	}
	check(true)
	set("reset", id+1)
	check(false)
	set("ready", time.Now().UnixNano())
	check(false)
	writeTestShmFrame(t, run, nil, 3, 0)
	check(true)
}

func TestDPISessionLiveHistory620(t *testing.T) {
	dir := fptDir(t)
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "ct"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "acct"))
	s := newServer(dir)
	set := holdDPISession620(t, dir)
	now := time.Now()
	id := now.Add(-30 * time.Second).UnixNano()
	const mac = "aa:bb:cc:00:00:01"
	set("ready", id)
	writeFile(t, filepath.Join(dir, "data", "devices.json"), fmt.Sprintf(`{"%s":{"ip":"192.168.43.12","last_seen":%d}}`, mac, now.Unix()))
	writeFile(t, filepath.Join(dir, "run", "ip_app_map.json"), fmt.Sprintf(`{"entries":[{"ip":"203.0.113.88","app_id":"old","category":"video","client":"%s"}]}`, mac))
	write := func(n int) {
		writeFile(t, filepath.Join(dir, "ct"), "ipv4 2 udp 17 100 src=192.168.43.12 dst=203.0.113.88 sport=5000 dport=443 packets=1 bytes=500 src=203.0.113.88 dst=10.0.0.1 sport=443 dport=5000 packets=1 bytes="+strconv.Itoa(n)+" mark=0 use=1\n")
	}
	resetConnState()
	t.Cleanup(resetConnState)
	write(10)
	_ = s.liveAppsByMAC()
	ageConnState(2 * time.Second)
	write(8_000_000)
	if got := s.liveAppsByMAC()[mac]; len(got) != 1 || got[0]["id"] != "old" {
		t.Fatalf("未建立有效活动应用 %v", got)
	}
	set("reset", id+1)
	if got := s.liveAppsByMAC(); len(got) != 0 {
		t.Errorf("同一 CT 缓存仍返回旧代 %v", got)
	}
	set("ready", time.Now().UnixNano())
	if got := s.liveAppsByMAC(); len(got) != 0 {
		t.Errorf("新代用上一次的差分 %v", got)
	}
}

func TestSimPurgeKeepsPublishedRates620(t *testing.T) {
	const sim = "02:5e:00:01:02:03"
	const real = "aa:bb:cc:dd:ee:01"
	s := &server{lastSamples: map[string]rateSample{sim: {}, real: {}}}
	held := s.lastSamples
	s.purgeSimRuntimeState(sim)
	if len(held) != 2 || len(s.lastSamples) != 1 {
		t.Fatalf("清理模拟设备改动了黑匣子正在读取的采样表：%d %d", len(held), len(s.lastSamples))
	}
}

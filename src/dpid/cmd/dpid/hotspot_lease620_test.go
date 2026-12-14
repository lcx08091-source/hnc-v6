package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
)

func TestSessionIPv6OnlyNotification620(t *testing.T) {
	for _, name := range []string{"app_limits.ip6", "app_qos.ip6"} {
		t.Run(name, func(t *testing.T) {
			g := hotspotLease{run: t.TempDir()}
			dirty := filepath.Join(g.run, "app_limit.dirty")
			if err := os.WriteFile(filepath.Join(g.run, name), []byte("1\n"), 0600); err != nil {
				t.Fatal(err)
			}
			g.notify()
			if err := os.Remove(dirty); err != nil {
				t.Fatal("missing cleanup notification", err)
			}
			if err := os.WriteFile(dirty, []byte("new"), 0600); err != nil {
				t.Fatal(err)
			}
			g.notify()
			if b, err := os.ReadFile(dirty); err != nil || string(b) != "new" {
				t.Fatal("replaced concurrent notification")
			}
		})
	}
}

func TestSessionSnapshotGeneration620(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "dpid.lock")
	fd, err := acquireLock(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseLock(fd)
	path := filepath.Join(dir, "dpi_state.json")
	sw := output.NewWriter(path, "test")
	names := output.NewIPNameTable()
	names.SetPath(filepath.Join(dir, "dpi_ipname.json"))
	sw.SetIPNameTable(names)
	prev := flowLog
	defer func() { flowLog = prev }()
	flowLog = output.NewFlowLog()
	flows := filepath.Join(dir, "dpi_flows.json")
	flowLog.SetPath(flows)
	sw.SetMode("ok", "", "wlan2", true, false, true)
	sw.UpdateStats(output.Stats{Packets: 23})
	g := &hotspotLease{fd: fd, run: dir}
	g.resetHotspotSession(sw, nil)
	if err := sw.Flush(); err != nil {
		t.Fatal(err)
	}
	var state struct {
		ID    string       `json:"hotspot_session_ns"`
		Stats output.Stats `json:"stats"`
	}
	var log struct {
		Session int64 `json:"session"`
	}
	read := func(p string, v any) {
		t.Helper()
		b, e := os.ReadFile(p)
		if e != nil || json.Unmarshal(b, v) != nil {
			t.Fatalf("unreadable %s %v", p, e)
		}
	}
	read(path, &state)
	read(flows, &log)
	session := runfs.HotspotSession(dir)
	if session == "" || session == "-" || session != state.ID || session != strconv.FormatInt(log.Session, 10) || state.Stats.Packets != 0 {
		t.Errorf("会话不同或仍在展示旧计数 lock=%q state=%q flow=%d packets=%d", session, state.ID, log.Session, state.Stats.Packets)
	}
	if _, err := os.Lstat(filepath.Join(dir, "app_limit.dirty")); !os.IsNotExist(err) {
		t.Fatalf("无应用规则不应唤醒脚本 %v", err)
	}
	g.resetHotspotSession(sw, nil)
	next := runfs.HotspotSession(dir)
	if next == "" || next == session {
		t.Fatalf("再次绑定未换代 %q", next)
	}
	if fd2, e := acquireLock(lock); e == nil {
		releaseLock(fd2)
		t.Fatal("更新会话破坏了原有单实例锁")
	}
	g.stop()
	if e := g.flush(sw, flowLog, time.Now()); e != nil {
		t.Fatal(e)
	}
	if runfs.HotspotSession(dir) != "" {
		t.Fatal("退出后被迟到刷新重新放行")
	}
}

func TestSessionColdFailure620(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "dpid.lock")
	const old = "HNC1 ready 1797218550000000123\n"
	if err := os.WriteFile(lock, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := acquireLock(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseLock(fd)
	sw := output.NewWriter(filepath.Join(dir, "dpi_state.json"), "test")
	names := output.NewIPNameTable()
	names.SetPath(filepath.Join(dir, "dpi_ipname.json"))
	sw.SetIPNameTable(names)
	prev := flowLog
	defer func() { flowLog = prev }()
	flowLog = output.NewFlowLog()
	flowLog.SetPath(filepath.Join(dir, "dpi_flows.json"))
	p := filepath.Join(dir, "ip_app_map.flat")
	if err := os.WriteFile(p, []byte("203.0.113.88\told\taa:bb:cc:dd:ee:01\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(p, p+".link"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app_qos.state"), []byte("has rules"), 0600); err != nil {
		t.Fatal(err)
	}
	dirty := filepath.Join(dir, "app_limit.dirty")
	g := &hotspotLease{fd: fd, run: dir}
	g.resetHotspotSession(sw, nil)
	if got := runfs.HotspotSession(dir); got != "" {
		t.Errorf("旧进程表写入受阻，仍可用于限速 %q", got)
	}
	if err := os.Remove(dirty); err != nil {
		t.Fatalf("未通知撤销旧规则 %v", err)
	}
	if err := g.flush(sw, flowLog, time.Now()); err == nil || runfs.HotspotSession(dir) != "" {
		t.Fatal("持续写失败时过早放行")
	}
	names.RecordDNS("current.hnc.test", []string{"203.0.113.89"}, 60, time.Now(), "aa:bb:cc:dd:ee:02")
	if err := os.Remove(p + ".link"); err != nil {
		t.Fatal(err)
	}
	if err := g.flush(sw, flowLog, time.Now()); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(p); err != nil || len(b) != 0 {
		t.Fatalf("旧表未清 %s %v", b, err)
	}
	if got := runfs.HotspotSession(dir); got == "" || got == "-" || got == "1797218550000000123" {
		t.Fatalf("未恢复 %q", got)
	}
	if err := os.Remove(dirty); err != nil {
		t.Fatalf("未通知恢复 %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "dpi_ipname.json")); err != nil || !strings.Contains(string(b), "current.hnc.test") {
		t.Fatalf("补写丢新事件 %v", err)
	}
}

func TestSessionLockOwnership620(t *testing.T) {
	for _, mode := range []string{"foreign", "renamed", "hardlink", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			lock := filepath.Join(dir, lockFileName)
			fd, err := acquireLock(lock)
			if err != nil {
				t.Fatal(err)
			}
			defer releaseLock(fd)
			data := "HNC1 ready 1797218550000000123\n"
			if mode == "foreign" {
				data = strings.Repeat("?", len(data))
			}
			if err := os.WriteFile(lock, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			other := lock + ".old"
			switch mode {
			case "hardlink":
				err = os.Link(lock, other)
			case "renamed", "symlink":
				if err := os.Rename(lock, other); err != nil {
					t.Fatal(err)
				}
				if mode == "symlink" {
					err = os.Symlink(other, lock)
				} else {
					err = os.WriteFile(lock, []byte("other"), 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			g := &hotspotLease{fd: fd, run: dir}
			if err := g.write("HNC1 reset 1797218550000000999\n"); err == nil {
				t.Fatal("未拒绝无归属锁")
			}
			if mode == "foreign" {
				other = lock
			}
			if b, e := os.ReadFile(other); e != nil || string(b) != data {
				t.Fatalf("误写外部文件 %s %v", b, e)
			}
			if runfs.HotspotSession(dir) != "" {
				t.Fatal("无效锁视作当前会话")
			}
		})
	}
}

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
)

func TestHotspotRetry620(t *testing.T) {
	for _, name := range []string{"delayed", "ip_app_map.flat", "ip_app_map.json", "dpi_ipname.json", "dpi_flows.json"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			fd, err := acquireLock(filepath.Join(dir, lockFileName))
			if err != nil {
				t.Fatal(err)
			}
			defer releaseLock(fd)
			w := output.NewWriter(filepath.Join(dir, "dpi_state.json"), "test")
			names := output.NewIPNameTable()
			names.SetPath(filepath.Join(dir, "dpi_ipname.json"))
			w.SetIPNameTable(names)
			prev := flowLog
			defer func() { flowLog = prev }()
			flowLog = output.NewFlowLog()
			flowLog.SetPath(filepath.Join(dir, "dpi_flows.json"))
			// 令一次无关发布失败，其他文件均已成功写空。
			block := "dpi_ipname.json"
			if name == block {
				block = "dpi_flows.json"
			}
			conflict := filepath.Join(dir, block)
			if err := os.Mkdir(conflict, 0700); err != nil {
				t.Fatal(err)
			}
			g := &hotspotLease{run: dir, fd: fd}
			g.resetHotspotSession(w, nil)
			if runfs.HotspotSession(dir) != "" {
				t.Fatal("首次重置未完成仍放行")
			}
			if err := os.Remove(conflict); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			if name == "delayed" {
				const mac, ip = "aa:bb:cc:dd:ee:01", "203.0.113.99"
				w.IPAppMap.Record(ip, "newapp", "New", "video", now.Unix(), "tls", mac)
				flowLog.Record(mac, "192.168.43.5", 41230, ip, 443, false, "test-ja4", nil, "fresh.hnc.test", now)
				if err := g.flush(w, flowLog, now.Add(-9*time.Second)); err != nil {
					t.Fatal(err)
				}
				for _, file := range []string{"ip_app_map.json", "ip_app_map.flat", "dpi_flows.json"} {
					if b, err := os.ReadFile(filepath.Join(dir, file)); err != nil || !bytes.Contains(b, []byte(ip)) {
						t.Errorf("定时器排队丢新样本 %s %s %v", file, b, err)
					}
				}
				return
			}
			path := filepath.Join(dir, name)
			if err := os.Rename(path, path+".original"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("foreign"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := g.flush(w, flowLog, now); err == nil || runfs.HotspotSession(dir) != "" {
				t.Errorf("重试未核验已经换入的 %s", name)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != "foreign" {
				t.Fatalf("修改未拥有的文件 %q %v", b, err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			// 外部冲突消除后可由原刷新路径恢复。
			if err := g.flush(w, flowLog, now); err != nil || runfs.HotspotSession(dir) == "" {
				t.Errorf("未恢复 %v", err)
			}
			if b, err := os.ReadFile(path); err != nil || name != "ip_app_map.flat" && !json.Valid(b) {
				t.Errorf("未补齐 %s %q %v", name, b, err)
			}
		})
	}
}

func TestHotspotClockCorrection620(t *testing.T) {
	now := time.Now()
	g := &hotspotLease{session: "45678", pending: true}
	if g.clockNeedsReset(time.Unix(100, 0)) || !g.clockNeedsReset(now) {
		t.Fatal("未校时应待机一次，校时后再换代")
	}
	l := output.NewFlowLog()
	p := filepath.Join(t.TempDir(), "dpi_flows.json")
	l.SetPath(p)
	w := output.NewWriter(filepath.Join(t.TempDir(), "dpi_state.json"), "test")
	if err := l.ResetSession(now.Add(50 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	g.session = w.BindFlowSession(l)
	if !g.clockNeedsReset(now) {
		t.Fatal("大幅回拨保留了未来的会话")
	}
	if err := l.ResetSession(now); err != nil {
		t.Fatal(err)
	}
	g.session = w.BindFlowSession(l)
	if g.clockNeedsReset(now) || g.clockNeedsReset(now.Add(-4*time.Second)) {
		t.Fatal("小偏差不应反复重置")
	}
	var snapshot struct {
		Boot    int64
		Session int64
	}
	b, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(b, &snapshot) != nil || snapshot.Boot > now.Unix() || snapshot.Session != now.UnixNano() {
		t.Fatalf("回拨后仍持有未来会话 %v %v", snapshot, err)
	}
}

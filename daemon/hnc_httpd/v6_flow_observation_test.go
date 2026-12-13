package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 仅使用临时目录模拟可读、缺失和读取中断。禁止回落到宿主机内核表。
func TestFlowObservationBySource(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"data", "run", "etc"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	procDir, _ := hostConnSetupFakeHostEnv(t, dir)
	ctPath := filepath.Join(dir, "ct")
	tcpPath := filepath.Join(procDir, "tcp")
	t.Setenv("HNC_CONNTRACK_PATH", ctPath)
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "acct"))
	ctState.mu.Lock()
	oldSnap, oldPrev, oldAcct := ctState.snap, ctState.prev, ctState.acctTried
	ctState.snap, ctState.prev, ctState.acctTried = nil, nil, true
	ctState.mu.Unlock()
	t.Cleanup(func() {
		ctState.mu.Lock()
		ctState.snap, ctState.prev, ctState.acctTried = oldSnap, oldPrev, oldAcct
		ctState.mu.Unlock()
	})
	s := &server{hncDir: dir, jsonCache: newJSONFileCache()}
	engine := s.v6State().scalpel
	defer engine.stopStandaloneTimer()
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	reset := func() {
		hostConnInvalidateProcCache()
		ctState.mu.Lock()
		ctState.snap = nil
		ctState.mu.Unlock()
	}
	get := func() map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		s.apiScalpelFlows(w, httptest.NewRequest(http.MethodGet, "/api/v6/scalpel/flows?scope=all", nil))
		var value map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &value) != nil {
			t.Fatalf("读取失败: %s", w.Body.String())
		}
		return value
	}
	check := func(source string, hotspot, host, uid, partial bool) {
		t.Helper()
		reset()
		start := time.Now().Unix()
		r := get()
		for _, v := range []map[string]any{r, engine.summary()} {
			if v["count_source"] != source || v["hotspot_readable"] != hotspot || v["host_readable"] != host ||
				v["host_uid_readable"] != uid || v["count_partial"] != partial || v["readable"] != (hotspot || host) {
				t.Fatalf("来源 %s 读回状态不符: %+v", source, v)
			}
		}
		stamp, ok := r["sampled_at"].(float64)
		if !ok || (hotspot || host) && (stamp < float64(start) || stamp > float64(time.Now().Unix())) ||
			!(hotspot || host) && stamp != 0 || r["total"] != float64(0) {
			t.Fatalf("不应伪造时间或连接: %+v", r)
		}
	}
	check("unavailable", false, false, false, false)
	write(tcpPath, []byte("  sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode\n"))
	check("proc_net", false, true, true, false)
	write(ctPath, nil)
	check("conntrack_proc", true, true, true, false)
	if err := os.Remove(tcpPath); err != nil {
		t.Fatal(err)
	}
	check("conntrack", true, true, false, false)
	write(ctPath, bytes.Repeat([]byte{'x'}, 1024*1024+1))
	reset()
	if snap := conntrackSnapshot(); snap.readable || snap.err == "" {
		t.Fatalf("连接表中途读取失败不应报告零连接，状态 %+v", snap)
	}
	check("unavailable", false, false, false, false)
	// 首行有效、第二行超限时保留已读取记录并显式标记子集。
	first := []byte("ipv4 2 tcp 6 300 ESTABLISHED src=10.0.2.15 dst=198.51.100.12 sport=51000 dport=443 packets=10 bytes=2048 src=198.51.100.12 dst=10.0.2.15 sport=443 dport=51000 packets=8 bytes=1024 [ASSURED] mark=0 use=1\n")
	write(ctPath, append(first, bytes.Repeat([]byte{'x'}, 1024*1024+1)...))
	reset()
	if v := get(); v["count_partial"] != true || v["readable"] != true || len(conntrackSnapshot().entries) != 1 {
		t.Fatalf("读取中断时应保留前缀，不能伪报完整: %+v", v)
	}
	write(ctPath, nil)
	write(tcpPath, bytes.Repeat([]byte{'x'}, 512*1024+1))
	check("conntrack", true, true, false, false)
	write(tcpPath, []byte("  sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode\n"))
	check("conntrack_proc", true, true, true, false)
	write(filepath.Join(procDir, "tcp6"), bytes.Repeat([]byte{'x'}, 512*1024+1))
	check("conntrack_proc", true, true, true, true)
	// 读取现有缓存不可把汇总时刻当成内核采样时刻。
	obs := scalpelObserveSources(&ctSnapshot{at: time.Unix(100, 0), readable: true}, &hostConnProcSnapshot{at: time.Unix(102, 0), readable: true})
	if obs.sampledAt != 100 {
		t.Fatalf("应使用较早的来源样本，得到 %+v", obs)
	}

	hub := &CoreHub{}
	serverHubMap.Store(s, hub)
	t.Cleanup(func() { serverHubMap.Delete(s) })
	ws := &WorldSnapshot{GeneratedAt: time.Now().Unix(), GeneratedMonoNs: monoNowNs(), Live: VectorLiveSummary{HostFlows: 3}}
	hub.world.Store(ws)
	v := engine.summary()
	if v["count_source"] != "hub_summary" || v["sampled_at"] != ws.GeneratedAt || v["host_readable"] != true || v["hotspot_readable"] != false || v["host_flows"] != 3 {
		t.Fatalf("单侧汇总不能代替另一侧可见性: %+v", v)
	}
	for _, offset := range []time.Duration{-10 * time.Second, 10 * time.Second} {
		hub.world.Store(&WorldSnapshot{GeneratedAt: time.Now().Add(offset).Unix(), GeneratedMonoNs: monoNowNs() + int64(offset), Live: ws.Live})
		if v = engine.summary(); v["count_source"] != "conntrack_proc" || v["host_flows"] != 0 {
			t.Fatalf("汇总已过期或来自未来，不应使用: %+v", v)
		}
	}

}

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

// 整体 Healthy 同时包含当前 Hub 的舱壁及进程级规则写入、队列和数据面结果。
// 在干净的新实例中验证启动健康，不能在测试间清空真实失败计数或绕过聚合逻辑。
func runInFreshHubProcess(t *testing.T) bool {
	t.Helper()
	const marker = "HNC_TEST_FRESH_HUB"
	if os.Getenv(marker) == t.Name() {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), marker+"="+t.Name())
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name()+" (")) {
		t.Fatalf("clean controller test %s: %v\n%s", t.Name(), err, out)
	}
	t.Logf("新进程验收 %s 通过", t.Name())
	return true
}

// 同一进程仍要记住上一个已经完成的故障，即使重新取得快照也不能把失败重置。
func TestCoreHubReportsStoreFailureUntilRecovery620(t *testing.T) {
	if runInFreshHubProcess(t) {
		return
	}
	dir := setupNativeTierTestEnv(t, "")
	s := newServer(dir)
	h := s.CoreHub()
	defer h.Close()
	if snap := h.RefreshSnapshotNow(); !snap.Healthy {
		t.Fatal("unexpected initial health")
	}
	tx := filepath.Join(dir, "data", backupTxnDir)
	if err := os.Mkdir(tx, 0700); err != nil {
		t.Fatal(err)
	}
	evidence := filepath.Join(tx, backupTxnMarker)
	writeFileT(t, evidence, "1")
	if err := rulesStore.SetTop(dir, "hotspot_ssid", "before"); err == nil {
		t.Fatal("pending restore accepted write")
	}
	for i := 0; i < 2; i++ {
		snap := h.RefreshSnapshotNow()
		if snap.Healthy || snap.WorkLanes["rules_store"].LastResult != "failed" {
			t.Fatal("failed store lost", snap.WorkLanes)
		}
	}
	if err := os.Remove(evidence); err != nil {
		t.Fatal(err)
	}
	if err := rulesStore.SetTop(dir, "hotspot_ssid", "after"); err != nil {
		t.Fatal(err)
	}
	snap := h.RefreshSnapshotNow()
	lane := snap.WorkLanes["rules_store"]
	if !snap.Healthy || lane.Failed == 0 || lane.Completed == 0 || lane.LastResult != "ok" {
		t.Fatal("failed to recover with history", snap.WorkLanes)
	}
}

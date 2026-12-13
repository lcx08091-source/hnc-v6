package main

import (
	"os"
	"sync/atomic"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
)

func TestM4Refresh620RetryAckOnly(t *testing.T) {
	m4TestEnv(t)
	if err := os.WriteFile(m4RefreshFile, []byte("retry-ack\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(m4RefreshAckFile, 0700); err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	r, _ := startTestRunner(t, func() []neigh.Entry { attempts.Add(1); return nil }, func() (int, error) { return 7, nil }, func(mac, ip string) (string, string) { return "name", "manual" })
	defer stopRunner(t, r)
	until := time.Now().Add(5 * time.Second)
	for r.tickN.Load() < 2 {
		if time.Now().After(until) {
			t.Fatal("未处理首轮设备刷新")
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, err := os.Lstat(m4DevicesJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(m4RefreshAckFile); err != nil {
		t.Fatal(err)
	}
	until = time.Now().Add(5 * time.Second)
	for readNonce(m4RefreshAckFile) != "retry-ack" {
		if time.Now().After(until) {
			t.Fatal("回执目录恢复后仍未补回执")
		}
		time.Sleep(20 * time.Millisecond)
	}
	got, err := os.Lstat(m4DevicesJSON)
	if err != nil || !os.SameFile(st, got) || attempts.Load() != 1 {
		t.Errorf("仅回执失败不应再次全量扫描或写盘，扫描 %d 次 %v", attempts.Load(), err)
	}
}

func TestM4Refresh620PersistentWriteFault(t *testing.T) {
	m4TestEnv(t)
	if err := os.Mkdir(m4DevicesFlat, 0700); err != nil {
		t.Fatal(err)
	}
	before := m4GoWriteFails.Load()
	r, _ := startTestRunner(t, func() []neigh.Entry { return nil }, func() (int, error) { return 7, nil }, func(mac, ip string) (string, string) { return mac, "manual" })
	defer stopRunner(t, r)
	until := time.Now().Add(5 * time.Second)
	for m4GoWriteFails.Load() == before {
		if time.Now().After(until) {
			t.Fatal("未触发派生表写失败")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// 持续存储故障不能每 200ms 刷写两表或刷日志。
	time.Sleep(1700 * time.Millisecond)
	if n := m4GoWriteFails.Load() - before; n > 2 {
		t.Errorf("存储故障 1.7 秒内触发 %d 次写失败", n)
	}
	if err := os.Remove(m4DevicesFlat); err != nil {
		t.Fatal(err)
	}
	until = time.Now().Add(6 * time.Second)
	for {
		if fi, err := os.Stat(m4DevicesFlat); err == nil && fi.Mode().IsRegular() {
			break
		}
		if time.Now().After(until) {
			t.Fatal("故障解除后未能自动补齐派生表")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

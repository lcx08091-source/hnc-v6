package main

import (
	"bytes"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/neigh"
)

// 手动刷新、重同步和五秒补采在同一拍到期。派生表两次写失败，
// 即使中途替换请求也不能绕过写退避，最终只能确认最新的一份。
func TestM4RunRefreshWriteRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newStatsCycle650(t, true)
		var scans atomic.Int32
		c.runner.dumpIfFn = func(int) ([]neigh.Entry, error) {
			scans.Add(1)
			return []neigh.Entry{c.entry}, nil
		}
		writes, fails := m4WriterStats()
		check := func(n, failed int32, ack string) {
			t.Helper()
			w, f := m4WriterStats()
			got := readNonce(m4RefreshAckFile)
			if scans.Load() != n || c.calls.Load() != n || w-writes != uint64(n) || f-fails != uint64(failed) || got != ack {
				t.Fatalf("扫描 %d，采样 %d，写主表 %d，派生表失败 %d，回执 %q，期望各 %d 次、失败 %d 次、回执 %q",
					scans.Load(), c.calls.Load(), w-writes, f-fails, got, n, failed, ack)
			}
		}
		c.start(t)
		advanceStats650(4800 * time.Millisecond)
		if err := os.Remove(m4DevicesFlat); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(m4DevicesFlat, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(m4RefreshFile, []byte("first\n"), 0600); err != nil {
			t.Fatal(err)
		}
		c.runner.triggerResync()
		synctest.Wait()
		advanceStats650(200*time.Millisecond - time.Nanosecond)
		check(1, 0, "")
		advanceStats650(time.Nanosecond)
		check(2, 1, "")
		if err := os.WriteFile(m4RefreshFile, []byte("next\n"), 0600); err != nil {
			t.Fatal(err)
		}
		advanceStats650(time.Second - time.Nanosecond)
		check(2, 1, "")
		advanceStats650(time.Nanosecond)
		check(3, 2, "")
		if err := os.Remove(m4DevicesFlat); err != nil {
			t.Fatal(err)
		}
		c.bytes.Store(600)
		advanceStats650(2*time.Second - time.Nanosecond)
		check(3, 2, "")
		advanceStats650(time.Nanosecond)
		check(4, 2, "next")
		c.check(t, 4, 600)
		if b, err := os.ReadFile(m4DevicesFlat); err != nil || string(b) != c.entry.MAC+"\t"+c.entry.IP.String()+"\twlan2\n" {
			t.Fatalf("收到回执时派生表仍不完整 %q %v", b, err)
		}
		advanceStats650(time.Second)
		check(4, 2, "next")
	})
}

func TestM4RunStopDuringLookup(t *testing.T) {
	for _, down := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			c := newStatsCycle650(t, true)
			r := c.runner
			release := make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			defer resume()
			var lookups atomic.Int32
			r.hooks.Fast = func(mac string) (string, string) { return macFallback(mac), "mac" }
			r.hooks.Full = func(string, string) (string, string) {
				lookups.Add(1)
				<-release
				return "tablet", "dhcp"
			}
			r.applyHooks()
			c.start(t)
			advanceStats650(2 * time.Second)
			if lookups.Load() != 1 {
				t.Fatalf("同一设备同时发起 %d 次解析", lookups.Load())
			}
			writes := m4GoWrites.Load()
			r.clearOnStop.Store(down)
			r.Stop()
			synctest.Wait()
			if c.src.closeCount.Load() != 1 {
				t.Fatal("等待解析前未关闭阻塞的邻居订阅")
			}
			select {
			case <-r.doneCh:
				t.Fatal("解析尚未返回写者就已退出")
			default:
			}
			resume()
			<-r.doneCh
			b, err := os.ReadFile(m4DevicesJSON)
			want := uint64(1)
			if down {
				want = 0
			}
			if err != nil || bytes.Contains(b, []byte("tablet")) == down || m4GoWrites.Load()-writes != want || c.calls.Load() != 1 {
				t.Fatalf("关热点=%v，补写 %d 次，采样 %d 次，设备表 %s %v", down, m4GoWrites.Load()-writes, c.calls.Load(), b, err)
			}
		})
	}
}

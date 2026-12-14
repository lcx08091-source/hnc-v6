package devname

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDHCP620ColdTimeout(t *testing.T) {
	// 走真实进程与取消路径，依赖只从临时目录读取模拟租约。无网络。
	r, dir := testResolver(t)
	r.RunDumpsys = nil
	path := filepath.Join(dir, "dumpsys")
	t.Setenv("HNC_DHCP_PROBE", filepath.Join(dir, "probe"))
	if err := os.WriteFile(path, []byte(`#!/bin/sh
if [ ! -e "$HNC_DHCP_PROBE" ]; then
 echo first > "$HNC_DHCP_PROBE"
 echo 'x 02:5a:00:00:00:01 hostname: Incomplete'
 sleep 8
 exit 0
fi
echo next >> "$HNC_DHCP_PROBE"
echo 'x 02:5a:00:00:00:01 hostname: Redmi-TV'
`), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	started := time.Now()
	name, src := r.LookupContext(context.Background(), macA, "")
	elapsed := time.Since(started)
	b, err := os.ReadFile(os.Getenv("HNC_DHCP_PROBE"))
	if err != nil || string(b) != "first\nnext\n" || name != "Redmi-TV" || src != "dhcp" || elapsed < dumpsysTimeout || elapsed > 4*time.Second {
		t.Fatalf("首次命令超时后需要一次完整应答，得到 %q@%s，耗时 %v，记录 %q %v", name, src, elapsed, b, err)
	}
}

func TestDHCP620RetryBound(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		calls int32
	}{{"denied", os.ErrPermission, 1}, {"missing", os.ErrNotExist, 1}, {"empty", nil, 1}, {"canceled", context.Canceled, 1}, {"deadline", context.DeadlineExceeded, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := testResolver(t)
			var calls atomic.Int32
			r.RunDumpsys = func() ([]byte, error) { calls.Add(1); return nil, tc.err }
			if _, src := r.LookupContext(context.Background(), macA, ""); src == "dhcp" || calls.Load() != tc.calls {
				t.Fatalf("src=%s calls=%d", src, calls.Load())
			}
			if _, src := r.LookupContext(context.Background(), macA, ""); src == "dhcp" || calls.Load() != tc.calls+1 {
				t.Fatalf("重复触发额外查询 src=%s calls=%d", src, calls.Load())
			}
		})
	}
	r, _ := testResolver(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	r.RunDumpsys = func() ([]byte, error) { n++; cancel(); return nil, context.DeadlineExceeded }
	r.LookupContext(ctx, macA, "")
	if n != 1 {
		t.Fatal("停止后仍发查询", n)
	}
}

func TestDHCP620TimeoutBurst(t *testing.T) {
	r, _ := testResolver(t)
	var calls atomic.Int32
	r.RunDumpsys = func() ([]byte, error) { calls.Add(1); return nil, context.DeadlineExceeded }
	var group sync.WaitGroup
	for i := 0; i < 12; i++ {
		group.Add(1)
		go func() { defer group.Done(); r.LookupContext(context.Background(), macA, "") }()
	}
	group.Wait()
	if calls.Load() != 13 {
		t.Fatal("同一写者最多共享一次额外的超时恢复", calls.Load())
	}
}

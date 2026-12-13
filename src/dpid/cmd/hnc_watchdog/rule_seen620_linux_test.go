package main

import (
	"os"
	"syscall"
	"testing"
	"time"
)

func TestRuleSeen620PipeDoesNotHoldWriter(t *testing.T) {
	m4TestEnv(t)
	if err := syscall.Mkfifo(m4DevicesJSON, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { clearOnlineDevicesIfNonEmpty(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		// 仅解开隔离样本中的旧读者，防止回归测试本身遗留持锁 goroutine。
		fd, err := os.OpenFile(m4DevicesJSON, os.O_RDWR|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fd.WriteString("{}")
		_ = fd.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("写锁未释放")
		}
		t.Error("异常设备表读取等待了外部写入")
	}
	if info, err := os.Lstat(m4DevicesJSON); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("覆盖异常对象 %v", err)
	}
	if !m4WriteMu.TryLock() {
		t.Fatal("写锁未释放")
	}
	m4WriteMu.Unlock()
}

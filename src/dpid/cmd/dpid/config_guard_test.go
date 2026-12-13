package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/probe"
)

func TestDPIConfigFailClosedPreservesOptOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dpi_config.json")
	capable := probe.Result{AFPacketAvailable: true, APIface: "wlan2"}
	if cfg := loadConfig(path); !canCapture(cfg, capable) {
		t.Fatal("absent configuration must retain defaults")
	}
	for _, body := range []string{
		`{"disable_capture":true,`, `{"disable_capture":"false"}`, `null`, `{"disable_capture":null}`,
		`{"snaplen":-1}`, `{"snaplen":2147483647}`, `{"rcv_buf_bytes":2147483647}`,
		`{"iface":"../wlan2"}`, `{"run_dir":"../escape"}`, `{"run_dir":"/"}`,
		`{"padding":"` + strings.Repeat("a", 1<<20) + `"}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		cfg := loadConfig(path)
		mode, reason := decideMode(cfg, capable)
		if canCapture(cfg, capable) || mode != ModeBlind || reason == "" || cfg.RunDir != defaultRunDir {
			t.Errorf("invalid configuration enables capture or redirects writes, bytes=%d mode=%s config=%+v", len(body), mode, cfg)
		}
	}
	if err := os.WriteFile(path, []byte(`{"disable_capture":true,"legacy":{"foo":"bar"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := loadConfig(path)
	if mode, _ := decideMode(cfg, capable); mode != ModeDisabled || canCapture(cfg, capable) {
		t.Fatal("explicit disabled state lost")
	}
	if err := os.WriteFile(path, []byte(`{"disable_capture":false,"iface":"ap0","snaplen":4096}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg = loadConfig(path)
	if mode, _ := decideMode(cfg, capable); mode != ModeOK || !canCapture(cfg, capable) || cfg.Iface != "ap0" {
		t.Fatal("valid recovery failed")
	}
}

func TestDPIRejectsLinkedConfigAndLock(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "data")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if cfg := loadConfig(link); !cfg.DisableCapture {
		t.Error("followed symlink for config")
	}
	if fd, err := acquireLock(link); err == nil {
		releaseLock(fd)
		t.Error("acquired symlink as lock")
	}
	lock := filepath.Join(dir, "lock")
	fd, err := acquireLock(lock)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := acquireLock(lock); err == nil {
		releaseLock(other)
		t.Error("second owner obtained same lock")
	}
	releaseLock(fd)
	if fd, err := acquireLock(lock); err != nil {
		t.Fatal("lock did not recover", err)
	} else {
		releaseLock(fd)
	}
}

// 验证普通文件校验在读取前完成，FIFO 无写者时不会悬挂。
func TestDPIRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	ch := make(chan Config, 1)
	go func() { ch <- loadConfig(path) }()
	select {
	case cfg := <-ch:
		if !cfg.DisableCapture {
			t.Fatal("FIFO accepted")
		}
	case <-time.After(time.Second):
		// 提供临时写端供错误实现退出，避免测试本身遗留阻塞。
		if fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = syscall.Close(fd)
		}
		t.Fatal("FIFO blocked config loading")
	}
}

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/neigh"
)

// 从内核接收打开和关闭通知。成对监听，避免相邻同类事件被合并。
func watchRefreshOpens(t *testing.T, path string) func() int {
	t.Helper()
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if _, err := syscall.InotifyAddWatch(fd, path, syscall.IN_OPEN|syscall.IN_CLOSE_NOWRITE); err != nil {
		t.Fatal(err)
	}
	return func() int {
		t.Helper()
		opens, closes := 0, 0
		var buf [4096]byte
		for {
			n, err := syscall.Read(fd, buf[:])
			if err == syscall.EAGAIN {
				break
			}
			if err != nil || n <= 0 {
				t.Fatal(n, err)
			}
			for i := 0; i < n; i += syscall.SizeofInotifyEvent + int(binary.LittleEndian.Uint32(buf[i+12:])) {
				m := binary.LittleEndian.Uint32(buf[i+4:])
				if m&syscall.IN_Q_OVERFLOW != 0 {
					t.Fatal("通知溢出")
				}
				if m&syscall.IN_OPEN != 0 {
					opens++
				}
				if m&syscall.IN_CLOSE_NOWRITE != 0 {
					closes++
				}
			}
		}
		if opens != closes {
			t.Fatal("文件打开与关闭次数不符", opens, closes)
		}
		return opens
	}
}

func TestM4RefreshIdle(t *testing.T) {
	for _, kind := range []string{"ack", "arpOnly", "neither", "resync", "recover"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newStatsCycle650(t, false)
				var fail atomic.Bool
				var attempts, netlink atomic.Int32
				c.runner.dumpIfFn = func(i int) ([]neigh.Entry, error) { attempts.Add(1); return c.runner.defaultDumpIf(i) }
				m4NetlinkDumpIfFn = func(int) ([]neigh.Entry, error) {
					netlink.Add(1)
					if fail.Load() {
						return nil, syscall.EPERM
					}
					return nil, nil
				}
				write := func(path, content string) {
					t.Helper()
					if err := os.WriteFile(path, []byte(content), 0600); err != nil {
						t.Fatal(err)
					}
				}
				const header = "IP address HW type Flags HW address Mask Device\n"
				write(m4ProcNetARP, "")
				if kind == "arpOnly" {
					write(m4ProcNetARP, header)
				}
				c.start(t)
				advanceStats650(2 * time.Second)
				fail.Store(kind != "ack")
				if kind == "resync" {
					c.src.stepsCh <- scriptedStep{err: syscall.ENOBUFS}
					synctest.Wait()
				} else {
					write(m4RefreshFile, "first\n")
				}
				advanceStats650(2 * time.Second)
				confirmed := readNonce(m4RefreshAckFile) == "first"
				if confirmed != (kind == "ack" || kind == "arpOnly") {
					t.Fatal("首次回执", confirmed)
				}
				readARP := watchRefreshOpens(t, m4ProcNetARP)
				readRequest := func() int { return 0 }
				if kind != "resync" {
					readRequest = watchRefreshOpens(t, m4RefreshFile)
				}
				tick, attempt, nl, samples, writes := c.runner.tickN.Load(), attempts.Load(), netlink.Load(), c.calls.Load(), m4GoWrites.Load()
				advanceStats650(7 * time.Second)
				ticks, dumps, arp, requests := c.runner.tickN.Load()-tick, attempts.Load()-attempt, readARP(), readRequest()
				t.Logf("空闲 7 秒，主循环 %d 次，补扫 %d 次，备用表打开 %d 次，请求打开 %d 次", ticks, dumps, arp, requests)
				if ticks != 14 || dumps != 0 || arp != 0 || requests != 0 || netlink.Load() != nl || samples != c.calls.Load() || writes != m4GoWrites.Load() {
					t.Error("旧请求或退避中的重同步仍在空转")
				}
				fail.Store(false)
				write(m4ProcNetARP, header)
				if kind == "recover" {
					// 首次请求于 2.7 秒失败，30 秒后应合并为一次重试并补回执。
					advanceStats650(21 * time.Second)
					if readNonce(m4RefreshAckFile) != "" {
						t.Fatal("提前确认")
					}
					advanceStats650(500 * time.Millisecond)
					if readNonce(m4RefreshAckFile) != "first" || attempts.Load() != attempt+1 || netlink.Load() != nl+1 {
						t.Fatal("漏回执或重复补扫", attempts.Load(), netlink.Load())
					}
					return
				}
				stamp := time.Unix(123456789, 0)
				if kind != "resync" {
					fi, err := os.Stat(m4RefreshFile)
					if err != nil {
						t.Fatal(err)
					}
					stamp = fi.ModTime()
				}
				for _, op := range []string{"替换", "原地改写", "旧版触碰"} {
					path, nonce := m4RefreshFile, "three"
					if op == "替换" {
						path += ".next"
						nonce = "other"
					}
					if op == "旧版触碰" {
						stamp = stamp.Add(time.Second)
					} else {
						write(path, nonce+"\n")
					}
					if err := os.Chtimes(path, stamp, stamp); err != nil {
						t.Fatal(err)
					}
					if path != m4RefreshFile {
						if err := os.Rename(path, m4RefreshFile); err != nil {
							t.Fatal(err)
						}
					}
					before := attempts.Load()
					advanceStats650(500 * time.Millisecond)
					if readNonce(m4RefreshAckFile) != nonce || attempts.Load() != before+1 {
						t.Fatalf("%s 500 毫秒内没有恰好一次扫描和回执", op)
					}
				}
			})
		})
	}
}

// 文件身份与时间戳相同时，撤销目录监听仍须回退到每拍直读；恢复后重新停读。
func TestM4RefreshWatchRecovery(t *testing.T) {
	m4TestEnv(t)
	stamp := time.Unix(55555, 0)
	write := func(nonce string) {
		t.Helper()
		if err := os.WriteFile(m4RefreshFile, []byte(nonce), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(m4RefreshFile, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	reader := m4RefreshReader{path: m4RefreshFile, fd: -1}
	defer reader.close()
	now := time.Unix(100, 0)
	write("test1")
	if reader.read(now).nonce != "test1" || reader.fd < 0 {
		t.Fatal("初始请求未缓存")
	}
	wd, err := syscall.InotifyAddWatch(reader.fd, filepath.Dir(m4RefreshFile), syscall.IN_MASK_ADD|syscall.IN_ATTRIB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = syscall.InotifyRmWatch(reader.fd, uint32(wd)); err != nil {
		t.Fatal(err)
	}
	write("test2")
	opens := watchRefreshOpens(t, m4RefreshFile)
	if reader.read(now).nonce != "test2" || reader.fd >= 0 {
		t.Fatal("旧监听未释放或仍沿用旧请求")
	}
	if opens() != 1 {
		t.Fatal("监听失效时没有重新读取")
	}
	// 写操作也会触发打开事件，第二个计数器从写完以后开始记录。
	write("test3")
	opens = watchRefreshOpens(t, m4RefreshFile)
	if reader.read(now.Add(time.Second)).nonce != "test3" || opens() != 1 {
		t.Fatal("监听失效时没有逐拍读取")
	}
	now = now.Add(m4FullSyncEvery)
	if reader.read(now).nonce != "test3" || reader.fd < 0 {
		t.Fatal("目录监听未恢复")
	}
	if opens() != 1 || reader.read(now).nonce != "test3" || opens() != 0 {
		t.Fatal("恢复后仍重复打开文件")
	}
	if err := os.Remove(m4RefreshFile); err != nil {
		t.Fatal(err)
	}
	if reader.read(now).info != nil || reader.fd >= 0 {
		t.Fatal("请求删除后仍持有监听")
	}
}

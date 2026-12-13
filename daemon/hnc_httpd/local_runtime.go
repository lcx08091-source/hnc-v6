package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// 启动时端口被占用可能只持续几百毫秒。远程监听和回环监听各自恢复，
// 只重试原地址，禁止自动改端口或扩大监听范围。停机直接唤醒退避等待。
func serveLoopback(stop <-chan struct{}, srv *http.Server, listen func(string, string) (net.Listener, error)) {
	delay := 200 * time.Millisecond
	var lastLog time.Time
	for {
		select {
		case <-stop:
			return
		default:
		}
		ln, err := listen("tcp4", srv.Addr)
		if err == nil {
			select {
			case <-stop:
				_ = ln.Close()
				return
			default:
			}
			log.Printf("local HTTP listening on %s", srv.Addr)
			started := time.Now()
			err = srv.Serve(ln)
			if err == nil || errors.Is(err, http.ErrServerClosed) {
				return
			}
			if time.Since(started) > time.Minute {
				delay = 200 * time.Millisecond
			}
		}
		if time.Since(lastLog) >= time.Minute {
			log.Printf("local HTTP %s unavailable, retrying: %v", srv.Addr, err)
			lastLog = time.Now()
		}
		timer := time.NewTimer(delay)
		select {
		case <-stop:
			timer.Stop()
			return
		case <-timer.C:
			delay = min(delay*2, 5*time.Second)
		}
	}
}

// 使用同目录原子发布，旧符号链接不能把 PID 写到其他文件。
// 退出时只回收本实例发布的 inode，保留之后由管理器替换的记录。
func publishHTTPPID(path string) (func(), error) {
	if err := writeFileAtomicWithPerm(path, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0600); err != nil {
		return nil, err
	}
	owned, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !owned.Mode().IsRegular() {
		return nil, errors.New("pid file is not regular")
	}
	return func() {
		st, err := os.Lstat(path)
		if err == nil && os.SameFile(st, owned) {
			_ = os.Remove(path)
		}
	}, nil
}

// 避免 root 跟随既有日志软链接，遇到 FIFO 不阻塞启动。
func openHTTPLog(path string) (*os.File, error) {
	if err := backupDirCheck(filepath.Dir(path), false); err != nil {
		return nil, err
	}
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return nil, errors.New("unsafe log target")
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		if err == nil {
			err = errors.New("log is not regular")
		}
		return nil, err
	}
	if file, ok := st.Sys().(*syscall.Stat_t); ok && file.Nlink != 1 {
		_ = f.Close()
		return nil, errors.New("unexpected log link count")
	}
	if st.Mode().Perm()&0077 != 0 {
		if err := f.Chmod(0600); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
)

type m4RefreshRequest struct {
	info  os.FileInfo
	nonce string
}

func (r m4RefreshRequest) matches(info os.FileInfo) bool {
	return r.info != nil && info != nil && os.SameFile(r.info, info) && r.info.ModTime().Equal(info.ModTime()) &&
		r.info.Size() == info.Size() && r.info.Mode() == info.Mode()
}

func (r m4RefreshRequest) same(other m4RefreshRequest) bool {
	return r.matches(other.info) && r.nonce == other.nonce
}

// 只由设备写者的现有节拍读取，无额外协程或唤醒。监听父目录，原子替换后仍有效。
// 修改时间可复用，原地改写也可能保留文件身份，所以只有通知链完整才复用请求内容。
type m4RefreshReader struct {
	path   string
	fd     int
	retry  time.Time
	cached m4RefreshRequest
}

func (r *m4RefreshReader) close() {
	if r.fd >= 0 {
		_ = syscall.Close(r.fd)
		r.fd = -1
	}
	r.cached = m4RefreshRequest{}
}

func (r *m4RefreshReader) watch(now time.Time) {
	if r.fd >= 0 || now.Before(r.retry) {
		return
	}
	const mask = syscall.IN_MODIFY | syscall.IN_ATTRIB | syscall.IN_CLOSE_WRITE | syscall.IN_CREATE | syscall.IN_DELETE |
		syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_MOVE_SELF | syscall.IN_DELETE_SELF | syscall.IN_ONLYDIR | syscall.IN_DONT_FOLLOW
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err == nil {
		if _, err = syscall.InotifyAddWatch(fd, filepath.Dir(r.path), mask); err == nil {
			r.fd = fd
			return
		}
		_ = syscall.Close(fd)
	}
	r.retry = now.Add(m4FullSyncEvery)
}

// 丢事件、目录换代或事件风暴时直接读文件。放弃旧监听，避免不间断的写入拖住主循环。
func (r *m4RefreshReader) drain() bool {
	var buf [4096]byte
	for range 4 {
		n, err := syscall.Read(r.fd, buf[:])
		if err == syscall.EAGAIN {
			return true
		}
		if err != nil || n <= 0 {
			return false
		}
		data := buf[:n]
		for len(data) > 0 {
			if len(data) < syscall.SizeofInotifyEvent {
				return false
			}
			mask := binary.LittleEndian.Uint32(data[4:8])
			length := binary.LittleEndian.Uint32(data[12:16])
			data = data[syscall.SizeofInotifyEvent:]
			if length > uint32(len(data)) || mask&(syscall.IN_Q_OVERFLOW|syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF|syscall.IN_UNMOUNT|syscall.IN_IGNORED) != 0 {
				return false
			}
			if string(bytes.TrimRight(data[:length], "\x00")) == filepath.Base(r.path) {
				r.cached = m4RefreshRequest{}
			}
			data = data[length:]
		}
	}
	return false
}

func (r *m4RefreshReader) read(now time.Time) m4RefreshRequest {
	info, err := os.Lstat(r.path)
	if err != nil || !runfs.ValidRegular(info) || info.Size() > 128 {
		r.close()
		return m4RefreshRequest{}
	}
	r.watch(now)
	if r.fd >= 0 && !r.drain() {
		r.close()
		r.retry = now.Add(m4FullSyncEvery)
	}
	if r.cached.matches(info) {
		return r.cached
	}
	b, err := runfs.ReadRegular(r.path, 128)
	if err != nil {
		r.cached = m4RefreshRequest{}
		return m4RefreshRequest{}
	}
	result := m4RefreshRequest{info: info, nonce: parseRefreshNonce(b)}
	if r.fd >= 0 {
		r.cached = result
	}
	return result
}

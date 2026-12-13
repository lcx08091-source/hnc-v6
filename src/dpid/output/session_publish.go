package output

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"hnc.io/dpid/runfs"
)

// 归属只在本进程内成立。由各表的 flushMu 串行保护，采集热路径不访问。
type sessionSnapshot struct {
	path     string
	file     os.FileInfo
	digest   [sha256.Size]byte
	hotspot  bool
	rotating bool // 换代后到下一次发布前，包括普通定时器接手的重试
}

func (s *sessionSnapshot) publish(path string, data []byte, hotspot bool) error {
	// 兼容启动时原子覆盖旧租约。发布过的文件被外部换入时，不接管新对象。
	st, err := os.Lstat(path)
	if err == nil {
		if !runfs.ValidRegular(st) || (s.path == path && !runfs.StillSource(path, s.file)) {
			return fmt.Errorf("快照归属已变化 %s", path)
		}
		if s.path == path && s.rotating {
			if err := s.checkOld(false); err != nil {
				return err
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := atomicWrite(path, data, 0644); err != nil {
		return err
	}
	st, err = os.Lstat(path)
	if err != nil {
		return err
	}
	if !runfs.ValidRegular(st) || st.Size() != int64(len(data)) {
		return fmt.Errorf("快照发布后已变化 %s", path)
	}
	*s = sessionSnapshot{path: path, file: st, digest: sha256.Sum256(data), hotspot: hotspot}
	return nil
}

// 只在换代发布失败时撤销上次热点证据。目录无法创建临时文件时，旧文件
// 仍可能可写。核对内容后只截断固定的文件描述符，避免按路径误删新对象。
func (s *sessionSnapshot) revoke(path string) error {
	if s.path != path || !s.rotating || !s.hotspot {
		return nil
	}
	return s.checkOld(true)
}

func (s *sessionSnapshot) checkOld(revoke bool) (err error) {
	path := s.path
	if !runfs.StillSource(path, s.file) {
		return fmt.Errorf("无法确认旧快照归属 %s", path)
	}
	mode := os.O_RDONLY
	if revoke {
		mode = os.O_RDWR
	}
	f, err := os.OpenFile(path, mode|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !runfs.ValidRegular(st) || !os.SameFile(st, s.file) || st.Size() != s.file.Size() {
		return fmt.Errorf("旧快照已被替换 %s", path)
	}
	h := sha256.New()
	if _, err := io.CopyN(h, f, st.Size()); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), s.digest[:]) || !runfs.StillSource(path, s.file) {
		return fmt.Errorf("旧快照内容已变化 %s", path)
	}
	if !revoke {
		return nil
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	st, err = f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != 0 || !runfs.StillSource(path, st) {
		return fmt.Errorf("旧快照撤销未确认 %s", path)
	}
	*s = sessionSnapshot{path: path, file: st, digest: sha256.Sum256(nil), rotating: true}
	return f.Sync()
}

package shm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"hnc.io/dpid/runfs"
)

// ErrSnapshotChanged 表示已打开的描述符不再对应另一进程读取的文件。
// 应丢弃旧描述符并重新打开。
var ErrSnapshotChanged = errors.New("shm: snapshot path changed or unsafe")

// 打开前检查目录和文件。读写前再次核对描述符和目录项，
// 迁移 v1/v2 时也要核对。
// 使用 O_NONBLOCK 防止首次 Lstat 后文件被换成管道而导致阻塞。
func openSnapshotFile(path string, writer bool) (*os.File, os.FileInfo, error) {
	dir := filepath.Dir(path)
	parent, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, err
	}
	if !parent.IsDir() {
		return nil, nil, ErrSnapshotChanged
	}
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_NOCTTY
	if writer {
		flags |= os.O_RDWR
	}
	expected, err := os.Lstat(path)
	switch {
	case writer && os.IsNotExist(err):
		flags |= os.O_CREATE | os.O_EXCL
	case err != nil:
		return nil, nil, err
	case !runfs.ValidRegular(expected):
		return nil, nil, ErrSnapshotChanged
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, nil, err
	}
	info, statErr := f.Stat()
	now, parentErr := os.Lstat(dir)
	if statErr != nil || parentErr != nil || !os.SameFile(parent, now) || !runfs.ValidRegular(info) ||
		expected != nil && !os.SameFile(expected, info) || !snapshotCurrent(path, info, info.Size()) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s", ErrSnapshotChanged, path)
	}
	return f, info, nil
}

// 核对大小和 inode 即可。写入会改变修改时间。
func snapshotCurrent(path string, owner os.FileInfo, size int64) bool {
	st, err := os.Lstat(path)
	return err == nil && runfs.ValidRegular(st) && st.Size() == size && os.SameFile(owner, st)
}

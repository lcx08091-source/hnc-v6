package shm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"hnc.io/dpid/runfs"
)

// ErrSnapshotChanged indicates that an open descriptor no longer represents
// the file consumed by the other process. Discard that descriptor and reopen.
var ErrSnapshotChanged = errors.New("shm: snapshot path changed or unsafe")

// Check the directory and the file before opening. Also check the descriptor
// itself and the directory entry before touching a byte, including during v1/v2
// migration. O_NONBLOCK covers a pipe substituted after the first Lstat.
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

// Size and inode must match. Modification time necessarily changes on writes.
func snapshotCurrent(path string, owner os.FileInfo, size int64) bool {
	st, err := os.Lstat(path)
	return err == nil && runfs.ValidRegular(st) && st.Size() == size && os.SameFile(owner, st)
}

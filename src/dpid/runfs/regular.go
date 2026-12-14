package runfs

import (
	"errors"
	"fmt"
	"os"
)

// ValidRegular 判断是否是独占的普通文件，拒绝经由硬链接引用的其他数据。
func ValidRegular(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && info.Size() >= 0 && singleLink(info)
}

func sameFile(before, after os.FileInfo) bool {
	return ValidRegular(before) && ValidRegular(after) && os.SameFile(before, after) &&
		before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

// StillSource 在使用或移除快照前核实其路径没有被替换。
func StillSource(path string, before os.FileInfo) bool {
	now, err := os.Lstat(path)
	return err == nil && sameFile(before, now)
}

// ReadRegular 只接受预算内的完整快照，禁止在管道打开或读取时阻塞。
func ReadRegular(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	return readFull(path, st, limit)
}

func readFull(path string, st os.FileInfo, limit int64) ([]byte, error) {
	if st.Size() > limit {
		return nil, fmt.Errorf("regular file exceeds %d byte budget", limit)
	}
	return ReadRegularTail(path, st, limit)
}

var (
	errChangedBefore = errors.New("regular file changed before read")
	errChangedDuring = errors.New("regular file changed during read")
)

// ReadPublished 只供需要最新一版的读者使用。若写者在读取过程中原子发布了
// 另一份独占普通文件，丢弃旧内容并完整核验新文件一次。认领、删除或恢复
// 指定快照的调用方仍须使用 ReadRegular 或 ReadRegularTail。
func ReadPublished(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	return readPublished(path, st, limit)
}

func readPublished(path string, st os.FileInfo, limit int64) ([]byte, error) {
	b, err := readFull(path, st, limit)
	if err != errChangedBefore && err != errChangedDuring {
		return b, err
	}
	next, statErr := os.Lstat(path)
	if statErr != nil || !ValidRegular(next) || os.SameFile(st, next) {
		return nil, err
	}
	return readFull(path, next, limit)
}

// ReadRegularTail 读取已确认文件的末尾，调用方负责校验首行的边界。
func ReadRegularTail(path string, st os.FileInfo, limit int64) ([]byte, error) {
	if limit <= 0 || !ValidRegular(st) {
		return nil, errors.New("expected private regular file")
	}
	n := min(limit, st.Size())
	if int64(int(n)) != n {
		return nil, errors.New("read budget out of range")
	}
	f, err := os.OpenFile(path, regularFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	got, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !sameFile(st, got) {
		return nil, errChangedBefore
	}
	b := make([]byte, n)
	if _, err := f.ReadAt(b, st.Size()-n); err != nil {
		return nil, err
	}
	now, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("checking regular file after read: %w", err)
	}
	if !sameFile(st, now) {
		return nil, errChangedDuring
	}
	return b, nil
}

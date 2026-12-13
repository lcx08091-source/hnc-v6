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
	if st.Size() > limit {
		return nil, fmt.Errorf("regular file exceeds %d byte budget", limit)
	}
	return ReadRegularTail(path, st, limit)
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
	if err != nil || !sameFile(st, got) {
		return nil, errors.New("regular file changed before read")
	}
	b := make([]byte, n)
	if _, err := f.ReadAt(b, st.Size()-n); err != nil {
		return nil, err
	}
	if !StillSource(path, st) {
		return nil, errors.New("regular file changed during read")
	}
	return b, nil
}

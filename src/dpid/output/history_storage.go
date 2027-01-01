package output

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// 任何上层目录为链接时都不能在目标目录创建、迁移或清理历史文件。
func ensureHistoryDir(dir string, create bool) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return os.ErrInvalid
	}
	var missing error
	for p := dir; p != "/"; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if os.IsNotExist(err) {
			missing = err
			continue
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return os.ErrInvalid
		}
	}
	if create {
		return os.MkdirAll(dir, 0750)
	}
	return missing
}

func regularHistoryFile(st os.FileInfo) bool {
	if st == nil || !st.Mode().IsRegular() {
		return false
	}
	meta, ok := st.Sys().(*syscall.Stat_t)
	return ok && meta.Nlink == 1
}

// HistoryFileInfo 给历史读取、计费和配额入口提供同一个文件边界。
func HistoryFileInfo(path string) (os.FileInfo, error) {
	if err := ensureHistoryDir(filepath.Dir(path), false); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !regularHistoryFile(info) {
		return nil, os.ErrInvalid
	}
	return info, nil
}

func openHistory(path string, write bool) (*os.File, error) {
	flags, lock := os.O_RDONLY, syscall.LOCK_SH
	if write {
		if err := ensureHistoryDir(filepath.Dir(path), true); err != nil {
			return nil, err
		}
		flags, lock = os.O_RDWR|os.O_CREATE, syscall.LOCK_EX
	}
	before, err := HistoryFileInfo(path)
	if err != nil && !(write && os.IsNotExist(err)) {
		return nil, err
	}
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !regularHistoryFile(after) || before != nil && !os.SameFile(before, after) {
		_ = f.Close()
		return nil, os.ErrInvalid
	}
	if err := syscall.Flock(int(f.Fd()), lock|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// OpenHistorySnapshot 在读锁下取得已提交长度，随即释放锁。HTTP 客户端
// 下载缓慢时不影响后续追加。调用者只读该长度以内的数据，并负责关闭文件。
func OpenHistorySnapshot(path string) (*os.File, int64, error) {
	f, err := openHistory(path, false)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err == nil {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, info.Size(), nil
}

func appendHistoryRows(path string, appendTo func(*bufio.Writer) error) error {
	f, err := openHistory(path, true)
	if err != nil {
		return err
	}
	defer f.Close()
	return appendHistoryBatch(f, appendTo)
}

// 一个批次写入失败时撤销尚未提交的尾部。保留原文件未换行的末条完整记录。
func appendHistoryBatch(f *os.File, appendTo func(*bufio.Writer) error) error {
	return appendHistoryData(f, true, appendTo)
}

func appendHistoryData(f *os.File, separate bool, appendTo func(*bufio.Writer) error) error {
	offset, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	dst := bufio.NewWriter(f)
	if separate && offset > 0 {
		var last [1]byte
		if _, err = f.ReadAt(last[:], offset-1); err != nil {
			return err
		}
		if last[0] != '\n' {
			if err = dst.WriteByte('\n'); err != nil {
				return err
			}
		}
	}
	if err = appendTo(dst); err == nil {
		err = dst.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		return errors.Join(err, f.Truncate(offset), f.Sync())
	}
	return nil
}

// MigrateLegacyHistory 只迁移规范日期文件。中断或锁冲突时保留来源，
// 下次启动通过行摘要去重。只索引旧 tmpfs 中的行，目标文件全程流式读取。
func MigrateLegacyHistory(legacyDir, targetDir string) error {
	if targetDir == "" {
		return nil
	}
	if err := ensureHistoryDir(targetDir, true); err != nil {
		return err
	}
	if legacyDir == "" || legacyDir == targetDir {
		return nil
	}
	if err := ensureHistoryDir(legacyDir, false); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	files, err := os.ReadDir(legacyDir)
	if err != nil {
		return err
	}
	var first error
	var pending *HistorySampler
	for _, entry := range files {
		name := entry.Name()
		if !strings.HasPrefix(name, HistoryFilePrefix) || !strings.HasSuffix(name, HistoryFileSuffix) {
			continue
		}
		day := strings.TrimSuffix(strings.TrimPrefix(name, HistoryFilePrefix), HistoryFileSuffix)
		if _, err := time.Parse("20060102", day); err != nil {
			continue
		}
		if pending == nil {
			pending = &HistorySampler{dir: targetDir}
			if err := pending.loadPending(time.UTC); err != nil {
				return err
			}
		}
		dst := filepath.Join(targetDir, name)
		// 不能在待补偏移处插入旧行。只补齐已定位的前缀，保留凭据供启动采样器复核。
		if pending.position != nil && pending.pathFor(pending.pendingAt) == dst {
			if _, err := pending.commitNextDay(); err != nil {
				first = errors.Join(first, err)
				continue
			}
		}
		if err := migrateSingleHistoryFile(filepath.Join(legacyDir, name), dst); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func scanHistoryLines(f *os.File, visit func([]byte) error) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 8192), 256*1024)
	for sc.Scan() {
		if line := bytes.TrimSpace(sc.Bytes()); len(line) > 0 {
			if err := visit(line); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

func removeMigratedHistory(src string, before os.FileInfo) error {
	after, err := HistoryFileInfo(src)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return os.ErrInvalid
	}
	return os.Remove(src)
}

// 跨 tmpfs 首次迁移直接流式复制，只有同一天两份记录才需要合并去重。
func copyHistoryFile(old *os.File, before os.FileInfo, dst string) error {
	out, err := os.CreateTemp(filepath.Dir(dst), ".history-migrate-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	n, err := io.Copy(out, old)
	if err == nil && n != before.Size() {
		err = io.ErrUnexpectedEOF
	}
	if err == nil {
		err = out.Sync()
	}
	if err = errors.Join(err, out.Close()); err != nil {
		return err
	}
	if _, err = os.Lstat(dst); !os.IsNotExist(err) {
		return os.ErrExist
	}
	if err = os.Rename(out.Name(), dst); err != nil {
		return err
	}
	return removeMigratedHistory(old.Name(), before)
}

func migrateSingleHistoryFile(src, dst string) error {
	old, err := openHistory(src, false)
	if err != nil {
		return err
	}
	defer old.Close()
	before, err := old.Stat()
	if err != nil {
		return err
	}
	if _, err = HistoryFileInfo(dst); os.IsNotExist(err) {
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EXDEV) {
			return err
		}
		return copyHistoryFile(old, before, dst)
	} else if err != nil {
		return err
	}

	// 源文件达到极端大小时不再扩张内存，不删除未迁移的内容。
	// 相同内容也可能是同一秒的两次真实增量。只抵消目标已有的份数。
	keys := make(map[[sha256.Size]byte]int)
	if err := scanHistoryLines(old, func(b []byte) error {
		if len(keys) >= maxClients*maxCompiledRules {
			return errors.New("DPI 历史迁移行数超过内存预算")
		}
		keys[sha256.Sum256(b)]++
		return nil
	}); err != nil {
		return err
	}
	target, err := openHistory(dst, true)
	if err != nil {
		return err
	}
	defer target.Close()
	if err := scanHistoryLines(target, func(b []byte) error {
		key := sha256.Sum256(b)
		if keys[key] > 1 {
			keys[key]--
		} else {
			delete(keys, key)
		}
		return nil
	}); err != nil {
		return err
	}
	if len(keys) > 0 {
		if err := appendHistoryBatch(target, func(dst *bufio.Writer) error {
			return scanHistoryLines(old, func(line []byte) error {
				key := sha256.Sum256(line)
				if keys[key] == 0 {
					return nil
				}
				keys[key]--
				if _, err := dst.Write(line); err != nil {
					return err
				}
				return dst.WriteByte('\n')
			})
		}); err != nil {
			return err
		}
	}
	return removeMigratedHistory(src, before)
}

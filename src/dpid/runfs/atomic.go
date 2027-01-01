package runfs

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync/atomic"
)

var tempSequence atomic.Uint64

// 在进程间分散起始序号，避免重启复用 PID 后连续撞上上次的临时文件。
// 文件排他性仍由 O_EXCL 保证。保留数字后缀，便于识别未完成的写入。
func init() {
	tempSequence.Store(rand.Uint64() >> 2)
}

// WriteAtomic 在同一目录写完临时文件后再替换目标文件。
func WriteAtomic(path string, data []byte, mode os.FileMode, syncParent bool) error {
	return writeAtomic(path, data, mode, syncParent, nil)
}

// PublishSnapshot 在预留空间、写临时文件和同步之后再次核实目标身份。
// previous 为空表示原路径必须仍然不存在。回执来自写入的描述符。
func PublishSnapshot(path string, data []byte, mode os.FileMode, previous os.FileInfo) (os.FileInfo, error) {
	return publishSnapshot(path, data, mode, previous, false)
}

// PublishJournal 和 PublishSnapshot 一样检查目标身份，另外要求父目录同步成功。
// 目录同步失败时仍返回新文件的身份，以便下一次写入能正确核实已可见的版本。
func PublishJournal(path string, data []byte, mode os.FileMode, previous os.FileInfo) (os.FileInfo, error) {
	return publishSnapshot(path, data, mode, previous, true)
}

// SyncParent 同步重命名后的目录项。只同步临时文件本身不足以恢复文件名。
func SyncParent(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func publishSnapshot(path string, data []byte, mode os.FileMode, previous os.FileInfo, durable bool) (os.FileInfo, error) {
	var published os.FileInfo
	err := writeAtomic(path, data, mode, false, func(file os.FileInfo) error {
		current, err := os.Lstat(path)
		if !(os.IsNotExist(err) && previous == nil || err == nil && sameFile(previous, current)) {
			return fmt.Errorf("snapshot target changed before commit: %s", path)
		}
		published = file
		return nil
	})
	if err != nil {
		return nil, err
	}
	syncErr := SyncParent(path)
	if !StillSource(path, published) {
		return nil, fmt.Errorf("snapshot replaced after commit: %s", path)
	}
	if durable {
		return published, syncErr
	}
	return published, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode, syncParent bool, check func(os.FileInfo) error) error {
	release, err := BeginWrite(path, len(data))
	if err != nil {
		return err
	}
	defer release()

	var tmp string
	var file *os.File
	for range 2 {
		tmp = fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), tempSequence.Add(1))
		file, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if !os.IsExist(err) {
			break
		}
	}
	if err != nil {
		return err
	}
	var created os.FileInfo
	if check != nil {
		created, err = file.Stat()
		if err != nil {
			_ = file.Close()
			return err
		}
	}
	committed := false
	defer func() {
		if !committed {
			if created != nil {
				st, err := os.Lstat(tmp)
				if err != nil || !ValidRegular(st) || !os.SameFile(created, st) {
					return
				}
			}
			_ = os.Remove(tmp)
		}
	}()
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if check != nil {
		st, err := file.Stat()
		if err != nil || !ValidRegular(st) || st.Size() != int64(len(data)) || !os.SameFile(st, created) {
			_ = file.Close()
			return fmt.Errorf("invalid staged snapshot: %s", path)
		}
		created = st
	}
	if err := file.Close(); err != nil {
		return err
	}
	if check != nil {
		if !StillSource(tmp, created) {
			return fmt.Errorf("staged snapshot changed: %s", path)
		}
		if err := check(created); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	committed = true
	if syncParent {
		_ = SyncParent(path)
	}
	return nil
}

package runfs

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
)

var tempSequence atomic.Uint64

// WriteAtomic 在同一目录写完临时文件后再替换目标文件。
func WriteAtomic(path string, data []byte, mode os.FileMode, syncParent bool) error {
	return writeAtomic(path, data, mode, syncParent, nil)
}

// PublishSnapshot 在预留空间、写临时文件和同步之后再次核实目标身份。
// previous 为空表示原路径必须仍然不存在。回执来自写入的描述符。
func PublishSnapshot(path string, data []byte, mode os.FileMode, previous os.FileInfo) (os.FileInfo, error) {
	var published os.FileInfo
	err := writeAtomic(path, data, mode, true, func(file os.FileInfo) error {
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
	if !StillSource(path, published) {
		return nil, fmt.Errorf("snapshot replaced after commit: %s", path)
	}
	return published, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode, syncParent bool, check func(os.FileInfo) error) error {
	release, err := BeginWrite(path, len(data))
	if err != nil {
		return err
	}
	defer release()

	tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), tempSequence.Add(1))
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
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
		if dir, err := os.Open(filepath.Dir(path)); err == nil {
			_ = dir.Sync()
			_ = dir.Close()
		}
	}
	return nil
}

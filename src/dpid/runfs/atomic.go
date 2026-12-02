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
	defer os.Remove(tmp)
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if syncParent {
		if dir, err := os.Open(filepath.Dir(path)); err == nil {
			_ = dir.Sync()
			_ = dir.Close()
		}
	}
	return nil
}

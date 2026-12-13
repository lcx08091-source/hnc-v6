package runfs

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// 仅逐行日志可按完整记录裁切。JSON 文档必须完整。
const (
	RescueMaxTailBytes = 4 << 20
	rescueMaxJSONBytes = 32 << 20
)

func rescueRead(src string, info os.FileInfo) ([]byte, error) {
	if !ValidRegular(info) {
		return nil, errors.New("invalid rescue source")
	}
	if !strings.HasSuffix(src, ".jsonl") {
		if info.Size() > rescueMaxJSONBytes {
			return nil, errors.New("structured data exceeds rescue budget")
		}
		b, err := ReadRegularTail(src, info, rescueMaxJSONBytes)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(src, ".json") && !json.Valid(b) {
			return nil, errors.New("invalid JSON document")
		}
		return b, nil
	}
	// 多读一个字节，恰好落在完整行的边界时不能再丢掉一行。
	b, err := ReadRegularTail(src, info, RescueMaxTailBytes+1)
	if err != nil {
		return nil, err
	}
	if len(b) > RescueMaxTailBytes {
		newline := bytes.IndexByte(b, '\n')
		if newline < 0 || newline == len(b)-1 {
			return nil, errors.New("no complete JSONL tail")
		}
		b = b[newline+1:]
	}
	for line := range bytes.Lines(b) {
		line = bytes.TrimSpace(line)
		if len(line) > 0 && !json.Valid(line) {
			return nil, errors.New("invalid JSONL record")
		}
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		if len(b) >= RescueMaxTailBytes {
			return nil, errors.New("incomplete JSONL line at limit")
		}
		b = append(b, '\n')
	}
	return b, nil
}

func rescueRoot(dir string) (*os.Root, os.FileInfo, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, nil, errors.New("invalid rescue directory")
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	if st, err := r.Stat("."); err != nil || !os.SameFile(info, st) {
		_ = r.Close()
		return nil, nil, errors.New("rescue directory changed")
	}
	return r, info, nil
}

// 使用硬链接原子发布，目标已存在时必须保留它，绝不能覆盖其他进程的数据。
func publishRescue(root *os.Root, name string, b []byte) error {
	tmp := name + ".tmp." + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	n, err := f.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
		if errors.Is(err, syscall.EINVAL) {
			err = nil
		}
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := root.Link(tmp, name); err != nil && !os.IsExist(err) {
		return err
	}
	return nil
}

func verifyRescue(root *os.Root, name string, b []byte) (os.FileInfo, error) {
	want, err := root.Lstat(name)
	if err != nil || !ValidRegular(want) || want.Size() != int64(len(b)) {
		return nil, errors.New("conflicting rescue destination")
	}
	f, err := root.OpenFile(name, regularFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !sameFile(want, st) {
		return nil, errors.New("rescue destination changed")
	}
	expected := sha256.Sum256(b)
	sum := sha256.New()
	if n, err := io.Copy(sum, io.LimitReader(f, st.Size()+1)); err != nil || n != st.Size() || !bytes.Equal(expected[:], sum.Sum(nil)) {
		return nil, errors.New("rescue destination verification failed")
	}
	return st, nil
}

// MigrateRescueFile 迁移调用方确认的旧运行文件，落盘并读回验证后才退役源文件。
// 如果上次已发布但未删源，匹配的副本可继续完成流程，冲突或失败始终保留源。
func MigrateRescueFile(src, dst string, info os.FileInfo) error {
	dir, name := filepath.Dir(dst), filepath.Base(dst)
	if filepath.Base(src) != name || filepath.Clean(src) == filepath.Clean(dst) {
		return errors.New("invalid rescue target")
	}
	root, originalDir, err := rescueRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	b, err := rescueRead(src, info)
	if err != nil {
		return err
	}
	if _, err := root.Lstat(name); os.IsNotExist(err) {
		if err := publishRescue(root, name, b); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	folder, err := root.Open(".")
	if err != nil {
		return err
	}
	if err := errors.Join(folder.Sync(), folder.Close()); err != nil {
		return err
	}
	verified, err := verifyRescue(root, name, b)
	if err != nil {
		return err
	}
	current, err := os.Lstat(dir)
	if err != nil || !os.SameFile(originalDir, current) || os.SameFile(info, verified) || !StillSource(dst, verified) || !StillSource(src, info) {
		return errors.New("rescue file changed before retirement")
	}
	return os.Remove(src)
}

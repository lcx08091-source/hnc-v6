//go:build linux || android

package runfs

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// PruneRuleCandidates 只认 ./bin/hnc_json 生成的删除候选目录，历史散文件不处理。
// 每轮最多读一次当前规则，另限 8 MiB 候选摘要核验，均不加载备份或执行恢复。
func PruneRuleCandidates(data string, now time.Time) (int, error) {
	return prunePrivate(data, now, func(pid int) error { return syscall.Kill(pid, 0) }, &ruleSweep{remaining: 8 << 20})
}

type ruleSweep struct {
	checked   bool
	source    os.FileInfo
	remaining int64
}

// 同一 inode 可以等长覆盖并还原 mtime。核验期间 ctime 改变也保留现场。
func sameChangeTime(a, b os.FileInfo) bool {
	return a.Sys().(*syscall.Stat_t).Ctim == b.Sys().(*syscall.Stat_t).Ctim
}

func (s *ruleSweep) stillCurrent(root *os.Root) bool {
	if !s.checked {
		s.checked = true
		st, err := root.Lstat("rules.json")
		if err != nil || !ValidRegular(st) || st.Size() > 4<<20 {
			return false
		}
		b, err := ReadRegularTail(filepath.Join(root.Name(), "rules.json"), st, st.Size())
		b = bytes.Trim(b, " \n\t\r")
		if err != nil || len(b) == 0 || b[0] != '{' || !jsontext.Value(b).IsValid() {
			return false
		}
		s.source = st
	}
	st, err := root.Lstat("rules.json")
	return s.source != nil && err == nil && sameFile(s.source, st) && sameChangeTime(s.source, st)
}

func (s *ruleSweep) owns(root, child *os.Root, dir os.FileInfo, files []os.FileInfo) bool {
	if len(files) != 2 {
		return false
	}
	// 先删候选再删凭据。只有凭据匹配目录、生成时的文件身份和内容时才允许回收。
	if files[0].Name() == "owner" {
		files[0], files[1] = files[1], files[0]
	}
	target, receipt := files[0], files[1]
	if target.Mode() != 0600 || receipt.Mode() != 0600 || target.Size() == 0 || target.Size() > s.remaining || !s.stillCurrent(root) {
		return false
	}
	s.remaining -= target.Size()
	f, err := child.OpenFile(target.Name(), regularFlags, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !sameFile(target, st) {
		return false
	}
	sum := sha256.New()
	if n, err := io.Copy(sum, io.LimitReader(f, target.Size()+1)); err != nil || n != target.Size() {
		return false
	}
	d := dir.Sys().(*syscall.Stat_t)
	c := target.Sys().(*syscall.Stat_t)
	r := receipt.Sys().(*syscall.Stat_t)
	proof := fmt.Sprintf("hnc-json-del-v2 %s\n%d:%d\n%d:%d\n%d:%d\n%x\n",
		dir.Name(), d.Dev, d.Ino, c.Dev, c.Ino, r.Dev, r.Ino, sum.Sum(nil))
	got, err := verifyRescue(child, "owner", []byte(proof))
	return err == nil && sameFile(got, receipt)
}

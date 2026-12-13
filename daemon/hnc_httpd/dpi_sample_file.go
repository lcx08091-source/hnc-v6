package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"hnc.io/dpid/output"
)

const maxLabelSampleBytes = 32 << 20 // 日上限 4 MiB，兼容旧版文件。

func validSampleDate(s string) bool {
	_, err := time.Parse("20060102", s)
	return err == nil
}

func validSampleCursor(c startupCursor) bool {
	if c.Date == "" {
		return c.Offset == 0 && c.Anchor == ""
	}
	if !validSampleDate(c.Date) || c.Offset < 0 || c.Offset > maxLabelSampleBytes {
		return false
	}
	if c.Anchor == "" {
		return true
	} // schema 1 旧游标只有日期和偏移
	if c.Offset == 0 || len(c.Anchor) != 24 {
		return false
	}
	_, err := hex.DecodeString(c.Anchor)
	return err == nil
}

func openLabelSample(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && (!st.Mode().IsRegular() || st.Size() > maxLabelSampleBytes) {
		err = fmt.Errorf("样本 %s 类型或大小异常", filepath.Base(path))
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// 同一天清空后重新采集可能已经超过旧偏移。只读取最后一条记录的短摘要，
// 同时检查行边界。清洗替换的等长空行不改变后续记录的偏移。
func sampleAnchor(f *os.File, off int64) (hash string, boundary, blank bool, err error) {
	if off == 0 {
		return "", true, false, nil
	}
	b := make([]byte, min(off, 4096))
	if _, err := f.ReadAt(b, off-int64(len(b))); err != nil {
		return "", false, false, err
	}
	if b[len(b)-1] != '\n' {
		return "", false, false, nil
	}
	b = b[bytes.LastIndexByte(b[:len(b)-1], '\n')+1:]
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:12]), true, len(bytes.TrimSpace(b)) == 0, nil
}

// 固定本轮读取上限，忽略尚未写完的最后一行。超长行跳至下一完整记录，
// 不让一条损坏样本永久阻塞后续学习。全窗口分析与增量学习共享行边界。
func scanLabelSamples(path, date string, cur startupCursor, full bool, budget int, visit func(line []byte, fresh bool)) (startupCursor, int, error) {
	f, err := openLabelSample(path)
	if err != nil {
		return cur, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return cur, 0, err
	}
	size := st.Size()
	if size > maxLabelSampleBytes {
		return cur, 0, errors.New("样本超过大小限制")
	}
	start := int64(0)
	if cur.Date == date && cur.Offset > 0 && cur.Offset <= size {
		h, ok, blank, err := sampleAnchor(f, cur.Offset)
		if err != nil {
			return cur, 0, err
		}
		if ok && (cur.Anchor == "" || h == cur.Anchor || blank) {
			start = cur.Offset
		}
	}
	pos := start
	if full {
		pos = 0
	}
	br := bufio.NewReaderSize(io.NewSectionReader(f, pos, size-pos), startupMaxLineBytes)
	n := 0
	for n < budget {
		line, err := br.ReadSlice('\n')
		length := int64(len(line))
		for err == bufio.ErrBufferFull {
			line, err = br.ReadSlice('\n')
			length += int64(len(line))
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return cur, 0, err
		}
		if length <= startupMaxLineBytes {
			visit(line, date > cur.Date || date == cur.Date && pos >= start)
		}
		pos += length
		n++
	}
	// 全量模式预算不足以覆盖已处理的前缀时，不可倒退游标并重放。
	if date < cur.Date || pos < start {
		return cur, n, nil
	}
	anchor, ok, _, err := sampleAnchor(f, pos)
	if err != nil {
		return cur, 0, err
	}
	if !ok {
		return cur, 0, errors.New("采样日志在读取期间发生了变化")
	}
	return startupCursor{Date: date, Offset: pos, Anchor: anchor}, n, nil
}

// 与 dpid 共享 inode 锁，替换时不丢并发追加。清除命中记录的全部内容，
// 保留长度及换行，使两个学习器已有的游标和未写完的尾行继续有效。
func purgeLabelFile(path string, uids map[int]bool, pkgs map[string]bool) (int, error) {
	f, err := openLabelSample(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	unlock, err := output.LockLabelSamples(f, true)
	if err != nil {
		return 0, err
	}
	defer unlock()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	if !os.SameFile(st, current) {
		return 0, errors.New("清洗时样本文件已更换")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxLabelSampleBytes+1))
	if err != nil {
		return 0, err
	}
	if len(raw) > maxLabelSampleBytes {
		return 0, errors.New("样本超过大小限制")
	}
	removed := 0
	for rest := raw; len(rest) > 0; {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			break
		}
		line := rest[:i]
		rest = rest[i+1:]
		if len(line) > startupMaxLineBytes || len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var sm struct {
			UID int    `json:"uid"`
			Pkg string `json:"pkg"`
		}
		if json.Unmarshal(line, &sm) == nil && ((sm.UID >= 10000 && uids[sm.UID]) || (sm.Pkg != "" && pkgs[sm.Pkg])) {
			for i := range line {
				line[i] = ' '
			}
			removed++
		}
	}
	if removed > 0 {
		if err := writeFileAtomicWithPerm(path, raw, st.Mode().Perm()&0640); err != nil {
			return 0, err
		}
	}
	return removed, nil
}

// 恢复备份会替换文件并丢弃旧缓存。已在后台运行的学习器仍持有原对象，
// 提交时必须在 JSON 锁内复核来源，避免把刚恢复的模型覆盖回旧版本。
func readLearningFile(path string, limit int64) ([]byte, os.FileInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	b, err := readDPIRulesFile(path, limit)
	if err != nil {
		return nil, nil, err
	}
	return b, st, nil
}

func commitLearningFile(dir, path string, data []byte, rev *os.FileInfo) error {
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	cur, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if (*rev == nil) != (cur == nil) || cur != nil && (!cur.Mode().IsRegular() || !os.SameFile(*rev, cur) || cur.Size() != (*rev).Size() || !cur.ModTime().Equal((*rev).ModTime())) {
		return fmt.Errorf("%s 已替换，停止提交过期模型", filepath.Base(path))
	}
	if err := writeFileAtomicWithPerm(path, data, 0600); err != nil {
		return err
	}
	*rev, err = os.Lstat(path)
	return err
}

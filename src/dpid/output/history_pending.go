package output

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
)

// 每次非空采样只保留一份待补文件。先发布再追加，进程重启时能区分
// 尚未写入、已写入部分内容和已同步但尚未清理。上限与日文件读取预算相同。
const historyPendingLimit = 10 << 20

type historyPosition struct {
	Inode  uint64
	Offset int64
	Tail   [sha256.Size]byte
	Count  int
}

type historyBatch struct {
	Position *historyPosition
	Rows     []historySample
	Gap      int64
}

func (h *HistorySampler) loadPending(loc *time.Location) error {
	path := filepath.Join(h.dir, "stats.pending")
	st, err := HistoryFileInfo(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Size() <= sha256.Size || st.Size() > historyPendingLimit {
		return os.ErrInvalid
	}
	data, err := runfs.ReadRegularTail(path, st, historyPendingLimit)
	if err != nil {
		return err
	}
	content := data[:len(data)-sha256.Size]
	sum := sha256.Sum256(content)
	_, body, ok := bytes.Cut(content, []byte{'\n'})
	var b historyBatch
	if !ok || !bytes.Equal(data[len(content):], sum[:]) || json.Unmarshal(body, &b) != nil || len(b.Rows) == 0 || len(b.Rows) > maxClients*maxCompiledRules+historyRetryRows {
		return errors.New("历史待补文件不完整")
	}
	if p := b.Position; p != nil && (p.Count <= 0 || p.Count > len(b.Rows) || p.Offset < 0) {
		return os.ErrInvalid
	}
	for _, r := range b.Rows {
		if r.Ts <= 0 && !r.TimeUncertain || normalizeHistMAC(r.MAC) == "" || r.TX == 0 && r.RX == 0 {
			return os.ErrInvalid
		}
	}
	// 上一进程可能仅完成了重命名。在确认目录可持久化之前不追加日文件。
	if err := runfs.SyncParent(path); err != nil {
		return err
	}
	h.pending = b.Rows
	h.journaled = len(b.Rows)
	h.pendingAt = time.Unix(b.Rows[0].Ts, 0).In(loc)
	h.position = b.Position
	h.saved = st
	if b.Gap != 0 {
		h.gapAt = time.Unix(b.Gap, 0).In(loc)
	}
	return nil
}

func (h *HistorySampler) savedInode() uint64 {
	return uint64(h.saved.Sys().(*syscall.Stat_t).Ino)
}

// 待补文件写不进磁盘时，可能只留下较小的故障提示。重启后再也无法
// 从内存补齐这部分。若待补文件已经换代，说明进程退出前成功发布过新页。
func (h *HistorySampler) preserveInterrupted() error {
	m, err := readHistoryMarker(filepath.Join(h.dir, "stats.write_err"))
	if errors.Is(err, errInvalidHistoryMarker) || errors.Is(err, os.ErrInvalid) {
		// 无法解析的提示仍由读者报告故障，不能猜测丢失时段。
		return nil
	}
	if err != nil {
		return err
	}
	if m == (historyMarker{}) || !m.legacy && h.saved != nil && m.priorInode != h.savedInode() {
		return nil
	}
	return h.saveInterrupted(m)
}

// 写入中断后，积压的多次采样需要按整行补记。
// 小批次只计算编码上界。只有接近容量时才按实际编码分段，完整行之外预留位置、时间和校验。
func historyPageSize(rows []historySample, budget int) int {
	rows = rows[:min(len(rows), maxClients*maxCompiledRules+historyRetryRows)]
	remaining := budget
	for _, r := range rows {
		remaining -= 256 + 6*(len(r.MAC)+len(r.AppID)+len(r.App)+len(r.Cat))
		if remaining < 0 {
			remaining = budget
			for i, row := range rows {
				encoded, err := json.Marshal(row)
				remaining -= len(encoded) + 1
				if err != nil || remaining < 0 {
					return max(1, i)
				}
			}
			break
		}
	}
	return len(rows)
}

func (h *HistorySampler) pendingSize() int {
	n := historyPageSize(h.pending, historyPendingLimit-1024)
	if h.position != nil {
		// 已经开始追加的前缀不可缩短。重启时必须复核同一批次。
		n = max(n, h.position.Count)
	}
	return n
}

// 锁冲突时目标偏移还未确定，也要先保住样本。没有新样本或新位置时无需重写。
func (h *HistorySampler) savePending(n int) error {
	if !h.dirty || len(h.pending) == 0 {
		return nil
	}
	if err := ensureHistoryDir(h.dir, true); err != nil {
		return err
	}
	b := historyBatch{Position: h.position, Rows: h.pending[:n]}
	if !h.gapAt.IsZero() {
		b.Gap = h.gapAt.Unix()
	}
	// 只有持久化这一页后进程中断才会读到该标记。正常提交继续处理内存中的后续页。
	if n < len(h.pending) && (b.Gap == 0 || h.pending[n].Ts < b.Gap) {
		b.Gap = max(1, h.pending[n].Ts)
	}
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	header := historyHeader(h.pendingAt, h.pendingAt, h.pending)
	if len(header)+len(body)+sha256.Size > historyPendingLimit {
		return errors.New("历史待补批次超过容量")
	}
	data := make([]byte, 0, len(header)+len(body)+sha256.Size)
	data = append(data, header...)
	data = append(data, body...)
	sum := sha256.Sum256(data)
	st, err := runfs.PublishJournal(filepath.Join(h.dir, "stats.pending"), append(data, sum[:]...), 0600, h.saved)
	if st != nil {
		h.saved = st
		h.journaled = n
	}
	if err != nil {
		return err
	}
	h.dirty = false
	return nil
}

func (h *HistorySampler) clearPending() error {
	path := filepath.Join(h.dir, "stats.pending")
	if !runfs.StillSource(path, h.saved) {
		return os.ErrInvalid
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	h.saved = nil
	return nil
}

func (h *HistorySampler) commitDay(n, page int) (err error) {
	path := h.pathFor(h.pendingAt)
	if h.position != nil {
		if _, err := HistoryFileInfo(path); err != nil {
			return err
		}
	}
	f, err := openHistory(path, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	pos := historyPosition{Inode: uint64(st.Sys().(*syscall.Stat_t).Ino), Offset: st.Size(), Count: n}
	if h.position != nil {
		pos.Offset = h.position.Offset
		if pos.Offset > st.Size() {
			return errors.New("历史文件被截断，保留待补批次")
		}
	}
	tail := make([]byte, min(pos.Offset, 4096))
	if _, err := f.ReadAt(tail, pos.Offset-int64(len(tail))); err != nil {
		return err
	}
	pos.Tail = sha256.Sum256(tail)
	if h.position == nil {
		h.position = &pos
		h.dirty = true
	} else if pos != *h.position {
		return errors.New("历史文件已更换，保留待补批次")
	}
	if err := h.savePending(page); err != nil {
		return err
	}

	// 新行可能与过去的合法记录完全相同。只核对待补偏移之后的字节。
	var batch bytes.Buffer
	if len(tail) > 0 && tail[len(tail)-1] != '\n' {
		batch.WriteByte('\n')
	}
	enc := json.NewEncoder(&batch)
	for _, s := range h.pending[:n] {
		if err := enc.Encode(s); err != nil {
			return err
		}
	}
	written := min(st.Size()-pos.Offset, int64(batch.Len()))
	if written > 0 {
		prefix := make([]byte, written)
		if _, err := f.ReadAt(prefix, pos.Offset); err != nil {
			return err
		}
		if !bytes.Equal(prefix, batch.Next(int(written))) {
			return errors.New("历史文件末尾与待补批次冲突")
		}
	}
	if batch.Len() == 0 {
		return f.Sync()
	}
	return appendHistoryData(f, false, func(dst *bufio.Writer) error {
		_, err := dst.Write(batch.Bytes())
		return err
	})
}

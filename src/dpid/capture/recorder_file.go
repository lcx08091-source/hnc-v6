package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"hnc.io/dpid/recordctl"
)

type recordingFile interface {
	io.WriteCloser
	Sync() error
}

type recSession struct {
	bytes          atomic.Int64
	closing        atomic.Bool
	path           string
	f              recordingFile
	queue          chan recItem
	done, finished chan struct{}
}

func (r *Recorder) start(c *recordctl.Control, minutes int) {
	dir := r.stagingDir()
	err := os.MkdirAll(dir, 0700)
	if err == nil {
		info, statErr := os.Lstat(dir)
		if statErr != nil || !info.IsDir() {
			err = errors.Join(errors.New("无效的录制暂存目录"), statErr)
		}
	}
	if err == nil {
		var f *os.File
		f, err = os.CreateTemp(dir, "rec-"+time.Now().Format("20060102-150405")+"-*.pcap")
		if err == nil {
			err = r.begin(c, minutes, f.Name(), f)
		}
	}
	if err != nil {
		log.Printf("无法开始录制 %v", err)
		r.complete(c, recError("failed", "start_failed", "无法创建录制文件或写入状态"))
	}
}

// 全局头与初始回执都写好才开放事件入口。
func (r *Recorder) begin(c *recordctl.Control, minutes int, path string, f recordingFile) error {
	var hdr [recHeaderBytes]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 65536)
	binary.LittleEndian.PutUint32(hdr[20:24], recLinkTypeRAW)
	now := time.Now()
	err := writePcap(f, hdr[:])
	if err == nil {
		err = writeRecStatus(c, map[string]any{"recording": true, "state": "recording", "started_at": now.Unix(), "minutes": minutes, "bytes": 0, "path": path})
	}
	if err != nil {
		return errors.Join(err, f.Close(), os.Remove(path))
	}
	s := &recSession{path: path, f: f, queue: make(chan recItem, recQueueLen), done: make(chan struct{}), finished: make(chan struct{})}
	r.mu.Lock()
	r.startedAt = now
	r.minutes = minutes
	r.sess.Store(s)
	r.mu.Unlock()
	go s.writeLoop(r)
	return nil
}

func (s *recSession) stop() {
	if s.closing.CompareAndSwap(false, true) {
		close(s.done)
	}
}

func writePcap(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func (s *recSession) write(it recItem) error {
	// 计数仅含完整记录，文件上限还要计入全局头，不能靠每两秒检查一次来兜底。
	if s.bytes.Load()+int64(recHeaderBytes+16+len(it.data)) > recMaxFileBytes {
		s.stop()
		return nil
	}
	var rh [16]byte
	binary.LittleEndian.PutUint32(rh[0:4], uint32(it.ts.Unix()))
	binary.LittleEndian.PutUint32(rh[4:8], uint32(it.ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(rh[8:12], uint32(len(it.data)))
	binary.LittleEndian.PutUint32(rh[12:16], uint32(len(it.data)))
	if err := writePcap(s.f, rh[:]); err != nil {
		return err
	}
	if err := writePcap(s.f, it.data); err != nil {
		return err
	}
	s.bytes.Add(int64(16 + len(it.data)))
	return nil
}

func (s *recSession) writeLoop(r *Recorder) {
	defer close(s.finished)
	flush := time.NewTicker(recStatusEvery)
	defer flush.Stop()
	var err error
writing:
	for err == nil {
		select {
		case <-s.done:
			// 正常停止时，先写完已经入队的事件。任一记录不完整即停止。
			for err == nil {
				select {
				case it := <-s.queue:
					err = s.write(it)
				default:
					break writing
				}
			}
		case it := <-s.queue:
			err = s.write(it)
		case <-flush.C:
			r.flushProgress()
		}
	}
	s.stop()
	r.flushProgress()
	// 错误即关闭入口，任何写入、同步或关闭失败都不得发布为正式导出。
	err = errors.Join(err, s.f.Sync(), s.f.Close())
	var name string
	if err == nil {
		name, err = r.publish(s.path, false)
	}
	st := map[string]any{"recording": false, "state": "saved", "name": name, "bytes": s.bytes.Load()}
	if err != nil {
		_, isolateErr := r.publish(s.path, true)
		log.Printf("录制文件未能完整保存 %v", errors.Join(err, isolateErr))
		st = recError("failed", "save_failed", "录制文件写入或保存失败，未发布为导出")
	}
	c, lockErr := recordctl.Lock(r.runDir)
	if lockErr != nil {
		log.Printf("录制回执待补发 %v", lockErr)
		r.mu.Lock()
		r.last, r.retry = st, true
		r.sess.Store(nil)
		r.mu.Unlock()
		return
	}
	defer c.Close()
	r.complete(c, st)
}

func (r *Recorder) flushProgress() {
	c, err := recordctl.Lock(r.runDir)
	if err == nil {
		err = writeRecStatus(c, r.Status())
		c.Close()
	}
	if err != nil {
		log.Printf("录制进度写入失败 %v", err)
	}
}

// 首选硬链接一次发布完整文件，目的名已存在时绝不覆盖。隔离文件不在下载白名单内，
// 仍由原有 exports 轮转限额管理。时钟回拨或名字碰撞时保留两个独立文件。
func (r *Recorder) publish(src string, interrupted bool) (string, error) {
	name := filepath.Base(src)
	if !isRecPcapName(name) {
		return "", errors.New("无效的录制文件名")
	}
	dir := filepath.Join(r.hncDir, "exports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	for range 8 {
		if interrupted {
			name += ".interrupted"
		}
		dst := filepath.Join(dir, name)
		err := os.Link(src, dst)
		if errors.Is(err, syscall.EXDEV) {
			err = copyFileAtomic(src, dst)
		}
		if os.IsExist(err) {
			name = fmt.Sprintf("%s-%010d.pcap", name[:19], rand.Uint32())
			continue
		}
		if err != nil {
			return "", err
		}
		if err := os.Remove(src); err != nil {
			log.Printf("无法移除已发布的录制暂存文件 %v", err)
		}
		if r.hncDir != "" {
			_ = os.Remove(r.stagingDir())
		}
		return name, nil
	}
	return "", os.ErrExist
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".tmp.*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Sync(), out.Close()); err != nil {
		return err
	}
	return os.Link(out.Name(), dst)
}

func (r *Recorder) isolateStaged() bool {
	dir := r.stagingDir()
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return false
	}
	if err != nil || !info.IsDir() {
		log.Printf("无效的录制暂存目录 %s", dir)
		return true
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		log.Printf("无法核对录制暂存文件 %v", err)
		return true
	}
	found := false
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !isRecPcapName(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		// 链接成功后、移除暂存文件前进程退出，正式文件已经存在。
		src, e := entry.Info()
		dst, d := os.Lstat(filepath.Join(r.hncDir, "exports", entry.Name()))
		if e == nil && d == nil && os.SameFile(src, dst) {
			if err := os.Remove(path); err != nil {
				log.Printf("无法清理已发布的录制 %v", err)
			}
			continue
		}
		found = true
		if _, err := r.publish(path, true); err != nil {
			log.Printf("无法移出上次录制暂存文件 %v", err)
		}
	}
	return found
}

func isRecPcapName(name string) bool { return recordctl.IsPcap(name) }

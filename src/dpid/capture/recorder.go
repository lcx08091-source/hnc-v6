// recorder.go 仅录已解析的 DNS、TLS、HTTP 握手事件与重组首段。
// 请求与回执协议见 recordctl。文件从 exports/.staging 完整写入后再发布。
// 录制包含连接设备访问的域名，只存本机，请勿随意分享。
package capture

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"hnc.io/dpid/recordctl"
	"hnc.io/dpid/runfs"
)

const (
	recLinkTypeRAW   = 101
	recQueueLen      = 1024
	recMaxFileBytes  = 20 << 20
	recHeaderBytes   = 24
	recStatusEvery   = 2 * time.Second
	recPollEvery     = 2 * time.Second
	recIdlePollEvery = 10 * time.Second
	recEthernetBytes = 14
)

var ethTypes = map[uint16]bool{0x0800: true, 0x86dd: true}

// DefaultRecorder 由持有 dpid.lock 的主进程安装，抓包回调只做原子读。
var DefaultRecorder atomic.Value

type Recorder struct {
	hncDir, runDir string
	source         func() (mode, reason string)
	closing        atomic.Bool
	quit, closed   chan struct{}

	// pollLoop 独占请求领取和等待时限，写入器独占文件和最终保存回执。
	waitingSince  time.Time
	needsRecovery bool
	sess          atomic.Pointer[recSession]
	mu            sync.Mutex
	startedAt     time.Time
	minutes       int
	last          map[string]any
	retry         bool
}

type recItem struct {
	data []byte
	ts   time.Time
}

// NewRecorder 仅在进程已取得独占锁后调用。source 每次读取当下的采集模式。
func NewRecorder(hncDir, runDir string, source func() (string, string)) *Recorder {
	r := &Recorder{hncDir: hncDir, runDir: runDir, source: source, quit: make(chan struct{}), closed: make(chan struct{})}
	r.recoverPrevious()
	go r.pollLoop()
	return r
}

// Close 先禁止领取新请求，再等待最后一批事件和文件收尾完成。可与退出信号并发调用。
func (r *Recorder) Close() {
	if r.closing.CompareAndSwap(false, true) {
		close(r.quit)
	}
	<-r.closed
}

// Offer 抓包回调里调用(非阻塞, 判不了/满了就丢)。ethernet = 链路是以太网
// (需要剥 14 字节头); RAWIP/NONE 直接是 IP 包。ev 由调用方已解析好 ——
// 只录握手类事件。
func (r *Recorder) Offer(ethernet bool, frame []byte, ev Event) {
	s := r.sess.Load()
	if s == nil || s.closing.Load() {
		return
	}
	switch ev.Kind {
	case EventDNS, EventTLSClientHello, EventHTTP:
	default:
		if !ev.asmPending { // 正在重组的握手首段也要(否则回放拼不出分段 ClientHello)
			return
		}
	}
	data := frame
	if ethernet {
		if len(frame) < recEthernetBytes {
			return
		}
		et := binary.BigEndian.Uint16(frame[12:14])
		if !ethTypes[et] {
			return
		}
		data = frame[recEthernetBytes:]
	}
	buf := make([]byte, len(data))
	copy(buf, data)
	select {
	case s.queue <- recItem{data: buf, ts: time.Now()}:
	default:
		// 满了就丢 —— 录制是采样性质的, 不能反过来阻塞抓包路径
	}
}

// Status 返回独立快照。收尾中的会话仍归本写入器所有，不能被新请求替换。
func (r *Recorder) Status() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.sess.Load(); s != nil {
		if s.closing.Load() {
			return map[string]any{"recording": false, "state": "stopping", "stopping": true}
		}
		return map[string]any{"recording": true, "state": "recording", "started_at": r.startedAt.Unix(), "minutes": r.minutes, "bytes": s.bytes.Load(), "path": s.path}
	}
	if r.last != nil {
		return maps.Clone(r.last)
	}
	return map[string]any{"recording": false, "state": "idle"}
}

func (r *Recorder) recDir() string { return filepath.Join(r.runDir, "capture_rec") }
func (r *Recorder) stagingDir() string {
	if r.hncDir != "" {
		return filepath.Join(r.hncDir, "exports", ".staging")
	}
	return r.recDir()
}

func (r *Recorder) pollLoop() {
	defer close(r.closed)
	timer := time.NewTimer(recIdlePollEvery)
	defer timer.Stop()
	for {
		select {
		case <-r.quit:
			r.finishLocked()
			c, err := recordctl.Lock(r.runDir)
			if err != nil {
				log.Printf("录制器退出时无法核对请求 %v", err)
				return
			}
			defer c.Close()
			if !r.retryFinal(c) && (recordctl.Present(c.Claimed) || recordctl.Present(c.Request) || recordctl.Present(c.Stop)) {
				r.complete(c, cancelled())
			}
			return
		case <-timer.C:
			r.pollTick()
			delay := recIdlePollEvery
			if r.sess.Load() != nil || !r.waitingSince.IsZero() {
				delay = recPollEvery
			}
			timer.Reset(delay)
		}
	}
}

// 先原子改名领取，再读时长并核对来源。检查期间允许 httpd 发停止命令，
// 真正开录前持锁复查，确保收到取消回执的请求永远不会重新启动。
func (r *Recorder) pollTick() {
	if r.sess.Load() != nil {
		r.pollOnce()
		return
	}
	if r.closing.Load() {
		return
	}
	if r.needsRecovery {
		r.recoverPrevious()
		if r.needsRecovery {
			return
		}
	}
	c, err := recordctl.Lock(r.runDir)
	if err != nil {
		log.Printf("无法检查录制请求 %v", err)
		return
	}
	if r.retryFinal(c) {
		c.Close()
		return
	}
	if recordctl.Present(c.Stop) {
		r.waitingSince = time.Time{}
		r.complete(c, cancelled())
		c.Close()
		return
	}
	// 等待来源期间必须继续核对原领取文件，消失即结束，不能改领另一份。
	if r.waitingSince.IsZero() && !recordctl.Present(c.Claimed) {
		if err := os.Rename(c.Request, c.Claimed); err != nil {
			if !os.IsNotExist(err) {
				log.Printf("无法领取录制请求 %v", err)
			}
			c.Close()
			return
		}
	}
	c.Close()

	minutes, readErr := recordctl.Minutes(c.Claimed)
	var mode, reason string
	if readErr == nil {
		mode, reason = r.mode()
	}
	c, err = recordctl.Lock(r.runDir)
	if err != nil {
		log.Printf("无法确认录制请求 %v", err)
		return
	}
	defer c.Close()
	// 改名保留请求的修改时间。首次领取时计入进程停运期间的排队时间，此后用单调时钟。
	claim, statErr := os.Lstat(c.Claimed)
	since := r.waitingSince
	first := since.IsZero()
	if first && statErr == nil {
		now := time.Now()
		since = now.Add(-max(0, now.Sub(claim.ModTime())))
	}
	r.waitingSince = time.Time{}
	switch {
	case r.closing.Load() || recordctl.Present(c.Stop):
		r.complete(c, cancelled())
	case readErr != nil || statErr != nil:
		r.complete(c, recError("failed", "request_unreadable", "无法读取录制请求"))
	case mode == "disabled":
		r.complete(c, recError("rejected", "capture_disabled", "热点采集已禁用，无法录制"))
	case mode == "crash_loop" || reason == "invalid_config" || reason == "invalid capture configuration":
		r.complete(c, recError("rejected", "capture_unavailable", "采集配置异常或进程正在恢复，无法录制"))
	case time.Since(since) >= time.Duration(minutes)*time.Minute:
		r.complete(c, recError("rejected", "source_timeout", "等待采集来源超时，请重新请求录制"))
	case mode != "ok":
		// 暂无来源时不创建空文件。等待最多一个请求时长，避免旧请求在数小时后意外生效。
		if first {
			st := map[string]any{"recording": false, "state": "waiting", "requested": true, "minutes": minutes}
			r.mu.Lock()
			r.last = st
			r.mu.Unlock()
			if err := writeRecStatus(c, st); err != nil {
				r.complete(c, recError("failed", "status_failed", "无法写入录制状态"))
				return
			}
		}
		r.waitingSince = since
	default:
		r.start(c, minutes)
	}
}

func (r *Recorder) mode() (string, string) {
	if r.source == nil {
		return "blind", ""
	}
	return r.source()
}

func (r *Recorder) pollOnce() {
	s := r.sess.Load()
	if s == nil {
		return
	}
	r.mu.Lock()
	expired := time.Since(r.startedAt) >= time.Duration(r.minutes)*time.Minute
	r.mu.Unlock()
	mode, _ := r.mode()
	if mode != "ok" || recordctl.Present(filepath.Join(r.runDir, "capture_record.stop")) || expired || s.bytes.Load()+recHeaderBytes >= recMaxFileBytes {
		r.finishLocked()
	}
}

// Stop 等待当前会话完成写入、同步和发布。
func (r *Recorder) Stop() { r.finishLocked() }

func (r *Recorder) finishLocked() {
	if s := r.sess.Load(); s != nil {
		s.stop()
		<-s.finished
	}
}

func cancelled() map[string]any {
	return map[string]any{"recording": false, "state": "cancelled", "cancelled": true}
}

func recError(state, code, msg string) map[string]any {
	return map[string]any{"recording": false, "state": state, "reason_code": code, "error": msg}
}

func writeRecStatus(c *recordctl.Control, st map[string]any) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return runfs.WriteAtomic(c.Status, b, 0600, false)
}

// 终态落盘与释放领取标记不可被下一次开始穿插。临时写错时保留待补发回执，
// 并移除旧的“录制中”快照，不让下一轮误将旧命令重新领取。
func (r *Recorder) complete(c *recordctl.Control, st map[string]any) {
	err := writeRecStatus(c, st)
	if err == nil {
		err = errors.Join(recordctl.Remove(c.Request), recordctl.Remove(c.Claimed), recordctl.Remove(c.Stop))
	} else if old, readErr := c.ReadStatus(); readErr == nil && old["recording"] == true {
		err = errors.Join(err, recordctl.Remove(c.Status))
	}
	retry := err != nil
	if retry {
		log.Printf("录制回执待补发 %v", err)
		// 未领取的撤销由 stop 本身重试。若下一次开始已替换它，旧回执不能删除新请求。
		if st["cancelled"] == true && !recordctl.Present(c.Claimed) && recordctl.Present(c.Stop) {
			retry = false
		}
	}
	r.mu.Lock()
	r.last = st
	r.retry = retry
	r.sess.Store(nil)
	r.mu.Unlock()
}

func (r *Recorder) retryFinal(c *recordctl.Control) bool {
	r.mu.Lock()
	retry, last := r.retry, r.last
	r.mu.Unlock()
	if retry {
		r.complete(c, last)
	}
	return retry
}

// 新进程已取得独占锁。未完成的暂存文件不一定含完整记录，不能作为成功录制导出。
func (r *Recorder) recoverPrevious() {
	leftovers := r.isolateStaged()
	c, err := recordctl.Lock(r.runDir)
	if err != nil {
		r.needsRecovery = true
		log.Printf("录制器无法核销旧状态 %v", err)
		return
	}
	r.needsRecovery = false
	defer c.Close()
	st, err := c.ReadStatus()
	// 暂存文件可能比运行目录更旧。没有上次活动命令时，隔离文件不能撤销新排队的请求。
	unfinished := err != nil || recordctl.Present(c.Claimed) || st["recording"] == true || st["requested"] == true || st["stopping"] == true
	if unfinished || (leftovers && !recordctl.Present(c.Request)) {
		r.complete(c, recError("interrupted", "previous_exit", "上次录制意外中断，未确认保存"))
	} else if recordctl.Present(c.Stop) {
		r.complete(c, cancelled())
	} else if st == nil {
		if err := writeRecStatus(c, r.Status()); err != nil {
			log.Printf("无法初始化录制状态 %v", err)
		}
	} else {
		r.mu.Lock()
		r.last = st
		r.mu.Unlock()
	}
}

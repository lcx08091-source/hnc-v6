package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/output"
	"hnc.io/dpid/rebind"
)

const (
	// 回退间隔应短于 HTTP 读取端的 15 秒有效期。
	watchMinDelay = 500 * time.Millisecond
	watchMaxDelay = 8 * time.Second
)

type selfChange uint32

const (
	selfCheck selfChange = 1 << iota // 首次启动、监听回退或重新同步
	selfConfig
	selfStudio
	selfRules
)

// 只合并待办类型，事件本身从不代表采集授权。单个消费者先取唤醒再
// 交换位图，交换前的写入由本轮接收，之后的写入会再唤醒一次。
type selfEvents struct {
	pending atomic.Uint32
	wake    chan struct{}
}

func newSelfEvents() *selfEvents {
	return &selfEvents{wake: make(chan struct{}, 1)}
}

func (e *selfEvents) signal(change selfChange) {
	if e == nil || change == 0 || e.pending.Or(uint32(change)) != 0 {
		return
	}
	e.wake <- struct{}{}
}

func (e *selfEvents) take() selfChange {
	return selfChange(e.pending.Swap(0))
}

// 热点和本机采集共用一个运行目录和一个 inotify 描述符。
// 只有这个工作协程管理描述符并安排重试。
type runDirWatch struct {
	dir                             string
	reader                          *activity.Reader
	onWake, onShm, onSelf, onManual func()
	selfEvents                      *selfEvents
	manual                          *manualRebind
	open                            func(string) (*os.File, error)
}

func openRunWatch(dir string) (*os.File, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	const mask = syscall.IN_MOVED_TO | syscall.IN_MOVED_FROM | syscall.IN_CLOSE_WRITE | syscall.IN_CREATE |
		syscall.IN_DELETE | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF | syscall.IN_ONLYDIR | syscall.IN_DONT_FOLLOW
	if _, err := syscall.InotifyAddWatch(fd, dir, mask); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "dpid-run-inotify"), nil
}

// start 同步注册首次监听。返回 false 表示当前没有可用的描述符。
// 注册失败后，工作协程仍可重试恢复。
func (w runDirWatch) start(ctx context.Context, workers *sync.WaitGroup) bool {
	if w.dir == "" || w.onWake == nil || ctx.Err() != nil {
		return false
	}
	if w.open == nil {
		w.open = openRunWatch
	}
	f, err := w.open(w.dir)
	workers.Go(func() { w.run(ctx, f, err) })
	return f != nil
}

func (w runDirWatch) run(ctx context.Context, f *os.File, err error) {
	delay := watchMinDelay
	var last activity.Snapshot
	var flags selfFlags
	if f == nil {
		flags = w.selfFlags()
	}
	var warned bool
	for {
		if f != nil {
			if w.manual != nil && ctx.Err() == nil && w.manual.announce() {
				w.onManual = w.manual.notify
			}
			if warned && ctx.Err() == nil {
				// 先恢复监听，再补查中断期间遗漏的更新。
				w.resync()
			}
			start := time.Now()
			err = w.read(ctx, f)
			if w.manual != nil {
				w.manual.retire()
				w.onManual = nil
			}
			// 监听反复失效时保留已有的重试退避时间。
			if time.Since(start) >= watchMaxDelay {
				warned = false
				delay = watchMinDelay
			}
			last = activity.Snapshot{}
			// 监听失效后先复查采集授权，再等待恢复。
			if ctx.Err() == nil {
				flags = w.selfFlags()
				w.selfEvents.signal(selfCheck)
				if w.onSelf != nil {
					w.onSelf()
				}
			}
		}
		if ctx.Err() != nil {
			return
		}
		if !warned {
			log.Printf("WARN: run directory notifications unavailable, retrying with backoff: %v", err)
			warned = true
		}
		if !w.wait(ctx, delay, &flags) {
			return
		}
		f, err = w.open(w.dir)
		if f == nil {
			s := w.snapshot()
			if s != last {
				w.activityChanged(s)
				last = s
			}
		}
		delay = min(2*delay, watchMaxDelay)
	}
}

type selfFlags struct{ capture, attrib bool }

func (w runDirWatch) selfFlags() selfFlags {
	return selfFlags{
		capture: output.ControlFlagEnabled(filepath.Join(w.dir, "self_capture.enabled")),
		attrib:  output.ControlFlagEnabled(filepath.Join(w.dir, "self_attrib.enabled")),
	}
}

// 空闲时按 0.5、1、2、4、8 秒的间隔重试。仅本机采集开启时
// 每 500 毫秒检查一次授权是否撤销，这项检查不申请新描述符。
func (w runDirWatch) wait(ctx context.Context, delay time.Duration, prior *selfFlags) bool {
	until := time.Now().Add(delay)
	for {
		left := time.Until(until)
		if left <= 0 {
			return ctx.Err() == nil
		}
		if prior.capture {
			left = min(left, watchMinDelay)
		}
		timer := time.NewTimer(left)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
			current := w.selfFlags()
			// 两次轮询之间可能已经处理过自训请求，
			// 由采集协程自行核对当前跟踪状态。
			w.selfEvents.signal(selfCheck)
			if current != *prior && w.onSelf != nil {
				w.onSelf()
			}
			*prior = current
		}
	}
}

func (w runDirWatch) snapshot() activity.Snapshot {
	s, _ := w.reader.Refresh()
	return s
}

func (w runDirWatch) activityChanged(s activity.Snapshot) {
	if !s.HotspotOff() {
		w.onWake()
	} else if !s.ShmShouldSleep() && w.onShm != nil {
		w.onShm()
	}
}

func (w runDirWatch) resync() {
	w.activityChanged(w.snapshot())
	w.selfEvents.signal(selfCheck | selfRules)
	if w.onSelf != nil {
		w.onSelf()
	}
}

func (w runDirWatch) read(ctx context.Context, f *os.File) error {
	defer f.Close()
	stop := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer stop()
	var buf [4096]byte
	for ctx.Err() == nil {
		n, err := f.Read(buf[:])
		if err != nil {
			return err
		}
		if n == 0 {
			return syscall.EIO
		}
		if err = w.dispatch(buf[:n]); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// 两种 Android ABI 上的 Linux inotify_event 都有 16 字节的固定头。
func (w runDirWatch) dispatch(data []byte) error {
	var wake, seenActivity, self bool
	var changes selfChange
	for len(data) > 0 {
		if len(data) < syscall.SizeofInotifyEvent {
			return syscall.EIO
		}
		mask := binary.LittleEndian.Uint32(data[4:8])
		length := binary.LittleEndian.Uint32(data[12:16])
		data = data[syscall.SizeofInotifyEvent:]
		if length > uint32(len(data)) {
			return syscall.EIO
		}
		name := string(bytes.TrimRight(data[:length], "\x00"))
		data = data[length:]
		if mask&(syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF|syscall.IN_UNMOUNT|syscall.IN_IGNORED) != 0 {
			return syscall.ESTALE
		}
		if mask&syscall.IN_Q_OVERFLOW != 0 {
			w.resync()
			if w.onManual != nil {
				w.onManual()
				wake = true
			}
			continue
		}
		switch name {
		case rebind.RequestFile:
			if mask&syscall.IN_MOVED_TO != 0 && w.onManual != nil {
				w.onManual()
				wake = true
			}
		case "iface_detect.json", "hotspot_iface":
			if mask&(syscall.IN_MOVED_TO|syscall.IN_CLOSE_WRITE|syscall.IN_CREATE) != 0 {
				wake = true
			}
		case "self_capture.enabled", "self_attrib.enabled":
			self = true
			changes |= selfConfig
		case "activity.json":
			if mask&(syscall.IN_MOVED_TO|syscall.IN_CLOSE_WRITE) != 0 {
				seenActivity = true
			}
		case "self_runtime.json":
			changes |= selfConfig
		case "self_studio.poke":
			changes |= selfStudio
		case "dpi_rules.reload", "dpi_fp_compiled.json":
			changes |= selfRules
		}
	}
	w.selfEvents.signal(changes)
	var snap activity.Snapshot
	var changed bool
	if seenActivity {
		snap, changed = w.reader.Refresh()
	}
	if wake {
		w.onWake()
	} else {
		if changed {
			w.activityChanged(snap)
		}
		if self && w.onSelf != nil {
			w.onSelf()
		}
	}
	return nil
}

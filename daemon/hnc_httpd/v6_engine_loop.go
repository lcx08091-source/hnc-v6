package main

import (
	"sync"
	"time"
)

type v6EngineLoopMode int32

const (
	v6EngineModeSleeping     v6EngineLoopMode = 0 // 无待释放限速，停表
	v6EngineModeReleaseTimer v6EngineLoopMode = 1 // 一次性到期释放或重试
	v6EngineModeActive       v6EngineLoopMode = 2 // 活跃周期巡检，含熄屏但仍有客户端
)

// 每个引擎独享一个唤醒通道。配置变更或新增规则可以早于 runLoop，多次通知合并为一次。
type v6EngineSignals struct {
	srv           *server
	wakeOnce      sync.Once
	wakeCh        chan struct{}
	activityHook  func() (<-chan struct{}, Activity)
	simActiveHook func() bool
}

func (s *v6EngineSignals) ensureWakeCh() chan struct{} {
	s.wakeOnce.Do(func() { s.wakeCh = make(chan struct{}, 1) })
	return s.wakeCh
}

func (s *v6EngineSignals) wake() {
	select {
	case s.ensureWakeCh() <- struct{}{}:
	default:
	}
}

func (s *v6EngineSignals) readActivity() (<-chan struct{}, Activity, bool) {
	var ch <-chan struct{}
	var act Activity
	if s.activityHook != nil {
		ch, act = s.activityHook()
	} else {
		// 先订阅再读快照，期间若发生切换，旧通道已关闭，循环会立即重读。
		ch = activityChanged()
		act = activityNow()
	}
	if s.simActiveHook != nil {
		return ch, act, s.simActiveHook()
	}
	return ch, act, s.srv != nil && s.srv.hncDir != "" && s.srv.simActive()
}

// 未知时保持巡检。手机熄屏但有在线客户端时仍按原周期运行。
func isV6EngineActive(act Activity, simOn bool) bool {
	return !act.Known || simOn || (act.HotspotActive && (act.ClientsOnline > 0 || act.WebUIActive))
}

// 每次 runLoop 独占计时器。只对外发布当前档位，采样、关停和重试时机由各引擎决定。
type v6PatrolTimers struct {
	ticker  *time.Ticker
	release *time.Timer
}

func (t *v6PatrolTimers) mode() v6EngineLoopMode {
	if t.ticker != nil {
		return v6EngineModeActive
	}
	if t.release != nil {
		return v6EngineModeReleaseTimer
	}
	return v6EngineModeSleeping
}

func (t *v6PatrolTimers) ticks() <-chan time.Time {
	if t.ticker == nil {
		return nil
	}
	return t.ticker.C
}

func (t *v6PatrolTimers) ensureTicker(interval time.Duration) {
	if t.ticker == nil {
		t.ticker = time.NewTicker(interval)
	}
}

func (t *v6PatrolTimers) stopTicker() {
	if t.ticker != nil {
		t.ticker.Stop()
		t.ticker = nil
	}
}

func (t *v6PatrolTimers) stopRelease() {
	stopV6Timer(t.release)
	t.release = nil
}

func (t *v6PatrolTimers) setRelease(wait time.Duration, pending bool) {
	t.stopRelease()
	if pending {
		t.release = newV6Timer(wait)
	}
}

func (t *v6PatrolTimers) stop() {
	t.stopTicker()
	t.stopRelease()
}

func newV6Timer(wait time.Duration) *time.Timer {
	if wait <= 0 {
		wait = time.Millisecond
	}
	return time.NewTimer(wait)
}

func v6TimerChannel(timer *time.Timer) <-chan time.Time {
	if timer == nil {
		return nil
	}
	return timer.C
}

func stopV6Timer(timer *time.Timer) {
	if timer != nil && !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// A session starts unarmed, even after a service restart. Only two consecutive
// unplugged samples can arm the next attempt. Reconfiguring the gadget can reset
// the USB controller briefly and must never look like a second insertion.
const (
	usbSampleInterval = 3 * time.Second
	usbFlagInterval   = 30 * time.Second
	// 复用插线采样节拍。预留一次采样和一次有界的系统查询时间。
	usbReviewInterval = time.Minute
	usbVerifiedTTL    = usbReviewInterval + 2*usbSampleInterval
)

type usbCable uint8

const (
	usbUnknown usbCable = iota
	usbDetached
	usbPowerOnly
	usbConnected
)

type usbHardware struct {
	supported func() bool
	cable     func() usbCable
	helper    func(context.Context, string) string
	idle      func(context.Context) bool
	tether    func(context.Context) (string, bool)
	link      func(string) int
}

type usbAutoController struct {
	dir           string
	hw            usbHardware
	saveMu        sync.Mutex
	mu            sync.Mutex
	wake          chan struct{}
	ctx           context.Context
	cancel        context.CancelFunc
	status        featureStatus
	verifiedIface string
	verifiedIndex int
	verifiedAt    time.Time
	ready         bool
	suspended     bool // flag save failed; keep the last persistent value visible, stop watching
	stopped       bool
}

func newUSBAutoController(dir string) *usbAutoController {
	u := &usbAutoController{dir: dir, hw: androidUSB(dir), wake: make(chan struct{}, 1)}
	u.ctx, u.cancel = context.WithCancel(context.Background())
	enabled, err := loadFeatureFlag(dir, "usb")
	switch {
	case err != nil:
		u.status = featureStatus{State: "failed", Available: u.hw.supported(), Detail: "USB 开关读取失败，未监听插线。请检查配置并重新保存。"}
	case enabled:
		u.status = featureStatus{Enabled: true, State: "checking", Detail: "正在核对 USB 共享能力。"}
	default:
		u.status = u.disabled()
	}
	return u
}

func (u *usbAutoController) disabled() featureStatus {
	if !u.hw.supported() {
		return featureStatus{State: "unavailable", Detail: "未识别可靠的插线信号或系统共享助手，请用系统设置。"}
	}
	return featureStatus{Available: true, State: "disabled", Detail: "开启时会检查系统接口。只在下次解锁状态下插线时尝试一次。"}
}

// Under mu. Retire the listener as soon as any reader observes a revocation.
// A previously armed session cannot regain consent from a file reappearing.
func (u *usbAutoController) savedStatusLocked() featureStatus {
	if u.status.Enabled && !u.suspended {
		enabled, err := loadFeatureFlag(u.dir, "usb")
		if !enabled {
			u.cancel()
			u.ctx, u.cancel = context.WithCancel(context.Background())
			u.ready = false
			if err != nil {
				u.status = featureStatus{State: "failed", Available: u.hw.supported(), Detail: "无法核实 USB 开关。请检查配置并重新保存。"}
			} else {
				u.status = u.disabled()
			}
		}
	}
	return u.status
}

func (u *usbAutoController) sessionEnabled(ctx context.Context) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return ctx.Err() == nil && !u.stopped && !u.suspended && u.savedStatusLocked().Enabled
}

// Android 休眠期间单调时钟可能暂停。墙钟跳变也不能延长共享凭据的寿命。
func usbElapsed(at time.Time, delay time.Duration) bool {
	now := time.Now()
	wall := now.UnixMilli() - at.UnixMilli()
	return wall < 0 || wall >= delay.Milliseconds() || now.Sub(at) >= delay
}

func (s *server) usbAutoStatus() featureStatus {
	u := s.usbAuto
	if u == nil {
		return featureStatus{State: "unavailable", Detail: "USB 自动共享不可用。"}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	st := u.savedStatusLocked()
	// Validate positive results at refresh without invoking dumpsys or
	// changing the listener's two-sample arming state.
	if st.Active && (u.hw.cable() != usbConnected || u.hw.link(u.verifiedIface) != u.verifiedIndex) {
		st.Active, st.State, st.Detail = false, "changed", "连接或共享接口已变化，请核对当前 USB 用途。"
		// 刷新可能比监听器先看到断开，旧读数及其在途复查不能再次生效。
		u.status, u.verifiedAt = st, time.Time{}
	} else if st.Active && usbElapsed(u.verifiedAt, usbVerifiedTTL) {
		st.Active, st.State, st.Detail = false, "unconfirmed", "USB 共享读数已过期，等待重新核实。"
		u.status = st
	}
	if !st.Enabled {
		switch st.State {
		case "disabled", "unavailable":
			return u.disabled()
		case "failed":
			st.Available = u.hw.supported()
		}
	}
	return st
}

func (u *usbAutoController) probe(ctx context.Context) bool {
	if ctx.Err() != nil || !u.hw.supported() || u.hw.helper(ctx, "probe") != "READY" || ctx.Err() != nil {
		return false
	}
	// A helper alone cannot verify sharing on a vendor build.
	_, readable := u.hw.tether(ctx)
	return readable && ctx.Err() == nil
}

func (s *server) setUSBAutoContext(request context.Context, enabled bool) error {
	u := s.usbAuto
	if u == nil {
		return errors.New("USB 自动共享不可用")
	}
	u.saveMu.Lock()
	defer u.saveMu.Unlock()
	u.mu.Lock()
	if u.stopped || s.draining.Load() || request.Err() != nil {
		u.mu.Unlock()
		return errors.New("服务正在停止")
	}
	if enabled && u.savedStatusLocked().Enabled {
		available := u.status.Available && !u.suspended
		u.mu.Unlock()
		if available {
			return nil
		}
		return errors.New("USB 共享助手尚未就绪，请先关闭再重新检查")
	}
	if !enabled {
		u.cancel()
	}
	ctx := u.ctx
	u.mu.Unlock()
	if enabled {
		probeCtx, cancel := context.WithCancel(ctx)
		detach := context.AfterFunc(request, cancel)
		ready := u.probe(probeCtx)
		detach()
		cancel()
		if !ready {
			u.mu.Lock()
			defer u.mu.Unlock()
			if !u.stopped && request.Err() == nil {
				u.status = featureStatus{State: "failed", Available: u.hw.supported(), Detail: "无法确认系统支持 USB 共享接口，未开启。"}
			}
			return errors.New("无法确认系统支持 USB 共享接口，未开启")
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.stopped || s.draining.Load() || (enabled && request.Err() != nil) {
		return errors.New("请求取消或服务正在停止")
	}
	u.cancel()
	u.ctx, u.cancel = context.WithCancel(context.Background())
	u.ready = false
	defer func() {
		select {
		case u.wake <- struct{}{}:
		default:
		}
	}()
	if err := saveFeatureFlag(u.dir, "usb", enabled); err != nil {
		u.suspended = true
		previous := u.status.Enabled
		if stored, readErr := loadFeatureFlag(u.dir, "usb"); readErr == nil {
			previous = stored
		}
		u.status = featureStatus{Enabled: previous, State: "failed", Available: u.hw.supported(), Detail: "USB 开关保存失败，本次运行已停止自动共享。重启后可能恢复旧设置，请重试保存。"}
		return errors.New(u.status.Detail)
	}
	u.suspended = false
	if enabled {
		u.ready = true
		u.status = featureStatus{Enabled: true, Available: true, State: "arming", Detail: "请先拔线，确认断开后再插入。"}
	} else {
		u.status = u.disabled()
	}
	return nil
}

func (s *server) usbAutoLoop(stop <-chan struct{}) {
	u := s.usbAuto
	if u == nil {
		return
	}
	// Relay shutdown to in-flight Android commands as well as idle waits.
	finished := make(chan struct{})
	relayDone := make(chan struct{})
	defer func() { close(finished); <-relayDone }()
	go func() {
		defer close(relayDone)
		select {
		case <-stop:
		case <-finished:
			// A panic restarts the supervised loop. In that case keep this session.
			select {
			case <-stop:
			default:
				return
			}
		}
		u.mu.Lock()
		u.stopped = true
		u.cancel()
		u.mu.Unlock()
	}()
	for {
		u.mu.Lock()
		select {
		case <-stop:
			u.mu.Unlock()
			return
		default:
		}
		select {
		case <-u.wake:
		default:
		}
		ctx, enabled, ready := u.ctx, u.status.Enabled && !u.suspended, u.ready
		u.mu.Unlock()
		if enabled {
			s.watchUSB(ctx, ready)
		}
		select {
		case <-stop:
			return
		case <-u.wake:
		}
	}
}

func (u *usbAutoController) report(ctx context.Context, state, detail string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	u.status = featureStatus{Enabled: true, Available: state != "unavailable", State: state, Detail: detail}
}

func (u *usbAutoController) reportVerified(ctx context.Context, iface string, index int, previous time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if ctx.Err() == nil {
		if !previous.IsZero() && previous != u.verifiedAt {
			u.status = featureStatus{Enabled: true, Available: true, State: "unconfirmed", Detail: "复查期间 USB 连接已变化，等待重新核实。"}
			return
		}
		u.verifiedIface, u.verifiedIndex = iface, index
		u.verifiedAt = time.Now()
		u.status = featureStatus{Enabled: true, Available: true, Active: true, State: "verified", Detail: "已核实 USB 共享接口，未检测对端能否上网。"}
	}
}

func waitUSB(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func (s *server) watchUSB(ctx context.Context, ready bool) {
	u := s.usbAuto
	if s.draining.Load() || !u.sessionEnabled(ctx) {
		return
	}
	if !ready && !u.probe(ctx) {
		// The framework sometimes becomes ready after the daemon on cold boot.
		u.report(ctx, "checking", "系统 USB 接口尚未就绪，稍后再检查一次。")
		if !waitUSB(ctx, 30*time.Second) || s.draining.Load() || !u.sessionEnabled(ctx) {
			return
		}
		if !u.probe(ctx) {
			u.report(ctx, "unavailable", "未确认系统支持 USB 自动共享。请先关闭，再在系统就绪后重新开启。")
			return
		}
	}
	var detached, waiting int
	var armed, consumed bool
	var link string
	var index int
	var lastReview time.Time
	// Piggyback on enabled cable sampling. No wakeups, commands or file
	// checks are scheduled for a disabled or retired listener.
	nextCheck := time.Now().Add(usbFlagInterval)
	for ctx.Err() == nil && !s.draining.Load() {
		if now := time.Now(); !now.Before(nextCheck) {
			if !u.sessionEnabled(ctx) {
				return
			}
			nextCheck = now.Add(usbFlagInterval)
		}
		cable := u.hw.cable()
		switch cable {
		case usbDetached:
			link = ""
			waiting = 0
			if detached == 0 {
				u.report(ctx, "arming", "正在确认 USB 已断开。")
				detached = 1
			} else if detached == 1 {
				detached = 2
				armed, consumed = true, false
				u.report(ctx, "armed", "已就绪。请解锁手机后插入数据线。")
			}
		case usbConnected, usbPowerOnly:
			if detached == 1 && consumed {
				u.report(ctx, "changed", "未确认拔线，本次连接不再自动切换。")
			}
			detached = 0
			switch {
			case armed && cable == usbConnected:
				// Consume before any external call, including failed and timed-out attempts.
				armed, consumed = false, true
				link, index = s.attemptUSB(ctx)
				lastReview = time.Now()
				u.mu.Lock()
				available := u.status.Available
				u.mu.Unlock()
				if !available {
					return
				}
			case armed && waiting < 3:
				waiting++
				u.report(ctx, "waiting", "已接通电源，等待 USB 数据连接。")
			case !consumed:
				armed, consumed = false, true
				u.report(ctx, "connected", "未观察到新的数据线接入。本次不切换，请拔线并等待就绪。")
			case link != "" && (cable != usbConnected || u.hw.link(link) != index):
				link = ""
				u.report(ctx, "changed", "共享接口状态已变化。本次连接不再自动切换。")
			case link != "" && usbElapsed(lastReview, usbReviewInterval):
				// 一次插线只消费一次启动机会。网卡仍在并不能证明系统继续共享。
				if !u.sessionEnabled(ctx) {
					return
				}
				u.mu.Lock()
				previous := u.verifiedAt
				u.mu.Unlock()
				iface, ok := u.hw.tether(ctx)
				if !u.sessionEnabled(ctx) || s.draining.Load() {
					return
				}
				lastReview = time.Now()
				switch {
				case u.hw.cable() != usbConnected || u.hw.link(link) != index:
					link = ""
					u.report(ctx, "changed", "连接或共享接口已变化，本次连接不再自动切换。")
				case !ok || iface != link:
					u.report(ctx, "unconfirmed", "系统未确认当前 USB 共享，请查看系统设置。本次连接不再请求启动。")
				default:
					u.reportVerified(ctx, link, index, previous)
				}
			}
		default:
			armed, consumed = false, false
			detached, waiting = 0, 0
			link = ""
			u.report(ctx, "unknown", "暂时无法确认插线状态，请拔线并等待就绪。")
		}
		if !waitUSB(ctx, usbSampleInterval) {
			return
		}
	}
}

func (u *usbAutoController) allowed(ctx context.Context) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	// Check both sides of the slow Android capability reads. A missing,
	// damaged or revoked flag retires this session until an explicit save.
	if !u.savedStatusLocked().Enabled {
		return false
	}
	_, err := os.Lstat(filepath.Join(u.dir, "data", "hnc.paused"))
	return os.IsNotExist(err) && u.hw.cable() == usbConnected
}

func (s *server) attemptUSB(ctx context.Context) (string, int) {
	u := s.usbAuto
	u.report(ctx, "checking", "正在核对 USB 功能和已有共享。")
	if !u.allowed(ctx) || !u.hw.idle(ctx) {
		u.report(ctx, "skipped", "USB 已在使用或当前功能不明确，已保留原模式。")
		return "", 0
	}
	if iface, ok := u.hw.tether(ctx); !ok || iface != "" {
		u.report(ctx, "skipped", "已有共享或系统状态不明确，未重复请求。")
		return "", 0
	}
	// The framework query can take seconds. A user may already have asked
	// for MTP while the live function mask still reports idle.
	if s.draining.Load() || ctx.Err() != nil || !u.hw.idle(ctx) {
		u.report(ctx, "skipped", "无法再次确认 USB 空闲，已保留原模式。")
		return "", 0
	}
	if !u.allowed(ctx) || s.draining.Load() {
		u.report(ctx, "skipped", "插线状态已变化或模块已暂停，未请求共享。")
		return "", 0
	}
	u.report(ctx, "starting", "正在请求系统开启 USB 网络共享。")
	result := u.hw.helper(ctx, "start")
	switch result {
	case "REQUESTED", "UNCONFIRMED":
		// Never infer success from callback/exit code alone. A timed out request
		// may already have been accepted. Validate only, never retransmit.
		for _, delay := range []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second} {
			if !waitUSB(ctx, delay) {
				return "", 0
			}
			if iface, ok := u.hw.tether(ctx); ok && iface != "" && u.allowed(ctx) {
				if idx := u.hw.link(iface); idx > 0 {
					u.reportVerified(ctx, iface, idx, time.Time{})
					return iface, idx
				}
			}
		}
		u.report(ctx, "unconfirmed", "未确认系统已开启共享。请查看系统设置，本次不再重试。")
	case "LOCKED":
		u.report(ctx, "skipped", "手机未解锁或当前用户不适用，本次未自动共享。")
	case "BUSY", "DISCONNECTED":
		u.report(ctx, "skipped", "USB 已有功能或无法确认空闲，未自动切换。")
	case "DENIED":
		u.report(ctx, "failed", "系统拒绝 USB 共享请求，请使用系统设置。")
	case "UNSUPPORTED":
		u.report(ctx, "unavailable", "当前系统不支持 USB 自动共享，请关闭此开关。")
	default:
		u.report(ctx, "failed", "USB 共享请求失败，本次连接不再尝试。")
	}
	return "", 0
}

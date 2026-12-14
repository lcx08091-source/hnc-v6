package main

import (
	"context"
	"log"
	"path/filepath"
	"sync/atomic"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/capture"
	"hnc.io/dpid/output"
	"hnc.io/dpid/rebind"
)

// 命令行仅联系同一安装目录中的现有采集器，不打开采集套接字，也不改监护策略。
func requestManualRebind(path, target, id string) string {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) != "dpi_config.json" || filepath.Base(filepath.Dir(path)) != "etc" {
		return "invalid_path"
	}
	if id == "" {
		id = rebind.NewID()
	}
	rt := rebind.Runtime{RunDir: filepath.Join(filepath.Dir(filepath.Dir(path)), "run")}
	cfg, err := readCaptureConfig(path)
	if err == nil && !cfg.DisableCapture && cfg.RunDir != rt.RunDir {
		return "config_changed"
	}
	// 用户关闭采集后，旧进程仍可能需要收到通知并关闭句柄。
	result := rt.Send(context.Background(), id, target)
	if err != nil {
		return "invalid_config"
	}
	if cfg.DisableCapture && (result == rebind.Unavailable || result == rebind.Unsupported || result == rebind.Waiting) {
		return rebind.Disabled
	}
	return result
}

// inotify 只投递合并事件。每次采集时由 rebindCheckLoop 独占状态，外层循环等待它结束后再接管。
type manualRebind struct {
	rt      rebind.Runtime
	session atomic.Pointer[rebind.Session]
	config  string
	wake    chan struct{}
	last    string
	pending rebind.Ticket
	next    captureRunner
	blocked string
}

func newManualRebind(dir, path string) *manualRebind {
	return &manualRebind{rt: rebind.Runtime{RunDir: dir}, config: path, wake: make(chan struct{}, 1)}
}

func (m *manualRebind) announce() bool {
	session, err := m.rt.Announce()
	if err != nil {
		log.Printf("manual rebind unavailable: %v", err)
		return false
	}
	m.session.Store(&session)
	return true
}

func (m *manualRebind) retire() {
	if session := m.session.Swap(nil); session != nil {
		m.rt.Retire(*session)
	}
}
func (m *manualRebind) currentRequest() (rebind.Ticket, bool) {
	session := m.session.Load()
	if session == nil {
		return rebind.Ticket{}, false
	}
	req, ok := m.rt.Pending(*session)
	return req, ok && m.session.Load() == session
}

func (m *manualRebind) notify() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}
func (m *manualRebind) events() <-chan struct{} {
	if m == nil {
		return nil
	}
	return m.wake
}

func (m *manualRebind) discard() {
	if m.next != nil {
		m.next.Close()
		m.next = nil
	}
	m.pending = rebind.Ticket{}
}

func (m *manualRebind) finish(result string, h captureRunner) {
	if m == nil || m.pending.ID == "" {
		return
	}
	receipt := rebind.Receipt{Ticket: m.pending, Result: result}
	if h != nil {
		receipt.Iface = h.Iface()
		receipt.IfIndex = h.CurrentIfindex()
	}
	if err := m.rt.Reply(receipt); err != nil {
		log.Printf("manual rebind reply: %v", err)
	}
	m.discard()
}

func (m *manualRebind) policy(cfg Config) string {
	current, err := readCaptureConfig(m.config)
	switch {
	case err != nil:
		return "invalid_config"
	case current.DisableCapture || cfg.DisableCapture:
		return rebind.Disabled
	case current.RunDir != cfg.RunDir || current.Snaplen != cfg.Snaplen || current.RcvBufBytes != cfg.RcvBufBytes:
		return "config_changed"
	}
	return ""
}

// 继续由现有热点解析器检查活动状态、上游和 wlan0。请求只限定目标，不能指定采集来源。候选句柄打开失败时保留旧句柄。
func (m *manualRebind) begin(cfg Config) bool {
	req, ok := m.currentRequest()
	if !ok || req.ID == m.last {
		return false
	}
	m.pending = req
	m.last = req.ID
	switch reason := m.policy(cfg); reason {
	case rebind.Disabled, "invalid_config":
		m.blocked = reason
		return true
	case "config_changed":
		m.finish(reason, nil)
		return false
	}
	iface := resolveCurrentIface(cfg)
	if iface == "" || !isHotspotActiveOrUnknown(cfg.RunDir) {
		m.finish(rebind.Idle, nil)
		return false
	}
	if req.Target != "auto" && req.Target != iface {
		m.finish(rebind.WrongIface, nil)
		return false
	}
	index := m.rt.Index(iface)
	if index <= 0 {
		m.finish("link_down", nil)
		return false
	}
	h, err := openCaptureFn(capture.Options{Iface: iface, Snaplen: cfg.Snaplen, RcvBufBytes: cfg.RcvBufBytes})
	if err != nil {
		m.finish("open_failed", nil)
		return false
	}
	m.next = h
	if curr, ok := m.currentRequest(); !ok || curr != req || h.Iface() != iface || h.CurrentIfindex() != index || m.rt.Index(iface) != index {
		m.finish(rebind.WrongIface, nil)
		return false
	}
	m.blocked = ""
	return true
}

func (m *manualRebind) prepare(ctx context.Context, cfg Config, sw *output.Writer) bool {
	if m.pending.ID == "" {
		select {
		case <-m.wake:
			m.begin(cfg)
		default:
		}
	}
	// 打开候选句柄和等待旧读者退出的过程中配置可能变化，交接前重新核验。
	// 撤回授权或配置损坏时停止采集。收到新有效请求或正常重启后再评估。
	for {
		if m.next != nil {
			switch reason := m.policy(cfg); reason {
			case rebind.Disabled, "invalid_config":
				m.blocked = reason
			case "config_changed":
				m.finish(reason, nil)
			}
		}
		if m.blocked == "" {
			return ctx.Err() == nil
		}
		mode := ModeDisabled
		if m.blocked == "invalid_config" {
			mode = ModeBlind
		}
		sw.SetMode(string(mode), m.blocked, "", false, false, false)
		if !m.waitBlocked(ctx, cfg, sw) {
			return false
		}
	}
}

// 手动停用后采样任务已经退出。沿用启动时禁用采集的心跳，仅更新快照，
// 不重置统计、不开启采集。无效通知不能推迟心跳，只有新请求能触发交接。
func (m *manualRebind) waitBlocked(ctx context.Context, cfg Config, sw *output.Writer) bool {
	warned := false
	flush := func() {
		err := sw.Flush()
		if err != nil && !warned {
			log.Printf("WARN: publish blocked capture state: %v", err)
		}
		warned = err != nil
	}
	flush()
	clearCrashFlag(cfg.RunDir)
	m.finish(m.blocked, nil)
	next := time.NewTimer(activity.BlindFlushEvery(actReader.Get()))
	defer next.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-m.wake:
			if ctx.Err() == nil && m.begin(cfg) {
				return true
			}
		case <-next.C:
			if ctx.Err() != nil {
				return false
			}
			flush()
			next.Reset(activity.BlindFlushEvery(actReader.Get()))
		}
	}
}

func (m *manualRebind) candidate(iface string) captureRunner {
	if m == nil || m.next == nil {
		return nil
	}
	h := m.next
	if req, ok := m.currentRequest(); !ok || req != m.pending || h.Iface() != iface || h.CurrentIfindex() != m.rt.Index(iface) {
		m.finish(rebind.WrongIface, nil)
		return nil
	}
	m.next = nil
	return h
}

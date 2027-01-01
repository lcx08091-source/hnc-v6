package output

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// ResetHotspotEvidence 在新进程启动和旧 AP 回调全部退出后调用。保留按 MAC
// 累计的用量和独立的本机采集，不能把上一次会话的 IP、域名或连接带入新热点。
func (w *Writer) ResetHotspotEvidence(now time.Time) error {
	w.mu.Lock()
	// 旧定时器、包计数与事件时间不能随累计画像一起带入下一代。
	w.captureEpoch++
	w.state.Stats = Stats{}
	w.state.StatsSampledAt = 0
	w.state.LastCaptureEventAt = 0
	w.state.HotspotSessionNS = ""
	for key, c := range w.clients {
		if c.ClientMAC == "" {
			w.removeClientLocked(key)
			continue
		}
		clear(c.ClientIPs)
		clear(c.RemoteIPs)
		c.ClientIP = ""
		c.Flows = nil
		c.FlowDSCP = nil
		c.MicroBursts = nil
		c.LastPushWakeAt = 0
	}
	clear(w.ipIndex)
	w.totalActiveFlows = 0
	w.updateConntrackLocked(false, false, "", 0, 0)
	w.encdns.dotKeys = nil
	w.dnsRing = PendingDNSRing{}
	w.causal = NewCausalBurstEngine()
	w.mu.Unlock()

	DefaultECHBlindEngine.resetHotspot()
	var errs []error
	if names := w.ipNames.Load(); names != nil {
		errs = append(errs, names.resetHotspot(now))
	}
	if m := w.IPAppMap; m != nil {
		errs = append(errs, m.resetHotspot(now))
	}
	return errors.Join(errs...)
}

// BindFlowSession 直接沿用握手文件的精确代次，避免休眠、校时和 JS 数字取整的影响。
func (w *Writer) BindFlowSession(l *FlowLog) string {
	l.mu.Lock()
	id := strconv.FormatInt(l.session, 10)
	l.mu.Unlock()
	w.mu.Lock()
	w.state.HotspotSessionNS = id
	w.mu.Unlock()
	return id
}

// HotspotBinding 供持有换代锁的共享帧发布器读取，与同代 JSON 使用同一组身份。
func (w *Writer) HotspotBinding() (int64, string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	id, _ := strconv.ParseInt(w.state.HotspotSessionNS, 10, 64)
	return id, w.state.Interface
}

// RetryHotspotEvidence 补交前次失败的发布。不能再次 reset，否则重试期间的新样本会丢失。
func (w *Writer) RetryHotspotEvidence(now time.Time) error {
	var err error
	if names := w.ipNames.Load(); names != nil {
		err = names.Flush(now)
	}
	if w.IPAppMap != nil {
		err = errors.Join(err, w.IPAppMap.Flush(now))
	}
	return err
}

// CommitHotspotEvidence 只在换代时核验四份截面，避免补写期间被换入的表
// 通过 dirty / wroteEmpty 快退。锁顺序固定，日常采包不等待文件核验。
func (w *Writer) CommitHotspotEvidence(log *FlowLog, commit func() error) error {
	names, apps := w.ipNames.Load(), w.IPAppMap
	if log == nil || names == nil || apps == nil {
		return errors.New("incomplete hotspot writers")
	}
	names.flushMu.Lock()
	defer names.flushMu.Unlock()
	apps.flushMu.Lock()
	defer apps.flushMu.Unlock()
	log.flushMu.Lock()
	defer log.flushMu.Unlock()
	check := func(snapshot *sessionSnapshot, path string) error {
		if snapshot.path == path {
			if err := snapshot.checkOld(false); err == nil {
				return nil
			}
		}
		snapshot.rotating = true
		return errors.New("无法核实换代发布 " + path)
	}
	dnsErr := check(&names.published, names.path)
	if dnsErr != nil {
		names.mu.Lock()
		names.dirty = true
		names.mu.Unlock()
	}
	appErr := errors.Join(check(&apps.published, apps.path), check(&apps.flat, appFlatPath(apps.path)))
	if appErr != nil {
		apps.mu.Lock()
		apps.wroteEmpty = false
		apps.mu.Unlock()
	}
	flowErr := check(&log.published, log.path)
	if flowErr != nil {
		log.mu.Lock()
		log.dirty = true
		log.mu.Unlock()
	}
	if err := errors.Join(dnsErr, appErr, flowErr); err != nil {
		return err
	}
	return commit()
}

func (names *IPNameTable) resetHotspot(now time.Time) error {
	names.flushMu.Lock()
	defer names.flushMu.Unlock()
	names.published.rotating = true
	names.mu.Lock()
	for ip, el := range names.m {
		if el.Value.(*ipNameItem).e.Client != SelfCaptureScope {
			names.ll.Remove(el)
			delete(names.m, ip)
		}
	}
	// 即使内存是空的，磁盘仍可能留着上次进程崩溃时的有效长 TTL。
	names.dirty = true
	names.mu.Unlock()
	if err := names.flushWithRules(now, loadL3Rules()); err != nil {
		return errors.Join(err, names.published.revoke(names.path))
	}
	return nil
}

func (m *IPAppMap) resetHotspot(now time.Time) error {
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	m.published.rotating, m.flat.rotating = true, true
	m.mu.Lock()
	clear(m.entries)
	m.recent.Init()
	m.wroteEmpty = false
	m.mu.Unlock()
	if err := m.flushLocked(now); err != nil {
		// JSON 写失败时，还没轮到 flat。若仅 flat 失败，保留已提交的空 JSON。
		return errors.Join(err, m.published.revoke(m.path), m.flat.revoke(appFlatPath(m.path)))
	}
	return nil
}

func (e *ECHBlindEngine) resetHotspot() {
	e.mu.Lock()
	defer e.mu.Unlock()
	clear(e.byRemoteIP)
	for key := range e.byClientIP {
		if !strings.HasPrefix(key, SelfCaptureScope+"|") {
			delete(e.byClientIP, key)
		}
	}
}

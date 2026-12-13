package output

import (
	"errors"
	"strings"
	"time"
)

// ResetHotspotEvidence 在新进程启动和旧 AP 回调全部退出后调用。保留按 MAC
// 累计的用量和独立的本机采集，不能把上一次会话的 IP、域名或连接带入新热点。
func (w *Writer) ResetHotspotEvidence(now time.Time) error {
	w.mu.Lock()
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
	w.state.ConntrackFlows = 0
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

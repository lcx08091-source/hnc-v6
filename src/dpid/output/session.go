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
		errs = append(errs, names.Flush(now))
	}
	if m := w.IPAppMap; m != nil {
		m.mu.Lock()
		clear(m.entries)
		m.recent.Init()
		m.mu.Unlock()
		errs = append(errs, m.Flush(now))
	}
	return errors.Join(errs...)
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

package output

import (
	"net/netip"
	"time"
)

// 本机 TLS ClientHello 往往早于 /proc/net 下一轮快照。仅在自训会话内
// 暂存分类所需的少量字段，等新连接表逐条验证；不保留数据包或 HTTP 内容。
const (
	selfOwnerMaxAge   = 2 * SelfAttribInterval
	maxPendingSelfTLS = 512
)

type selfFlowKey struct {
	local, remote netip.AddrPort
	udp           bool
}

func exactEndpoint(ip netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ip.Addr().Unmap(), ip.Port())
}

func selfSocketKey(row SelfAttribConnRow) (selfFlowKey, bool) {
	local, e1 := netip.ParseAddrPort(row.Local)
	remote, e2 := netip.ParseAddrPort(row.Remote)
	if e1 != nil || e2 != nil || local.Port() == 0 || remote.Port() == 0 || local.Addr().IsUnspecified() || remote.Addr().IsUnspecified() {
		return selfFlowKey{}, false
	}
	return selfFlowKey{exactEndpoint(local), exactEndpoint(remote), row.Proto == "udp"}, true
}

func selfPacketKey(src string, sport uint16, dst string, dport uint16, udp bool) (selfFlowKey, bool) {
	local, e1 := netip.ParseAddr(src)
	remote, e2 := netip.ParseAddr(dst)
	if e1 != nil || e2 != nil || sport == 0 || dport == 0 || local.IsUnspecified() || remote.IsUnspecified() {
		return selfFlowKey{}, false
	}
	return selfFlowKey{netip.AddrPortFrom(local.Unmap(), sport), netip.AddrPortFrom(remote.Unmap(), dport), udp}, true
}

// 查询旧版远端索引时，真实应用优先于代发 VPN，同等优先级冲突永久
// 标记为本轮未知。负值分别表示多个真实应用和多个导管。
func mergeSelfRemote(index map[string]int, key string, uid int, excluded bool, isExcluded func(int) bool) {
	if key == "" || uid <= 0 {
		return
	}
	old := index[key]
	if old == 0 || old == uid {
		index[key] = uid
		return
	}
	if old == -1 {
		return
	}
	wasExcluded := old == -2 || isExcluded(old)
	switch {
	case excluded && wasExcluded:
		index[key] = -2
	case !excluded && wasExcluded:
		index[key] = uid
	case !excluded:
		index[key] = -1
	}
}

func (a *SelfAttribAggregator) clearOwnersLocked() {
	clear(a.remoteToUID)
	clear(a.remoteIPToUID)
	a.ownersByFlow = nil
	a.pendingTLS = nil
	for _, app := range a.appsByUID {
		if app != nil {
			app.ActiveConns = 0
		}
	}
}

func selfOwnerFresh(tick int64, now time.Time) bool {
	return tick > 0 && tick <= now.Unix()+1 && tick >= now.Add(-selfOwnerMaxAge).Unix()
}

func (a *SelfAttribAggregator) attributionStatusLocked(now time.Time) string {
	switch {
	case !a.enabled:
		return "disabled"
	case a.sourcesExpected == 0:
		return "waiting"
	case a.sourcesRead == 0:
		return "unavailable"
	case !selfOwnerFresh(a.lastTick, now):
		return "stale"
	case a.sourcesRead < a.sourcesExpected || !a.pkgMapReady:
		return "partial"
	default:
		return "active"
	}
}

// LookupFlowUID 供具有完整连接端点的本机事件使用。共享 CDN 端点不足以
// 确认该连接属于同一个应用，不能回退到端口或纯 IP 索引。
func (a *SelfAttribAggregator) LookupFlowUID(src string, sport uint16, dst string, dport uint16, udp bool) (int, string, bool) {
	key, ok := selfPacketKey(src, sport, dst, dport, udp)
	if !ok {
		return 0, "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	uid := a.ownersByFlow[key]
	if !a.enabled || uid <= 0 || !selfOwnerFresh(a.lastTick, time.Now()) {
		return 0, "", false
	}
	return uid, a.resolvePkgByUIDLocked(uid), true
}

func (a *SelfAttribAggregator) SetLabelSink(sink func(LabelSampleInput)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if sink == nil && a.labelSink == nil {
		return
	}
	a.sampleGeneration++
	a.labelSink = sink
	a.pendingTLS = nil
}

func (a *SelfAttribAggregator) QueueSelfTLS(src string, sport uint16, in LabelSampleInput) {
	if in.DPort <= 0 || in.DPort > 65535 || in.Partial || IsECHOuterHost(in.SNI) || len(in.SNI) > 255 || len(in.JA4) > 128 || len(in.QTP) > 128 {
		return
	}
	key, ok := selfPacketKey(src, sport, in.RIP, uint16(in.DPort), in.QUIC)
	if !ok {
		return
	}
	now := time.Now()
	if in.Time.IsZero() {
		in.Time = now
	}
	if in.Time.After(now.Add(time.Second)) || now.Sub(in.Time) > selfOwnerMaxAge {
		return
	}
	if len(in.ALPNs) > 0 {
		if len(in.ALPNs[0]) > 255 {
			return
		}
		in.ALPNs = []string{in.ALPNs[0]}
	}
	in.UID, in.Pkg = 0, ""
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.enabled || a.labelSink == nil || len(a.pendingTLS) >= maxPendingSelfTLS {
		return
	}
	if selfOwnerFresh(a.lastTick, now) {
		if old := a.ownersByFlow[key]; old < 0 {
			return
		} else if old > 0 {
			in.UID = old
			in.Pkg = a.resolvePkgByUIDLocked(old)
		}
	}
	if a.pendingTLS == nil {
		a.pendingTLS = make(map[selfFlowKey]LabelSampleInput)
	}
	a.pendingTLS[key] = in
}

// 每条记录至多等待下一次完整的连接表读取。读取开始后才到达的事件留待
// 下一次；已结束、归属冲突及 UID 缺失的短连接直接跳过，不做猜测。
func (a *SelfAttribAggregator) verifyPendingLocked(started time.Time) []LabelSampleInput {
	var result []LabelSampleInput
	for key, in := range a.pendingTLS {
		if in.Time.After(started) {
			if in.Time.After(started.Add(time.Second)) {
				delete(a.pendingTLS, key)
			}
			continue
		}
		delete(a.pendingTLS, key)
		uid := a.ownersByFlow[key]
		if !a.enabled || a.labelSink == nil || uid <= 0 || started.Sub(in.Time) > selfOwnerMaxAge {
			continue
		}
		pkg := a.resolvePkgByUIDLocked(uid)
		if pkg == "" || in.UID > 0 && in.UID != uid || in.Pkg != "" && in.Pkg != pkg {
			continue
		}
		in.UID, in.Pkg = uid, pkg
		result = append(result, in)
	}
	return result
}

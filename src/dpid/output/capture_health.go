package output

import "time"

const (
	// 活跃时每 5 秒、空闲时每 30 秒写入。首次绑定、未收到有效包和进程退出
	// 都不能因为文件可读或累计计数非零就被解释为当前仍能观测流量。
	captureFreshSeconds = 45
	// CaptureStaleSeconds 也供 HTTP 读取端判断独立于抓包样本的连接表快照。
	CaptureStaleSeconds = 90
	captureStallSeconds = 180
)

// CaptureObservation 可在生成快照或读取快照时判定。读取时重新计算时效，避免
// dpid 异常退出后仍用旧 JSON 中的 active 标志。没有证据时不猜测 Offload。
func (s State) CaptureObservation(now time.Time) (status, reason string) {
	t := now.Unix()
	switch {
	case s.GeneratedAt <= 0 || s.Mode == "":
		return "unknown", "没有可用的 DPI 状态快照"
	case s.GeneratedAt < t-CaptureStaleSeconds || s.GeneratedAt > t+5:
		return "stale", "DPI 状态已过期或设备时间已变化"
	case s.Mode == "disabled":
		return "disabled", "热点 DPI 采集已关闭"
	case s.Mode == "crash_loop":
		return "blind", "采集进程发生异常，正在等待恢复"
	case s.Mode == "blind":
		switch s.BlindReason {
		case "no hotspot iface detected":
			return "idle", "等待可用的热点接口"
		case "opening capture", "capture rebinding":
			return "waiting", "正在连接热点采集接口"
		case "invalid capture configuration", "invalid_config":
			return "blind", "采集配置损坏，已暂停采集"
		case "capture stopped":
			return "blind", "热点采集已停止"
		default:
			return "blind", "热点采集不可用，请检查接口及系统权限"
		}
	case s.Mode != "ok":
		return "unknown", "无法识别采集状态"
	case s.Health == "degraded":
		return "blind", "长时间未观察到可解析的热点流量，无法确认实际用量"
	case s.StatsSampledAt == 0:
		return "waiting", "等待采集器上报首个样本"
	case s.StatsSampledAt < t-captureFreshSeconds || s.StatsSampledAt > s.GeneratedAt+5:
		return "stale", "采集样本已过期，等待新的数据"
	case s.Stats.Packets == 0:
		return "waiting", "本次绑定尚未捕获数据包，无法确认实际流量为零"
	case s.LastCaptureEventAt <= 0 || s.LastCaptureEventAt < t-captureFreshSeconds || s.LastCaptureEventAt > s.StatsSampledAt:
		return "waiting", "近期没有可解析的热点事件"
	default:
		return "active", "近期已观察到可解析的热点事件"
	}
}

// ObserveCaptureStats 只接收本次绑定的采样。切换接口时，旧 socket 的最后一个
// 计时器即使与新快照同时触发，也不能把旧计数写回新状态。
func (w *Writer) ObserveCaptureStats(epoch uint64, stats Stats, clientsActive bool, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if epoch != w.captureEpoch || w.state.Mode != "ok" {
		return
	}
	s := &w.state
	prev := s.Stats
	if stats.Packets < prev.Packets {
		prev = Stats{}
		s.LastCaptureEventAt = 0
		w.captureProgress = now
	}
	if stats.Packets > 0 && (stats.DNSEvents > prev.DNSEvents || stats.TLSEvents > prev.TLSEvents ||
		stats.FlowEvents > prev.FlowEvents || stats.HTTPEvents > prev.HTTPEvents) {
		s.LastCaptureEventAt = now.Unix()
		w.captureProgress = now
	}
	s.Stats = stats
	s.StatsSampledAt = now.Unix()
	s.Health = "ok"
	s.StallSeconds = 0
	if !clientsActive || w.captureProgress.IsZero() || now.Before(w.captureProgress) {
		w.captureProgress = now
	}
	if stall := int64(now.Sub(w.captureProgress).Seconds()); stall >= captureStallSeconds {
		s.Health = "degraded"
		s.StallSeconds = stall
	}
}

// CaptureMode 录制资格取决于当前采集句柄，不要求已经收到可解析事件。
func (w *Writer) CaptureMode() (mode, reason string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state.Mode, w.state.BlindReason
}

package main

import (
	"strings"
	"time"
)

// 订阅在线指示当前采样方式。历史完整性按日保存缺口，不用后一次
// 干净采样抹掉此前已知的丢事件。Count 是检测次数，内核溢出时无法估算字节。
type usageLoss struct {
	TimeMAC string `json:"time_mac,omitempty"` // 只影响此设备的时长，空值为原有的全指标缺口
	Reason  string `json:"reason"`
	Start   int64  `json:"start"`
	End     int64  `json:"end"`
	Count   uint64 `json:"count"`
}

// 连续缺口合并。极端抖动达到上限时，每个原因仍保留一个最宽的兜底窗口。
const maxUsageLossWindows = 128
const usageLossReasons = 4 // 订阅丢失三类，另为时长判断保留一类

func validUsageLosses(gaps []usageLoss) bool {
	if len(gaps) > maxUsageLossWindows {
		return false
	}
	for _, gap := range gaps {
		switch gap.Reason {
		case "queue_full", "enobufs", "invalid_event":
		default:
			return false
		}
		if m := gap.TimeMAC; m != "" && (gap.Reason != "invalid_event" ||
			m != "*" && (!validMAC(m) || strings.ToLower(m) != m || isSimMAC(m))) {
			return false
		}
		if gap.Start <= 0 || gap.End < gap.Start || gap.Count == 0 {
			return false
		}
	}
	return true
}

func (d *appUsageDay) noteLoss(start, end time.Time, reason string, n uint64) {
	d.addLoss(usageLoss{Reason: reason, Start: start.Unix(), End: end.Unix(), Count: n})
}

func (g *usageLoss) sameMetric(other usageLoss) bool {
	return g.Reason == other.Reason && (g.TimeMAC == "") == (other.TimeMAC == "")
}

func (g *usageLoss) merge(other usageLoss) {
	g.Start = min(g.Start, other.Start)
	g.End = max(g.End, other.End)
	g.Count += other.Count
	if g.TimeMAC != other.TimeMAC {
		g.TimeMAC = "*"
	}
}

func (d *appUsageDay) addLoss(next usageLoss) {
	// 仅在容量耗尽时允许不同设备的时长窗口合并，不能扩大到流量指标。
	var fallback *usageLoss
	for i := len(d.EventLoss) - 1; i >= 0; i-- {
		gap := &d.EventLoss[i]
		if !gap.sameMetric(next) {
			continue
		}
		if len(d.EventLoss) >= maxUsageLossWindows-(usageLossReasons-1) {
			fallback = gap
		}
		if gap.TimeMAC == next.TimeMAC && (fallback != nil || next.Start <= gap.End+1 && next.End >= gap.Start-1) {
			gap.merge(next)
			return
		}
	}
	if fallback != nil {
		fallback.merge(next)
		return
	}
	if len(d.EventLoss) == maxUsageLossWindows {
		// 旧格式的满表未给时长单留位置。至多看前五条即可腾出一格。
		for i := 1; i <= usageLossReasons; i++ {
			for j := 0; j < i; j++ {
				if d.EventLoss[j].sameMetric(d.EventLoss[i]) {
					d.EventLoss[j].merge(d.EventLoss[i])
					d.EventLoss[i] = next
					return
				}
			}
		}
	}
	d.EventLoss = append(d.EventLoss, next)
}

// 缺少终值时，手动停止和自然过期都标记待核实的原始读数。
func (o *usageOrigin) noteUnsettled() {
	o.day.noteLoss(o.at, o.at, "invalid_event", 1)
	if o.day == appUsage.pending {
		appUsage.pendingDirty = true
	} else {
		appUsage.dirty = true
	}
}

// 时长不确定只影响原采样区间。与 appTimeStep 一致，跨午夜时分别标记两日。
func (o *usageOrigin) noteTimeLoss(mac string) {
	if o == nil || o.seconds <= 0 || mac == "" || isSimMAC(mac) {
		return
	}
	from, to := o.at.Add(-time.Duration(o.seconds)*time.Second), o.at
	add := func(d *appUsageDay, start, end time.Time) {
		if d == nil || !start.Before(end) || d.Date != start.Format("20060102") {
			return
		}
		d.addLoss(usageLoss{TimeMAC: mac, Reason: "invalid_event", Start: start.Unix(), End: end.Unix(), Count: 1})
		if d == appUsage.pending {
			appUsage.pendingDirty = true
		} else {
			appUsage.dirty = true
		}
	}
	if midnight := localDayStart(to); from.Before(midnight) {
		add(appUsage.pending, from, midnight)
		from = midnight
	}
	add(o.day, from, to)
}

func (h *appHistoryStatus) addLosses(d *appUsageDay) {
	if isSimMAC(h.selected) {
		return
	}
	for _, gap := range d.EventLoss {
		if mac := gap.TimeMAC; mac != "" {
			if h.timeMAC == nil || h.selected != "" && mac != "*" && h.timeMAC(mac) != h.selected {
				continue
			}
		}
		h.losses = append(h.losses, gap)
	}
}

// 入队失败只能确定落在前后两次取队之间。窗口横跨午夜时，两天均需提示。
func recordUsageLossLocked(now time.Time, losses map[string]uint64) {
	if len(losses) == 0 || appUsage.day == nil {
		return
	}
	start := appTimeLastTick
	// 换代或退出时，新日表尚未加载。只给最后一次实际采样所属的日表
	// 提示缺口，保留跨日可能范围，不把旧会话的丢失延伸到新会话。
	if d := appUsage.day; d.Date != now.Format("20060102") {
		if start.IsZero() || d.Date != start.Format("20060102") {
			return
		}
		if now.Before(start) {
			now = start
		}
		for reason, n := range losses {
			d.noteLoss(start, now, reason, n)
		}
		appUsage.dirty = true
		return
	}
	if start.IsZero() || start.After(now) {
		start = now
	}
	midnight := localDayStart(now)
	for reason, n := range losses {
		from := start
		if from.Before(midnight) {
			if prev := appUsage.pending; prev != nil && prev.Date == from.Format("20060102") && prev.belongsTo(appUsage.day.dir) {
				prev.noteLoss(from, midnight, reason, n)
				appUsage.pendingDirty = true
			}
			from = midnight
		}
		appUsage.day.noteLoss(from, now, reason, n)
		appUsage.dirty = true
	}
}

package main

import "time"

// 订阅在线指示当前采样方式。历史完整性按日保存缺口，不用后一次
// 干净采样抹掉此前已知的丢事件。Count 是检测次数，内核溢出时无法估算字节。
type usageLoss struct {
	Reason string `json:"reason"`
	Start  int64  `json:"start"`
	End    int64  `json:"end"`
	Count  uint64 `json:"count"`
}

// 连续缺口合并。极端抖动达到上限时，每个原因仍保留一个最宽的兜底窗口。
const maxUsageLossWindows = 128
const usageLossReasons = 3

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
		if gap.Start <= 0 || gap.End < gap.Start || gap.Count == 0 {
			return false
		}
	}
	return true
}

func (d *appUsageDay) noteLoss(start, end time.Time, reason string, n uint64) {
	from, to := start.Unix(), end.Unix()
	for i := len(d.EventLoss) - 1; i >= 0; i-- {
		gap := &d.EventLoss[i]
		if gap.Reason != reason {
			continue
		}
		if from <= gap.End+1 || len(d.EventLoss) >= maxUsageLossWindows-(usageLossReasons-1) {
			gap.Start = min(gap.Start, from)
			gap.End = max(gap.End, to)
			gap.Count += n
			return
		}
		break
	}
	d.EventLoss = append(d.EventLoss, usageLoss{Reason: reason, Start: from, End: to, Count: n})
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

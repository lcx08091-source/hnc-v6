package main

import (
	"context"
	"time"

	"hnc.io/dpid/activity"
)

// 休眠档的计时器可能跨过设备上线。按上次发布完成时间计算新截止点，
// 心跳和重复通知不能推迟采样，也不能把写盘频率提高到活跃档以上。
func waitCaptureSample(ctx context.Context, wake <-chan struct{}, read func() activity.Snapshot) bool {
	if ctx.Err() != nil {
		return false
	}
	start := time.Now()
	period := activity.StateFlushEvery(read())
	timer := time.NewTimer(time.Until(start.Add(period)))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return ctx.Err() == nil
		case _, ok := <-wake:
			if !ok {
				wake = nil
				continue
			}
			if ctx.Err() != nil {
				return false
			}
			if next := activity.StateFlushEvery(read()); next < period {
				period = next
				timer.Reset(time.Until(start.Add(next)))
			}
		}
	}
}

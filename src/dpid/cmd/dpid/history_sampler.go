package main

import (
	"sync"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/output"
)

// 先同步建立基线，随后才允许外层打开采集器。停止信号在最后一条流事件处理完
// 后发出，避免热点会话短于采样周期时整段漏记。复用采集器的退出等待预算。
func startHistorySampler(sw *output.Writer, wake <-chan struct{}, workers *sync.WaitGroup) func() {
	sampler := output.NewHistorySampler(sw)
	sampler.Tick(time.Now())
	finish := make(chan struct{})
	workers.Go(func() {
		runActivityTicker(finish, wake, func(s activity.Snapshot) time.Duration {
			return historySampleEvery(s, output.HistorySampleEvery)
		}, sampler.Tick)
		sampler.Tick(time.Now())
	})
	return sync.OnceFunc(func() { close(finish) })
}

// 唤醒只调整采样周期，不立即刷盘。相同档位的连续通知不能推迟下次采样。
func runActivityTicker(done, wake <-chan struct{}, every func(activity.Snapshot) time.Duration, tick func(time.Time)) {
	cur := every(actReader.Get())
	tk := time.NewTicker(cur)
	defer tk.Stop()
	for {
		select {
		case <-done:
			return
		case <-wake:
		case at := <-tk.C:
			tick(at)
		}
		if want := every(actReader.Get()); want != cur {
			cur = want
			tk.Reset(cur)
		}
	}
}

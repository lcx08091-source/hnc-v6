package main

import (
	"sync"
	"time"

	"hnc.io/dpid/output"
)

// 先同步建立基线，随后才允许外层打开采集器。停止信号在最后一条流事件处理完
// 后发出，避免热点会话短于采样周期时整段漏记。复用采集器的退出等待预算。
func startHistorySampler(sw *output.Writer, wake <-chan struct{}, workers *sync.WaitGroup) func() {
	sampler := output.NewHistorySampler(sw)
	sampler.Tick(time.Now())
	finish := make(chan struct{})
	workers.Add(1)
	go func() {
		defer workers.Done()
		cur := historySampleEvery(actReader.Get(), output.HistorySampleEvery)
		tk := time.NewTicker(cur)
		defer tk.Stop()
		for {
			select {
			case <-finish:
				sampler.Tick(time.Now())
				return
			case <-wake:
			case at := <-tk.C:
				sampler.Tick(at)
			}
			if want := historySampleEvery(actReader.Get(), output.HistorySampleEvery); want != cur {
				cur = want
				tk.Reset(cur)
			}
		}
	}()
	return sync.OnceFunc(func() { close(finish) })
}

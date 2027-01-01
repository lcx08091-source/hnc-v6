package main

import (
	"sync"
	"time"
)

// 连接建立/销毁事件的订阅按热点会话隔离。内核缓冲中的旧消息可能在
// 换代后才首次 Read 返回，因此不能只比较接收时间。邻居订阅不参与换代。
type ctFeed <-chan struct{}

var usageFeed = struct {
	sync.RWMutex
	stop chan struct{}
}{stop: make(chan struct{})}

func currentCTFeed() ctFeed {
	usageFeed.RLock()
	defer usageFeed.RUnlock()
	return usageFeed.stop
}

func rotateCTFeed() map[string]uint64 {
	usageFeed.Lock()
	defer usageFeed.Unlock()
	close(usageFeed.stop)
	usageFeed.stop = make(chan struct{})
	_, _, losses := takeCTEvents()
	_, _ = ctNewDrain()
	return losses
}

// 入队与清空之间互斥。已解码的旧消息即使跨越换代才获得调度也会被抛弃。
func (feed ctFeed) pushDestroy(ev ctDestroy) {
	usageFeed.RLock()
	defer usageFeed.RUnlock()
	if feed == usageFeed.stop {
		ctEventsPush(ev)
	}
}

func (feed ctFeed) pushNew(key string, at time.Time) {
	usageFeed.RLock()
	defer usageFeed.RUnlock()
	if feed == usageFeed.stop {
		ctNewPush(key, at)
	}
}

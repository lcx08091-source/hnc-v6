// 管理写入使用独立于配对和匿名请求的滑动窗口。
// 同一会话或本机管理身份共用配额，拒绝的请求不占名额、不延长窗口。

package main

import (
	"sync"
	"time"

	"hnc.io/dpid/shm"
)

const (
	writeWindow    = 60 * time.Second
	writeMaxPerWin = 60
	writeEntryTTL  = 10 * time.Minute
)

type writeEntry struct {
	timestamps []time.Duration // 获准写入的时刻，最早的在前
	lastSeen   time.Duration
}

type WriteCounter struct {
	mu      sync.Mutex
	nowNS   func() int64
	entries map[string]*writeEntry
}

func NewWriteCounter() *WriteCounter {
	return &WriteCounter{
		nowNS:   shm.MonotonicNs,
		entries: make(map[string]*writeEntry),
	}
}

// CheckAndIncr 在同一把锁内检查并扣减配额，拒绝时返回距最早名额释放的秒数。
func (wc *WriteCounter) CheckAndIncr(key string) (allowed bool, retryAfterSec int64) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	// 沿用 WebUI 活跃度的开机时钟，Android 深睡也计入窗口，不受系统校时影响。
	now := time.Duration(wc.nowNS())
	e := wc.entries[key]
	if e == nil {
		e = &writeEntry{}
		wc.entries[key] = e
	}
	e.lastSeen = now

	cutoff := now - writeWindow
	for len(e.timestamps) > 0 && e.timestamps[0] <= cutoff {
		e.timestamps = e.timestamps[1:]
	}
	if len(e.timestamps) >= writeMaxPerWin {
		// 只在回包时向上取整，避免等待不足一秒时提示立即重试。
		wait := e.timestamps[0] - cutoff
		return false, int64((wait + time.Second - 1) / time.Second)
	}
	e.timestamps = append(e.timestamps, now)
	return true, 0
}

// GCLoop 每 5 分钟清理超过 TTL 没活动的 entry
func (wc *WriteCounter) GCLoop(stop <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			wc.gc()
		}
	}
}

func (wc *WriteCounter) gc() {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	now := time.Duration(wc.nowNS())
	for k, e := range wc.entries {
		if now-e.lastSeen > writeEntryTTL {
			delete(wc.entries, k)
		}
	}
}

// Size 当前 entry 数, 诊断用
func (wc *WriteCounter) Size() int {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	return len(wc.entries)
}

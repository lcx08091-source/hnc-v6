package main

import (
	"context"
	"time"

	"hnc.io/dpid/activity"
)

func (tracker *shmRuntimeTracker) runPublisher(ctx context.Context, reader *activity.Reader, publishSHM, wakeStandbyLoops func()) {
	initSnap := reader.Get()
	wasHotspotOff := initSnap.HotspotOff()
	cur := activity.ShmFlushEvery(initSnap)
	tk := time.NewTicker(cur)
	defer tk.Stop()
	sleeping := false
	enterSleep := func(s activity.Snapshot) {
		if sleeping {
			// 热点关闭后到达的迟包可能已抢到首包通知。重新允许下一次首包唤醒。
			tracker.sleeping.Store(true)
			return
		}
		tracker.resetIdle(!s.Hotspot)
		// 截取末帧前先接收首包通知，以免组帧后到达的包无人发布。
		tracker.sleeping.Store(true)
		publishSHM()
		tk.Stop()
		sleeping = true
	}
	if initSnap.ShmShouldSleep() {
		enterSleep(initSnap)
	} else {
		publishSHM()
	}
	waitingForClients := false
	syncPace := func(fromPoke bool) {
		s := reader.Get()
		hotspotOff := s.HotspotOff()
		if wasHotspotOff && !hotspotOff {
			wakeStandbyLoops()
		}
		wasHotspotOff = hotspotOff
		waitingForClients = false
		if s.ShmShouldSleep() {
			if fromPoke && s.Hotspot {
				// 首包先于客户数更新，保留一拍后再判断是否停表。
				waitingForClients = true
				tracker.sleeping.Store(false)
				cur = activity.ShmFlushEvery(s)
				sleeping = false
				tk.Reset(cur)
				return
			}
			enterSleep(s)
			return
		}
		tracker.sleeping.Store(false)
		want := activity.ShmFlushEvery(s)
		if sleeping || want != cur {
			cur = want
			sleeping = false
			tk.Reset(cur)
		}
	}
	for {
		select {
		case <-ctx.Done():
			publishSHM()
			return
		case <-tracker.poke:
			// 状态通知与首包共享一个有界通道。合并时保留首包，只有它能
			// 在设备表还没跟上时临时启表。空闲变档由 enterSleep 发布末帧。
			data := tracker.dataPending.Swap(false)
			s := reader.Get()
			if !data && waitingForClients && s.Hotspot && s.ShmShouldSleep() {
				// 首包后的重复控制通知既不重设截止时间，也不提前清空该帧。
				continue
			}
			if !s.ShmShouldSleep() || (data && s.Hotspot) {
				publishSHM()
			}
			syncPace(data)
		case <-tk.C:
			if reader.Get().ShmShouldSleep() {
				syncPace(false)
				continue
			}
			publishSHM()
			syncPace(false)
		}
	}
}

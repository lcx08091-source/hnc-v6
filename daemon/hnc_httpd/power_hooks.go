// power_hooks.go — v5.22 功耗: 各循环接入自适应间隔时需要的小钩子。
package main

import (
	"sync/atomic"
	"time"
)

// appUsageFlags app_usage 循环的额外策略输入:
//   - CtPrecise: conntrack DESTROY 事件在用 → 短连接字节由事件补齐, 放慢轮询不丢数
//   - Enforcing: 配了应用时长上限 / 类别封锁 / 连接封锁 → 本循环承担执法(时长判定、
//     域名封锁跟随 DNS 换 IP), 有客户端时绝不放慢
func (s *server) appUsageFlags() loopFlags {
	ctl := loadAppControls(s.hncDir)
	enf := len(ctl.TimeLimits) > 0 || len(ctl.CategoryBlocks) > 0 || len(readConnBlocks(s.hncDir).Items) > 0
	return loopFlags{CtPrecise: ctPreciseActive(), Enforcing: enf}
}

// 应用时长「每轮最多记多少秒」的上限。基准 10s 节拍下是 appTimeMaxTickSec(20s, 防休眠/卡顿
// 凭空多算); app_usage 进入 30s 后台档时放宽到 40s, 否则每轮只记 20s 会少算三分之一。
var appTimeCapSec atomic.Int64

func appTimeTickCap() int {
	if c := int(appTimeCapSec.Load()); c > appTimeMaxTickSec {
		return c
	}
	return appTimeMaxTickSec
}

// 只传入连续在线时实际等待过的档位，无法核实时传 0。
func appTimeSetCapFor(d time.Duration) {
	c := int64(0)
	if sec := int64(d / time.Second); sec > 10 && sec <= 60 {
		c = sec + 10
	}
	appTimeCapSec.Store(c)
}

// 低电/温控后台与无客户端都可能等 60 秒。仅按最终档位处理会把
// 前者当成空闲，或在刚亮屏时丢掉已经等过的后台时间。
type appUsageWindow struct {
	idleEpoch uint64
	idle      bool
	longest   time.Duration
}

func newAppUsageWindow() appUsageWindow {
	w := appUsageWindow{idleEpoch: actState.idleEpoch.Load()}
	w.observe(activityNow(), 0)
	return w
}

func (w *appUsageWindow) observe(a Activity, d time.Duration) {
	if !a.Known || !a.HotspotActive || a.ClientsOnline <= 0 {
		w.idle = true
	} else {
		w.longest = max(w.longest, d)
	}
}

func (w appUsageWindow) prepare(elapsed time.Duration) {
	w.observe(activityNow(), 0)
	if w.idle || w.idleEpoch != actState.idleEpoch.Load() {
		w.longest = 0
	}
	appTimeSetCapFor(w.longest)
	// 保留旧的 40 秒异常停顿判定。只有确认全程在线的温控后台
	// 放宽至 60 + 10 秒，不能将更长的卡顿整段计入使用时长。
	if elapsed > time.Duration(max(2*appTimeMaxTickSec, appTimeTickCap()))*time.Second {
		appTimeResetLast()
	}
}

// appTimeResetLast 下一轮按基准间隔记时长(从慢档回来时调用)
func appTimeResetLast() {
	appUsage.mu.Lock()
	appTimeLastTick = time.Time{}
	appUsage.mu.Unlock()
}

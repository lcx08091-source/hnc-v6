package main

import "time"

// 同一轮中已确认与暂缓的字节共用计数。归类时只补原小时，且同一
// MAC、应用、采样区间至多跨过一次活跃阈值。所有读写均持 appUsage.mu。
type usageOrigin struct {
	day     *appUsageDay
	at      time.Time
	hour    string
	seconds int
	tick    map[string]uint64
}

func (o *usageOrigin) addActive(key, id, category string, n uint64) {
	before := o.tick[key]
	o.tick[key] += n
	if !appTimeActive(before, o.seconds) && appTimeActive(o.tick[key], o.seconds) {
		appTimeStep(o.day, map[string]uint64{key: o.tick[key]}, map[string]string{id: category}, o.at, o.seconds)
	}
}

// 换代、正常停止时已没有下一轮裁决机会。按原归属记未识别，
// 不借用新会话证据。消费后从队列移除，重复最终刷新只重试脏日表。
func settleHeldUsageLocked(dir string) uint64 {
	if appUsage.sessionDir != dir {
		return 0
	}
	var added uint64
	// 未取得旧终值时，新流本身的已知总量仍然可靠。只补回此前暂扣的部分。
	for key, head := range appUsage.tails.missing {
		for t := &head; t != nil; t = t.older {
			if o := t.origin; (t.deferred != nil || t.balance != nil) && o != nil {
				// 无独立终值，连续读数只能保留已付差分。重复刷新不重复报缺口。
				o.day.noteLoss(o.at, o.at, "invalid_event", 1)
				if o.day == appUsage.pending {
					appUsage.pendingDirty = true
				} else {
					appUsage.dirty = true
				}
				t.deferred, t.balance = nil, nil
				appUsage.tails.missing[key] = head
			}
			if dl := t.overlap; dl != nil && dl.origin != nil {
				o := dl.origin
				o.day.noteLoss(o.at, o.at, "invalid_event", 1)
				added += appUsageRecord(o.day, []appUsageDelta{*dl}, nil, nil, nil, o.at, 0)
				dl.origin = nil
			}
		}
	}
	for k, p := range identSt.pending {
		for _, dl := range p.held {
			o := dl.origin
			added += appUsageRecord(o.day, []appUsageDelta{dl}, nil, nil, nil, o.at, 0)
		}
		delete(identSt.pending, k)
	}
	return added
}

func (s *server) finishAppUsage(now time.Time) {
	appUsage.mu.Lock()
	settleHeldUsageLocked(s.hncDir)
	if appUsage.sessionDir == s.hncDir {
		// 退出时可能尚未取得下一张完整快照。只取出缺口，不动计量事件。
		ctEvents.mu.Lock()
		losses := takeCTLossesLocked()
		ctEvents.mu.Unlock()
		recordUsageLossLocked(now, losses)
	}
	appUsage.mu.Unlock()
	s.appUsageFlush(now)
}

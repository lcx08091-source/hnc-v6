package main

import (
	"context"
	"fmt"
	"log"
	"maps"
	"sync"
	"time"
)

// quotaNotifications 只异步发送已写入 alerts.jsonl 的提示。限制同时执行的
// cmd 进程及待处理队列，避免一批设备越线时耗尽进程。队满后合并提示。
type quotaNotifyJob struct {
	quotaAsyncNotif
	run func(context.Context, string, string) error
}

var quotaNotifications struct {
	sync.Mutex
	waiting []quotaNotifyJob
	workers int
	merged  int
}

func dispatchQuotaNotificationsAsync(items []quotaAsyncNotif) {
	fn := getQuotaNotifyExecFn()
	if fn == nil || len(items) == 0 {
		return
	}
	q := &quotaNotifications
	q.Lock()
	defer q.Unlock()
	for _, item := range items {
		if len(q.waiting) >= limitMaxTrackedDevices {
			q.merged++
			continue
		}
		q.waiting = append(q.waiting, quotaNotifyJob{item, fn})
	}
	for q.workers < 2 && q.workers < len(q.waiting) {
		q.workers++
		go quotaNotifyWorker()
	}
}

func quotaNotifyWorker() {
	q := &quotaNotifications
	for {
		q.Lock()
		if len(q.waiting) == 0 {
			q.workers--
			q.waiting = nil
			q.Unlock()
			return
		}
		job := q.waiting[0]
		q.waiting[0] = quotaNotifyJob{}
		q.waiting = q.waiting[1:]
		if q.merged > 0 {
			q.waiting = append(q.waiting, quotaNotifyJob{quotaAsyncNotif{"HNC · 配额", fmt.Sprintf("另有 %d 条配额提醒，详见告警记录", q.merged)}, job.run})
			q.merged = 0
		}
		q.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), quotaNotifyTimeout)
		err := job.run(ctx, job.title, job.body)
		cancel()
		if err != nil {
			log.Printf("limitctl: async quota notification error/timeout: %v", err)
		}
	}
}

// refreshHistoryLocked 保留同一计费周期内已观测的 DPI 合计下限。
// 与防火墙差分单独保存，防止重复累加。日志轮转、短时不可读和重启均不应
// 使已用配额回退。撤销设备合并时必须重新按归属计算，不能沿用原合计。
// 调用方持有 mu。
func (c *limitCtl) refreshHistoryLocked(now, ds, ms time.Time, dayKey, monKey string, want bool) {
	var aliases map[string]string
	aliasFailed := false
	if want {
		current, present, err := cachedMACAliases(c.hncDir)
		aliasFailed = err != nil || !present && c.needsAliasTableLocked()
		if aliasFailed {
			aliases = c.histAliases
		} else {
			aliases = current
		}
	}
	every := limitHistEvery
	// 窗口变短后可能长期没有新流量，不因此加速全月扫描。
	if c.histIssue != "" && c.histIssue != unverifiedPeriod {
		every = time.Minute
	}
	refresh := c.histDayStart != ds.Unix() || c.histMonStart != ms.Unix() ||
		now.Sub(c.histAt) >= every || now.Before(c.histAt)
	if !refresh && (!want || c.histMonKey == monKey && maps.Equal(aliases, c.histAliases) && aliasFailed == (c.histIssue == "aliases_unavailable")) {
		return
	}
	c.histDayStart, c.histMonStart = ds.Unix(), ms.Unix()
	c.histAt, c.histAliases = now, aliases
	c.histRevision++
	if !want {
		c.histDay, c.histMon, c.histMonSplit, c.histOldest, c.histMonKey = nil, nil, nil, 0, ""
		c.histIssue, c.histDayIssue = "", false
		return
	}
	var history policyHistory
	if aliasFailed {
		history = newPolicyHistory()
		history.note("aliases_unavailable", true)
	} else {
		history = readPolicyHistory(context.Background(), c.hncDir, ms, ds, now.Add(time.Second), aliases)
	}
	c.histDay, c.histMonSplit, c.histOldest = history.day, history.month, history.oldest
	c.histIssue, c.histDayIssue = history.issue, history.dayIssue
	c.histMonKey = monKey
	tags := historySources(aliases)
	for mac := range c.policies {
		if !limitSkipMAC(mac) {
			c.devState(mac)
		}
	}
	for mac, s := range c.st.Devices {
		if limitSkipMAC(mac) {
			continue
		}
		u := &s.Usage
		prev := *u
		u.rollover(dayKey, monKey)
		tag := tags[mac]
		if !aliasFailed && (u.HistSources != tag || resolveMACAlias(aliases, mac) != mac) {
			u.HistDay, u.HistMonthRx, u.HistMonthTx = 0, 0, 0
			u.HistDayStart, u.HistMonthStart = 0, 0
			u.HistSources = tag
		}
		u.mergePeriodHistory(history, mac, c.histDayStart, c.histMonStart)
		if u.monthFloorOutside(c.histMonStart) && c.histIssue == "" {
			c.histIssue = unverifiedPeriod
		}
		if prev != *u {
			c.usageDirty = true
		}
	}
	c.histMon = make(map[string]uint64, len(c.histMonSplit))
	for mac, v := range c.histMonSplit {
		c.histMon[mac] = v.RX + v.TX
	}
}

// 旧状态只保留日期标签，无法追溯当时的时区。首次见到同名日期时保留
// 已确认的下限，并从本次起使用本地账期的真实起点核实来源。
func (u *usageAcc) bindHistoryStarts(day, month int64) {
	if u.HistDay != 0 && u.HistDayStart == 0 {
		u.HistDayStart = day
	}
	if (u.HistMonthRx != 0 || u.HistMonthTx != 0) && u.HistMonthStart == 0 {
		u.HistMonthStart = month
	}
}

const unverifiedPeriod = "period_unverified"

// 起点提前时，新窗口包含旧窗口。已核实的旧量仍是可信下限；
// 只有起点推后才可能带入本期以外的记录。调用前已核对日期标签。
func (u *usageAcc) dayFloorOutside(day int64) bool {
	return u.HistDayStart != 0 && u.HistDayStart < day && u.HistDay != 0
}

func (u *usageAcc) monthFloorOutside(month int64) bool {
	return u.HistMonthStart != 0 && u.HistMonthStart < month && (u.HistMonthRx != 0 || u.HistMonthTx != 0)
}

func (c *limitCtl) historyMonthCurrent(key string, start time.Time) bool {
	return c.histMonKey == key && c.histMonStart == start.Unix()
}

// 跨时区后日期标签可能相同，实际覆盖时段却不同。已读到新时段完整记录
// （包括实测零）时按新记录重建。缺失或损坏时保留旧凭据供重试和确认
// 既有限制，不把旧量写进本期的月账、配额判定或告警。
func (u *usageAcc) mergePeriodHistory(h policyHistory, mac string, day, month int64) {
	total, hasDay := h.day[mac]
	if u.dayFloorOutside(day) {
		if hasDay && !h.dayIssue {
			u.HistDay, u.HistDayStart = total, day
		}
	} else if total > u.HistDay {
		u.HistDay, u.HistDayStart = total, day
	} else if total < u.HistDay {
		h.day[mac] = u.HistDay
	}
	split, hasMonth := h.month[mac]
	if u.monthFloorOutside(month) {
		if hasMonth && h.issue == "" {
			u.HistMonthRx, u.HistMonthTx, u.HistMonthStart = split.RX, split.TX, month
		}
	} else if split.RX+split.TX > u.HistMonthRx+u.HistMonthTx {
		u.HistMonthRx, u.HistMonthTx, u.HistMonthStart = split.RX, split.TX, month
	} else if split.RX+split.TX < u.HistMonthRx+u.HistMonthTx {
		h.month[mac] = rxTxPair{u.HistMonthRx, u.HistMonthTx}
	}
	u.bindHistoryStarts(day, month)
}

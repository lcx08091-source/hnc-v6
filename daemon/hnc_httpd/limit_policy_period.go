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
	key := dayKey + "|" + monKey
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
	if c.histIssue != "" {
		every = time.Minute
	}
	refresh := c.histKey != key || now.Sub(c.histAt) >= every || now.Before(c.histAt)
	if !refresh && (!want || c.histMonKey == monKey && maps.Equal(aliases, c.histAliases) && aliasFailed == (c.histIssue == "aliases_unavailable")) {
		return
	}
	c.histKey, c.histAt, c.histAliases = key, now, aliases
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
			u.HistSources = tag
		}
		if total := c.histDay[mac]; total > u.HistDay {
			u.HistDay = total
		} else if total < u.HistDay {
			c.histDay[mac] = u.HistDay
		}
		split := c.histMonSplit[mac]
		if split.RX+split.TX > u.HistMonthRx+u.HistMonthTx {
			u.HistMonthRx, u.HistMonthTx = split.RX, split.TX
		} else if split.RX+split.TX < u.HistMonthRx+u.HistMonthTx {
			c.histMonSplit[mac] = rxTxPair{u.HistMonthRx, u.HistMonthTx}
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

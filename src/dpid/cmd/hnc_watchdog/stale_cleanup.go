package main

import (
	"context"
	"path/filepath"
	"sync"
	"time"
)

// 由主循环推进，无独立轮询。任务最长可能持续数十秒，不能阻塞
// 热点切换、保活和心跳，也不能在守护退出后留下脱管的清理进程。
type staleCleanupJob struct {
	next    time.Time
	retries int
	done    <-chan actionResult
}

func (j *staleCleanupJob) finish(now time.Time, res actionResult) {
	// 条件未就绪、锁忙或命令超时采用两次有界补偿。配置或依赖错误（8）
	// 直接等下一轮维护，避免持续调用已知无法运行的命令。
	if res.err != nil || res.exitCode == 11 || res.exitCode == 14 || res.exitCode == 75 {
		delays := [...]time.Duration{5 * time.Minute, 30 * time.Minute}
		if j.retries < len(delays) {
			j.next = now.Add(delays[j.retries])
			j.retries++
			return
		}
	}
	j.retries = 0
	j.next = now.Add(logRotateInterval)
}

func (j *staleCleanupJob) tick(ctx context.Context, workers *sync.WaitGroup, root string, active bool, now time.Time) {
	if j.done != nil {
		select {
		case res := <-j.done:
			j.done = nil
			j.finish(now, res)
		default:
		}
		return
	}
	if !active || now.Before(j.next) || ctx.Err() != nil {
		return
	}
	done := make(chan actionResult, 1)
	j.done = done
	workers.Go(func() {
		const action = "cleanup_stale_rules"
		run, cancel := context.WithTimeout(ctx, watchdogActionTimeout(action))
		defer cancel()
		started := time.Now()
		// 后台任务不得更新主循环心跳，进程组和输出上限与其他动作一致。
		var result actionResult
		if err := prepareRuleCleanup(root); err != nil {
			result = actionResult{exitCode: 14, err: err}
		} else {
			result = invokeAction(run, root, filepath.Join(root, "bin", "watchdog.sh"), action)
		}
		wdActions.record(action, result.exitCode, result.err, time.Since(started).Seconds()*1000, time.Now())
		done <- result
	})
}

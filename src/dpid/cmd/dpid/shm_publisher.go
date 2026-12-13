package main

import (
	"errors"
	"time"

	"hnc.io/dpid/shm"
)

// 共享内存写入协程独占这个句柄，仅在正常活动周期内重试。
// 快照损坏时不能为重试而持续唤醒空闲的协程。
type shmPublisher struct {
	runDir   string
	writer   *shm.Writer
	retryAt  time.Time
	cooldown time.Duration
}

func (p *shmPublisher) close() error {
	if p.writer == nil {
		return nil
	}
	w := p.writer
	p.writer = nil
	return w.Close()
}

func (p *shmPublisher) flush(now time.Time, sample func(*shm.Writer) error) (bool, error) {
	if now.Before(p.retryAt) {
		return false, nil
	}
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if p.writer == nil {
			p.writer, err = shm.OpenWriter(p.runDir)
			if err != nil {
				break
			}
		}
		err = sample(p.writer)
		if err == nil {
			p.cooldown = 0
			p.retryAt = time.Time{}
			return true, nil
		}
		closeErr := p.close()
		// 移动目录或替换文件会使旧映射失效。
		// 本轮立即尝试重新打开一次，尽量保住待机前的最后一帧。
		if closeErr != nil || !errors.Is(err, shm.ErrSnapshotChanged) {
			err = errors.Join(err, closeErr)
			break
		}
	}
	p.cooldown = min(time.Minute, max(time.Second, p.cooldown*2))
	p.retryAt = now.Add(p.cooldown)
	return false, err
}

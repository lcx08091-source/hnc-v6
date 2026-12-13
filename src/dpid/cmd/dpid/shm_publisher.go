package main

import (
	"errors"
	"time"

	"hnc.io/dpid/shm"
)

// The SHM worker owns this handle. Failed paths are retried from normal activity
// ticks only. A broken snapshot must not keep the radio-idle worker awake.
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
		// A directory move or file replacement invalidates the old mapping.
		// Reopen once on this tick so the last pre-standby frame isn't lost.
		if closeErr != nil || !errors.Is(err, shm.ErrSnapshotChanged) {
			err = errors.Join(err, closeErr)
			break
		}
	}
	p.cooldown = min(time.Minute, max(time.Second, p.cooldown*2))
	p.retryAt = now.Add(p.cooldown)
	return false, err
}

package main

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Native limit changes dispatch one asynchronous IPv6 sync after releasing
// the queue. On slower phones this can still own the queue when the next
// foreground weak-network or SQM change arrives. Only wait for that one live
// generation, outside the Go mutex. Do not change lock recovery or retry any
// mutation. The normal lease protocol is still required afterwards.
func (d *delayChange) awaitQueueSync(ctx context.Context, seconds int) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if d.commandDeadline.IsZero() || d.waitedSync {
		return nil
	}
	// Reserve the usual poll window, the requested operation, reaping and
	// a rollback plus mark removal. Do not shrink those budgets.
	reserve := dpTCLockMaxRounds*dpLockPollInterval +
		time.Duration(seconds+2+delayCommandSeconds+2+execTimeoutSec+2)*time.Second
	extra := min(6*time.Second, time.Until(d.commandDeadline)-reserve)
	if extra <= 0 {
		return nil
	}
	lock, err := pinDPLock(filepath.Join(d.dir, "run", "tc_action.lock"))
	if err != nil {
		return nil
	}
	defer lock.Close()
	owner, err := lock.record("owner")
	if err != nil || owner.info == nil {
		return nil
	}
	fields := strings.Fields(owner.line)
	if len(fields) != 3 || fields[1] != "v6_sync" || !dpHolderAlive(owner.line) {
		return nil
	}
	ts, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || ts <= 0 || strconv.FormatInt(ts, 10) != fields[2] {
		return nil
	}
	d.waitedSync = true
	end := time.NewTimer(extra)
	defer end.Stop()
	tick := time.NewTicker(3 * dpLockPollInterval)
	defer tick.Stop()
	for lock.current() && lock.matches("owner", owner) && dpHolderAlive(owner.line) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-end.C:
			return nil
		case <-tick.C:
		}
	}
	return ctx.Err()
}

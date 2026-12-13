package main

import (
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 策略时钟只做有界的文件检查。不启用新功能，不另建常驻定时器。
// 确有交接或台账时才允许至多一个可回收任务，避免卡住正常限速执法。
type tun0CleanupQueue struct {
	next time.Time
	wait time.Duration
	done <-chan error
}

const tun0RetryMin = 15 * time.Second

func (q *tun0CleanupQueue) finish() {
	if q.done != nil {
		<-q.done
		q.done = nil
	}
}

func (q *tun0CleanupQueue) poll(dir string, stop <-chan struct{}, now time.Time) {
	if dir == "" || now.Before(q.next) || limitSyncStopped(stop) {
		return
	}
	if q.done != nil {
		select {
		case err := <-q.done:
			q.done = nil
			if err != nil {
				q.wait = min(max(q.wait*2, tun0RetryMin), 5*time.Minute)
				q.next = now.Add(q.wait)
				return
			}
			q.wait = 0
		default:
			return
		}
	}
	q.next = now.Add(tun0RetryMin)
	if !tun0CleanupNeeded(dir) {
		return
	}
	done := make(chan error, 1)
	q.done = done
	go func() {
		err := retryTun0Cleanup(dir, stop)
		if err != nil {
			log.Printf("VPN cleanup deferred: %v", err)
		}
		done <- err
	}()
}

func tun0Retired(dir string) (bool, error) {
	if _, err := os.Lstat(filepath.Join(dir, "data", "hnc.paused")); !os.IsNotExist(err) {
		return false, nil
	}
	// API 在 shell 退出后立即接手，后台只接管超出正常交接窗口的待办。
	if st, err := os.Lstat(filepath.Join(dir, "run", tun0CleanupName)); err == nil {
		return time.Since(st.ModTime()) >= tun0RetryMin, nil
	} else if !os.IsNotExist(err) {
		return false, err
	}
	ledger, err := os.Lstat(filepath.Join(dir, "run", tun0OwnershipName))
	if os.IsNotExist(err) || cleanupRulesSuppressed(dir) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// 只有晚于台账的明确 PENDING 才表示热点已退，缺失或未就绪的快照不作数。
	state, st := readOffloadSnapshot(filepath.Join(dir, "run", "hnc_state"), 128)
	if st != nil && strings.TrimSpace(string(state)) == "PENDING" && st.ModTime().After(ledger.ModTime()) && time.Since(st.ModTime()) >= tun0RetryMin {
		return true, nil
	}
	if v6LiveInterfacesFn == nil {
		return false, errors.New("tun0: missing interface reader")
	}
	ifs, err := v6LiveInterfacesFn()
	if err != nil {
		return false, err
	}
	if len(ifs) == 0 {
		return false, errors.New("tun0: empty interface snapshot")
	}
	for _, iface := range ifs {
		if iface.Flags&net.FlagUp != 0 && isVPNIface(iface.Name) {
			return false, nil
		}
	}
	return true, nil
}

func retryTun0Cleanup(dir string, stop <-chan struct{}) error {
	if limitSyncStopped(stop) {
		return nil
	}
	if ready, err := tun0Retired(dir); err != nil || !ready {
		return err
	}
	release, err := acquireNativeDataplaneLock(dir, "retry_tun0")
	if err != nil {
		return err
	}
	defer release()
	// 等锁期间可能已经重新连接 VPN，或用户主动完成了同一轮清理。
	if limitSyncStopped(stop) {
		return nil
	}
	if ready, err := tun0Retired(dir); err != nil || !ready {
		return err
	}
	if limitSyncStopped(stop) {
		return nil
	}
	return finishTun0CleanupLocked(dir)
}

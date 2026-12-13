package main

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// 限速与 QoS 共用通知，独立执行并分别传播失败，避免一个脚本失败掩盖另一个结果。
var runAppScriptFn = func(path string) error {
	return runBoundedShellScript(restoreScriptTimeout, path)
}

func appApplyOnce(script string) error {
	if hotspotIdleFn() {
		return errors.New("hotspot is inactive")
	}
	iface := ""
	if st := appQosStateFn(); st.kind == stateActive {
		iface = st.iface
	}
	return errors.Join(runAppScriptFn(script), appQosTick(iface))
}

type appLimitRetry struct {
	lastFailure time.Time
	delay       time.Duration
}

func (r *appLimitRetry) remaining(now time.Time) time.Duration {
	if r.delay == 0 || now.Before(r.lastFailure) {
		return 0
	}
	return max(r.delay-now.Sub(r.lastFailure), 0)
}

func (r *appLimitRetry) fail(now time.Time, err error) {
	r.lastFailure = now
	r.delay = min(max(appLimitDirtyPollFast, r.delay*2), appLimitApplyEvery)
	logf("WARN: app limit/QoS synchronization failed, retry in %s: %v", r.delay, err)
}

// 将当前通知原子领取到独立路径。下发过程中写入的新通知不会随旧通知一起删除。
// 进程中断遗留的 .applying 也代表一次未确认的更新，在下一轮重放。
func claimAppLimitNotification(dirty string) (bool, error) {
	for _, path := range []string{dirty, dirty + ".applying"} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return false, err
		}
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("invalid app limit marker: %s", path)
		}
		if path == dirty {
			if err := os.Rename(path, path+".applying"); err != nil {
				return false, err
			}
		}
		return true, nil
	}
	return false, nil
}

func retainAppLimitNotification(dirty string) error {
	// 不覆盖新一轮配置通知；旧标记有可能正在被生产者原子替换。
	f, err := os.OpenFile(dirty, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0644)
	if os.IsExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func (r *appLimitRetry) step(script, dirty, dataPath, runPath string, lastApply *time.Time) bool {
	if hotspotIdleFn() {
		return false
	}
	now := nowFn()
	if cleanupRulesMarkerActive(runPath, now) {
		return false
	}
	if appQueuesUnavailable(runPath, now) {
		return false
	}
	if r.remaining(now) > 0 {
		return true
	}
	claimed, err := claimAppLimitNotification(dirty)
	if err != nil {
		r.fail(now, err)
		return true
	}
	hasWork := appLimitHasWork(dataPath, runPath)
	due := lastApply == nil || lastApply.IsZero() || now.Sub(*lastApply) >= appLimitApplyEvery || now.Before(*lastApply)
	if !claimed && r.delay == 0 && !(hasWork && due) {
		return hasWork
	}
	err = appApplyOnce(script)
	if err == nil && claimed {
		if removeErr := os.Remove(dirty + ".applying"); removeErr != nil && !os.IsNotExist(removeErr) {
			err = removeErr
		}
	}
	if err != nil {
		r.fail(nowFn(), errors.Join(err, retainAppLimitNotification(dirty)))
		return true
	}
	*r = appLimitRetry{}
	if lastApply != nil {
		*lastApply = nowFn()
	}
	return appLimitHasWork(dataPath, runPath)
}

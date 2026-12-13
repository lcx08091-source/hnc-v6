package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
)

var watchdogRuntimeDir = hncDir
var errRuntimeSwitchBusy = errors.New("runtime publication lock busy")

// 这两个目录只在运行树替换或恢复窗口存在。异常链接及不可读的现场同样
// 不能当作正常版本。沿用原有心跳及巡检入口，不增加后台轮询任务。
func runtimeSwitchPending() string {
	for _, marker := range [...]string{"/.hnc-sync-v1", "/.rollback-runtime"} {
		if _, err := os.Lstat(watchdogRuntimeDir + marker); !os.IsNotExist(err) {
			return marker
		}
	}
	return ""
}

// 只在启动子进程时借用共享锁，覆盖阶段检查到 exec 的空窗。同步脚本持有
// 同文件的独占锁。未提供 flock 的旧环境使用脚本的同名目录锁及 PID 标记。
func withRuntimeLaunchGuard(start func() error) error {
	if watchdogShouldStop() {
		return context.Canceled
	}
	lock := watchdogRuntimeDir + "/run/.rollback-guard"
	f, err := os.OpenFile(lock+".fd", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer f.Close()
		info, statErr := f.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("unsafe runtime publication lock %s.fd", lock)
		}
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return errRuntimeSwitchBusy
			}
			return fmt.Errorf("runtime publication lock: %w", err)
		}
		if _, err = os.Lstat(lock); !os.IsNotExist(err) {
			return errRuntimeSwitchBusy
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("open runtime publication lock: %w", err)
	} else {
		if err = os.Mkdir(lock, 0700); err != nil {
			if os.IsExist(err) {
				return errRuntimeSwitchBusy
			}
			return fmt.Errorf("create runtime guard: %w", err)
		}
		dir, err := os.Lstat(lock)
		if err != nil || !dir.IsDir() {
			return fmt.Errorf("unsafe runtime guard %s", lock)
		}
		lease := fmt.Sprintf("%s/pid.%d", lock, os.Getpid())
		marker, err := os.OpenFile(lease, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		defer func() {
			if live, e := os.Lstat(lock); e != nil || !os.SameFile(dir, live) {
				return
			}
			if marker != nil {
				if e := os.Remove(lease); e != nil {
					logf("cannot remove runtime guard owner: %v", e)
					return
				}
			}
			if e := os.Remove(lock); e != nil {
				logf("cannot release runtime guard: %v", e)
			}
		}()
		if err != nil {
			return fmt.Errorf("create runtime guard owner: %w", err)
		}
		if err = marker.Close(); err != nil {
			return fmt.Errorf("close runtime guard owner: %w", err)
		}
	}
	if watchdogShouldStop() {
		return context.Canceled
	}
	return start()
}

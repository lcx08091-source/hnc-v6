package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The pidfile is an observation shared with service.sh. It can be written
// by the launcher, removed by cleanup or stale after a crash. The stable
// runtime directory itself is not a cleanup target while HNC is installed.
// Holding its open description avoids a delete/recreate race on lockfiles.
// The kernel releases it on exit, including SIGKILL; exec does not inherit it.
var instance struct {
	sync.Mutex
	root    *os.File
	pidPath string
	run     os.FileInfo
}

func acquireLock() bool {
	instance.Lock()
	defer instance.Unlock()
	if instance.root != nil {
		return false
	}
	root, err := os.OpenFile(watchdogRuntimeDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		logf("watchdog runtime: %v", err)
		return false
	}
	defer func() {
		if instance.root != root {
			_ = root.Close()
		}
	}()
	if err = syscall.Flock(int(root.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		logf("cannot own watchdog runtime: %v", err)
		return false
	}
	opened, err := root.Stat()
	current, curErr := os.Lstat(watchdogRuntimeDir)
	if err != nil || curErr != nil || !os.SameFile(opened, current) {
		logf("watchdog runtime replaced during launch")
		return false
	}
	run := filepath.Join(watchdogRuntimeDir, "run")
	if err = os.Mkdir(run, 0755); err != nil && !os.IsExist(err) {
		logf("watchdog run: %v", err)
		return false
	}
	info, err := os.Lstat(run)
	if err != nil || !info.IsDir() {
		logf("unsafe watchdog run directory")
		return false
	}
	pidPath := filepath.Join(run, "watchdog.pid")
	if err = publishWDNumber(pidPath, int64(os.Getpid())); err != nil {
		logf("watchdog pid: %v", err)
		return false
	}
	instance.root = root
	instance.pidPath = pidPath
	instance.run = info
	clearPassiveMarker(run)
	return true
}

// The passive window belongs to this watchdog instance only.
func clearPassiveMarker(run string) {
	path := filepath.Join(run, "watchdog_passive.marker")
	if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() {
		if err := os.Remove(path); err != nil {
			logf("clear passive marker: %v", err)
		}
	}
}

func releaseLock() {
	instance.Lock()
	defer instance.Unlock()
	if instance.root == nil {
		return
	}
	if instanceCurrentLocked() {
		clearPassiveMarker(filepath.Dir(instance.pidPath))
		clearOwnedPID(instance.pidPath, os.Getpid())
	}
	_ = instance.root.Close()
	instance.root = nil
	instance.pidPath = ""
	instance.run = nil
}

func instanceCurrentLocked() bool {
	held, err := instance.root.Stat()
	root, rootErr := os.Lstat(watchdogRuntimeDir)
	run, runErr := os.Lstat(filepath.Dir(instance.pidPath))
	return err == nil && rootErr == nil && runErr == nil && os.SameFile(held, root) && os.SameFile(instance.run, run)
}

// The outer launcher can write the losing PID after the winning process
// acquired the lease. Repair only while we still own this exact runtime.
func publishHeartbeat() error {
	instance.Lock()
	defer instance.Unlock()
	if instance.root != nil {
		if !instanceCurrentLocked() {
			cancelWatchdog()
			return errors.New("watchdog runtime directory changed")
		}
		pid := os.Getpid()
		b, err := readWDFile(instance.pidPath, 32)
		if err != nil || strings.TrimSpace(string(b)) != strconv.Itoa(pid) {
			if err := publishWDNumber(instance.pidPath, int64(pid)); err != nil {
				return err
			}
		}
	}
	return publishWDNumber(wdHeartbeatPath, time.Now().Unix())
}

func checkRuntimeTarget(path string) error {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("unsafe runtime file: %s", filepath.Base(path))
	}
	return nil
}

func publishWDNumber(path string, n int64) error {
	if err := checkRuntimeTarget(path); err != nil {
		return err
	}
	return wdWriteAtomic(path, []byte(strconv.FormatInt(n, 10)), 0644)
}

func clearOwnedPID(path string, pid int) {
	if b, err := readWDFile(path, 32); err == nil && strings.TrimSpace(string(b)) == strconv.Itoa(pid) {
		_ = os.Remove(path)
	}
}

func openWDLog(path string, flags int) (*os.File, error) {
	if err := checkRuntimeTarget(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0644)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("unsafe log file")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Nlink != 1 {
		_ = f.Close()
		return nil, errors.New("linked log file")
	}
	return f, nil
}

// Managed daemons outlive a watchdog restart. Reap them on ordinary exit,
// without waiting on a healthy daemon during supervisor shutdown.
func reapDaemon(cmd *exec.Cmd, pidFile string) {
	_ = cmd.Wait()
	spawnedProcsMu.Lock()
	if spawnedProcs[pidFile] == cmd.Process {
		if !workerOwnsPID(cmd.Path, pidFile) {
			clearOwnedPID(pidFile, cmd.Process.Pid)
		}
		delete(spawnedProcs, pidFile)
	}
	spawnedProcsMu.Unlock()
	forgetProtectedPID(cmd.Process.Pid)
}

// Give transient helpers a chance to process CommandContext cancellation,
// kill their own groups, drain files and Wait before dropping the lease.
func stopWatchdogWorkers(workers *sync.WaitGroup) {
	cancelWatchdog()
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		logf("watchdog helpers did not stop within shutdown budget")
	}
}

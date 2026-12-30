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

// PID 文件供 ./service.sh 等读取。启动器可能写入它，
// 清理时可能删除它，崩溃后也可能留下旧值。
// HNC 安装期间，清理操作会保留运行根目录。
// 锁住已打开的目录，避免锁文件被删后重建导致多个实例同时持锁。
// 即使进程被 SIGKILL 终止，内核也会释放锁。exec 不继承该描述符。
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

// 被动等待期只对当前看门狗实例有效。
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

// 一个进程取得锁后，外层启动器仍可能写入竞争失败者的 PID。
// 仅在仍持有原运行目录的锁且目录未被替换时修正。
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

// 看门狗重启时受管守护进程可以继续运行。它们自行退出时才回收，
// 看门狗停机时不等待仍在正常运行的守护进程。
func reapDaemon(cmd *exec.Cmd, pidFile string) {
	_ = cmd.Wait()
	spawnedProcsMu.Lock()
	if spawnedProcs[pidFile] == cmd.Process {
		if !workerOwnsPID(cmd.Path, pidFile) {
			clearOwnedPID(pidFile, cmd.Process.Pid)
		}
		delete(spawnedProcs, pidFile)
		// 只为本次仍在跟踪的退出唤醒巡检，沿用事件合并和各服务的重启冷却。
		// 服务交接、停机以及已被新实例替代的旧进程均不能触发恢复。
		if !watchdogShouldStop() {
			wakeMain()
		}
	}
	spawnedProcsMu.Unlock()
	forgetProtectedPID(cmd.Process.Pid)
}

// 释放锁前，给短时任务留出响应 CommandContext 取消的时间，
// 以便终止各自的进程组、读完输出并调用 Wait 回收子进程。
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

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/procfind"
	"hnc.io/dpid/runfs"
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

// 与 ./bin/hnc_rollback.sh 约定 pid.<十进制 PID> 内保存 /proc/<pid>/stat 第 22 字段。
// 旧空文件仍有效，但不能仅凭 PID 的年龄推测进程已经退出。
func runtimeOwnerStart(pid string) (string, error) {
	raw, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return "", err
	}
	stat := string(raw)
	_, _, _, ticks, ok := procfind.StatFields(stat)
	start := strconv.FormatUint(ticks, 10)
	if !ok || len(start) > 19 {
		return "", errRuntimeSwitchBusy
	}
	switch stat[strings.LastIndexByte(stat, ')')+2] {
	case 'Z', 'X', 'x':
		return "", os.ErrNotExist
	}
	return start + "\n", nil
}

func guardSameDir(dir *os.Root) bool {
	held, err := dir.Stat(".")
	if err != nil {
		return false
	}
	now, err := os.Lstat(dir.Name())
	return err == nil && now.IsDir() && os.SameFile(held, now)
}

// 只检查至多两项。包含陌生文件、多个属主或正在初始化的目录一律保留。
func guardOwner(dir *os.Root) (string, bool) {
	f, err := dir.Open(".")
	if err != nil {
		return "", false
	}
	defer f.Close()
	names, err := f.Readdirnames(2)
	if err != nil && err != io.EOF {
		return "", false
	}
	if len(names) == 0 {
		return "", true
	}
	if len(names) != 1 {
		return "", false
	}
	return names[0], true
}

func staleRuntimeOwner(dir *os.Root, name string) bool {
	pid, ok := strings.CutPrefix(name, "pid.")
	n, err := strconv.ParseInt(pid, 10, 32)
	if !ok || err != nil || n <= 0 || strconv.FormatInt(n, 10) != pid {
		return false
	}
	owner, err := dir.Lstat(name)
	if err != nil || !runfs.ValidRegular(owner) || owner.Size() > 20 {
		return false
	}
	path := dir.Name() + "/" + name
	b, err := runfs.ReadRegularTail(path, owner, 20)
	if err != nil {
		return false
	}
	if len(b) > 0 {
		stamp, err := strconv.ParseUint(strings.TrimSuffix(string(b), "\n"), 10, 64)
		if err != nil || strconv.FormatUint(stamp, 10)+"\n" != string(b) {
			return false
		}
	}
	current, err := runtimeOwnerStart(pid)
	if os.IsNotExist(err) {
		// /proc 本身不可用时不能认定持有者已死。
		if _, err = os.Stat("/proc/self/stat"); err != nil {
			return false
		}
	} else if err != nil || len(b) == 0 || current == string(b) {
		return false
	}
	return guardSameDir(dir) && runfs.StillSource(path, owner)
}

// 绑定原目录再删除相对路径，防止延迟回收误删同名新目录的登记。
// 并发清理者只有成功移除旧登记的一方可以继续，最终许可仍由 mkdir 或 flock 决定。
func clearRuntimeGuard(lock string) bool {
	st, err := os.Lstat(lock)
	if os.IsNotExist(err) {
		return true
	}
	if err != nil || !st.IsDir() {
		return false
	}
	dir, err := os.OpenRoot(lock)
	if err != nil {
		return false
	}
	defer dir.Close()
	held, err := dir.Stat(".")
	if err != nil || !os.SameFile(st, held) {
		return false
	}
	name, ok := guardOwner(dir)
	if !ok {
		return false
	}
	if name == "" {
		if time.Now().Unix()-held.ModTime().Unix() < 5 {
			return false
		}
	} else if !staleRuntimeOwner(dir, name) || dir.Remove(name) != nil {
		return false
	}
	return guardSameDir(dir) && syscall.Rmdir(lock) == nil
}

func takeRuntimeDirectory(lock string) (func(), error) {
	pid := strconv.Itoa(os.Getpid())
	start, err := runtimeOwnerStart(pid)
	if err != nil {
		return nil, fmt.Errorf("read guard owner: %w", err)
	}
	if err = os.Mkdir(lock, 0700); err != nil {
		if !os.IsExist(err) {
			return nil, fmt.Errorf("create runtime guard: %w", err)
		}
		if !clearRuntimeGuard(lock) || os.Mkdir(lock, 0700) != nil {
			return nil, errRuntimeSwitchBusy
		}
	}
	dir, err := os.OpenRoot(lock)
	if err != nil {
		return nil, errRuntimeSwitchBusy
	}
	name := "pid." + pid
	if !guardSameDir(dir) {
		dir.Close()
		return nil, errRuntimeSwitchBusy
	}
	marker, err := dir.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		dir.Close()
		return nil, errRuntimeSwitchBusy
	}
	_, writeErr := marker.WriteString(start)
	owner, statErr := marker.Stat()
	closeErr := marker.Close()
	release := func() {
		defer dir.Close()
		if !guardSameDir(dir) || !runfs.StillSource(lock+"/"+name, owner) {
			return
		}
		if err := dir.Remove(name); err != nil {
			logf("cannot remove runtime guard owner: %v", err)
			return
		}
		if guardSameDir(dir) {
			if err := syscall.Rmdir(lock); err != nil {
				logf("cannot release runtime guard: %v", err)
			}
		}
	}
	if err := errors.Join(writeErr, statErr, closeErr); err != nil {
		release()
		return nil, fmt.Errorf("register runtime guard owner: %w", err)
	}
	// 与文件锁的首次建立互相复核，后到的一侧必须退让。
	only, ok := guardOwner(dir)
	if _, err = os.Lstat(lock + ".fd"); !os.IsNotExist(err) || !ok || only != name ||
		!guardSameDir(dir) || !runfs.StillSource(lock+"/"+name, owner) {
		release()
		return nil, errRuntimeSwitchBusy
	}
	return release, nil
}

// 共享文件锁或旧系统的独占目录锁均覆盖切换复核到 exec 的整个窗口。
func withRuntimeLaunchGuard(start func() error) error {
	if watchdogShouldStop() {
		return context.Canceled
	}
	lock := watchdogRuntimeDir + "/run/.rollback-guard"
	f, err := os.OpenFile(lock+".fd", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer f.Close()
		info, statErr := f.Stat()
		if statErr != nil || !runfs.ValidRegular(info) {
			return fmt.Errorf("unsafe runtime publication lock %s.fd", lock)
		}
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return errRuntimeSwitchBusy
			}
			return fmt.Errorf("runtime publication lock: %w", err)
		}
		if !clearRuntimeGuard(lock) || !runfs.StillSource(lock+".fd", info) {
			return errRuntimeSwitchBusy
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("open runtime publication lock: %w", err)
	} else {
		release, err := takeRuntimeDirectory(lock)
		if err != nil {
			return err
		}
		defer release()
	}
	if watchdogShouldStop() {
		return context.Canceled
	}
	return start()
}

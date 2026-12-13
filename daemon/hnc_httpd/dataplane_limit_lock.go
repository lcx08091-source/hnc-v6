package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dpLockPollInterval = 25 * time.Millisecond
	dpTCLockMaxRounds  = 120
	dpTCLockStaleSec   = 25
)

var nativeDPLockMu sync.Mutex

// 用打开的目录固定本代锁。路径被改名并重新创建后，旧持有者不能删除新目录内的文件，
// 即使操作名、PID 和秒级时间戳完全相同。只清理协议定义的文件，不递归删除目录。
type pinnedDPLock struct {
	*os.Root
	id os.FileInfo
}

func pinDPLock(path string) (pinnedDPLock, error) {
	id, err := os.Lstat(path)
	if err != nil {
		return pinnedDPLock{}, err
	}
	if !id.IsDir() {
		return pinnedDPLock{}, errors.New("dataplane lock is not a directory")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return pinnedDPLock{}, err
	}
	current, err := r.Stat(".")
	if err != nil || !os.SameFile(id, current) {
		r.Close()
		return pinnedDPLock{}, errors.New("dataplane lock generation changed")
	}
	return pinnedDPLock{r, id}, nil
}

func (l pinnedDPLock) current() bool {
	info, err := os.Lstat(l.Name())
	return err == nil && os.SameFile(l.id, info)
}

func (l pinnedDPLock) readOwner(name string) (string, error) {
	info, err := l.Lstat(name)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 512 {
		return "", errors.New("invalid dataplane owner file")
	}
	b, err := l.ReadFile(name)
	return string(b), err
}

func (l pinnedDPLock) storeOwner(line string) error {
	f, err := l.OpenFile("owner", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(line)
	return errors.Join(err, f.Close())
}

func (l pinnedDPLock) release(line string) bool {
	got, err := l.readOwner("owner")
	if err != nil || got != line || !l.current() {
		return false
	}
	if err = l.Remove("owner"); err != nil {
		return false
	}
	return l.current() && os.Remove(l.Name()) == nil
}

func dpHolderAlive(owner string) bool {
	fields := strings.Fields(owner)
	if len(fields) == 0 {
		return false
	}
	pid, err := strconv.Atoi(fields[0])
	return err == nil && pid > 0 && dpPidAlive(pid)
}

func tryReclaimStaleGateDir(path string) {
	l, err := pinDPLock(path)
	if err != nil {
		return
	}
	defer l.Close()
	before, err := l.readOwner("pid")
	if err != nil || dpHolderAlive(before) || (strings.TrimSpace(before) == "" && time.Since(l.id.ModTime()) < 5*time.Second) {
		return
	}
	guard := path + ".reclaim" // 与 hnc_lock.sh 使用同一互斥目录。
	if os.Mkdir(guard, 0700) != nil {
		return
	}
	defer os.Remove(guard)
	after, err := l.readOwner("pid")
	if err != nil || after != before || !l.current() || dpHolderAlive(after) {
		return
	}
	_ = l.Remove("depth")
	_ = l.Remove("pid")
	if l.current() {
		_ = os.Remove(path)
	}
}

func reapOldClaim(path string) {
	claim, err := pinDPLock(path)
	if err != nil {
		return
	}
	defer claim.Close()
	if time.Since(claim.id.ModTime()) < dpTCLockStaleSec*time.Second {
		return
	}
	before, err := claim.readOwner("owner")
	if err != nil || dpHolderAlive(before) || !claim.current() {
		return
	}
	after, err := claim.readOwner("owner")
	if err != nil || after != before || dpHolderAlive(after) {
		return
	}
	_ = claim.Remove("owner")
	if claim.current() {
		_ = os.Remove(path)
	}
}

func tryReclaimTCActionLock(path string) bool {
	l, err := pinDPLock(path)
	if err != nil {
		return false
	}
	defer l.Close()
	before, err := l.readOwner("owner")
	if err != nil || dpHolderAlive(before) {
		return false
	}
	since := l.id.ModTime().Unix()
	if fields := strings.Fields(before); len(fields) >= 3 {
		if ts, e := strconv.ParseInt(fields[2], 10, 64); e == nil && ts > 0 {
			since = ts
		}
	}
	if time.Now().Unix()-since < dpTCLockStaleSec {
		return false
	}

	// mkdir 会改变父目录的 mtime，故使用先前保存的时间并重新检查 inode、owner 和存活性。
	claimPath := filepath.Join(path, "reclaim")
	if !l.current() {
		return false
	}
	if err := l.Mkdir("reclaim", 0700); err != nil {
		if os.IsExist(err) && l.current() {
			reapOldClaim(claimPath)
		}
		return false
	}
	if !l.current() {
		_ = l.Remove("reclaim")
		return false
	}
	claim, err := pinDPLock(claimPath)
	if err != nil {
		return false
	}
	defer claim.Close()
	line := strconv.Itoa(os.Getpid()) + "\n"
	if err := claim.storeOwner(line); err != nil {
		_ = l.Remove("reclaim")
		return false
	}
	after, err := l.readOwner("owner")
	if err != nil || after != before || dpHolderAlive(after) || !l.current() {
		claim.release(line)
		return false
	}
	// 持 reclaim 时先隔离整代死锁。若先删除 reclaim，另一个等待者可能在
	// rmdir 之前再次创建它，留下空 owner 目录并阻塞全部请求 25 秒。
	stale := fmt.Sprintf("%s.stale.%d.%d", path, os.Getpid(), time.Now().UnixNano())
	if _, err := os.Lstat(stale); !os.IsNotExist(err) || !claim.current() || !l.current() || os.Rename(path, stale) != nil {
		claim.release(line)
		return false
	}
	frozen, err := os.Lstat(stale)
	if err != nil || !os.SameFile(l.id, frozen) {
		return false
	}
	if claim.Remove("owner") != nil || l.Remove("reclaim") != nil || l.Remove("owner") != nil {
		return false
	}
	return finishReclaimedTC(l, stale)
}

// 另一进程可能刚用旧目录句柄执行 mkdirat("reclaim")，随后发现已换代而退出。
// 只处理本次刚隔离的旧目录及空的并发 claim，绝不清理其他代次或未知内容。
func finishReclaimedTC(l pinnedDPLock, stale string) bool {
	for round := 0; round < dpTCLockMaxRounds; round++ {
		frozen, err := os.Lstat(stale)
		if err != nil || !os.SameFile(l.id, frozen) {
			return false
		}
		if err := os.Remove(stale); err == nil {
			return true
		} else if !os.IsExist(err) {
			return false
		}
		d, err := l.Open(".")
		if err != nil {
			return false
		}
		names, readErr := d.ReadDir(-1)
		d.Close()
		if readErr != nil {
			return false
		}
		if len(names) == 0 {
			continue
		}
		if len(names) != 1 || names[0].Name() != "reclaim" || !names[0].IsDir() {
			return false
		}
		if err := l.Remove("reclaim"); err != nil && !os.IsNotExist(err) {
			return false
		}
	}
	return false
}

// 原生变更与 tc_manager/app_qos/app_limits 共享 pid op epoch 协议。
// 活进程不因执行耗时超过旧租期而丢锁；锁等待与同进程排队合计最多约 3 秒。
func acquireNativeDataplaneLock(dir, op string) (func(), error) {
	lease, err := acquireNativeDataplaneLease(dir, op)
	if err != nil {
		return nil, err
	}
	return lease.release, nil
}

// 多阶段写入核对目录代次和持有者。某个环节失去锁后，旧事务不能再改下一跳或回滚新写者。
type nativeDPLease struct {
	current func() bool
	release func()
}

func acquireNativeDataplaneLease(dir, op string) (*nativeDPLease, error) {
	if strings.TrimSpace(dir) == "" {
		return &nativeDPLease{current: func() bool { return true }, release: func() {}}, nil
	}
	if strings.TrimSpace(op) == "" {
		op = "native_dp"
	}
	if len(op) > 128 || len(strings.Fields(op)) != 1 || strings.ContainsAny(op, "\t\r\n") {
		return nil, errors.New("invalid tc operation")
	}
	run := filepath.Join(dir, "run")
	if err := os.MkdirAll(run, 0755); err != nil {
		return nil, err
	}
	gate := filepath.Join(run, "lock", "gate")
	lock := filepath.Join(run, "tc_action.lock")
	busy := errors.New("native dataplane: lock busy timeout")
	round := 0
	for !nativeDPLockMu.TryLock() {
		if round >= dpTCLockMaxRounds {
			return nil, busy
		}
		time.Sleep(dpLockPollInterval)
		round++
	}
	acquired := false
	defer func() {
		if !acquired {
			nativeDPLockMu.Unlock()
		}
	}()
	for ; round < dpTCLockMaxRounds; round++ {
		if _, err := os.Lstat(gate); !os.IsNotExist(err) {
			if err != nil {
				return nil, err
			}
			if round >= 40 && (round-40)%10 == 0 {
				tryReclaimStaleGateDir(gate)
			}
			time.Sleep(dpLockPollInterval)
			continue
		}
		if err := os.Mkdir(lock, 0755); err != nil {
			if !os.IsExist(err) {
				return nil, err
			}
			if !tryReclaimTCActionLock(lock) {
				time.Sleep(dpLockPollInterval)
			}
			continue
		}
		l, err := pinDPLock(lock)
		if err != nil {
			return nil, err
		}
		line := fmt.Sprintf("%d %s %d\n", os.Getpid(), op, time.Now().Unix())
		if err := l.storeOwner(line); err != nil {
			if l.current() {
				_ = os.Remove(lock)
			}
			l.Close()
			return nil, err
		}
		// mkdir 与写入 owner 之间 gate 可能已经切换，再检查一次。
		if _, err := os.Lstat(gate); !os.IsNotExist(err) || !l.current() {
			l.release(line)
			l.Close()
			if err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			time.Sleep(dpLockPollInterval)
			continue
		}
		acquired = true
		return &nativeDPLease{
			current: func() bool {
				got, err := l.readOwner("owner")
				return err == nil && got == line && l.current()
			},
			release: sync.OnceFunc(func() {
				l.release(line)
				l.Close()
				nativeDPLockMu.Unlock()
			}),
		}, nil
	}
	return nil, busy
}

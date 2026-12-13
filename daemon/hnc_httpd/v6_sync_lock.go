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

// 与 ./bin/v6_sync.sh 共用目录锁。原生单次恢复有可能超过 60 秒，
// 存活的 PID 不能仅凭时间回收。目录代次和 pid 内容都相同才允许释放。
func sameV6LockDir(root *os.Root, path string) bool {
	got, err := root.Stat(".")
	if err != nil {
		return false
	}
	current, err := os.Lstat(path)
	return err == nil && current.IsDir() && os.SameFile(current, got)
}

func v6SyncHolder(root *os.Root, name string) (string, bool) {
	b, err := root.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return "", true
	}
	return strings.TrimSpace(string(b)), err == nil
}

func v6SyncStale(root *os.Root, pid string) bool {
	if p, err := strconv.Atoi(pid); err == nil && p > 0 {
		return !dpPidAlive(p)
	}
	st, err := root.Stat(".")
	return err == nil && time.Since(st.ModTime()) >= 5*time.Second
}

func reclaimV6SyncLock(path string) bool {
	root, err := os.OpenRoot(path)
	if err != nil {
		return false
	}
	defer root.Close()
	owner, ok := v6SyncHolder(root, "pid")
	if !ok || !v6SyncStale(root, owner) || !sameV6LockDir(root, path) {
		return false
	}
	if err := root.Mkdir("reclaim", 0700); err != nil {
		// 上一位回收者可能在登记之后意外退出。
		if !errors.Is(err, os.ErrExist) {
			return false
		}
		st, err := root.Stat("reclaim")
		if err != nil || time.Since(st.ModTime()) < 25*time.Second {
			return false
		}
		holder, ok := v6SyncHolder(root, "reclaim/owner")
		if !ok {
			return false
		}
		if p, _ := strconv.Atoi(holder); p > 0 && dpPidAlive(p) {
			return false
		}
		latest, err := root.Stat("reclaim")
		if err != nil || !os.SameFile(st, latest) || !st.ModTime().Equal(latest.ModTime()) {
			return false
		}
		if err := root.Remove("reclaim/owner"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false
		}
		if root.Remove("reclaim") != nil || root.Mkdir("reclaim", 0700) != nil {
			return false
		}
	}
	grave := ""
	defer func() {
		if grave != "" {
			_ = os.Remove(grave)
		}
	}()
	defer root.Remove("reclaim")
	self := strconv.Itoa(os.Getpid())
	if root.WriteFile("reclaim/owner", []byte(self+"\n"), 0600) != nil {
		return false
	}
	defer root.Remove("reclaim/owner")
	current, ok := v6SyncHolder(root, "pid")
	if !ok || current != owner || !sameV6LockDir(root, path) {
		return false
	}
	if p, _ := strconv.Atoi(current); p > 0 && dpPidAlive(p) {
		return false
	}
	// 不先解除回收锁，防止另一个观察到旧 pid 的写者在清理中途进入。
	target := fmt.Sprintf("%s.stale.%s.%d", path, self, time.Now().UnixNano())
	if os.Rename(path, target) != nil {
		return false
	}
	grave = target
	if err := root.Remove("pid"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false
	}
	return true
}

func acquireV6SyncLock(hncDir string) (func(), error) {
	hncDir = strings.TrimSpace(hncDir)
	if hncDir == "" {
		return func() {}, nil
	}
	runDir := filepath.Join(hncDir, "run")
	if err := os.MkdirAll(runDir, 0755); err != nil {
		return nil, err
	}
	path := filepath.Join(runDir, "v6_sync.lock")
	self := strconv.Itoa(os.Getpid())
	for round := 0; round < 120; round++ {
		if err := os.Mkdir(path, 0700); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return nil, err
			}
			if !reclaimV6SyncLock(path) {
				time.Sleep(25 * time.Millisecond)
			}
			continue
		}
		root, err := os.OpenRoot(path)
		if err != nil {
			return nil, err
		}
		if err := root.WriteFile("pid", []byte(self+"\n"), 0600); err != nil {
			if sameV6LockDir(root, path) {
				_ = root.Remove("pid")
				_ = os.Remove(path)
			}
			_ = root.Close()
			return nil, err
		}
		var once sync.Once
		return func() {
			once.Do(func() {
				defer root.Close()
				holder, ok := v6SyncHolder(root, "pid")
				if !ok || holder != self || !sameV6LockDir(root, path) {
					return
				}
				if root.Remove("pid") == nil && sameV6LockDir(root, path) {
					_ = os.Remove(path)
				}
			})
		}, nil
	}
	return nil, errors.New("v6_sync.lock busy timeout")
}

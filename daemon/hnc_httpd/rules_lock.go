package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// 同一把 mkdir 锁也由 bin/hnc_json 使用。只有 pid 缺失/残缺时才考虑
// 目录年龄。可信 PID 存活、权限不足或存活状态不明时，绝不能按墙钟拆锁。
const jsonOrphanGrace = 5 * time.Second

func jsonLockOwner(dir string) (string, bool) {
	f, err := os.OpenFile(filepath.Join(dir, "pid"), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if os.IsNotExist(err) {
		return "", true
	}
	if err != nil {
		return "", false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	b, err := io.ReadAll(io.LimitReader(f, 65))
	return strings.TrimSpace(string(b)), err == nil && len(b) <= 64
}

func jsonLockAbandoned(info os.FileInfo, pid string) bool {
	n, err := strconv.ParseInt(pid, 10, 32)
	if err != nil || n <= 0 {
		return time.Since(info.ModTime()) >= jsonOrphanGrace
	}
	return errors.Is(syscall.Kill(int(n), 0), syscall.ESRCH)
}

func sameLockDir(path string, owned os.FileInfo) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir() && os.SameFile(st, owned)
}

// 绝不 RemoveAll 锁目录。即使释放闭包重复执行、文件系统被外部整理，
// 或同一进程已经拿到下一把锁，也只能清理当初创建的目录及协议文件。
func removeJSONLock(dir string, owned os.FileInfo, pid string) bool {
	if !sameLockDir(dir, owned) {
		return false
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer r.Close()
	if st, err := r.Stat("."); err != nil || !os.SameFile(st, owned) {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	hasPID := false
	for _, e := range entries {
		hasPID = hasPID || e.Name() == "pid"
		if (e.Name() != "pid" && e.Name() != "ts") || !e.Type().IsRegular() {
			return false
		}
	}
	if current, ok := jsonLockOwner(dir); !ok || pid != current || !sameLockDir(dir, owned) {
		return false
	}
	// 缺少 pid 时先封住迟到的排他写入，再删除 ts，避免误删此时刚登记的持有者。
	if !hasPID {
		if pid != "" {
			return false
		}
		f, err := r.OpenFile("pid", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil || f.Close() != nil {
			return false
		}
	}
	if err := r.Remove("ts"); err != nil && !os.IsNotExist(err) {
		return false
	}
	if err := r.Remove("pid"); err != nil && !os.IsNotExist(err) {
		return false
	}
	return sameLockDir(dir, owned) && syscall.Rmdir(dir) == nil
}

func initJSONLock(dir, pid string) (os.FileInfo, error) {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("invalid JSON lock directory %s", dir)
	}
	write := func(name, value string) error {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(value + "\n")
		return errors.Join(err, f.Close())
	}
	if err := write("pid", pid); err != nil {
		if !os.IsExist(err) {
			removeJSONLock(dir, st, "")
		}
		return nil, err
	}
	if err := write("ts", strconv.FormatInt(time.Now().Unix(), 10)); err != nil {
		removeJSONLock(dir, st, pid)
		return nil, err
	}
	if current, ok := jsonLockOwner(dir); !ok || current != pid || !sameLockDir(dir, st) {
		return nil, errors.New("lost JSON lock during acquisition")
	}
	return st, nil
}

func reclaimStaleJSONLockDir(dir string) bool {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return false
	}
	pid, ok := jsonLockOwner(dir)
	if !ok || !jsonLockAbandoned(st, pid) {
		return false
	}
	guard := dir + ".reclaim"
	if err := os.Mkdir(guard, 0700); err != nil {
		if !os.IsExist(err) {
			return false
		}
		// 旧回收进程可能在 mkdir 后退出。只移除同代的过期空目录，
		// 随即尝试一次排他登记。新持有者抢先时仍走原来的有界等待。
		g, err := os.Lstat(guard)
		if err != nil || !g.IsDir() || time.Since(g.ModTime()) < jsonOrphanGrace ||
			!sameLockDir(guard, g) || syscall.Rmdir(guard) != nil || os.Mkdir(guard, 0700) != nil {
			return false
		}
	}
	owned, err := os.Lstat(guard)
	if err != nil || !owned.IsDir() {
		return false
	}
	again, ok := jsonLockOwner(dir)
	fresh, err := os.Lstat(dir)
	removed := ok && again == pid && err == nil && fresh.IsDir() && os.SameFile(fresh, st) &&
		jsonLockAbandoned(fresh, pid) && sameLockDir(guard, owned) && removeJSONLock(dir, st, pid)
	return sameLockDir(guard, owned) && syscall.Rmdir(guard) == nil && removed
}

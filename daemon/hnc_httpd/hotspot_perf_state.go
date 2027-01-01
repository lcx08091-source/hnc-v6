package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"hnc.io/dpid/runfs"
)

// 与 ./bin/hnc_tc_tuning.sh 共用当前 boot_id 下的调优锁和文件名。
// 仅队列号与写入进程号均明确的未发布普通文件可回收，未知记录原样保留。
var perfInstanceName = regexp.MustCompile(`^if\.[a-zA-Z0-9_]+\.[1-9][0-9]*$`)
var perfBaseName = regexp.MustCompile(`^perf\.base\.rx-[0-9]+\.(0|[1-9a-f][0-9a-f]{0,7})$`)
var perfTempName = regexp.MustCompile(`^perf\.rx-[0-9]+\.tmp\.[1-9][0-9]*$`)

func isPerfRecord(name string) bool {
	return strings.HasPrefix(name, "perf.rx-")
}

func perfTuningLock(dir string) (*os.File, error) {
	if err := backupDirCheck(dir, false); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "tuning.lock"), os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !runfs.ValidRegular(st) || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, errors.New("无法取得队列调优锁")
	}
	return f, nil
}

func removePerfTemp(boot, path string) bool {
	parent := filepath.Dir(path)
	if !perfTempName.MatchString(filepath.Base(path)) || filepath.Dir(parent) != boot ||
		!perfInstanceName.MatchString(filepath.Base(parent)) {
		return false
	}
	lock, err := perfTuningLock(boot)
	if err != nil {
		return false
	}
	defer lock.Close()
	if backupDirCheck(parent, false) != nil {
		return false
	}
	st, err := os.Lstat(path)
	// 文件在取锁前消失可能意味着已经发布，本轮不能据此放行。
	return err == nil && runfs.ValidRegular(st) && runfs.StillSource(path, st) && os.Remove(path) == nil
}

// 暂停标记是空目录，不含恢复原值。温控对本次开机有效，外部调整只约束原接口实例。
// 逐级检查目录，不能跟随替换后的符号链接创建或删除标记。
func (c *hotspotPerfController) pauseMarker(ap perfAP, create bool) (string, bool, error) {
	boot := c.bootDir()
	if boot == "" {
		return "", false, errors.New("无法核实开机标识")
	}
	dirs := []string{filepath.Dir(boot), boot}
	marker := filepath.Join(boot, "perf.thermal")
	if ap.name != "" {
		dir := filepath.Join(boot, "if."+ap.name+"."+ap.index)
		dirs = append(dirs, dir)
		marker = filepath.Join(dir, "perf.changed")
	}
	for _, dir := range append(dirs, marker) {
		err := backupDirCheck(dir, false)
		if os.IsNotExist(err) {
			if !create {
				return marker, false, nil
			}
			if err = os.Mkdir(dir, 0700); os.IsExist(err) {
				err = backupDirCheck(dir, false)
			}
		}
		if err != nil {
			return "", false, err
		}
	}
	return marker, true, nil
}

func (c *hotspotPerfController) clearExternalChanges() error {
	// 缺失的开关会暂停调优，但不是用户明确保存的关闭意愿。
	flag, err := runfs.ReadPublished(filepath.Join(c.dir, "data", "perf_enabled"), 2)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || string(flag) != "0\n" {
		return errors.New("未确认性能模式已关闭")
	}
	if err := backupDirCheck(filepath.Join(c.dir, "run", "tc_tuning"), false); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	boot := c.bootDir()
	if boot == "" {
		return errors.New("无法核实开机标识")
	}
	if err := backupDirCheck(boot, false); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	lock, err := perfTuningLock(boot)
	if err != nil {
		return err
	}
	defer lock.Close()
	entries, err := os.ReadDir(boot)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !perfInstanceName.MatchString(entry.Name()) {
			continue
		}
		dir := filepath.Join(boot, entry.Name())
		markers, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, marker := range markers {
			if marker.Name() != "perf.changed" && !perfBaseName.MatchString(marker.Name()) {
				continue
			}
			if err := syscall.Rmdir(filepath.Join(dir, marker.Name())); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

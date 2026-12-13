//go:build linux || android

package runfs

import (
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

const (
	scratchAge   = 10 * time.Minute
	scratchBatch = 16
)

// 仅接受 ./bin/cleanup_stale_rules.sh 与 ./bin/tc_restore_plan.sh 自行清理的文件。
// 大小沿用输入快照上限，派生清单和命令输出另设保守上限，不读取文件内容。
var scratchLimits = map[string]map[string]int64{
	"stale": {
		"clients": 4 << 20, "scan": 4 << 20, "seen": 512 << 10,
		"v4": 4 << 20, "v6": 4 << 20, "stderr": 4 << 20, "plan": 4 << 20,
	},
	"tc-plan": {
		"rules": 4 << 20, "live": 4 << 20, "flat": 4 << 20,
		"apps": 1 << 20, "app_json": 1 << 20, "limit_policies": 1 << 20,
		"app_controls": 512 << 10, "conn_blocks": 512 << 10,
	},
}

// PruneScratch 借用看门狗低频维护时机，只回收已确认创建者退出的私有快照。
func PruneScratch(dir string, now time.Time) (int, error) {
	return pruneScratch(dir, now, func(pid int) error { return syscall.Kill(pid, 0) })
}

// 只读取有限个直接子项，核验文件时不再占用遍历用的描述符。
func scratchNames(root *os.Root, limit int) ([]string, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(limit)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return names, err
}

func pruneScratch(dir string, now time.Time, probe func(int) error) (int, error) {
	return prunePrivate(dir, now, probe, nil)
}

func prunePrivate(dir string, now time.Time, probe func(int) error, sweep *ruleSweep) (int, error) {
	root, parent, err := rescueRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	names, err := scratchNames(root, 2048)
	if err != nil {
		return 0, err
	}

	// 旧目录不带创建者 PID，不能仅凭时间判定是否仍有人使用。
	kind := "stale|tc-plan"
	if sweep != nil {
		kind = "hnc-json-del"
	}
	scratchName := regexp.MustCompile(`^\.(` + kind + `)\.([1-9][0-9]{0,9})\.[A-Za-z0-9]{6}$`)

	// 一轮最多核验 64 个候选目录并回收 16 个，不持有跨轮目录句柄。
	checked, removed := 0, 0
	for _, name := range names {
		m := scratchName.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		pid, err := strconv.ParseInt(m[2], 10, 32)
		if err != nil {
			continue
		}
		gone := func() bool { return errors.Is(probe(int(pid)), syscall.ESRCH) }
		if gone() {
			limits := scratchLimits[m[1]]
			if sweep != nil {
				limits = map[string]int64{"owner": 256, ".rules.json.hnc_json_del." + m[2]: 4 << 20}
			}
			ok, err := removeScratch(root, parent, name, limits, now.Add(-scratchAge), gone, sweep)
			if err != nil {
				return removed, err
			}
			if ok {
				removed++
			}
		}
		checked++
		if checked >= 64 || removed >= scratchBatch {
			break
		}
	}
	return removed, nil
}

func removeScratch(root *os.Root, parent os.FileInfo, name string, limits map[string]int64, cutoff time.Time, gone func() bool, sweep *ruleSweep) (bool, error) {
	uid := os.Geteuid()
	owned := func(info os.FileInfo) bool {
		st := info.Sys().(*syscall.Stat_t)
		return st.Dev == parent.Sys().(*syscall.Stat_t).Dev && int(st.Uid) == uid
	}
	dir, err := root.Lstat(name)
	if err != nil || dir.Mode() != os.ModeDir|0700 || !owned(dir) || dir.ModTime().After(cutoff) {
		return false, nil
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return false, err
	}
	defer child.Close()
	pinned, err := child.Stat(".")
	if err != nil || !os.SameFile(dir, pinned) {
		return false, nil
	}
	names, err := scratchNames(child, len(limits)+1)
	if err != nil {
		return false, err
	}
	if len(names) > len(limits) {
		return false, nil
	}

	files := make([]os.FileInfo, len(names))
	for i, path := range names {
		max := limits[path]
		st, err := child.Lstat(path)
		if max == 0 || err != nil || !ValidRegular(st) || !owned(st) ||
			st.Size() > max || st.Mode()&^0644 != 0 || st.ModTime().After(cutoff) {
			return false, nil
		}
		files[i] = st
	}

	if sweep != nil && (!gone() || !sweep.owns(root, child, dir, files)) {
		return false, nil
	}

	// 先核验整批，防止 PID 复用、同名目录换代或文件更新后仍按旧清单删除。
	current := func(checkTime bool) bool {
		base, err := os.Lstat(root.Name())
		if err != nil || !os.SameFile(parent, base) || (sweep != nil && !sweep.stillCurrent(root)) {
			return false
		}
		st, err := root.Lstat(name)
		return err == nil && os.SameFile(dir, st) && st.Mode() == dir.Mode() && owned(st) && (!checkTime || st.ModTime().Equal(dir.ModTime()))
	}
	unchanged := func(file os.FileInfo) bool {
		st, err := child.Lstat(file.Name())
		return err == nil && sameFile(file, st) && file.Mode() == st.Mode() && owned(st) &&
			(sweep == nil || sameChangeTime(file, st))
	}
	if !gone() || !current(true) {
		return false, nil
	}
	for _, file := range files {
		if !unchanged(file) {
			return false, nil
		}
	}
	for _, file := range files {
		if !current(false) || !unchanged(file) {
			return false, nil
		}
		if err := child.Remove(file.Name()); err != nil {
			return false, err
		}
	}
	if !current(false) {
		return false, nil
	}
	if err := root.Remove(name); err != nil {
		return false, err
	}
	return true, nil
}

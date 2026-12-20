package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"

	"hnc.io/dpid/runfs"
)

// 6.2.0 会拒绝 .prev/data_cfg/notifications.json。在同一目录准备旧版
// 可复用的当前预发布快照，原件整体移入唯一保留槽。不改写用户配置。
var errStage620 = errors.New("需要暂存当前运行目录")

func stage620() string {
	return ".hnc-preserved-620." + strconv.Itoa(os.Getppid())
}

func exact620(path, value string) bool {
	b, err := runfs.ReadRegular(path, int64(max(1, len(value))))
	return err == nil && string(b) == value
}

// 控制器持有启停锁和运行树锁，main 已取得 httpd.lock。离线助手只接收
// 固定位置的运行目录，不允许借用其他控制操作或脱离父进程继续提交。
func guard620(home string) error {
	if runtime.GOOS == "android" && (home != "/data/local/hnc" || os.Geteuid() != 0) {
		return errors.New("需要本机 root 权限和标准运行目录")
	}
	data := filepath.Join(home, "data")
	control := filepath.Join(data, "hnc_control.lock")
	if backupDirCheck(control, true) != nil || !exact620(filepath.Join(control, "pid"), strconv.Itoa(os.Getppid())+"\n") ||
		!exact620(control+".action", "prepare-620\n") || !exact620(filepath.Join(data, "hnc.paused"), "paused\n") {
		return errors.New("请先在本机确认暂停，再用 hnc_control.sh prepare-620")
	}
	var fd syscall.Stat_t
	guard, err := os.Lstat(filepath.Join(home, "run", ".rollback-guard.fd"))
	if err != nil || !runfs.ValidRegular(guard) || syscall.Fstat(8, &fd) != nil ||
		fd.Dev != guard.Sys().(*syscall.Stat_t).Dev || fd.Ino != guard.Sys().(*syscall.Stat_t).Ino ||
		syscall.Flock(8, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("运行目录锁已变化")
	}
	for _, rel := range []string{
		".prev.old", ".prev.tmp", ".hnc-sync-v1", ".rollback-runtime", "data/.hnc-restore-v1",
		"data/rollback.observing", "data/rollback.observing.tmp", "data/rollback.pinned", "data/rollback.pinned.tmp",
		"data/radio_trial.pending", "run/.rollback-guard", "run/tc_action.lock", "run/tc_restore_partial",
		"run/tc_restore_pending", "run/tc_restore_pending.working", "run/lock/gate",
		"data/orig_tether_offload_disabled", "run/orig_tether_offload_disabled", "data/offload_suppressed_by_hnc", "run/tc_cleanup_pending",
		"run/tun0_owned.json", "run/tun0_cleanup.pending", "run/offload_guard.ipc", "run/offload_quota.state",
		"run/mtk_hwnat.state", "run/clsact.state", "run/offload_guard.clsact",
	} {
		if _, err := os.Lstat(filepath.Join(home, rel)); !os.IsNotExist(err) {
			return fmt.Errorf("仍有观察、事务或待恢复记录 %s", rel)
		}
	}
	for _, name := range []string{"usb_enabled", "perf_enabled"} {
		path := filepath.Join(data, name)
		if _, err := os.Lstat(path); !os.IsNotExist(err) && !exact620(path, "0\n") {
			return errors.New("请先关闭 USB 自动共享和性能模式")
		}
	}
	// 只看本次启动的待恢复项。保留以往开机留下的无效记录。
	if err := backupDirCheck(filepath.Join(home, "run/tc_tuning"), false); !os.IsNotExist(err) {
		c := hotspotPerfController{dir: home, root: home}
		if runtime.GOOS == "android" {
			c.root = "/"
		}
		dir := c.bootDir()
		if err != nil || dir == "" {
			return errors.New("无法核对本次开机的队列调优记录")
		}
		if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if path == dir && os.IsNotExist(err) {
				return nil
			}
			if err == nil && (d.IsDir() || path == filepath.Join(dir, "tuning.lock") && d.Type().IsRegular()) {
				return nil
			}
			return errors.New("限速或性能调优尚未确认恢复")
		}); err != nil {
			return err
		}
	}
	return nil
}

// 没有 renameat2 或被文件系统、SELinux 拒绝时，不退化为两次换名。
// Go syscall 在 arm 和 amd64 没有导出该常量，编号取自各架构 Linux UAPI。
func exchange620(home, stage string) error {
	var trap uintptr
	switch runtime.GOARCH {
	case "arm64":
		trap = 276
	case "arm":
		trap = 382
	case "amd64":
		trap = 316
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "android" || trap == 0 {
		return syscall.ENOSYS
	}
	dir, err := os.OpenFile(home, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	from, _ := syscall.BytePtrFromString(".prev")
	to, _ := syscall.BytePtrFromString(stage)
	const renameExchange = 2
	_, _, e := syscall.Syscall6(trap, dir.Fd(), uintptr(unsafe.Pointer(from)), dir.Fd(), uintptr(unsafe.Pointer(to)), renameExchange, 0)
	if e != 0 {
		return fmt.Errorf("系统未完成快照原子交换，请继续使用当前版本: %w", e)
	}
	return dir.Sync()
}

func prepareDowngrade620(home string) error {
	if err := guard620(home); err != nil {
		return err
	}
	rulesStore.mu.Lock()
	defer rulesStore.mu.Unlock()
	unlock, err := acquireCrossProcJSONLock(home)
	if err != nil {
		return err
	}
	defer unlock()
	return prepareSnapshot620(home, guard620, exchange620)
}

func version620(root, record string) (string, error) {
	b, err := runfs.ReadRegular(filepath.Join(root, "module.prop"), 256<<10)
	vc := propLine(string(b), "versionCode")
	n, parseErr := strconv.Atoi(vc)
	if err != nil || parseErr != nil || strconv.Itoa(n) != vc || n < 1 || n > 6029999 ||
		propLine(string(b), "id") != "hotspot_net_ctl" || !exact620(filepath.Join(root, record), vc+"\n") {
		return "", errors.New("快照或运行版本无法核实")
	}
	return vc, nil
}

// 旧包先用自带助手。它不可执行时会借用运行树内的 6.3 助手，
// 即便原来没有 .prev，也会因为再次写入 notifications.json 而拒绝下次启动。
// 预先制作与当前运行版本一致的快照，旧包就能沿用 rb_keep_snapshot。
func prepareSnapshot620(home string, guard func(string) error, exchange func(string, string) error) error {
	vc, err := version620(home, "data/runtime_version")
	if err != nil || len(vc) != 7 || vc < "6029101" || ServerVersionCode(home) != vc {
		return errors.New("请使用当前运行的 6.3.0 预发布版准备降级")
	}
	files, err := rollbackSnapshotFiles(home)
	if err != nil {
		return err
	}
	if files["rules.json"] == nil {
		return errors.New("当前规则文件缺失")
	}
	prev := filepath.Join(home, ".prev")
	original, err := os.Lstat(prev)
	if !os.IsNotExist(err) {
		if err != nil || backupDirCheck(prev, true) != nil || !exact620(filepath.Join(prev, ".hnc-snapshot"), "hnc-snapshot-v1\n") ||
			!exact620(filepath.Join(prev, "config.version"), "1\n") {
			return errors.New("原快照缺少归属或配置清单")
		}
		oldVC, err := version620(prev, "version")
		if err != nil {
			return err
		}
		older, err := readRollbackConfig(home, filepath.Join(prev, "data_cfg"))
		if err != nil {
			return err
		}
		n, _ := strconv.Atoi(oldVC)
		// 旧包始终保留稳定底包及同代预发布快照，绝不主动重采这些设置。
		if older["notifications.json"] == nil && (files["notifications.json"] == nil ||
			oldVC == vc || n < 6000000 || n%10000 < 9100) {
			return nil
		}
	} else if files["notifications.json"] == nil {
		return nil
	}

	// 先验资料不完整、处于观察期、缺少恢复证据时不生成第二份运行树。
	// 暂存由持锁的控制器使用已有的 rb_stage_runtime 完成，不接收路径参数。
	stage := stage620()
	dir := filepath.Join(home, stage)
	if err := backupDirCheck(dir, true); os.IsNotExist(err) {
		if err := space620(home, files); err != nil {
			return err
		}
		return errStage620
	} else if err != nil {
		return err
	}
	staged, err := os.Lstat(dir)
	if err != nil || !exact620(filepath.Join(dir, ".hnc-snapshot"), "hnc-snapshot-v1\n") {
		return errors.New("暂存快照归属不符")
	}
	if err := writeFreshSyncedFile(filepath.Join(dir, "version"), []byte(vc+"\n"), 0600); err != nil {
		return err
	}
	if got, err := version620(dir, "version"); err != nil || got != vc {
		return errors.New("暂存运行版本有变")
	}
	delete(files, "notifications.json") // 仅独立副本，原件和用户设置不动。
	if err := writeRollbackConfig(dir, files); err != nil {
		return err
	}
	if err := writeFreshSyncedFile(filepath.Join(dir, "config.version"), []byte("1\n"), 0600); err != nil {
		return err
	}
	check, err := readRollbackConfig(home, filepath.Join(dir, "data_cfg"))
	if err != nil {
		return err
	}
	got, _ := computeBackupManifestSHA256(check)
	want, _ := computeBackupManifestSHA256(files)
	if got != want {
		return errors.New("兼容快照读回不一致")
	}
	if err := syncBackupDir(dir); err != nil {
		return err
	}
	if err := guard(home); err != nil {
		return err
	}
	if current, err := os.Lstat(dir); err != nil || !os.SameFile(current, staged) {
		return errors.New("暂存运行目录已变化")
	}
	if original != nil {
		if now, err := os.Lstat(prev); err != nil || !os.SameFile(original, now) {
			return errors.New("原快照已变化")
		}
		return exchange(home, stage)
	}
	if err := os.Rename(dir, prev); err != nil {
		return err
	}
	return syncBackupDir(home)
}

// 额外复制前按页估算副本占用。并发写满磁盘时仍须逐个检查写入和同步。
func space620(home string, files map[string][]byte) error {
	st, err := queryDirStatfsPlatform(home)
	if err != nil {
		return err
	}
	need := uint64(7 * 4096) // 暂存目录、配置目录、归属、版本和清单
	for _, b := range files {
		need += uint64(len(b)) + 4095
	}
	for _, part := range []string{"bin", "daemon", "webroot", "module.prop"} {
		if err := filepath.WalkDir(filepath.Join(home, part), func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err == nil {
				need += uint64(info.Size()) + 4095
			}
			return err
		}); err != nil {
			return err
		}
	}
	if !st.Supported || need > st.FreeBytes {
		return fmt.Errorf("准备快照的可用空间不足: %w", syscall.ENOSPC)
	}
	return nil
}

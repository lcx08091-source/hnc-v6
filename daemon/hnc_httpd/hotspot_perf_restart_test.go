package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHotspotPerfRestartKeepsExternal(t *testing.T) {
	for _, mode := range []string{"observed", "pending", "other-ap", "tc-restore", "thermal", "new-instance", "missing-flag"} {
		t.Run(mode, func(t *testing.T) {
			r := newPerfRig(t)
			r.write(perfTestCPU+"online", "0-4,6-7")
			r.toggle(true)
			r.expect(perfRX0, "50")
			if mode == "thermal" {
				r.temp = 42
				r.tick()
				r.temp = 39
			}
			r.write(perfRX0, "82")
			switch mode {
			case "pending":
				r.write("run/hnc_state", "PENDING")
				r.restart()
				r.status("waiting")
				r.write("run/hnc_state", "ACTIVE:wlan1")
			case "other-ap":
				r.write("run/hnc_state", "ACTIVE:wlan2")
				r.write("run/iface_detect.json", `{"iface":"wlan2","method":"tethering","authoritative":true,"ifindex":9}`)
				r.write("kernel/sys/class/net/wlan2/operstate", "up")
				r.write("kernel/sys/class/net/wlan2/ifindex", "9")
				r.write("kernel/sys/class/net/wlan2/queues/rx-0/rps_cpus", "f")
				r.restart()
				r.status("active")
				r.expect("kernel/sys/class/net/wlan2/queues/rx-0/rps_cpus", "50")
				r.write("run/hnc_state", "ACTIVE:wlan1")
				r.write("run/iface_detect.json", `{"iface":"wlan1","method":"tethering","authoritative":true,"ifindex":8}`)
			case "tc-restore":
				if r.run("restore") != 0 || r.run("apply", "wlan1") != 0 {
					t.Fatal("TC 恢复或重放失败")
				}
				r.expect(perfRX0, "82")
			default:
				r.tick()
				r.status("changed")
			}
			r.restart()
			r.tick()
			r.status("changed")
			r.expect(perfRX0, "82")
			if mode == "missing-flag" {
				if err := os.Remove(filepath.Join(r.dir, "data/perf_enabled")); err != nil {
					t.Fatal(err)
				}
				r.restart()
				r.status("off")
				r.write("data/perf_enabled", "1")
				r.restart()
				r.status("changed")
				r.expect(perfRX0, "82")
			}
			if mode == "new-instance" {
				r.write(perfTestAP+"ifindex", "9")
				r.write("run/iface_detect.json", `{"iface":"wlan1","method":"tethering","authoritative":true,"ifindex":9}`)
				r.write(perfRX0, "e")
				r.restart()
				r.status("active")
				r.toggle(false)
				r.expect(perfRX0, "e")
				return
			}
			r.toggle(false)
			r.restart()
			r.toggle(true)
			r.status("active")
			r.toggle(false)
			r.expect(perfRX0, "82")
		})
	}
}

func TestHotspotPerfRestartKeepsHysteresis(t *testing.T) {
	for _, temp := range []float64{39, 39.1, 40, 41.9, 42} {
		t.Run(fmt.Sprint(temp), func(t *testing.T) {
			r := newPerfRig(t)
			r.temp = 41
			r.toggle(true)
			r.status("active")
			r.temp = 42
			r.tick()
			r.status("thermal")
			r.temp = temp
			r.restart()
			if temp > 39 {
				r.status("thermal")
				r.expect(perfRX1, "3")
				r.temp, r.valid = 38, false
				r.restart()
				r.status("thermal")
				r.temp, r.valid = 39, true
				r.tick()
			}
			r.status("active")
			r.temp = 41
			r.restart()
			r.status("active")
			r.temp = 42
			r.tick()
			r.temp = 41
			r.write("kernel/proc/sys/kernel/random/boot_id", "abc-124")
			r.restart()
			r.status("active")
		})
	}
}

// 让独立子进程继承生产降级前置检查固定的 FD 8，限定在测试目录。
func TestHotspotPerfGuard620Child(t *testing.T) {
	dir := os.Getenv("HNC_TEST_PERF_GUARD620")
	if dir == "" {
		t.Skip("仅供降级前置检查子进程调用")
	}
	*flagRollbackConfig = "prepare-620"
	if err := guard620(dir); err != nil {
		t.Fatal(err)
	}
}

func (r *perfRig) guard620(blocked bool) {
	t := r.t
	t.Helper()
	r.write("data/hnc.paused", "paused")
	r.write("proc/sys/kernel/random/boot_id", "abc-123")
	r.write("data/hnc_control.lock/pid", fmt.Sprint(os.Getpid()))
	r.write("data/hnc_control.lock.action", "prepare-620")
	r.write("run/.rollback-guard.fd", "")
	fd, err := os.OpenFile(filepath.Join(r.dir, "run/.rollback-guard.fd"), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	child := exec.Command(os.Args[0], "-test.run=^TestHotspotPerfGuard620Child$", "-test.timeout=3s")
	child.ExtraFiles = []*os.File{fd, fd, fd, fd, fd, fd}
	child.Env = []string{"HNC_TEST_PERF_GUARD620=" + r.dir, "TMPDIR=" + r.dir}
	out, err := child.CombinedOutput()
	if (err != nil) != blocked || err != nil && !strings.Contains(string(out), "限速或性能调优尚未确认恢复") {
		t.Fatalf("降级检查异常 %v %s", err, out)
	}
	if err := os.Remove(filepath.Join(r.dir, "data/hnc.paused")); err != nil {
		t.Fatal(err)
	}
}

func TestHotspotPerfUnpublishedQueue(t *testing.T) {
	r := newPerfRig(t)
	const queue = "run/tc_tuning/abc-123/if.wlan1.8/perf.rx-0"
	r.write("mock/mv", "#!/bin/sh\ncase \"$3\" in */perf.rx-0) exit 1;; esac\nexec /bin/mv \"$@\"")
	mv := filepath.Join(r.dir, "mock/mv")
	if err := os.Chmod(mv, 0700); err != nil {
		t.Fatal(err)
	}
	if err := r.s.setHotspotPerf(true); err == nil {
		t.Fatal("未发现队列保存失败")
	}
	if err := os.Remove(mv); err != nil {
		t.Fatal(err)
	}
	r.expect(perfRX0, "00000000,000000ff")
	r.expect(perfRX1, "3")
	r.expect("data/perf_enabled", "0")
	if paths, err := filepath.Glob(filepath.Join(r.dir, queue+".tmp.*")); err != nil || len(paths) != 0 {
		t.Fatalf("改名失败遗留文件 %v %v", paths, err)
	}
	for _, mode := range []string{"guard", "restore", "restart"} {
		tmp := queue + ".tmp.123"
		r.write(tmp, "ff 70")
		switch mode {
		case "guard":
			r.guard620(false)
		case "restore":
			if r.run("restore") != 0 {
				t.Fatal("恢复失败")
			}
		case "restart":
			r.restart()
			r.status("off")
		}
		if _, err := os.Lstat(filepath.Join(r.dir, tmp)); !os.IsNotExist(err) {
			t.Fatal(mode, err)
		}
	}
	r.toggle(true)
	r.status("active")
	r.toggle(false)
	for _, suffix := range []string{"", ".tmp.", ".tmp.0", ".tmp.0123", ".tmp.bad", ".tmp.123.user", ".new"} {
		r.write(queue+suffix, "ff 70")
		r.guard620(true)
		if !r.s.hotspotPerf.hasRecords() {
			t.Fatal("忽略了正式或未知记录", suffix)
		}
		r.expect(queue+suffix, "ff 70")
		if err := os.Remove(filepath.Join(r.dir, queue+suffix)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHotspotPerfExternalAboveTC(t *testing.T) {
	for _, phase := range []string{"before", "active"} {
		t.Run(phase, func(t *testing.T) {
			r := newPerfRig(t)
			if r.run("apply", "wlan1") != 0 {
				t.Fatal("TC 调优失败")
			}
			if phase == "active" {
				r.toggle(true)
				r.status("active")
			}
			r.write(perfRX0, "82")
			if phase == "before" {
				r.toggle(true)
			} else {
				r.tick()
			}
			r.status("changed")
			r.restart()
			r.status("changed")
			r.expect(perfRX0, "82")
			r.toggle(false)
			r.toggle(true)
			r.status("active")
			r.toggle(false)
			if r.run("restore") != 0 {
				t.Fatal("TC 恢复失败")
			}
			r.expect(perfRX0, "82")
			r.expect(perfRX1, "3")
		})
	}
}

func TestHotspotPerfTempSafety(t *testing.T) {
	r := newPerfRig(t)
	c := r.s.hotspotPerf
	const tmp = "run/tc_tuning/abc-123/if.wlan1.8/perf.rx-0.tmp.567"
	path := filepath.Join(r.dir, tmp)
	r.write(tmp, "ff 70")
	lock, err := perfTuningLock(c.bootDir())
	if err != nil {
		t.Fatal(err)
	}
	if !c.hasRecords() {
		t.Fatal("竞争时误判写入已中断")
	}
	r.guard620(true)
	r.expect(tmp, "ff 70")
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	r.guard620(false)
	if c.hasRecords() {
		t.Fatal("释放锁后仍然无法恢复")
	}
	for _, kind := range []string{"symlink", "directory", "hardlink"} {
		var err error
		switch kind {
		case "symlink":
			err = os.Symlink(filepath.Join(r.dir, perfRX1), path)
		case "hardlink":
			err = os.Link(filepath.Join(r.dir, perfRX1), path)
		default:
			err = os.Mkdir(path, 0700)
		}
		if err != nil {
			t.Fatal(err)
		}
		r.guard620(true)
		if !c.hasRecords() || r.run("perf-restore") == 0 {
			t.Fatal("错误清理非常规文件", kind)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		r.expect(perfRX1, "3")
	}
}

func TestHotspotPerfRestartAfterPause(t *testing.T) {
	for _, cause := range []string{"thermal", "offline", "handover", "shutdown", "untouched", "next-boot"} {
		t.Run(cause, func(t *testing.T) {
			r := newPerfRig(t)
			r.toggle(true)
			r.status("active")
			switch cause {
			case "shutdown":
				stop := make(chan struct{})
				close(stop)
				r.s.hotspotPerfLoop(stop)
				r.status("off")
			case "handover":
				r.write("run/hnc_state", "ACTIVE:wlan2")
				r.write("run/iface_detect.json", `{"iface":"wlan2","method":"tethering","authoritative":true,"ifindex":9}`)
				r.write("kernel/sys/class/net/wlan2/operstate", "up")
				r.write("kernel/sys/class/net/wlan2/ifindex", "9")
				r.write("kernel/sys/class/net/wlan2/queues/rx-0/rps_cpus", "f")
				r.tick()
				r.status("active")
				r.write("run/hnc_state", "ACTIVE:wlan1")
				r.write("run/iface_detect.json", `{"iface":"wlan1","method":"tethering","authoritative":true,"ifindex":8}`)
			case "offline":
				r.write("run/hnc_state", "PENDING")
				r.tick()
				r.status("waiting")
				r.write("run/hnc_state", "ACTIVE:wlan1")
			default:
				r.temp = 42
				r.tick()
				r.status("thermal")
				r.temp = 39
			}
			r.expect(perfRX1, "3")
			if cause != "untouched" {
				r.write(perfRX1, "82")
			}
			if cause == "next-boot" {
				r.write("kernel/proc/sys/kernel/random/boot_id", "abc-124")
			}
			if cause == "handover" {
				r.tick()
			} else {
				r.restart()
			}
			if cause != "untouched" && cause != "next-boot" {
				r.expect(perfRX1, "82")
				r.status("changed")
				r.toggle(false)
				r.toggle(true)
			}
			r.status("active")
			r.toggle(false)
			if cause == "untouched" {
				r.expect(perfRX1, "3")
			} else {
				r.expect(perfRX1, "82")
			}
		})
	}
}

func TestHotspotPerfPauseBeforeTC(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprint(changed), func(t *testing.T) {
			r := newPerfRig(t)
			r.toggle(true)
			r.temp = 42
			r.tick()
			r.status("thermal")
			if changed {
				r.write(perfRX0, "82")
			}
			if r.run("apply", "wlan1") != 0 {
				t.Fatal("TC 接管失败")
			}
			if changed {
				r.expect(perfRX0, "82")
			} else {
				r.expect(perfRX0, "0")
			}
			r.temp = 39
			r.restart()
			if changed {
				r.status("changed")
			} else {
				r.status("active")
			}
			r.toggle(false)
			if r.run("restore") != 0 {
				t.Fatal("TC 恢复失败")
			}
			if changed {
				r.expect(perfRX0, "82")
			} else {
				r.expect(perfRX0, "00000000,000000ff")
			}
		})
	}
}

func TestHotspotPerfExternalBeforeQueueWrite(t *testing.T) {
	for _, mode := range []string{"perf", "tc"} {
		t.Run(mode, func(t *testing.T) {
			r := newPerfRig(t)
			record, mask := "perf.rx-0", "70"
			if mode == "tc" {
				r.toggle(true)
				r.temp = 42
				r.tick()
				r.status("thermal")
				record, mask = "rx-0", "82"
			}
			r.write("mock/mv", fmt.Sprintf(`#!/bin/sh
/bin/mv "$@" || exit 1
case "$3" in */%s) echo %s > "$HNC_TUNING_ROOT/sys/class/net/wlan1/queues/rx-0/rps_cpus" ;; esac`, record, mask))
			if err := os.Chmod(filepath.Join(r.dir, "mock/mv"), 0700); err != nil {
				t.Fatal(err)
			}
			if mode == "tc" {
				if r.run("apply", "wlan1") != 0 {
					t.Fatal("TC 接管失败")
				}
				r.temp = 39
				r.tick()
			} else {
				r.toggle(true)
			}
			r.status("changed")
			r.expect(perfRX0, mask)
			r.toggle(false)
			if r.run("restore") != 0 {
				t.Fatal("恢复失败")
			}
			r.expect(perfRX0, mask)
		})
	}
}

func TestHotspotPerfExternalBeforeTCRestore(t *testing.T) {
	for _, mode := range []string{"external", "unreadable"} {
		t.Run(mode, func(t *testing.T) {
			r := newPerfRig(t)
			r.toggle(true)
			r.temp = 42
			r.tick()
			if r.run("apply", "wlan1") != 0 {
				t.Fatal("TC 接管失败")
			}
			r.expect(perfRX0, "0")
			r.write("mock/cat", fmt.Sprintf(`#!/bin/sh
node="$HNC_TUNING_ROOT/sys/class/net/wlan1/queues/rx-0/rps_cpus"
if [ "$1" = "$node" ] && [ -f "$HNC_DIR/fail" ]; then exit 1; fi
/bin/cat "$@" || exit 1
case "$1" in */rx-0)
    if [ "%s" = external ]; then echo 82 > "$node"; else touch "$HNC_DIR/fail"; fi ;;
esac`, mode))
			mock := filepath.Join(r.dir, "mock/cat")
			if err := os.Chmod(mock, 0700); err != nil {
				t.Fatal(err)
			}
			rc := r.run("restore")
			if err := os.Remove(mock); err != nil {
				t.Fatal(err)
			}
			if mode == "unreadable" {
				if rc != 1 || r.run("restore") != 0 {
					t.Fatal("读数缺失时未保留可重试的恢复记录", rc)
				}
				r.expect(perfRX0, "00000000,000000ff")
				return
			}
			if rc != 0 || r.run("restore") != 0 {
				t.Fatal("外部接管后恢复失败", rc)
			}
			r.expect(perfRX0, "82")
			r.temp = 39
			r.restart()
			r.status("changed")
			r.expect(perfRX0, "82")
		})
	}
}

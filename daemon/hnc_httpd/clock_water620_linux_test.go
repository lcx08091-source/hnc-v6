package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/clockhwm"
)

func water620(t *testing.T, content string, trusted bool) (string, string) {
	t.Helper()
	dir := clockTestDir(t)
	path := filepath.Join(dir, "data", "clock_hwm")
	writeFileT(t, path, content)
	prev, boot := clockAutoTime, clockBootUp
	t.Cleanup(func() { clockAutoTime, clockBootUp = prev, boot })
	clockAutoTime = func() (bool, bool) { return trusted, true }
	clockBootUp = func() time.Duration { return time.Hour }
	return dir, path
}

func TestClock620OutOfRangeNeverHeals(t *testing.T) {
	for _, u := range []int64{clockhwm.MaxUnix + 1, clockhwm.MinUnix - 1} {
		dir, path := water620(t, "1800000000\n", true)
		now := time.Unix(u, 0).In(time.FixedZone("东八区", 8*3600))
		if clockSane(dir, now) {
			t.Errorf("越界时间 %d 被误当作可信", u)
		}
		clockNote(dir, now)
		if b, e := os.ReadFile(path); e != nil || string(b) != "1800000000\n" {
			t.Errorf("越界时间污染了水位 %q，%v", b, e)
		}
	}
}

func TestClock620CorruptWaterNeedsProof(t *testing.T) {
	for _, contents := range []string{"9999999999\n", "bad", "", "1800000000\n1\n", "1800000000\n\n", "-1\n", "+1800000000", "1800000000\x00"} {
		dir, path := water620(t, contents, false)
		now := time.Unix(1800000600, 0)
		if clockSane(dir, now) {
			t.Errorf("高水位 %q 异常，自动对时关闭时仍允许记账", contents)
		}
		if b, e := os.ReadFile(path); e != nil || string(b) != contents {
			t.Fatalf("异常原件被修改 %q %v", b, e)
		}
		clockAutoTime = func() (bool, bool) { return true, true }
		if !clockSane(dir, now) {
			t.Errorf("无法从 %q 恢复", contents)
		}
		if b, e := os.ReadFile(path); e != nil || string(b) != "1800000600\n" {
			t.Errorf("高水位 %q 未实际恢复 %q %v", contents, b, e)
		}
		clockForget(dir)
		if !clockSane(dir, now) {
			t.Fatal("恢复未能跨重启保持")
		}
	}
}

func TestClock620WaterLockRecovery(t *testing.T) {
	dir, path := water620(t, "1800010000\n", true)
	now := time.Unix(1800000000, 0)
	fd, err := os.Open(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	if err = syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if clockSane(dir, now) || strings.Contains(readClockState(t, dir), `"sane":true`) {
		t.Error("持锁期间宣称水位恢复成功")
	}
	if b, e := os.ReadFile(path); e != nil || string(b) != "1800010000\n" {
		t.Errorf("锁忙时越过锁改写高水位 %q %v", b, e)
	}
	if err = syscall.Flock(int(fd.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if !clockSane(dir, now) {
		t.Error("解锁后无法重试恢复")
	}
	if b, e := os.ReadFile(path); e != nil || string(b) != "1800000000\n" {
		t.Errorf("恢复没有落盘 %q %v", b, e)
	}
}

func TestClock620OtherWriter(t *testing.T) {
	dir, path := water620(t, "1800000000\n", false)
	now := time.Unix(1800000100, 0)
	clockNote(dir, now)
	if e := writeFileAtomicWithPerm(path, []byte("1800005000\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if clockSane(dir, now) {
		t.Error("漏读脚本已提交的较新水位")
	}
	clockNote(dir, now.Add(5*time.Minute))
	if b, e := os.ReadFile(path); e != nil || string(b) != "1800005000\n" {
		t.Errorf("覆盖脚本已提交的水位 %q %v", b, e)
	}
	if !clockSane(dir, time.Unix(1800004400, 0)) {
		t.Fatal("恰好回拨 600 秒应允许")
	}
}

func TestClock620UnsafeStorage(t *testing.T) {
	for _, kind := range []string{"symlink", "multilink", "oversize", "directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir, path := water620(t, "1800000000\n", true)
			alt := path + ".original"
			if e := os.Rename(path, alt); e != nil {
				t.Fatal(e)
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(alt, path)
			case "multilink":
				err = os.Link(alt, path)
			case "oversize":
				err = os.WriteFile(path, []byte(strings.Repeat("0", 55)+"1800000000"), 0600)
			case "directory":
				err = os.Mkdir(path, 0700)
			case "fifo":
				err = syscall.Mkfifo(path, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(1800000600, 0)
			if clockSane(dir, now) {
				t.Error("路径不可用时仍允许写入")
			}
			clockNote(dir, now)
			if b, e := os.ReadFile(alt); e != nil || string(b) != "1800000000\n" {
				t.Errorf("不应改写原文件 %q %v", b, e)
			}
			if e := os.Remove(path); e != nil {
				t.Fatal(e)
			}
			if e := os.Rename(alt, path); e != nil {
				t.Fatal(e)
			}
			if !clockSane(dir, now) {
				t.Fatal("安全原件恢复后应可继续")
			}
			clockNote(dir, now)
			if b, e := os.ReadFile(path); e != nil || string(b) != strconv.FormatInt(now.Unix(), 10)+"\n" {
				t.Errorf("合法更新未能落盘 %q %v", b, e)
			}
		})
	}
}

func TestClock620WriteDeferredAndSelfcheck(t *testing.T) {
	dir, path := water620(t, "1800000000\n", false)
	c := scCtx{env: realSelfcheckEnv(dir)}
	fd, err := os.Open(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	if err = syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000600, 0)
	g := clockGuard{}
	if v := g.check(dir, now, time.Hour); v != clockOK {
		t.Fatalf("写锁忙不应丢弃仍可信的内存采样 %s", v)
	}
	if b, e := os.ReadFile(path); e != nil || string(b) != "1800000000\n" {
		t.Errorf("锁内水位意外改变 %q %v", b, e)
	}
	if item := c.clockGuardItem(); item.Status != scWarn || !strings.Contains(item.Value, "待写入") {
		t.Errorf("持久化待重试时自检误报 %+v", item)
	}
	if err = syscall.Flock(int(fd.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	g.check(dir, now.Add(time.Second), time.Hour+time.Second)
	if b, e := os.ReadFile(path); e != nil || string(b) != "1800000601\n" {
		t.Errorf("下一轮未补写水位 %q %v", b, e)
	}
	if item := c.clockGuardItem(); item.Status != scOK {
		t.Errorf("补写后自检未恢复 %+v", item)
	}
}

func TestClock620SelfcheckRejectsBrokenEvidence(t *testing.T) {
	dir := clockTestDir(t)
	c := scCtx{env: realSelfcheckEnv(dir)}
	p := filepath.Join(dir, "run", "clock_state.json")
	for _, raw := range []string{`{"sane":false,"sane":true}`, `{"sane":true,"hwm_readable":false}`, `{"sane":true,"hwm_persist_pending":"false"}`, `{"sane":`} {
		writeFileT(t, p, raw)
		if i := c.clockGuardItem(); i.Status != scWarn {
			t.Errorf("自检误判 %s 为 %+v", raw, i)
		}
	}
	other := p + ".other"
	writeFileT(t, other, `{"sane":true}`)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, p); err != nil {
		t.Fatal(err)
	}
	if i := c.clockGuardItem(); i.Status != scWarn {
		t.Errorf("自检跟随链接 %+v", i)
	}
}

func TestClock620ParentReplacement(t *testing.T) {
	dir, path := water620(t, "1800000000\n", true)
	now := time.Unix(1800000001, 0)
	if !clockSane(dir, now) {
		t.Fatal("初始水位不可读")
	}
	data := filepath.Dir(path)
	if err := os.Rename(data, data+"0"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(data+"0", data); err != nil {
		t.Fatal(err)
	}
	if clockSane(dir, now) {
		t.Error("父目录已被替换为链接，不能继续沿用缓存")
	}
}

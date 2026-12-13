package runfs

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestInterruptedHotspotSession620(t *testing.T) {
	const live = "HNC1 ready 1797218550000000123\n"
	if os.Getenv("HNC_SESSION_CHILD") == "1" {
		// 使用父进程传入的测试文件。进程不执行正常的关闭逻辑。
		f := os.NewFile(3, "test-lock")
		if err := syscall.Flock(3, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(live); err != nil {
			t.Fatal(err)
		}
		fmt.Print("held")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "dpid.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestInterruptedHotspotSession620$")
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = append(os.Environ(), "HNC_SESSION_CHILD=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dpid.pid"), []byte(fmt.Sprintln(cmd.Process.Pid)), 0600); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(out, b); err != nil || string(b) != "held" {
		t.Fatalf("锁服务未就绪 %q %v", b, err)
	}
	if v := HotspotSession(dir); v != "1797218550000000123" {
		t.Fatalf("持锁时不可见 %q", v)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("未硬停 %v", err)
	}
	if got := HotspotSession(dir); got != "" {
		t.Fatalf("SIGKILL 后仍信任旧代 %q", got)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "dpid.lock")); err != nil || string(raw) != live {
		t.Fatal("只读核验改写了旧锁")
	}
}

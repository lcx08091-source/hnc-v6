//go:build linux || android

package main

import (
	"context"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// Isolate the subreaper in its own test process. It adopts and reaps the
// mock worker when its owner is killed, without affecting other tests.
func TestRadioChildParentDeath(t *testing.T) {
	const key = "HNC_TEST_RADIO_CHILD"
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	spawn := func(role string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestRadioChildParentDeath$")
		cmd.Env = append(os.Environ(), key+"="+role)
		cmd.Stderr = os.Stderr
		return cmd
	}
	switch os.Getenv(key) {
	case "worker":
		// fd 3 is the readiness pipe to the subreaper, separate from
		// stdout, which the owner's capture call drains.
		ready := os.NewFile(3, "ready")
		if _, err := ready.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		ready.Close()
		time.Sleep(4 * time.Second) // finite fallback if Pdeathsig is lost
	case "owner":
		cmd := hardenCmd(spawn("worker"))
		cmd.ExtraFiles = []*os.File{os.Stdout}
		if _, _, err := captureRadioChild(ctx, cmd, 100); err != nil {
			t.Fatal(err)
		}
	case "subreaper":
		const prSetChildSubreaper = 36
		if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0); errno != 0 {
			t.Fatal(errno)
		}
		owner := spawn("owner")
		pipe, err := owner.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := owner.Start(); err != nil {
			t.Fatal(err)
		}
		var ready [1]byte
		_, readErr := pipe.Read(ready[:])
		killErr := owner.Process.Kill()
		_ = owner.Wait()
		var status syscall.WaitStatus
		_, err = syscall.Wait4(-1, &status, 0, nil)
		if readErr != nil || ready[0] != 1 || killErr != nil || err != nil || status.Signal() != syscall.SIGKILL {
			t.Fatalf("ready=%d read=%v kill=%v wait=%v worker=%v", ready[0], readErr, killErr, err, status)
		}
	default:
		cmd := spawn("subreaper")
		cmd.Stdout = os.Stdout
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRadioChildBoundedCapture(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, "sh", "-c", "echo diagnostic >&2; printf 123456"))
	got, over, err := captureRadioChild(ctx, cmd, 4)
	if err != nil || !over || string(got) != "1234" || !cmd.SysProcAttr.Setpgid {
		t.Fatalf("got=%q over=%t error=%v pgid=%t", got, over, err, cmd.SysProcAttr.Setpgid)
	}
}

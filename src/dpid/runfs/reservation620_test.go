//go:build linux || android

package runfs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func reservationTmpfs620(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/dev/shm", "hnc-runfs-lock-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil || fs.Type != tmpfsMagic {
		t.Skip("requires isolated tmpfs fixture")
	}
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	return run
}
func TestReservationLockTimeoutPreservesSnapshot620(t *testing.T) {
	run := reservationTmpfs620(t)
	dst := filepath.Join(run, "snapshot.json")
	old := []byte("current")
	next := bytes.Repeat([]byte("a"), 8192)
	if err := WriteAtomic(dst, old, 0600, true); err != nil {
		t.Fatal(err)
	}
	release, err := BeginWrite(dst, len(next))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- WriteAtomic(dst, next, 0600, true) }()
	select {
	case err := <-done:
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatalf("expected busy error, got %v", err)
		}
		t.Logf("busy after %s", time.Since(start))
	case <-time.After(1250 * time.Millisecond):
		release()
		t.Fatalf("writer blocked past 1.25 s; once external lock released: %v", <-done)
	}
	if b, err := os.ReadFile(dst); err != nil || !bytes.Equal(b, old) {
		t.Fatalf("prior snapshot lost: size=%d %v", len(b), err)
	}
	if err := WriteAtomic(filepath.Join(run, "dpid.pid"), []byte("1\n"), 0600, false); err != nil {
		t.Fatal("small control message blocked", err)
	}
	release()
	if err := WriteAtomic(dst, next, 0600, true); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dst); err != nil || !bytes.Equal(b, next) {
		t.Fatalf("retry didn't update snapshot: size=%d %v", len(b), err)
	}
	if files, err := filepath.Glob(dst + ".tmp.*"); err != nil || len(files) != 0 {
		t.Fatalf("temporary leak: %v %v", files, err)
	}
}
func TestReservationRejectsAliasAndPipe620(t *testing.T) {
	run := reservationTmpfs620(t)
	lock := filepath.Join(run, "runfs.lock")
	outside := filepath.Join(filepath.Dir(run), "external")
	if err := os.WriteFile(outside, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	for kind, create := range map[string]func() error{
		"symlink":  func() error { return os.Symlink(outside, lock) },
		"hardlink": func() error { return os.Link(outside, lock) },
		"FIFO":     func() error { return syscall.Mkfifo(lock, 0600) },
	} {
		if err := create(); err != nil {
			t.Fatal(err)
		}
		release, err := BeginWrite(filepath.Join(run, "state.json"), 8192)
		if release != nil {
			release()
		}
		if err == nil {
			t.Errorf("accepted %s for reservation", kind)
		}
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
	}
}

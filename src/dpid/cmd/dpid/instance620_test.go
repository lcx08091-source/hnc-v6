package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDpidLockRejectsAliasAndSpecial620(t *testing.T) {
	dir := t.TempDir()
	external := filepath.Join(dir, "outside")
	lock := filepath.Join(dir, lockFileName)
	recoveryWrite620(t, external, "unchanged")
	for _, create := range []func() error{
		func() error { return os.Link(external, lock) },
		func() error { return syscall.Mkfifo(lock, 0600) },
	} {
		if err := create(); err != nil {
			t.Fatal(err)
		}
		if fd, err := acquireLock(lock); err == nil {
			releaseLock(fd)
			t.Errorf("locked alias or pipe %q", lock)
		}
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
	}
	recoveryExpect620(t, external, "unchanged")
}

func TestDpidPIDPublicationOwnership620(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, pidFileName)
	external := filepath.Join(dir, "external")
	recoveryWrite620(t, external, "old")
	if err := os.Symlink(external, path); err != nil {
		t.Fatal(err)
	}
	if retire, err := publishDpidPID(path, 620); err == nil || retire != nil {
		t.Fatal("PID alias accepted")
	}
	recoveryExpect620(t, path, "old")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	retire, err := publishDpidPID(path, 620)
	if err != nil {
		t.Fatal(err)
	}
	recoveryExpect620(t, path, "620\n")
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	recoveryWrite620(t, path, "621\n")
	retire()
	recoveryExpect620(t, path, "621\n")
	retire, err = publishDpidPID(path, 622)
	if err != nil {
		t.Fatal(err)
	}
	retire()
	recoveryAbsent620(t, path)
}

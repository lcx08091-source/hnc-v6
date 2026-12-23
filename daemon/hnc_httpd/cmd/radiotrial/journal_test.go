//go:build hnc_trial_lab

// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func journalPair(t *testing.T) pair {
	t.Helper()
	p, ok := parsePair("R65 " + strings.Repeat("a", 64) + " 528384 528384 1 1 UP")
	if !ok || !p.ready() {
		t.Fatal("invalid fixture")
	}
	return p
}

func openJournal(t *testing.T, dir string) *journal {
	t.Helper()
	j, err := acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	return j
}

func TestJournalRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	p := journalPair(t)
	j := openJournal(t, dir)
	if _, err := j.load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing recovery marker not distinguished")
	}
	if _, err := acquire(dir); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("concurrent lock: %v", err)
	}
	if _, err := j.start(p.temporary()); err == nil {
		t.Fatal("accepted non-restorable original")
	}
	e, err := j.start(p)
	if err != nil || e.original != p || e.attempted || !e.fresh() {
		t.Fatalf("start: %v", err)
	}
	if _, err := j.start(p); err == nil {
		t.Fatal("overwrote pending recovery")
	}
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(j.path)
	if err != nil || bytes.Contains(raw, bytes.TrimSpace(id)) || strings.Contains(fmt.Sprint(e), p.token) {
		t.Fatal("unexpected disclosure")
	}
	j.close()
	j2 := openJournal(t, dir)
	if j.clear(e) {
		t.Fatal("released lock still authorized to clear")
	}
	got, err := j2.load()
	if err != nil || got != e {
		t.Fatal("could not resume")
	}
	next, err := j2.markAttempt(got)
	if err != nil || !next.attempted || next.original != p || j2.clear(e) {
		t.Fatal("attempt transition lost")
	}
	j2.close()
	j3 := openJournal(t, dir)
	got, err = j3.load()
	if err != nil || got != next {
		t.Fatal("lost attempted marker")
	}
	if _, err := j3.markAttempt(got); err == nil {
		t.Fatal("duplicate attempt")
	}
	if !j3.clear(got) || j3.clear(got) {
		t.Fatal("clear not conditional")
	}
	if _, err := j3.load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("marker not removed")
	}
}

func TestJournalFreshness(t *testing.T) {
	j := openJournal(t, filepath.Join(t.TempDir(), "store"))
	e, err := j.start(journalPair(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []string{"reboot", "future", "expired"} {
		old := e
		switch test {
		case "reboot":
			old.boot = strings.Repeat("f", 64)
		case "future":
			old.seconds += 60
		case "expired":
			old.seconds -= 600
		}
		if old.fresh() {
			t.Fatalf("accepted %s", test)
		}
		if old.seconds < 0 {
			continue // A recently booted host cannot have a ten-minute-old marker.
		}
		if err := os.WriteFile(j.path, []byte(old.record()), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := j.load()
		if err != nil || got.fresh() {
			t.Fatalf("cannot identify stale record: %s", test)
		}
		if _, err := j.markAttempt(got); err == nil || !j.clear(got) {
			t.Fatalf("stale record must permit only verified cleanup: %s", test)
		}
	}
}

func TestJournalUntrustedRecord(t *testing.T) {
	for _, test := range []string{"legacy", "bad checksum", "too large", "mode", "hard link", "symlink", "fifo", "replaced"} {
		t.Run(test, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "store")
			j := openJournal(t, dir)
			e, err := j.start(journalPair(t))
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			check(err)
			other := j.path + ".other"
			switch test {
			case "legacy":
				check(os.WriteFile(j.path, []byte("V52 1 old\n"), 0600))
			case "bad checksum":
				check(os.WriteFile(j.path, []byte(strings.Replace(e.record(), "false", "true", 1)), 0600))
			case "too large":
				check(os.Truncate(j.path, 4096))
			case "mode":
				check(os.Chmod(j.path, 0644))
			case "hard link":
				check(os.Link(j.path, other))
			case "symlink":
				check(os.Rename(j.path, other))
				check(os.Symlink(other, j.path))
			case "fifo":
				check(os.Remove(j.path))
				check(syscall.Mkfifo(j.path, 0600))
			case "replaced":
				check(os.WriteFile(other, []byte(e.record()), 0600))
				check(os.Rename(other, j.path))
			}
			before, err := os.Lstat(j.path)
			check(err)
			if _, err := j.load(); test != "replaced" && (err == nil || errors.Is(err, os.ErrNotExist)) {
				t.Fatal("untrusted treated as usable or absent")
			}
			if _, err := j.start(e.original); err == nil {
				t.Fatal("started over existing marker")
			}
			if _, err := j.markAttempt(e); err == nil || j.clear(e) {
				t.Fatal("changed marker was overwritten or deleted")
			}
			after, err := os.Lstat(j.path)
			check(err)
			if !os.SameFile(before, after) {
				t.Fatal("pending path replaced")
			}
		})
	}
}

func TestJournalDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	j := openJournal(t, dir)
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+".old", dir); err != nil {
		t.Fatal(err)
	}
	if _, err := acquire(dir); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := j.start(journalPair(t)); err == nil {
		t.Fatal("wrote through replaced path")
	}
	j.close()
	if err := os.Chmod(dir+".old", 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := acquire(dir + ".old"); err == nil {
		t.Fatal("public directory accepted")
	}
}

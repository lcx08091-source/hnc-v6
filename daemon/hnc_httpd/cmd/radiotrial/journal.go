//go:build hnc_trial_lab

// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"hnc.io/dpid/runfs"
)

// Cooperate with older standalone scripts. Never overwrite or consume their
// pending record, even when it is old or their process has already exited.
const rootDir = "/data/adb/hnc-gt7-v51"

type journal struct {
	lock *os.File
	path string
}

func private(st os.FileInfo, mode os.FileMode) bool {
	raw, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(raw.Uid) == os.Geteuid() && st.Mode() == mode
}

func acquire(dir string) (*journal, error) {
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	j := &journal{lock: d, path: filepath.Join(dir, "pending")}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		j.close()
		return nil, err
	}
	if !j.held() {
		j.close()
		return nil, os.ErrPermission
	}
	return j, nil
}

func (j *journal) close() { j.lock.Close() }

func (j *journal) held() bool {
	dir, err := j.lock.Stat()
	if err != nil {
		return false
	}
	now, err := os.Lstat(filepath.Dir(j.path))
	return err == nil && private(now, os.ModeDir|0700) && os.SameFile(dir, now)
}

type entry struct {
	original  pair
	attempted bool
	boot      string
	seconds   int64

	// File identity is local to this reader, never serialized.
	dev, ino uint64
	mtime    int64
}

func (e entry) Format(s fmt.State, _ rune) { fmt.Fprint(s, "[private]") }

// Use elapsed time including suspend. Wall clock corrections must not extend
// the recovery window. Fail closed if either kernel source is unavailable.
func bootTime() (string, int64, error) {
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(strings.TrimSpace(string(id))) != 36 {
		return "", 0, os.ErrInvalid
	}
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return "", 0, err
	}
	part, _, ok := strings.Cut(string(b), ".")
	sec, err := strconv.ParseInt(part, 10, 64)
	if !ok || err != nil || sec < 0 {
		return "", 0, os.ErrInvalid
	}
	return fmt.Sprintf("%x", sha256.Sum256(id)), sec, nil
}

func (e entry) fresh() bool {
	boot, now, err := bootTime()
	return err == nil && e.boot == boot && e.seconds >= 0 && e.seconds <= now && now-e.seconds < 600
}

// Canonical framing plus checksum detects accidental damage. File ownership,
// mode and the directory lock protect access, not the checksum.
func (e entry) record() string {
	body := fmt.Sprintf("V65 %s %d %t %s", e.boot, e.seconds, e.attempted, e.original.line())
	return fmt.Sprintf("%s\n%x\n", body, sha256.Sum256([]byte(body)))
}

func (e *entry) identify(st os.FileInfo) {
	s := st.Sys().(*syscall.Stat_t)
	e.dev, e.ino, e.mtime = uint64(s.Dev), uint64(s.Ino), st.ModTime().UnixNano()
}

func (j *journal) snapshot() (entry, os.FileInfo, error) {
	if !j.held() {
		return entry{}, nil, os.ErrPermission
	}
	st, err := os.Lstat(j.path)
	if os.IsNotExist(err) {
		return entry{}, nil, os.ErrNotExist
	}
	if err != nil {
		return entry{}, nil, err
	}
	if !runfs.ValidRegular(st) || !private(st, 0600) || st.Size() > 320 {
		return entry{}, nil, os.ErrInvalid
	}
	raw, err := runfs.ReadRegularTail(j.path, st, 320)
	if err != nil {
		return entry{}, nil, os.ErrInvalid
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	f := strings.SplitN(line, " ", 5)
	if len(f) != 5 || f[0] != "V65" || len(f[1]) != 64 {
		return entry{}, nil, os.ErrInvalid
	}
	_, bad := hex.DecodeString(f[1])
	sec, err := strconv.ParseInt(f[2], 10, 64)
	p, ok := parsePair(f[4])
	e := entry{original: p, attempted: f[3] == "true", boot: f[1], seconds: sec}
	if bad != nil || err != nil || sec < 0 || !ok || !p.ready() || e.record() != string(raw) {
		return entry{}, nil, os.ErrInvalid
	}
	e.identify(st)
	return e, st, nil
}

func (j *journal) load() (entry, error) {
	e, _, err := j.snapshot()
	return e, err
}

func (j *journal) publish(e entry, previous os.FileInfo) (entry, error) {
	if !j.held() {
		return entry{}, os.ErrPermission
	}
	st, err := runfs.PublishSnapshot(j.path, []byte(e.record()), 0600, previous)
	if err != nil {
		return entry{}, err
	}
	if err := j.lock.Sync(); err != nil {
		return entry{}, err
	}
	e.identify(st)
	got, err := j.load()
	if err != nil || got != e {
		return entry{}, os.ErrInvalid
	}
	return got, nil
}

func (j *journal) start(original pair) (entry, error) {
	if !original.ready() {
		return entry{}, os.ErrInvalid
	}
	if _, err := j.load(); err == nil {
		return entry{}, os.ErrExist
	} else if err != os.ErrNotExist {
		return entry{}, err
	}
	boot, sec, err := bootTime()
	if err != nil {
		return entry{}, err
	}
	return j.publish(entry{original: original, boot: boot, seconds: sec}, nil)
}

func (j *journal) markAttempt(e entry) (entry, error) {
	current, st, err := j.snapshot()
	if err != nil || current != e || e.attempted || !e.fresh() {
		return entry{}, os.ErrInvalid
	}
	e.attempted = true
	return j.publish(e, st)
}

// Only after the caller has independently verified the original preferences.
func (j *journal) clear(e entry) bool {
	current, err := j.load()
	return err == nil && current == e && os.Remove(j.path) == nil && j.lock.Sync() == nil
}

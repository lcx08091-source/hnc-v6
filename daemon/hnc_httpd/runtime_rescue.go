package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	rescueMaxTailBytes = 4 << 20  // JSONL only
	rescueMaxJSONBytes = 32 << 20 // run/ tmpfs size. Never truncate a JSON document.
)

func rescueRunTargetDir(dir, name string) string {
	if name == "" || filepath.Base(name) != name || isProtectedRunSelfFile(name) || isOrphanTmpFileName(name) {
		return ""
	}
	switch {
	case name == "apk_domains.json", name == "app_labels_live.json",
		strings.HasPrefix(name, "fg_timeline.") && strings.HasSuffix(name, ".json"):
		return filepath.Join(dir, "data")
	case name == "label_samples.stats.json", strings.HasPrefix(name, "label_samples.") && strings.HasSuffix(name, ".capped"):
		return selfStudioDir(dir)
	case strings.HasSuffix(name, ".jsonl") && (strings.HasPrefix(name, "self_attrib.") ||
		strings.HasPrefix(name, "label_samples.") || strings.HasPrefix(name, "self_fg.")):
		return selfStudioDir(dir)
	}
	return ""
}

func sameRescueFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && a.Mode().IsRegular() && b.Mode().IsRegular() && os.SameFile(a, b) &&
		a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func stillRescueSource(path string, before os.FileInfo) bool {
	now, err := os.Lstat(path)
	return err == nil && sameRescueFile(before, now)
}

// runfs writers use .tmp.PID.SEQ and several scripts use .tmp.PID.
// A live or unreadable owner is not evidence of an abandoned write.
func expiredTemporary(dir string, e os.DirEntry, before time.Time) bool {
	name := e.Name()
	if !isOrphanTmpFileName(name) || isProtectedRunSelfFile(name) {
		return false
	}
	st, err := e.Info()
	if err != nil || !st.Mode().IsRegular() || !st.ModTime().Before(before) {
		return false
	}
	if at := strings.LastIndex(name, ".tmp."); at >= 0 {
		raw, _, _ := strings.Cut(name[at+5:], ".")
		if n, err := strconv.ParseInt(raw, 10, 32); err == nil && n > 0 {
			if err := syscall.Kill(int(n), 0); !errors.Is(err, syscall.ESRCH) {
				return false
			}
		}
	}
	return stillRescueSource(filepath.Join(dir, name), st)
}

func rescueRead(src string, before os.FileInfo) ([]byte, error) {
	if before == nil || !before.Mode().IsRegular() {
		return nil, errors.New("invalid rescue source")
	}
	f, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !sameRescueFile(before, st) {
		return nil, errors.New("rescue source changed")
	}
	size, start := st.Size(), int64(0)
	if strings.HasSuffix(src, ".jsonl") && size > rescueMaxTailBytes {
		// Include the previous byte so an exact record boundary is not lost.
		start = size - rescueMaxTailBytes - 1
		size = rescueMaxTailBytes + 1
	} else if size > rescueMaxJSONBytes {
		return nil, errors.New("structured data exceeds rescue budget")
	}
	data := make([]byte, size)
	if _, err := f.ReadAt(data, start); err != nil {
		return nil, err
	}
	if strings.HasSuffix(src, ".jsonl") {
		if len(data) > rescueMaxTailBytes {
			newline := bytes.IndexByte(data, '\n')
			if newline < 0 || newline == len(data)-1 {
				return nil, errors.New("no complete JSONL tail")
			}
			data = data[newline+1:]
		}
		// A partial final record may be a concurrent append. Keep the source
		// until the writer finishes instead of dropping a line.
		for line := range bytes.Lines(data) {
			line = bytes.TrimSpace(line)
			if len(line) > 0 && !json.Valid(line) {
				return nil, errors.New("invalid JSONL record")
			}
		}
	} else if strings.HasSuffix(src, ".json") && !json.Valid(data) {
		return nil, errors.New("invalid JSON document")
	}
	return data, nil
}

// Publish without replacing an independent persistent copy. A crash after
// publication but before retiring run/ is safe to resume via digest verification.
func rescueMigrateOneFile(src, dst string, info os.FileInfo) error {
	dir := filepath.Dir(dst)
	if err := backupDirCheck(dir, false); err != nil {
		return err
	}
	payload, err := rescueRead(src, info)
	if err != nil {
		return err
	}
	if !stillRescueSource(src, info) {
		return errors.New("rescue source changed")
	}
	if _, err := os.Lstat(dst); os.IsNotExist(err) {
		tmp, err := createSyncedTempFile(dst, payload, 0600)
		if err != nil {
			return err
		}
		defer os.Remove(tmp)
		if err := os.Link(tmp, dst); err != nil && !os.IsExist(err) {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := syncBackupDir(dir); err != nil {
		return err
	}
	want, err := os.Lstat(dst)
	if err != nil || !want.Mode().IsRegular() || want.Size() != int64(len(payload)) {
		return errors.New("conflicting rescue destination")
	}
	f, err := os.OpenFile(dst, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !sameRescueFile(want, st) {
		return errors.New("rescue destination changed")
	}
	expected := sha256.Sum256(payload)
	sum := sha256.New()
	if n, err := io.Copy(sum, io.LimitReader(f, st.Size()+1)); err != nil || n != st.Size() || !bytes.Equal(expected[:], sum.Sum(nil)) {
		return errors.New("rescue destination verification failed")
	}
	if !stillRescueSource(src, info) || !stillRescueSource(dst, want) {
		return errors.New("rescue file changed before retirement")
	}
	return os.Remove(src)
}

func rescueRuntime(dir string) (int, error) {
	if dir == "" {
		return 0, errors.New("empty HNC directory")
	}
	run := filepath.Join(dir, "run")
	for _, path := range []string{dir, run} {
		if err := backupDirCheck(path, false); err != nil {
			return 0, err
		}
	}
	entries, err := os.ReadDir(run)
	if err != nil {
		return 0, err
	}
	before := time.Now().Add(-orphanTmpMinAge)
	total := 0
	var failure error
	for _, e := range entries {
		if expiredTemporary(run, e, before) {
			if err := os.Remove(filepath.Join(run, e.Name())); err == nil {
				total++
			} else if !os.IsNotExist(err) {
				failure = err
			}
		}
	}
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0700); err != nil {
		return total, err
	}
	if err := checkConfigWriteTarget(dir); err != nil {
		return total, err
	}
	for _, e := range entries {
		name := e.Name()
		dstDir := rescueRunTargetDir(dir, name)
		if dstDir == "" {
			continue
		}
		info, err := e.Info()
		if err == nil {
			err = os.MkdirAll(dstDir, 0700)
		}
		if err == nil {
			err = rescueMigrateOneFile(filepath.Join(run, name), filepath.Join(dstDir, name), info)
		}
		if err != nil {
			log.Printf("rescue: kept %s: %v", sanitizeField(name), err)
			failure = err
			continue
		}
		total++
	}
	return total, failure
}

func rescueRunTmpfs(dir string) int {
	total, err := rescueRuntime(dir)
	if err != nil {
		log.Printf("warning: runtime rescue incomplete: %v", err)
	}
	if total > 0 {
		log.Printf("rescueRunTmpfs: cleaned/migrated %d file(s)", total)
	}
	return total
}

func rescueOnce(dir string) error {
	n, err := rescueRuntime(dir)
	if err != nil {
		return err
	}
	fmt.Printf("HNC_RESCUE=verified files=%d\n", n)
	return nil
}

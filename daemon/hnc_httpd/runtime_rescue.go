package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
)

const rescueMaxTailBytes = runfs.RescueMaxTailBytes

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
	return runfs.StillSource(filepath.Join(dir, name), st)
}

func rescueMigrateOneFile(src, dst string, info os.FileInfo) error {
	return runfs.MigrateRescueFile(src, dst, info)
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

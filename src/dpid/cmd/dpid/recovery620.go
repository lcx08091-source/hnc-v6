package main

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
)

const recoveryTemporaryAge = 10 * time.Minute

// 旧版按天输出的文件只接受生产者实际写出的日期与后缀，拒绝相似文件名。
func recoveryDaily(name string) (date string, days int) {
	kind, date, ok := strings.Cut(name, ".")
	if !ok {
		return "", 0
	}
	date, ext, ok := strings.Cut(date, ".")
	if !ok {
		return "", 0
	}
	if _, err := time.Parse("20060102", date); err != nil {
		return "", 0
	}
	switch {
	case kind == "self_attrib" && ext == "jsonl":
		return date, output.SelfAttribRetainDays
	case kind == "label_samples" && (ext == "jsonl" || ext == "capped"):
		return date, output.SelfStudioLabelRetentionDays
	}
	return "", 0
}

func ownedTemporary(name string) bool {
	base, suffix, ok := strings.Cut(name, ".tmp")
	if !ok {
		return false
	}
	switch base {
	case pidFileName, probeFileName, stateFileName, devIDFileName, ipNameFileName,
		discoverFileName, ja4FamilyFileName, flowLogFileName, apkDomainsFile,
		"app_labels_live.json", "ip_app_map.json", "ip_app_map.flat", "shm_vector.bin",
		"dpid.start_count", "label_samples.stats.json":
	default:
		if _, days := recoveryDaily(base); days == 0 {
			return false
		}
	}
	if suffix == "" {
		return true
	}
	if suffix[0] != '.' {
		return false
	}
	raw, sequence, hasSequence := strings.Cut(suffix[1:], ".")
	pid, err := strconv.ParseUint(raw, 10, 31)
	if err != nil || pid == 0 || strconv.FormatUint(pid, 10) != raw {
		return false
	}
	if hasSequence {
		n, err := strconv.ParseUint(sequence, 10, 64)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != sequence {
			return false
		}
	}
	// ENOSPC 触发时可能尚未持有实例锁，不处理其他活跃写者的临时文件。
	_, err = os.Stat(filepath.Join("/proc", raw))
	return os.IsNotExist(err)
}

func recoveryDir(dir string, create bool) error {
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return err
		}
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errors.New("invalid recovery directory")
	}
	return nil
}

func recoverRunEntry(run, data, studio string, e os.DirEntry, now time.Time) (int64, error) {
	name := e.Name()
	src := filepath.Join(run, name)
	date, days := recoveryDaily(name)
	dst := studio
	remove := false
	limit := int64(runfs.RescueMaxTailBytes)
	switch {
	case name == apkDomainsFile || name == "app_labels_live.json":
		dst = data
		limit = 16 << 20
	case name == "label_samples.stats.json":
	case days != 0:
		remove = now.Year() >= 2024 && date < now.AddDate(0, 0, -days).Format("20060102")
	case ownedTemporary(name):
		remove = true
	default:
		return -1, nil
	}
	info, err := e.Info()
	if err != nil {
		return -1, err
	}
	if !runfs.ValidRegular(info) {
		return -1, errors.New("not a private regular file")
	}
	if remove {
		if days == 0 && now.Sub(info.ModTime()) < recoveryTemporaryAge {
			return -1, nil
		}
		if !runfs.StillSource(src, info) {
			return -1, errors.New("expired file changed")
		}
		return info.Size(), os.Remove(src)
	}
	if info.Size() > limit && !strings.HasSuffix(name, ".jsonl") {
		return -1, errors.New("structured data exceeds recovery budget")
	}
	if err := recoveryDir(data, true); err != nil {
		return -1, err
	}
	if dst == studio {
		if err := recoveryDir(studio, true); err != nil {
			return -1, err
		}
	}
	return info.Size(), runfs.MigrateRescueFile(src, filepath.Join(dst, name), info)
}

func rescueTmpfsRunDir(runDir, dataDir string) {
	run := filepath.Clean(runDir)
	root := filepath.Dir(run)
	data := filepath.Join(root, "data")
	if !filepath.IsAbs(run) || run == "/" || dataDir != "" && filepath.Clean(dataDir) != data ||
		recoveryDir(root, false) != nil || recoveryDir(run, false) != nil {
		return
	}
	entries, err := os.ReadDir(run)
	if err != nil {
		return
	}
	studio := output.SelfStudioDir(root)
	now := time.Now()
	freed, count := int64(0), 0
	for _, e := range entries {
		n, err := recoverRunEntry(run, data, studio, e, now)
		if err != nil {
			log.Printf("WARN: tmpfs rescue kept %q: %v", e.Name(), err)
		} else if n >= 0 {
			freed += n
			count++
		}
	}
	if count > 0 {
		log.Printf("tmpfs-rescue: migrated/cleaned %d legacy file(s) from %s, freed %d bytes", count, run, freed)
	}
}

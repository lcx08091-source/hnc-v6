package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"hnc.io/dpid/runfs"
)

// 首次提交前两处日表均不存在，才可在重载后继续创建新表。旧时间戳 0 只表示提交时间未知。
// data 暂不可写时用 run 保存同次开机的提示，不能把整份日表挤进 tmpfs。
const appWriteErrorSuffix = ".json.write_err"
const appFirstWrite = "first"

func appWriteMarkers(dir, date string) [2]string {
	name := "app_usage." + date + appWriteErrorSuffix
	return [2]string{filepath.Join(dir, "data", name), filepath.Join(dir, "run", name)}
}

func readAppWriteGap(dir, date string) *int64 {
	at, _ := readAppWriteMarker(dir, date)
	return at
}

func readAppWriteMarker(dir, date string) (last *int64, first bool) {
	// 迁移先写 data 再撤 run，读者按相反顺序取证。
	paths := appWriteMarkers(dir, date)
	for _, path := range []string{paths[1], paths[0]} {
		raw, err := readStatusFile(path, 32)
		if os.IsNotExist(err) {
			continue
		}
		if err == nil && string(raw) == appFirstWrite {
			return new(int64), true
		}
		at, parseErr := strconv.ParseInt(string(raw), 10, 64)
		if err != nil || parseErr != nil || at < 0 {
			at = 0
		}
		return &at, false
	}
	return nil, false
}

func appWriteGap(dir, date string, d *appUsageDay) *int64 {
	if d != nil && d.WriteGapAfter != nil {
		return d.WriteGapAfter
	}
	return readAppWriteGap(dir, date)
}

func (h *appHistoryStatus) recordWriteGap(dir, date string, d *appUsageDay) bool {
	at := appWriteGap(dir, date, d)
	if at == nil {
		return false
	}
	if h.lastCommit == nil {
		h.lastCommit = make(map[string]int64)
	}
	h.lastCommit[date] = *at
	return true
}

// 源提示只能由恢复后的同一份提交撤销。与日表写者串行，避免把已清除的提示重新发布。
func migrateAppWriteGap(src, dst string, st os.FileInfo) {
	appUsage.saveMu.Lock()
	defer appUsage.saveMu.Unlock()
	if st.Size() > 32 {
		return
	}
	raw, err := runfs.ReadRegularTail(src, st, 32)
	if err != nil {
		return
	}
	if _, err = runfs.PublishJournal(dst, raw, 0600, nil); err == nil && runfs.StillSource(src, st) {
		_ = os.Remove(src)
	}
}

func markAppWriteGap(dir, date string) error {
	marker := appFirstWrite
	for _, path := range []string{appUsagePath(dir, date), appUsageLegacyPath(dir, date)} {
		st, err := statusFileInfo(path, appDayMaxBytes)
		if os.IsNotExist(err) {
			continue
		}
		marker = "0"
		if err == nil && runfs.ValidRegular(st) {
			marker = strconv.FormatInt(max(0, st.ModTime().Unix()), 10)
		}
		break
	}
	var faults error
	for _, path := range appWriteMarkers(dir, date) {
		st, err := statusFileInfo(path, 32)
		if err == nil && runfs.ValidRegular(st) {
			return nil
		}
		if os.IsNotExist(err) {
			_, err = runfs.PublishJournal(path, []byte(marker), 0600, nil)
			if err == nil {
				return nil
			}
		}
		faults = errors.Join(faults, err)
	}
	return faults
}

func commitAppDay(dir, date string, body []byte, err error) error {
	if !validAppDate(date) || dir == "" {
		return errAppDay
	}
	if err == nil {
		err = writeAppDay(dir, date, body)
	}
	if err != nil {
		return errors.Join(err, markAppWriteGap(dir, date))
	}
	for _, path := range appWriteMarkers(dir, date) {
		st, e := statusFileInfo(path, 32)
		if e == nil && runfs.StillSource(path, st) {
			if e = os.Remove(path); e != nil && !os.IsNotExist(e) {
				return e
			}
		}
	}
	return nil
}

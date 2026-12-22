// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"bytes"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"

	"hnc.io/dpid/runfs"
)

const bandRecordLimit = 8192

var errBandJournal = errors.New("unverified band trial journal")

type bandRecord struct {
	intent bandIntent
	path   string
	stat   os.FileInfo
	data   []byte
}

func bandRecordPath(dir string) (string, error) {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return "", errBandJournal
	}
	return filepath.Join(dir, "band_trial.pending"), nil
}

func syncBandRecordDir(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return errBandJournal
	}
	defer d.Close()
	if d.Sync() != nil {
		return errBandJournal
	}
	return nil
}

func saveBandRecord(dir string, intent bandIntent) (bandRecord, error) {
	path, err := bandRecordPath(dir)
	if err != nil {
		return bandRecord{}, err
	}
	p, err := json.Marshal(intent)
	if err != nil || len(p)+5 > bandRecordLimit {
		return bandRecord{}, errBandJournal
	}
	// Version and accidental corruption detection, not authentication.
	data := []byte{1}
	data = binary.LittleEndian.AppendUint32(data, crc32.ChecksumIEEE(p))
	data = append(data, p...)
	st, err := runfs.PublishSnapshot(path, data, 0600, nil)
	if err != nil || syncBandRecordDir(path) != nil {
		return bandRecord{}, errBandJournal
	}
	// Re-open the on-disk record, independently of the caller's slices.
	r, err := loadBandRecord(dir)
	if err != nil || !os.SameFile(st, r.stat) || !bytes.Equal(data, r.data) {
		return bandRecord{}, errBandJournal
	}
	return r, nil
}

func loadBandRecord(dir string) (bandRecord, error) {
	path, err := bandRecordPath(dir)
	if err != nil {
		return bandRecord{}, err
	}
	st, err := os.Lstat(path)
	if err != nil || !runfs.ValidRegular(st) || st.Mode().Perm() != 0600 {
		return bandRecord{}, errBandJournal
	}
	data, err := runfs.ReadRegular(path, bandRecordLimit)
	if err != nil || !runfs.StillSource(path, st) || len(data) < 6 || data[0] != 1 ||
		binary.LittleEndian.Uint32(data[1:]) != crc32.ChecksumIEEE(data[5:]) {
		return bandRecord{}, errBandJournal
	}
	var b bandIntent
	if json.Unmarshal(data[5:], &b, json.RejectUnknownMembers(true)) != nil {
		return bandRecord{}, errBandJournal
	}
	return bandRecord{b, path, st, data}, nil
}

func (r bandRecord) intact() bool {
	current, err := loadBandRecord(filepath.Dir(r.path))
	return err == nil && os.SameFile(current.stat, r.stat) && bytes.Equal(current.data, r.data)
}

func (r bandRecord) clear() error {
	if !r.intact() || os.Remove(r.path) != nil {
		return errBandJournal
	}
	return syncBandRecordDir(r.path)
}

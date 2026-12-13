package alert

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
)

// KnownDevice 仅包含设备合并可以迁移的两个字段。其余版本的附加键
// 由写入路径合并回原对象，不允许迁移操作清除其他设备的信息。
type KnownDevice struct {
	FirstSeen     int64 `json:"first_seen"`
	MarkedKnownAt int64 `json:"marked_known_at,omitempty"`
}

type knownEntry = KnownDevice
type knownFile struct {
	Version int                    `json:"version"`
	MACs    map[string]*knownEntry `json:"macs"`
	before  []byte
}

const knownLedgerLimit = 8 << 20

var ledgerMu sync.Mutex

func withKnownDevicesLock(knownPath string, fn func() error) error {
	deadline := time.Now().Add(3 * time.Second)
	busy := errors.New("已知设备账本繁忙，未保存")
	for !ledgerMu.TryLock() {
		if time.Now().After(deadline) {
			return busy
		}
		time.Sleep(5 * time.Millisecond)
	}
	defer ledgerMu.Unlock()
	if knownPath == "" {
		return errors.New("缺少已知设备账本路径")
	}
	dir := filepath.Dir(knownPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if d, err := os.Lstat(dir); err != nil || !d.IsDir() {
		return errors.New("设备账本目录无效")
	}
	lockPath := filepath.Join(dir, ".known_devices.lock")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer lf.Close()
	st, err := lf.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("设备账本锁无效")
	}
	for {
		err = syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN && err != syscall.EINTR {
			return err
		}
		if time.Now().After(deadline) {
			return busy
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	if cur, err := os.Lstat(lockPath); err != nil || !os.SameFile(st, cur) {
		return errors.New("设备账本锁发生变化")
	}
	return fn()
}

func knownBytes(path string) ([]byte, error) {
	dir, err := os.Lstat(filepath.Dir(path))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !dir.IsDir() {
		return nil, errors.New("设备账本目录无效")
	}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > knownLedgerLimit {
		return nil, errors.New("已知设备账本类型或大小异常")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if actual, err := f.Stat(); err != nil || !os.SameFile(st, actual) {
		return nil, errors.New("设备账本读取期间发生变化")
	}
	b, err := io.ReadAll(io.LimitReader(f, knownLedgerLimit+1))
	if err != nil || len(b) == 0 || len(b) > knownLedgerLimit || int64(len(b)) != st.Size() {
		return nil, errors.New("设备账本读取不完整")
	}
	return b, nil
}

func checkedKnownLedger(path string) (*knownFile, error) {
	b, err := knownBytes(path)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return &knownFile{Version: 1, MACs: map[string]*knownEntry{}}, nil
	}
	var f knownFile
	bad := errors.New("已知设备账本损坏，已保留原件")
	if json.Unmarshal(b, &f) != nil || f.MACs == nil || f.Version < 0 || f.Version > 1 {
		return nil, bad
	}
	m := make(map[string]*knownEntry, len(f.MACs))
	for k, v := range f.MACs {
		mac := normalizeMAC(k)
		if mac == "" || m[mac] != nil || v == nil || v.FirstSeen < 0 || v.MarkedKnownAt < 0 {
			return nil, bad
		}
		m[mac] = v
	}
	f.MACs = m
	f.before = b
	return &f, nil
}

func loadKnownLedger(path string) *knownFile {
	f, _ := checkedKnownLedger(path)
	return f
}

func saveKnownLedger(path string, f *knownFile) error {
	root := make(map[string]json.RawMessage)
	items := make(map[string]map[string]json.RawMessage)
	if f.before != nil {
		var prev map[string]map[string]json.RawMessage
		if err := json.Unmarshal(f.before, &root); err != nil {
			return err
		}
		if err := json.Unmarshal(root["macs"], &prev); err != nil {
			return err
		}
		for k, v := range prev {
			if key := normalizeMAC(k); f.MACs[key] != nil {
				items[key] = v
			}
		}
	}
	for mac, e := range f.MACs {
		if normalizeMAC(mac) != mac || e == nil || e.FirstSeen < 0 || e.MarkedKnownAt < 0 {
			return errors.New("设备记录无效")
		}
		v := items[mac]
		if v == nil {
			v = make(map[string]json.RawMessage)
			items[mac] = v
		}
		v["first_seen"], _ = json.Marshal(e.FirstSeen)
		if e.MarkedKnownAt > 0 {
			v["marked_known_at"], _ = json.Marshal(e.MarkedKnownAt)
		} else {
			delete(v, "marked_known_at")
		}
	}
	root["version"] = json.RawMessage("1")
	payload, err := json.Marshal(items)
	if err != nil {
		return err
	}
	root["macs"] = payload
	b, err := json.Marshal(root)
	if err != nil {
		return err
	}
	if len(b) > knownLedgerLimit {
		return errors.New("设备账本过大")
	}
	actual, err := knownBytes(path)
	if err != nil || !bytes.Equal(actual, f.before) {
		return errors.New("设备账本已变更，未覆盖")
	}
	if !bytes.Equal(b, actual) {
		if err = runfs.WriteAtomic(path, b, 0600, true); err != nil {
			return err
		}
		if got, err := knownBytes(path); err != nil || !bytes.Equal(got, b) {
			return errors.New("设备账本读回失败")
		}
	}
	return nil
}

// KnownDevices 供合并准备阶段做只读检查，返回独立副本，不创建锁或配置。
func KnownDevices(cfg Config) (map[string]KnownDevice, error) {
	f, err := checkedKnownLedger(cfg.KnownDevicesPath)
	if err != nil {
		return nil, err
	}
	out := make(map[string]KnownDevice, len(f.MACs))
	for k, v := range f.MACs {
		out[k] = *v
	}
	return out, nil
}

// RestoreKnown 只还原指定的地址，其他记录以锁内重读后的内容为准。
func RestoreKnown(cfg Config, entries map[string]*KnownDevice) error {
	return withKnownDevicesLock(cfg.KnownDevicesPath, func() error {
		f, err := checkedKnownLedger(cfg.KnownDevicesPath)
		if err != nil {
			return err
		}
		for mac, v := range entries {
			if mac == "" || normalizeMAC(mac) != mac {
				return errors.New("设备地址无效")
			}
			if v == nil {
				delete(f.MACs, mac)
				continue
			}
			cp := *v
			if prev := f.MACs[mac]; prev != nil && cp.FirstSeen == 0 {
				cp.FirstSeen = prev.FirstSeen
			}
			f.MACs[mac] = &cp
		}
		if f.before == nil && len(f.MACs) == 0 {
			return nil
		}
		return saveKnownLedger(cfg.KnownDevicesPath, f)
	})
}

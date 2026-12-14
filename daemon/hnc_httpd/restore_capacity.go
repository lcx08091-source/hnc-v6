package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"hnc.io/dpid/runfs"
)

const restorePartialLimit = 64 << 10

// 与 v6_sync.sh 的全量同步共用一行。仅在持有 TC 租约、单个下游已核验时调用。
// 多网卡合并后的冲突或容量结果无法归到单一接口，保留在该次恢复报告中。
func syncNativeIPv6Capacity(dir, iface string, idx int, partial map[string]V6NativeIPv6Partial, current func() bool) error {
	path := filepath.Join(dir, "run", "tc_restore_partial")
	old, oldErr := readStatusFile(path, restorePartialLimit)
	if oldErr != nil && !os.IsNotExist(oldErr) {
		return oldErr
	}
	key := iface + " 0 ipv6_capacity"
	needed := false
	for _, item := range partial {
		if item.OverCapacity > 0 {
			needed = true
			break
		}
	}
	rows := strings.Split(strings.TrimSuffix(string(old), "\n"), "\n")
	kept := rows[:0]
	found := false
	for _, row := range rows {
		if row == key {
			found = true
			continue
		}
		if row != "" {
			kept = append(kept, row)
		}
	}
	if found == needed {
		return nil
	}
	if needed {
		kept = append(kept, key)
	}
	if !isValidHotspotIfaceName(iface) || idx <= 0 || current == nil || !current() {
		return errors.New("同步 IPv6 覆盖状态时已失去操作权")
	}
	// 文件还可能因服务清理或接口换代而改变。暂存后的最后一步重新核对旧值。
	tmp := ""
	if len(kept) != 0 {
		b := []byte(strings.Join(kept, "\n") + "\n")
		if len(b) > restorePartialLimit {
			return errors.New("部分恢复记录超过大小限制")
		}
		release, err := runfs.BeginWrite(path, len(b))
		if err != nil {
			return err
		}
		defer release()
		tmp, err = createSyncedTempFile(path, b, 0600)
		if err != nil {
			return err
		}
		defer os.Remove(tmp)
	}
	now, e := v6ResolveIfaceIndexFn(iface)
	if e != nil || now != idx || readHotspotIfaceName(dir) != iface {
		return errors.New("同步 IPv6 覆盖状态时热点已改变")
	}
	latest, readErr := readStatusFile(path, restorePartialLimit)
	if (readErr != nil && !os.IsNotExist(readErr)) || os.IsNotExist(oldErr) != os.IsNotExist(readErr) || !bytes.Equal(latest, old) || !current() {
		return errors.New("IPv6 覆盖状态已由其它任务接管")
	}
	if tmp == "" {
		return os.Remove(path)
	}
	return os.Rename(tmp, path)
}

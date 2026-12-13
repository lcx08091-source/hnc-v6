package runfs

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// dpid.lock 已在 dpid 整个生命周期由唯一写入者锁定。原位写入等长的
// reset / ready 记录，无需替换锁文件，也不依赖秒级 mtime 或额外临时空间。
const (
	LegacySession     = "-"
	hotspotRecordSize = len("HNC1 ready 1000000000000000000\n")
)

// ParseHotspotRecord 严格校验完整的 ASCII 行。不要通过 JSON 的 float64 传递纳秒。
func ParseHotspotRecord(record string) (session string, ready bool) {
	if len(record) != hotspotRecordSize || record[len(record)-1] != '\n' {
		return "", false
	}
	ready = strings.HasPrefix(record, "HNC1 ready ")
	if !ready && !strings.HasPrefix(record, "HNC1 reset ") {
		return "", false
	}
	id := record[len("HNC1 ready ") : len(record)-1]
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n < 1_000_000_000_000_000_000 {
		return "", false
	}
	return id, ready
}

// HotspotSession 返回可用会话。空字符串表示换代中、读取失败或无法验证，
// 此时动态证据不可用。只对无锁、无 PID、无运行版本的离线目录保留兼容。
// 安装器在 data/runtime_version 留下版本，跨重启长期保留。
// 读取跨文件证据应在前后核对同一非空值。
func HotspotSession(runDir string) string {
	path := filepath.Join(runDir, "dpid.lock")
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		if _, err := os.Lstat(filepath.Join(runDir, "dpid.pid")); !os.IsNotExist(err) {
			return ""
		}
		if _, err := os.Lstat(filepath.Join(runDir, "..", "data", "runtime_version")); os.IsNotExist(err) {
			return LegacySession
		}
	}
	if err != nil || !ValidRegular(st) || st.Size() != int64(hotspotRecordSize) {
		return ""
	}
	f, err := os.OpenFile(path, regularFlags, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !sameFile(st, opened) {
		return ""
	}
	var b [hotspotRecordSize]byte
	if _, err := f.ReadAt(b[:], 0); err != nil {
		return ""
	}
	if session, ready := ParseHotspotRecord(string(b[:])); ready && exclusiveHolder(f) && StillSource(path, st) {
		return session
	}
	return ""
}

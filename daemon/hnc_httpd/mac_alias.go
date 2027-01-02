// mac_alias.go — v5.21 随机 MAC: 设备合并后的 MAC 别名表 data/mac_aliases.json
//
// 格式: 扁平对象 {"<old_mac>": "<new_mac>", ...}(小写, 冒号分隔)。只由 httpd 写
// (device_merge, 见 mac_merge_action.go), tmp+rename 原子发布。
//
// 用途: 历史用量文件(run/stats.YYYYMMDD.jsonl、run/online_hours.jsonl、
// run/app_usage.YYYYMMDD.json、data/stats_*.jsonl)按 MAC 记账且不回写; 合并后
// 各读取路径用 resolveMACAlias 把旧 MAC 的行归到新 MAC 名下, 历史自然累加:
//   /api/usage_month、/api/online_hours、/api/app_usage、/api/app_time、
//   /api/dpi_history、/api/stats(legacy / dpi)、配额控制器的历史下限、
//   应用时长上限的今日已用量。
// 链式合并(a→b 之后 b→c)在写入时就压平成 a→c, b→c; 读侧仍按最多 8 跳解析兜底。

package main

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/runfs"
)

const (
	macAliasesRelPath = "data/mac_aliases.json"
	macAliasesMax     = 1024
	macAliasesTTL     = int64(90 * 86400)
	macAliasTsPrefix  = "@ts:"
)

func macAliasesPath(hncDir string) string { return filepath.Join(hncDir, macAliasesRelPath) }

// macAliasMu 叶子互斥锁, 统一串行化 mac_aliases.json 的读改写(RMW)与内存缓存。
// 严格锁序: rmacReconcileMu -> s.actionMu -> 子模块锁 -> macArchiveMu -> rmacMu -> macMergeMu -> macAliasMu(叶子锁, 持锁期间严禁再拿任何其他锁)。
var macAliasMu sync.Mutex

var macAliasCache struct {
	path  string
	info  os.FileInfo
	mtime time.Time
	size  int64
	m     map[string]string
}

func cloneAliasMap(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// 缺失可表示从未合并。计费方若已有合并来源，须见到明确的新表才可解除。
func cachedMACAliases(dir string) (map[string]string, bool, error) {
	macAliasMu.Lock()
	defer macAliasMu.Unlock()
	path := macAliasesPath(dir)
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		invalidateMACAliasCacheLocked()
		return map[string]string{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !runfs.ValidRegular(st) {
		return nil, false, os.ErrInvalid
	}
	if macAliasCache.path == path && macAliasCache.m != nil && macAliasCache.info != nil &&
		os.SameFile(st, macAliasCache.info) && st.ModTime().Equal(macAliasCache.mtime) && st.Size() == macAliasCache.size {
		return cloneAliasMap(macAliasCache.m), true, nil
	}
	m, ts, err := readAliasTable(path)
	if err != nil {
		return nil, false, err
	}
	if !runfs.StillSource(path, st) {
		return nil, false, os.ErrInvalid
	}
	pruneMACAliasesMap(m, ts, time.Now().Unix())
	macAliasCache.path, macAliasCache.m = path, m
	macAliasCache.mtime, macAliasCache.size = st.ModTime(), st.Size()
	macAliasCache.info = st
	return cloneAliasMap(m), true, nil
}

func invalidateMACAliasCacheLocked() {
	macAliasCache.path = ""
	macAliasCache.info = nil
	macAliasCache.mtime = time.Time{}
	macAliasCache.size = 0
	macAliasCache.m = nil
}

// invalidateMACAliasCache 在外层不持任何锁的前提下独立短持叶子锁 macAliasMu 清空别名缓存(严守叶子锁序)。
func invalidateMACAliasCache() {
	macAliasMu.Lock()
	invalidateMACAliasCacheLocked()
	macAliasMu.Unlock()
}

// loadMACAliases 读别名表(按 mtime+size 缓存)。返回独立副本, 并发安全。
// 文件缺失/损坏 = 空表。
func loadMACAliases(hncDir string) map[string]string {
	m, _, err := cachedMACAliases(hncDir)
	if err != nil {
		return map[string]string{}
	}
	return m
}

// loadMACAliasesWithTsSnapshot 在 macAliasMu 保护下一次性返回裁剪后的别名映射与时间戳表。
func loadMACAliasesWithTsSnapshot(hncDir string) (map[string]string, map[string]int64) {
	macAliasMu.Lock()
	defer macAliasMu.Unlock()
	out, tsMap := readMACAliasesWithTs(macAliasesPath(hncDir))
	pruneMACAliasesMap(out, tsMap, time.Now().Unix())
	return out, tsMap
}

func readMACAliasesWithTs(path string) (map[string]string, map[string]int64) {
	m, ts, err := readAliasTable(path)
	if err != nil {
		return map[string]string{}, map[string]int64{}
	}
	return m, ts
}

// 合并、拆分和自动裁剪必须区分旧版无时间戳的合法记录、文件不存在及损坏。
// 只读统计保留原有空表降级；任何变更或管理界面都不能凭空表改写历史。
func readAliasTable(path string) (map[string]string, map[string]int64, error) {
	b, _, err := readBackupRegular(path, v6BackupMaxSingleFile)
	if os.IsNotExist(err) {
		return map[string]string{}, map[string]int64{}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return decodeAliasTable(b)
}

func decodeAliasTable(b []byte) (map[string]string, map[string]int64, error) {
	m := map[string]string{}
	times := map[string]int64{}
	var raw map[string]string
	if !jsontext.Value(b).IsValid() || json.Unmarshal(b, &raw) != nil || raw == nil {
		return nil, nil, errors.New("mac_aliases.json 格式损坏")
	}
	for k, v := range raw {
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.ToLower(strings.TrimSpace(v))
		if strings.HasPrefix(key, macAliasTsPrefix) {
			mac := strings.TrimPrefix(key, macAliasTsPrefix)
			ts, err := strconv.ParseInt(val, 10, 64)
			if _, dup := times[mac]; !validMAC(mac) || err != nil || ts < 0 || dup {
				return nil, nil, errors.New("mac_aliases.json 时间戳无效")
			}
			times[mac] = ts
			continue
		}
		if !validMAC(key) || !validMAC(val) || key == val || m[key] != "" {
			return nil, nil, errors.New("mac_aliases.json 设备映射无效")
		}
		m[key] = val
	}
	for from := range m {
		k := from
		for i := 0; m[k] != ""; i++ {
			if i >= 8 {
				return nil, nil, errors.New("mac_aliases.json 设备映射循环或超长")
			}
			k = m[k]
		}
	}
	return m, times, nil
}

func checkedAliases(dir string, now int64) (map[string]string, map[string]int64, error) {
	macAliasMu.Lock()
	defer macAliasMu.Unlock()
	aliases, ts, err := readAliasTable(macAliasesPath(dir))
	if err == nil {
		pruneMACAliasesMap(aliases, ts, now)
	}
	return aliases, ts, err
}

// pruneMACAliasesMap 按 90 天 TTL 与 1024 条容量上限裁剪别名表(原地修改 m 与 tsMap), 返回是否有变动。
func pruneMACAliasesMap(m map[string]string, tsMap map[string]int64, now int64) bool {
	changed := false
	if now > 0 {
		for k := range m {
			if ts := tsMap[k]; ts > 0 && now-ts > macAliasesTTL {
				delete(m, k)
				delete(tsMap, k)
				changed = true
			}
		}
	}
	for k := range tsMap {
		if _, ok := m[k]; !ok {
			delete(tsMap, k)
			changed = true
		}
	}
	if len(m) > macAliasesMax {
		type item struct {
			mac string
			ts  int64
		}
		all := make([]item, 0, len(m))
		for k := range m {
			all = append(all, item{mac: k, ts: tsMap[k]})
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].ts != all[j].ts {
				return all[i].ts < all[j].ts
			}
			return all[i].mac < all[j].mac
		})
		drop := len(m) - macAliasesMax
		for i := 0; i < drop; i++ {
			delete(m, all[i].mac)
			delete(tsMap, all[i].mac)
		}
		changed = true
	}
	return changed
}

func readMACAliasesFile(path string) map[string]string {
	out, tsMap := readMACAliasesWithTs(path)
	pruneMACAliasesMap(out, tsMap, time.Now().Unix())
	return out
}

// 写入按配置锁、别名叶子锁排序。定时裁剪同样会改写恢复清单中的别名文件。
func lockMACAliasWrite(dir string) (func(), error) {
	release, err := acquireConfigWriteLock(dir)
	if err != nil {
		return nil, err
	}
	macAliasMu.Lock()
	return func() {
		macAliasMu.Unlock()
		release()
	}, nil
}

// saveMACAliases 原子写别名表并让缓存失效(同秒同尺寸的改写 mtime 可能不变)。
func saveMACAliases(hncDir string, m map[string]string) error {
	return saveMACAliasesAt(hncDir, m, time.Now().Unix(), nil)
}

// saveMACAliasesAt 支持指定当前时间与自定义时间戳映射(供归档/后台裁剪与单测精确控制 TTL)。
func saveMACAliasesAt(hncDir string, m map[string]string, now int64, customTs map[string]int64) error {
	unlock, err := lockMACAliasWrite(hncDir)
	if err != nil {
		return err
	}
	defer unlock()
	return saveMACAliasesAtLocked(hncDir, m, now, customTs)
}

func saveMACAliasesAtLocked(hncDir string, m map[string]string, now int64, customTs map[string]int64) error {
	path := macAliasesPath(hncDir)
	prevM, prevTs, err := readAliasTable(path)
	if err != nil {
		return err
	}
	clean := map[string]string{}
	tsOut := map[string]int64{}
	for k, v := range m {
		ks, vs := strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
		if !validMAC(ks) || !validMAC(vs) || ks == vs {
			continue
		}
		clean[ks] = vs
		if customTs != nil && customTs[ks] > 0 {
			tsOut[ks] = customTs[ks]
		} else if prevV, had := prevM[ks]; had && prevV == vs && prevTs[ks] > 0 {
			tsOut[ks] = prevTs[ks]
		} else if now > 0 {
			tsOut[ks] = now
		}
	}
	pruneMACAliasesMap(clean, tsOut, now)
	raw := make(map[string]string, len(clean)*2)
	for k, v := range clean {
		raw[k] = v
		if ts := tsOut[k]; ts > 0 {
			raw[macAliasTsPrefix+k] = strconv.FormatInt(ts, 10)
		}
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	err = writeFileAtomicWithPerm(path, b, 0600)
	invalidateMACAliasCacheLocked()
	if err != nil {
		return err
	}
	got, _, err := readBackupRegular(path, v6BackupMaxSingleFile)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, b) {
		return errors.New("mac_aliases.json 写入后不一致")
	}
	return nil
}

// commitMACAliasStep 在叶子锁 macAliasMu 内原子完成快照采集、别名链压平登记与写盘提交。
func commitMACAliasStep(hncDir, from, to string, now int64) (fileSnap, error) {
	unlock, err := lockMACAliasWrite(hncDir)
	if err != nil {
		return fileSnap{}, err
	}
	defer unlock()
	path := macAliasesPath(hncDir)
	m, ts, err := readAliasTable(path)
	if err != nil {
		return fileSnap{}, err
	}
	pruneMACAliasesMap(m, ts, now)
	if m[from] != "" || m[to] != "" {
		return fileSnap{}, fmt.Errorf("设备 %s 或 %s 已处于合并状态", from, to)
	}
	if len(m) >= macAliasesMax {
		return fileSnap{}, errors.New("设备别名已满")
	}
	snap, err := mergeSnapshot(path)
	if err != nil {
		return fileSnap{}, err
	}
	addMACAlias(m, from, to)
	if err := saveMACAliasesAtLocked(hncDir, m, now, nil); err != nil {
		return snap, err
	}
	current, _, err := readAliasTable(path)
	if err != nil || current[from] != to {
		return snap, errors.New("合并后的别名未保留")
	}
	return snap, nil
}

// undoMACAliasStep 在叶子锁 macAliasMu 内原子恢复快照并使缓存失效。
func undoMACAliasStep(snap fileSnap) error {
	if snap.path == "" {
		return nil
	}
	unlock, err := lockMACAliasWrite(filepath.Dir(filepath.Dir(snap.path)))
	if err != nil {
		return err
	}
	defer unlock()
	err = snap.restore()
	invalidateMACAliasCacheLocked()
	return err
}

// removeMACAliasFrom 在叶子锁 macAliasMu 内原子删除指定旧 MAC 别名绑定并写盘。
func removeMACAliasFrom(hncDir, from string, now int64) error {
	unlock, err := lockMACAliasWrite(hncDir)
	if err != nil {
		return err
	}
	defer unlock()
	m, ts, err := readAliasTable(macAliasesPath(hncDir))
	if err != nil {
		return err
	}
	pruneMACAliasesMap(m, ts, now)
	delete(m, from)
	return saveMACAliasesAtLocked(hncDir, m, now, nil)
}

// pruneMACAliases 周期性裁剪过期(>90 天)或超上限(>1024 条)的别名记录; 无变动时零写盘。
func pruneMACAliases(hncDir string, now int64) {
	path := macAliasesPath(hncDir)
	before, err := os.Lstat(path)
	if err != nil {
		return
	}
	macAliasMu.Lock()
	m, tsMap := readMACAliasesWithTs(path)
	macAliasMu.Unlock()
	if len(m) == 0 && len(tsMap) == 0 {
		return
	}
	changed := false
	if now > 0 {
		for k := range m {
			if tsMap[k] <= 0 {
				tsMap[k] = now
				changed = true
			}
		}
	}
	if pruneMACAliasesMap(m, tsMap, now) {
		changed = true
	}
	if changed {
		// 无变化时保持零写盘。重新取写锁后核对代次，已换代则留给下一轮重新计算。
		unlock, err := lockMACAliasWrite(hncDir)
		if err != nil {
			return
		}
		defer unlock()
		if current, err := os.Lstat(path); err == nil && sameStatusFile(before, current) {
			_ = saveMACAliasesAtLocked(hncDir, m, now, tsMap)
		}
	}
}

// addMACAlias 在 m 上登记 from→to 并压平链: 指向 from 的旧别名改指 to; to 自己
// 若曾是别名(反向合并)则删掉, 避免环。
func addMACAlias(m map[string]string, from, to string) {
	delete(m, to)
	for k, v := range m {
		if v == from {
			m[k] = to
		}
	}
	m[from] = to
}

// resolveMACAlias 沿别名链解析到当前 MAC(小写); 不在表里原样返回小写。
func resolveMACAlias(al map[string]string, mac string) string {
	mac = strings.ToLower(mac)
	if len(al) == 0 {
		return mac
	}
	for i := 0; i < 8; i++ {
		n, ok := al[mac]
		if !ok || n == mac {
			break
		}
		mac = n
	}
	return mac
}

// 恢复这一次压平的入边。迁移之后被单独解绑或更改的记录保持原状。
func releaseMergedAlias(dir, from, to string, arch *macMergeArchive, now int64) error {
	unlock, err := lockMACAliasWrite(dir)
	if err != nil {
		return err
	}
	defer unlock()
	m, ts, err := readAliasTable(macAliasesPath(dir))
	if err != nil {
		return err
	}
	pruneMACAliasesMap(m, ts, now)
	if err := unmergeAlias(m, from, to, arch); err != nil {
		return err
	}
	return saveMACAliasesAtLocked(dir, m, now, ts)
}

func unmergeAlias(m map[string]string, from, to string, arch *macMergeArchive) error {
	if resolveMACAlias(m, from) != to {
		return errors.New("设备绑定已发生变化")
	}
	delete(m, from)
	if arch != nil {
		for _, old := range arch.RedirectedAliases {
			if m[old] == to {
				m[old] = from
			}
		}
	}
	return nil
}

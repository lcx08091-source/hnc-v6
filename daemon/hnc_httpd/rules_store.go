// rules_store.go — HNC v5.40.0 T3: 高频 data/rules.json 进程内加锁原子存储引擎。
//
// 设计目标:
//  1. 毫秒级进程内并发安全读写: 全局互斥锁 + mtime/size 双检内存快照缓存, 消除高频滑块调速时
//     反复 fork sh + awk(hnc_json) 带来的百毫秒级开销与文件锁竞争。
//  2. 100% 未知字段无损保留: 采用 json.NewDecoder + UseNumber 解码为动态树 map[string]interface{},
//     任意顶层扩展配置或设备级自定义字段(如 delay_ms/sqm_enabled/quota/schedule 等)在更新时原样保留。
//  3. 触发 dpid/watchdog inotify 联动: 写入同目录隐藏临时文件 (.rules.json.tmp.*) (0600) -> fsync
//     -> os.Rename 原子覆盖 data/rules.json, 确保外部守护进程的 IN_MOVED_TO / mtime 监听即时触发,
//     同时协同遵守 run/json.lock 目录锁(基于 /proc/<pid> 判活回收陈旧锁, 严禁调用 ps/pidof)。
//  4. 单测桩零回归委托: 当 !useNativeDataplane(hncDir) 且存在假脚本 bin/json_set.sh 时, 自动委托
//     runBin(hncDir, "json_set.sh", ...) 执行, 确保既有 60+ 单测对脚本参数序列的断言 100% 通过。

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
	"sync/atomic"
	"syscall"
	"time"

	"hnc.io/dpid/dataplan"
)

var (
	errMarkIDExhausted  = errors.New("rulesStore: mark_id pool [1..99] exhausted")
	errRulesLockTimeout = errors.New("rulesStore: cross-process json lock timeout")
	errRulesDirSync     = errors.New("规则文件已替换，目录同步失败")
)

const rulesMaxGoodBackups = 5

// 访问判定与监听器读同一份控制配置，限制异常文件的单次分配。
const controlRulesMaxBytes = 16 << 20

// rulesCrossLockTimeout 跨进程 flock(run/.json_fd) + mkdir(run/json.lock) 最大等待时间(单测可调)。
var rulesCrossLockTimeout = 3 * time.Second

// rulesStoreEngine 提供全局互斥锁保护的 data/rules.json 原子读写引擎。
// 严格遵守 32 位 ARM 8 字节对齐铁律: 所有 atomic.Uint64 字段必须位于结构体起始偏移 (offset 0), 新增字段追加末尾。
type rulesStoreEngine struct {
	readHits        atomic.Uint64
	readMisses      atomic.Uint64
	atomicWrites    atomic.Uint64
	stubDelegates   atomic.Uint64
	mu              sync.Mutex
	cachedPath      string
	cachedModNano   int64
	cachedSize      int64
	cachedSnapshot  map[string]interface{}
	lastBackupPath  string
	lastBackupBytes []byte
	backupSeq       uint64
	cachedFile      os.FileInfo
	// 单实例只服务一个目录。只读鉴权入口不取 mu，也不依赖可被清空的缓存。
	observedPath atomic.Pointer[string]
}

// rulesStore 全局单例引擎。
var rulesStore = &rulesStoreEngine{}

// rulesTopAlwaysString 与 bin/json_set.sh 的 json_top_field_is_string 严格同源:
// 这些顶层字段语义上恒为字符串, 绝不能把纯数字 WiFi 密码(如 "12345678" / "01234567")误转为 JSON 数字。
var rulesTopAlwaysString = map[string]bool{
	"hotspot_ssid":       true,
	"hotspot_pass":       true,
	"hotspot_iface":      true,
	"clsact_bpf_mode":    true,
	"hotspot_time_start": true,
	"hotspot_time_end":   true,
}

func rulesFilePath(hncDir string) string {
	return filepath.Join(hncDir, "data", "rules.json")
}

func shouldDelegateJSONSetStub(hncDir string) bool {
	if useNativeDataplane(hncDir) {
		return false
	}
	st, err := os.Stat(filepath.Join(hncDir, "bin", "json_set.sh"))
	return err == nil && !st.IsDir()
}

func defaultRulesRoot() map[string]interface{} {
	return map[string]interface{}{
		"version":        json.Number("1"),
		"whitelist_mode": false,
		"devices":        map[string]interface{}{},
		"blacklist":      []interface{}{},
		"whitelist":      []interface{}{},
	}
}

// 旧版没有独立启用开关。仅当存在有效的设备标记和完整的正速率时
// 推断启用；显式 false、null、部分损坏和纯应用限速都不能反向启用。
func legacyDeviceLimit(d map[string]any) bool {
	if _, has := d["limit_enabled"]; has {
		return false
	}
	mark, err := strconv.Atoi(strings.TrimSpace(anyToRuleString(d["mark_id"])))
	if err != nil || mark < 1 || mark > 99 {
		return false
	}
	down, okD := storedLimitRate(d["down_mbps"])
	up, okU := storedLimitRate(d["up_mbps"])
	return okD && okU && (down != "0" || up != "0")
}

// 只修改尚未发布的解码结果，不重写磁盘或清除离线待同步标志。
func normalizeLegacyDeviceLimits(root map[string]any) {
	devs, _ := root["devices"].(map[string]any)
	for _, raw := range devs {
		if d, ok := raw.(map[string]any); ok && legacyDeviceLimit(d) {
			d["limit_enabled"] = true
		}
	}
	normalizeLegacyAppQoS(root)
}

func normalizeLegacyAppQoS(root map[string]any) {
	devs, _ := root["devices"].(map[string]any)
	for _, raw := range devs {
		d, _ := raw.(map[string]any)
		if on, known := dataplan.AppQoSFlag(d["app_qos"]); known {
			d["app_qos"] = on
		}
	}
}

func (rs *rulesStoreEngine) observePath(path string) {
	if last := rs.observedPath.Load(); last == nil || *last != path {
		seen := path
		rs.observedPath.Store(&seen)
	}
}

var errMissingRules = errors.New("规则文件缺失，已有配置记录，请先恢复")

// 缺文件只有在从未看到原件且没有历史快照时才表示首装。读取入口
// 不去解码旧备份，更不能在一次 GET 中恢复旧的远程访问设置。
func (rs *rulesStoreEngine) checkFirstInstall(dir string) error {
	if seen := rs.observedPath.Load(); seen != nil && *seen == rulesFilePath(dir) {
		return errMissingRules
	}
	if err := checkRulesWriteTarget(dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(dir, "data", ".json_backups"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, entry := range entries {
		if isRulesBackup(entry.Name()) {
			rs.observePath(rulesFilePath(dir))
			return errMissingRules
		}
	}
	return nil
}

func isRulesBackup(name string) bool {
	return strings.HasPrefix(name, "rules.json.") && strings.HasSuffix(name, ".bak")
}

// 访问策略与设置页读取同一版本且绝不触发自动修复。读取请求不能
// 把损坏的现状悄悄替换成旧缓存，尤其是曾经关闭鉴权的配置。
func readControlRules(dir string, before os.FileInfo) (map[string]any, error) {
	b, err := readControlRulesBytes(dir, before)
	if err != nil {
		return nil, err
	}
	return decodeControlRules(b)
}

func readControlRulesBytes(dir string, before os.FileInfo) ([]byte, error) {
	if err := checkConfigWriteTarget(dir); err != nil {
		return nil, err
	}
	p := rulesFilePath(dir)
	if before == nil {
		var err error
		before, err = os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) {
				if prior := rulesStore.checkFirstInstall(dir); prior != nil {
					return nil, prior
				}
			}
			return nil, err
		}
	}
	rulesStore.observePath(p)
	b, _, err := readRegularSnapshot(p, before, controlRulesMaxBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errMissingRules
		}
		return nil, err
	}
	return b, nil
}

func decodeControlRules(b []byte) (map[string]any, error) {
	root, err := decodeRulesBytes(b)
	if err != nil {
		return nil, err
	}
	for _, key := range []string{"auth_required", "remote_enabled"} {
		if v, exists := root[key]; exists {
			if _, ok := v.(bool); !ok {
				return nil, fmt.Errorf("invalid rules.json %s", key)
			}
		}
	}
	return root, nil
}

func decodeRulesBytes(b []byte) (map[string]interface{}, error) {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return nil, errors.New("empty rules.json file")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root map[string]interface{}
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	if int(dec.InputOffset()) < len(trimmed) && len(bytes.TrimSpace(trimmed[dec.InputOffset():])) > 0 {
		return nil, errors.New("trailing garbage after JSON root")
	}
	// UseNumber 保留未知字段的整数精度，但 v1 解码允许最后一次出现的
	// 字段覆盖旧值。鉴权开关和设备编号都不能据此进行读改写。
	if !jsontext.Value(trimmed).IsValid() {
		return nil, errors.New("rules.json 含重复字段或无效编码")
	}
	if !validRuleContainers(root) {
		return nil, errors.New("rules.json 的根对象或设备与名单字段类型异常")
	}
	ensureRulesBaseContainers(root)
	normalizeLegacyDeviceLimits(root)
	return root, nil
}

// 缺字段兼容旧版，存在但损坏的字段不能在下一次无关写入中被改成空列表。
func validRuleContainers(root map[string]any) bool {
	if !ruleSnapshotAvailable(root) {
		return false
	}
	if v, has := root["whitelist"]; has {
		if _, ok := v.([]any); !ok {
			return false
		}
	}
	return true
}

func ensureRulesBaseContainers(root map[string]interface{}) {
	if _, ok := root["version"]; !ok {
		root["version"] = json.Number("1")
	}
	if _, ok := root["whitelist_mode"]; !ok {
		root["whitelist_mode"] = false
	}
	if _, ok := root["devices"].(map[string]interface{}); !ok {
		root["devices"] = map[string]interface{}{}
	}
	if _, ok := root["blacklist"].([]interface{}); !ok {
		root["blacklist"] = []interface{}{}
	}
	if _, ok := root["whitelist"].([]interface{}); !ok {
		root["whitelist"] = []interface{}{}
	}
}

func deepCloneJSONValue(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		cp := make(map[string]interface{}, len(x))
		for k, val := range x {
			cp[k] = deepCloneJSONValue(val)
		}
		return cp
	case []interface{}:
		cp := make([]interface{}, len(x))
		for i, val := range x {
			cp[i] = deepCloneJSONValue(val)
		}
		return cp
	default:
		return x
	}
}

func deepCloneRulesMap(m map[string]interface{}) map[string]interface{} {
	if m == nil {
		return defaultRulesRoot()
	}
	cp, _ := deepCloneJSONValue(m).(map[string]interface{})
	return cp
}

// acquireCrossProcJSONLock 严格遵守全局锁序:
//
//	rulesStore.mu -> flock(run/.json_fd) -> mkdir(run/json.lock) -> jsonCache.mu
//
// 严禁先 mkdir 后 flock(防与 bin/hnc_json 跨进程反向死锁); 锁超时必须返回错误, 严禁脱锁裸 Rename!
func acquireCrossProcJSONLock(hncDir string) (func(), error) {
	runDir := filepath.Join(hncDir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, err
	}
	waitMax := rulesCrossLockTimeout
	if waitMax <= 0 {
		waitMax = 3 * time.Second
	}
	deadline := time.Now().Add(waitMax)

	fdPath := filepath.Join(runDir, ".json_fd")
	if st, err := os.Lstat(runDir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("invalid JSON run directory %s", runDir)
	}
	fdFile, err := os.OpenFile(fdPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	if st, err := fdFile.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = fdFile.Close()
		return nil, fmt.Errorf("invalid JSON lock file %s", fdPath)
	}
	flockHeld := false
	releaseFlock := func() {
		if flockHeld {
			_ = syscall.Flock(int(fdFile.Fd()), syscall.LOCK_UN)
			flockHeld = false
		}
		if fdFile != nil {
			_ = fdFile.Close()
			fdFile = nil
		}
	}

	for {
		ferr := syscall.Flock(int(fdFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if ferr == nil {
			flockHeld = true
			break
		}
		if errors.Is(ferr, syscall.ENOSYS) || errors.Is(ferr, syscall.ENOTSUP) || errors.Is(ferr, syscall.EOPNOTSUPP) {
			releaseFlock()
			break
		}
		if !errors.Is(ferr, syscall.EWOULDBLOCK) && !errors.Is(ferr, syscall.EAGAIN) && !errors.Is(ferr, syscall.EINTR) {
			releaseFlock()
			return nil, ferr
		}
		if time.Now().After(deadline) {
			releaseFlock()
			return nil, fmt.Errorf("%w: flock %s", errRulesLockTimeout, fdPath)
		}
		time.Sleep(10 * time.Millisecond)
	}

	lockDir := filepath.Join(runDir, "json.lock")
	selfPidStr := strconv.Itoa(os.Getpid())
	for {
		merr := os.Mkdir(lockDir, 0o700)
		if merr == nil {
			st, err := initJSONLock(lockDir, selfPidStr)
			if err != nil {
				releaseFlock()
				return nil, err
			}
			return sync.OnceFunc(func() {
				removeJSONLock(lockDir, st, selfPidStr)
				releaseFlock()
			}), nil
		}
		if !os.IsExist(merr) {
			releaseFlock()
			return nil, merr
		}
		reclaimed := reclaimStaleJSONLockDir(lockDir)
		if time.Now().After(deadline) {
			releaseFlock()
			return nil, fmt.Errorf("%w: mkdir %s", errRulesLockTimeout, lockDir)
		}
		// 已确认清理成功就立即尝试 mkdir。未拿到锁仍使用原截止时间和退避。
		if !reclaimed {
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// acquireCooperativeJSONLock 供包内协同写者(如黑匣子备份恢复)按同一全局锁序
// flock(run/.json_fd) -> mkdir(run/json.lock) 获取跨进程锁; 遇到非竞争路径错误时立即返回空释放函数。
func acquireCooperativeJSONLock(hncDir string) func() {
	unlock, err := acquireCrossProcJSONLock(hncDir)
	if err != nil || unlock == nil {
		return func() {}
	}
	return unlock
}

func checkRulesWriteTarget(hncDir string) error {
	if err := checkConfigWriteTarget(hncDir); err != nil {
		return err
	}
	dataDir := filepath.Join(hncDir, "data")
	if err := backupDirCheck(filepath.Join(dataDir, ".json_backups"), false); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// 此处总是在锁内重新读取并确认缺失或损坏。先保留原件，再原子替换，不能制造
// 一个 rules.json 短暂缺失的窗口，也不能在保存失败时只留下归档文件。
func (rs *rulesStoreEngine) recoverRulesLocked(hncDir, path string, broken []byte, missing bool) (map[string]interface{}, error) {
	if err := checkRulesWriteTarget(hncDir); err != nil {
		return nil, err
	}
	backupDir := filepath.Join(hncDir, "data", ".json_backups")
	candidates, err := os.ReadDir(backupDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var backups []os.FileInfo
	hadBackup := false
	for _, entry := range candidates {
		name := entry.Name()
		if !isRulesBackup(name) {
			continue
		}
		hadBackup = true
		if strings.HasSuffix(name, ".bad.bak") {
			continue
		}
		if st, err := entry.Info(); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
			backups = append(backups, st)
		}
	}
	sort.Slice(backups, func(i, j int) bool {
		if backups[i].ModTime().Equal(backups[j].ModTime()) {
			return backups[i].Name() > backups[j].Name()
		}
		return backups[i].ModTime().After(backups[j].ModTime())
	})
	var restored map[string]any
	for _, bak := range backups {
		raw, _, err := readRegularSnapshot(filepath.Join(backupDir, bak.Name()), bak, controlRulesMaxBytes)
		if err != nil {
			continue
		}
		if restored, err = decodeControlRules(raw); err == nil {
			break
		}
	}
	if missing && restored == nil {
		seen := rs.observedPath.Load()
		if hadBackup || seen != nil && *seen == path {
			return nil, errMissingRules
		}
		return defaultRulesRoot(), nil
	}
	if restored == nil && rs.cachedPath == path && validRuleContainers(rs.cachedSnapshot) {
		restored = deepCloneRulesMap(rs.cachedSnapshot)
	}
	if restored == nil {
		if hadBackup || json.Valid(broken) {
			return nil, errors.New("rules.json 结构或备份异常，已保留原件，请检查配置")
		}
		// 兼容首次安装从未保存过规则，且现有文件完全不可解析的旧版自愈路径。
		restored = defaultRulesRoot()
	}
	if missing {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return nil, errors.New("恢复期间规则路径已变化，请重新读取")
		}
	} else {
		archive := fmt.Sprintf("%s.corrupt.%d", path, time.Now().UnixNano())
		if err := writeFreshSyncedFile(archive, broken, 0600); err != nil {
			return nil, err
		}
	}
	if err := rs.saveHoldingCrossLock(hncDir, restored); err != nil {
		return nil, err
	}
	return deepCloneRulesMap(restored), nil
}

// 启动或维护模式在处理完中断的跨文件事务之后调用。正常安装不新增
// 文件或锁；只在规则疑似丢失时持锁重读，避免覆盖刚完成的另一笔恢复。
func (rs *rulesStoreEngine) recoverMissingAtStartup(dir string) error {
	path := rulesFilePath(dir)
	if err := checkConfigWriteTarget(dir); err != nil {
		return err
	}
	if st, err := os.Lstat(path); err == nil {
		if !st.Mode().IsRegular() {
			return errors.New("规则文件不是常规文件")
		}
		rs.observePath(path)
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := rs.checkFirstInstall(dir); !errors.Is(err, errMissingRules) {
		return err
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	release, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return err
	}
	defer release()
	_, err = rs.loadFreshHoldingCrossLock(dir)
	return err
}

func (rs *rulesStoreEngine) loadLocked(hncDir string) (map[string]interface{}, error) {
	path := rulesFilePath(hncDir)
	st, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			if err := rs.checkFirstInstall(hncDir); err != nil {
				return nil, err
			}
			return defaultRulesRoot(), nil
		}
		return nil, err
	}
	rs.observePath(path)
	if rs.cachedSnapshot != nil &&
		rs.cachedPath == path &&
		os.SameFile(rs.cachedFile, st) &&
		rs.cachedModNano == st.ModTime().UnixNano() &&
		rs.cachedSize == st.Size() {
		rs.readHits.Add(1)
		return deepCloneRulesMap(rs.cachedSnapshot), nil
	}

	rs.readMisses.Add(1)
	b, err := readCurrentConfig(path, st)
	if err != nil {
		return nil, err
	}
	root, err := decodeRulesBytes(b)
	if err != nil {
		// 其他进程可能正在修复。获得锁后必须从磁盘重新开始判断。
		unlock, err := acquireCrossProcJSONLock(hncDir)
		if err != nil {
			return nil, err
		}
		defer unlock()
		return rs.loadFreshHoldingCrossLock(hncDir)
	}
	if st2, err2 := os.Lstat(path); err2 == nil &&
		os.SameFile(st, st2) &&
		st2.ModTime().UnixNano() == st.ModTime().UnixNano() &&
		st2.Size() == st.Size() {
		rs.cachedPath = path
		rs.cachedFile = st
		rs.cachedModNano = st.ModTime().UnixNano()
		rs.cachedSize = st.Size()
		rs.cachedSnapshot = deepCloneRulesMap(root)
	}
	return root, nil
}

// loadFreshHoldingCrossLock 在已持有跨进程排他锁的前提下直接读取磁盘最新 rules.json,
// 彻底杜绝外部脚本同秒同长写入与进程内旧缓存碰撞回盖。
func (rs *rulesStoreEngine) loadFreshHoldingCrossLock(hncDir string) (map[string]interface{}, error) {
	if err := checkRulesWriteTarget(hncDir); err != nil {
		return nil, err
	}
	path := rulesFilePath(hncDir)
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return rs.recoverRulesLocked(hncDir, path, nil, true)
	}
	if err != nil {
		return nil, err
	}
	rs.observePath(path)
	b, err := readCurrentConfig(path, st)
	if err != nil {
		return nil, err
	}
	root, err := decodeRulesBytes(b)
	if err != nil {
		return rs.recoverRulesLocked(hncDir, path, b, false)
	}
	if st, err2 := os.Stat(path); err2 == nil {
		rs.cachedPath = path
		rs.cachedFile = st
		rs.cachedModNano = st.ModTime().UnixNano()
		rs.cachedSize = st.Size()
		rs.cachedSnapshot = deepCloneRulesMap(root)
	}
	return root, nil
}

func (rs *rulesStoreEngine) writeGoodBackupLocked(hncDir, path string, payload []byte) {
	if len(payload) == 0 {
		return
	}
	backupDir := filepath.Join(hncDir, "data", ".json_backups")
	if err := backupDirCheck(backupDir, false); err != nil && !os.IsNotExist(err) {
		return
	}
	if rs.lastBackupPath == path && bytes.Equal(rs.lastBackupBytes, payload) {
		// 若已有至少一份 rules.json.*.bak 则有效内容未变, 跳过重复写盘
		if ents, err := os.ReadDir(backupDir); err == nil {
			for _, en := range ents {
				nm := en.Name()
				if en.Type().IsRegular() && strings.HasPrefix(nm, "rules.json.") && strings.HasSuffix(nm, ".bak") {
					return
				}
			}
		}
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return
	}
	rs.backupSeq++
	now := time.Now()
	bakName := fmt.Sprintf("rules.json.%s.%d_%06d.bak", now.Format("20060102-150405"), os.Getpid(), rs.backupSeq)
	bakPath := filepath.Join(backupDir, bakName)
	stagef, err := os.CreateTemp(backupDir, ".rules_bak_stage.*")
	if err != nil {
		return
	}
	stageName := stagef.Name()
	if _, werr := stagef.Write(payload); werr != nil {
		_ = stagef.Close()
		_ = os.Remove(stageName)
		return
	}
	if cerr := errors.Join(stagef.Sync(), stagef.Close()); cerr != nil {
		_ = os.Remove(stageName)
		return
	}
	if rerr := os.Rename(stageName, bakPath); rerr != nil {
		_ = os.Remove(stageName)
		return
	}
	rs.lastBackupPath = path
	rs.lastBackupBytes = append(rs.lastBackupBytes[:0], payload...)

	// 裁剪 data/.json_backups 下 rules.json.*.bak, 最多保留最新 5 份好快照
	ents, err := os.ReadDir(backupDir)
	if err != nil {
		return
	}
	type bakItem struct {
		full    string
		name    string
		modNano int64
	}
	var items []bakItem
	for _, en := range ents {
		if en.IsDir() {
			continue
		}
		nm := en.Name()
		if !strings.HasPrefix(nm, "rules.json.") || !strings.HasSuffix(nm, ".bak") {
			continue
		}
		info, ierr := en.Info()
		if ierr != nil || !info.Mode().IsRegular() {
			continue
		}
		items = append(items, bakItem{
			full:    filepath.Join(backupDir, nm),
			name:    nm,
			modNano: info.ModTime().UnixNano(),
		})
	}
	if len(items) <= rulesMaxGoodBackups {
		return
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].modNano != items[j].modNano {
			return items[i].modNano > items[j].modNano
		}
		return items[i].name > items[j].name
	})
	for _, stale := range items[rulesMaxGoodBackups:] {
		_ = os.Remove(stale.full)
	}
}

func (rs *rulesStoreEngine) saveLocked(hncDir string, root map[string]interface{}) error {
	unlock, err := acquireCrossProcJSONLock(hncDir)
	if err != nil {
		return err
	}
	defer unlock()
	return rs.saveHoldingCrossLock(hncDir, root)
}

func (rs *rulesStoreEngine) saveHoldingCrossLock(hncDir string, root map[string]interface{}) error {
	if !validRuleContainers(root) {
		return errors.New("无法保存损坏的规则结构")
	}
	if err := checkRulesWriteTarget(hncDir); err != nil {
		return err
	}
	ensureRulesBaseContainers(root)
	path := rulesFilePath(hncDir)
	dataDir := filepath.Dir(path)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return err
	}
	payload := buf.Bytes()

	// 写入同目录 .tmp 文件 -> fsync -> close -> os.Rename, 100% 原子发布并触发 dpid/watchdog inotify
	f, err := os.CreateTemp(dataDir, ".rules.json.tmp.*")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	committed = true
	rs.observePath(path)
	rs.atomicWrites.Add(1)

	if st, err := os.Stat(path); err == nil {
		rs.cachedPath = path
		rs.cachedFile = st
		rs.cachedModNano = st.ModTime().UnixNano()
		rs.cachedSize = st.Size()
		rs.cachedSnapshot = deepCloneRulesMap(root)
	} else {
		rs.cachedSnapshot = nil
	}
	// 全局锁序尾环: rulesStore.mu -> flock -> json.lock -> jsonCache.mu
	invalidateJSONCaches(path)
	rs.writeGoodBackupLocked(hncDir, path, payload)
	if err := syncBackupDir(dataDir); err != nil {
		return fmt.Errorf("%w: %w", errRulesDirSync, err)
	}
	return nil
}

// Invalidate 使指定 hncDir 的进程内 rulesStore 快照与 jsonFileCache 缓存立即失效(外部脚本写盘成功后调用)。
func (rs *rulesStoreEngine) Invalidate(hncDir string) {
	path := ""
	if strings.TrimSpace(hncDir) != "" {
		path = rulesFilePath(hncDir)
	}
	rs.mu.Lock()
	if path == "" || rs.cachedPath == path {
		rs.cachedSnapshot = nil
		rs.cachedPath = ""
		rs.cachedModNano = 0
		rs.cachedSize = 0
	}
	if path != "" {
		invalidateJSONCaches(path)
	}
	rs.mu.Unlock()
}

// ── 类型转换与规范化辅助函数 ─────────────────────────────────────────────────

func coerceRulesValue(v interface{}, forceString bool) interface{} {
	if forceString {
		return anyToRuleString(v)
	}
	switch x := v.(type) {
	case nil:
		return nil
	case bool, int, int64, uint64, float64, json.Number, map[string]interface{}, []interface{}:
		return x
	case string:
		return coerceAutoString(x)
	default:
		return fmt.Sprint(x)
	}
}

// coerceAutoString 严格对齐 bin/hnc_json 的 TYPE=auto 推断规则:
//   - "true"/"false" -> bool
//   - "null" -> nil
//   - 合法十进制整数/浮点数(不含前导零如 "0123") -> json.Number
//   - 其余保留原字符串(剔除非法控制字符)
func coerceAutoString(s string) interface{} {
	switch s {
	case "true":
		return true
	case "false":
		return false
	case "null":
		return nil
	}
	if isCanonicalJSONNumber(s) {
		return json.Number(s)
	}
	return stripInvalidCtrlChars(s)
}

func isCanonicalJSONNumber(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[i] == '-' {
		i++
		if i >= len(s) {
			return false
		}
	}
	if s[i] == '0' {
		i++
		if i < len(s) && s[i] >= '0' && s[i] <= '9' {
			// 前导零数字串(如 WiFi 密码 "01234567")必须保留为字符串
			return false
		}
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i == len(s)
}

func stripInvalidCtrlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 && c != '\b' && c != '\f' && c != '\n' && c != '\r' && c != '\t' {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func anyToRuleString(v interface{}) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprint(x)
		}
		return string(b)
	}
}

func anyToRuleInt(v interface{}) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return int(n)
		}
		if f, err := x.Float64(); err == nil {
			return int(f)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return 0
}

func anyToRuleBool(v interface{}) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		return s == "true" || s == "1" || s == "on" || s == "yes"
	case json.Number:
		return x.String() == "1"
	case float64:
		return x == 1
	case int:
		return x == 1
	}
	return false
}

// getOrEnsureDeviceEntryLocked 获取(并自动将历史大写键合并归一化为小写 MAC) devices[mac] 对象。
func getOrEnsureDeviceEntryLocked(root map[string]interface{}, mac string, create bool) (map[string]interface{}, bool) {
	devs, ok := root["devices"].(map[string]interface{})
	if !ok {
		devs = map[string]interface{}{}
		root["devices"] = devs
	}
	if existing, ok := devs[mac].(map[string]interface{}); ok {
		// 顺带合并可能残留的同 MAC 大写重复键
		for k, v := range devs {
			if k != mac && strings.EqualFold(k, mac) {
				if dupMap, ok := v.(map[string]interface{}); ok {
					for dk, dv := range dupMap {
						if _, has := existing[dk]; !has {
							existing[dk] = dv
						}
					}
				}
				delete(devs, k)
			}
		}
		return existing, true
	}
	for k, v := range devs {
		if strings.EqualFold(k, mac) {
			dm, ok := v.(map[string]interface{})
			if !ok {
				dm = map[string]interface{}{}
			}
			delete(devs, k)
			devs[mac] = dm
			return dm, true
		}
	}
	if !create {
		return nil, false
	}
	dm := map[string]interface{}{}
	devs[mac] = dm
	return dm, true
}

// inspectDeviceSlots 既用于已持锁的分配，也用于任何 TC 改写前读取同一份设备及槽位快照。
// 命中旧槽也必须走完整检查，避免误改另一台设备的 HTB 类。保留冲突数据供用户修复。
func inspectDeviceSlots(root map[string]any, mac string) (map[string]any, [100]bool, error) {
	var used [100]bool
	var dm map[string]any
	devs, _ := root["devices"].(map[string]any)
	for k, raw := range devs {
		other, _ := raw.(map[string]any)
		if strings.EqualFold(k, mac) {
			if other == nil || dm != nil {
				return nil, used, fmt.Errorf("rulesStore: ambiguous MAC %s", mac)
			}
			dm = other
			continue
		}
		if id := anyToRuleInt(other["mark_id"]); id >= 1 && id <= 99 {
			used[id] = true
		}
	}
	if raw := strings.TrimSpace(anyToRuleString(dm["mark_id"])); raw != "" {
		id, err := strconv.Atoi(raw)
		if err != nil || id < 0 || id > 99 || strconv.Itoa(id) != raw {
			return nil, used, fmt.Errorf("rulesStore: invalid mark_id for %s", mac)
		}
		if used[id] {
			return nil, used, fmt.Errorf("rulesStore: mark_id %d has multiple holders", id)
		}
	}
	return dm, used, nil
}

func (rs *rulesStoreEngine) limitDeviceAndSlot(hncDir, mac string) (map[string]any, bool, error) {
	root, err := rs.ReadAll(hncDir)
	if err != nil {
		return nil, false, err
	}
	dm, _, err := inspectDeviceSlots(root, mac)
	return dm, dm != nil, err
}

func allocMarkIDFromRootLocked(hncDir string, root map[string]interface{}, mac string) (int, error) {
	dm, used, err := inspectDeviceSlots(root, mac)
	if err != nil {
		return 0, err
	}
	if cur := anyToRuleInt(dm["mark_id"]); cur > 0 {
		return cur, nil
	}
	dm, _ = getOrEnsureDeviceEntryLocked(root, mac, true)

	// 与 apply_device_rule.sh 完全一致: 以 MAC 末字节 hex % 99 + 1 为起点线性探测 [1..99]
	start := 1
	parts := strings.Split(mac, ":")
	if len(parts) == 6 {
		if lb, err := strconv.ParseUint(parts[5], 16, 8); err == nil {
			start = int(lb)%99 + 1
		}
	}
	for k := 0; k < 99; k++ {
		cand := (start-1+k)%99 + 1
		if !used[cand] {
			// 旧规则可能已被删除，但该槽位的系统状态尚未核验或撤销。
			// 普通分配仅读一次候选号，不跟随链接也不复用异常的标记。
			if _, err := os.Lstat(limitRepairPath(hncDir, cand)); !os.IsNotExist(err) {
				if err != nil {
					return 0, err
				}
				continue
			}
			dm["mark_id"] = json.Number(strconv.Itoa(cand))
			if _, hasLE := dm["limit_enabled"]; !hasLE {
				dm["limit_enabled"] = false
			}
			dm["last_seen_persist"] = json.Number(strconv.FormatInt(time.Now().Unix(), 10))
			return cand, nil
		}
	}
	return 0, errMarkIDExhausted
}

func updateUniqueMACArrayLocked(root map[string]interface{}, arrayKey, mac string, present bool) {
	rawArr, _ := root[arrayKey].([]interface{})
	out := make([]interface{}, 0, len(rawArr)+1)
	found := false
	for _, item := range rawArr {
		s := strings.ToLower(strings.TrimSpace(anyToRuleString(item)))
		if s == "" {
			continue
		}
		if strings.EqualFold(s, mac) {
			if present && !found {
				out = append(out, mac)
				found = true
			}
			continue
		}
		out = append(out, s)
	}
	if present && !found {
		out = append(out, mac)
	}
	root[arrayKey] = out
}

// ── 对外公开方法（自动识别真机原生路径 vs 单测假脚本路径） ───────────────────

// ReadAll 返回当前 data/rules.json 的深拷贝视图 (未知字段完整保留)。
func (rs *rulesStoreEngine) ReadAll(hncDir string) (map[string]interface{}, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.loadLocked(hncDir)
}

// Mutate 在全局互斥锁与跨进程排他锁(flock + json.lock)双重保护下对 data/rules.json 执行原子读-改-写事务,
// 先拿锁再读磁盘最新状态, 锁超时立即返回错误严禁脱锁裸 Rename。
func (rs *rulesStoreEngine) Mutate(hncDir string, fn func(root map[string]interface{}) error) error {
	// HNC-06: 真实写盘路径观测(不改变进程内互斥 + 跨进程锁语义)。
	finish := laneRulesStore.begin()
	err := rs.mutateInner(hncDir, fn)
	finish(err)
	return err
}

func (rs *rulesStoreEngine) mutateInner(hncDir string, fn func(root map[string]interface{}) error) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	unlock, err := acquireCrossProcJSONLock(hncDir)
	if err != nil {
		return err
	}
	defer unlock()
	root, err := rs.loadFreshHoldingCrossLock(hncDir)
	if err != nil {
		return err
	}
	if err := fn(root); err != nil {
		return err
	}
	return rs.saveHoldingCrossLock(hncDir, root)
}

// GetTop 读取顶层配置字段(去引号字符串表示; 键不存在时返回 "", nil, 与 json_set.sh top_get 一致)。
func (rs *rulesStoreEngine) GetTop(hncDir, field string) (string, error) {
	field = strings.TrimSpace(field)
	if field == "" {
		return "", errors.New("rulesStore.GetTop: empty field")
	}
	if shouldDelegateJSONSetStub(hncDir) {
		rs.stubDelegates.Add(1)
		rc, out := runBin(hncDir, "json_set.sh", "top_get", field)
		if rc != 0 {
			return "", fmt.Errorf("json_set.sh top_get %s rc=%d: %s", field, rc, strings.TrimSpace(out))
		}
		return strings.TrimSpace(out), nil
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	root, err := rs.loadLocked(hncDir)
	if err != nil {
		return "", err
	}
	v, ok := root[field]
	if !ok || v == nil {
		return "", nil
	}
	return anyToRuleString(v), nil
}

// SetTop 原子写入顶层字段并保留其他所有字段。单测桩环境下在拿 flock 前分流委托给 json_set.sh top。
func (rs *rulesStoreEngine) SetTop(hncDir, field string, value interface{}) error {
	field = strings.TrimSpace(field)
	if field == "" {
		return errors.New("rulesStore.SetTop: empty field")
	}
	if shouldDelegateJSONSetStub(hncDir) {
		rs.stubDelegates.Add(1)
		rc, out := runBin(hncDir, "json_set.sh", "top", field, anyToRuleString(value))
		if rc != 0 {
			return fmt.Errorf("json_set.sh top %s rc=%d: %s", field, rc, strings.TrimSpace(out))
		}
		rs.Invalidate(hncDir)
		return nil
	}
	return rs.Mutate(hncDir, func(root map[string]interface{}) error {
		root[field] = coerceRulesValue(value, rulesTopAlwaysString[field])
		return nil
	})
}

// SetTopBatch 一次写盘原子更新多个顶层开关/配置字段。
func (rs *rulesStoreEngine) SetTopBatch(hncDir string, fields map[string]interface{}) error {
	if len(fields) == 0 {
		return nil
	}
	if shouldDelegateJSONSetStub(hncDir) {
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := rs.SetTop(hncDir, k, fields[k]); err != nil {
				return err
			}
		}
		return nil
	}
	return rs.Mutate(hncDir, func(root map[string]interface{}) error {
		for k, v := range fields {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			root[k] = coerceRulesValue(v, rulesTopAlwaysString[k])
		}
		return nil
	})
}

// GetDeviceField 读取 devices[mac][field] (设备或字段不存在时返回 "", nil, 与 json_set.sh device_get 一致)。
func (rs *rulesStoreEngine) GetDeviceField(hncDir, mac, field string) (string, error) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	field = strings.TrimSpace(field)
	if !macRE.MatchString(mac) {
		return "", fmt.Errorf("rulesStore.GetDeviceField: invalid mac %q", mac)
	}
	if field == "" {
		return "", errors.New("rulesStore.GetDeviceField: empty field")
	}
	if shouldDelegateJSONSetStub(hncDir) {
		rs.stubDelegates.Add(1)
		rc, out := runBin(hncDir, "json_set.sh", "device_get", mac, field)
		if rc != 0 {
			return "", fmt.Errorf("json_set.sh device_get %s %s rc=%d: %s", mac, field, rc, strings.TrimSpace(out))
		}
		return strings.TrimSpace(out), nil
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	root, err := rs.loadLocked(hncDir)
	if err != nil {
		return "", err
	}
	devs, _ := root["devices"].(map[string]interface{})
	for k, raw := range devs {
		if strings.EqualFold(k, mac) {
			if dm, ok := raw.(map[string]interface{}); ok {
				if v, exists := dm[field]; exists && v != nil {
					return anyToRuleString(v), nil
				}
			}
			break
		}
	}
	return "", nil
}

// GetDeviceMap 返回 devices[mac] 的深拷贝字段字典。
func (rs *rulesStoreEngine) GetDeviceMap(hncDir, mac string) (map[string]interface{}, bool, error) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return nil, false, fmt.Errorf("rulesStore.GetDeviceMap: invalid mac %q", mac)
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	root, err := rs.loadLocked(hncDir)
	if err != nil {
		return nil, false, err
	}
	devs, _ := root["devices"].(map[string]interface{})
	for k, raw := range devs {
		if strings.EqualFold(k, mac) {
			if dm, ok := raw.(map[string]interface{}); ok {
				cp, _ := deepCloneJSONValue(dm).(map[string]interface{})
				return cp, true, nil
			}
			return map[string]interface{}{}, true, nil
		}
	}
	return nil, false, nil
}

// SetDeviceField 原子更新单个设备字段并保留该设备及全局所有其他字段。
func (rs *rulesStoreEngine) SetDeviceField(hncDir, mac, field string, value interface{}) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	field = strings.TrimSpace(field)
	if !macRE.MatchString(mac) {
		return fmt.Errorf("rulesStore.SetDeviceField: invalid mac %q", mac)
	}
	if field == "" {
		return errors.New("rulesStore.SetDeviceField: empty field")
	}
	if shouldDelegateJSONSetStub(hncDir) {
		rs.stubDelegates.Add(1)
		rc, out := runBin(hncDir, "json_set.sh", "device", mac, field, anyToRuleString(value))
		if rc != 0 {
			return fmt.Errorf("json_set.sh device %s %s rc=%d: %s", mac, field, rc, strings.TrimSpace(out))
		}
		rs.Invalidate(hncDir)
		return nil
	}
	return rs.Mutate(hncDir, func(root map[string]interface{}) error {
		dm, _ := getOrEnsureDeviceEntryLocked(root, mac, true)
		dm[field] = coerceRulesValue(value, false)
		return nil
	})
}

// SetDeviceBatch 在一次原子落盘内更新指定设备的多个字段, 未知字段 100% 保留。
func (rs *rulesStoreEngine) SetDeviceBatch(hncDir, mac string, fields map[string]interface{}) error {
	return rs.setDeviceBatch(hncDir, mac, fields, nil)
}

// 交互设备动作可为自身的一次批量命令传入剩余预算，禁止退到逐字段写。
func (rs *rulesStoreEngine) setDeviceBatch(hncDir, mac string, fields map[string]interface{}, batch func([]string) (int, string)) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return fmt.Errorf("rulesStore.SetDeviceBatch: invalid mac %q", mac)
	}
	if len(fields) == 0 {
		return nil
	}
	if shouldDelegateJSONSetStub(hncDir) {
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if _, err := os.Stat(filepath.Join(hncDir, "bin", "json_set_batch.sh")); err == nil || batch != nil {
			rs.stubDelegates.Add(1)
			args := make([]string, 0, 2+len(keys)*2)
			args = append(args, "device", mac)
			for _, k := range keys {
				args = append(args, k, anyToRuleString(fields[k]))
			}
			if batch == nil {
				batch = func(args []string) (int, string) { return runBin(hncDir, "json_set_batch.sh", args...) }
			}
			rc, out := batch(args)
			rs.Invalidate(hncDir)
			if rc != 0 {
				return fmt.Errorf("json_set_batch.sh device %s rc=%d: %s", mac, rc, strings.TrimSpace(out))
			}
			return nil
		}
		for _, k := range keys {
			if err := rs.SetDeviceField(hncDir, mac, k, fields[k]); err != nil {
				return err
			}
		}
		return nil
	}
	return rs.Mutate(hncDir, func(root map[string]interface{}) error {
		dm, _ := getOrEnsureDeviceEntryLocked(root, mac, true)
		for k, v := range fields {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			dm[k] = coerceRulesValue(v, false)
		}
		return nil
	})
}

// RemoveDevice 原子移除 devices[mac] 条目(不动顶层 blacklist / whitelist)。
func (rs *rulesStoreEngine) RemoveDevice(hncDir, mac string) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return fmt.Errorf("rulesStore.RemoveDevice: invalid mac %q", mac)
	}
	if shouldDelegateJSONSetStub(hncDir) {
		rs.stubDelegates.Add(1)
		rc, out := runBin(hncDir, "json_set.sh", "device_remove", mac)
		if rc != 0 {
			return fmt.Errorf("json_set.sh device_remove %s rc=%d: %s", mac, rc, strings.TrimSpace(out))
		}
		rs.Invalidate(hncDir)
		return nil
	}
	return rs.Mutate(hncDir, func(root map[string]interface{}) error {
		if devs, ok := root["devices"].(map[string]interface{}); ok {
			for k := range devs {
				if strings.EqualFold(k, mac) {
					delete(devs, k)
				}
			}
		}
		return nil
	})
}

// AllocMarkID 为设备幂等复用或原子分配 [1..99] 范围内的唯一 mark_id。
// 单测假环境(存在假 json_set.sh / apply_device_rule.sh)下严格按既有脚本协议调用以兼容单测日志断言。
func (rs *rulesStoreEngine) AllocMarkID(hncDir, mac string) (int, error) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return 0, fmt.Errorf("rulesStore.AllocMarkID: invalid mac %q", mac)
	}
	if shouldDelegateJSONSetStub(hncDir) {
		rs.stubDelegates.Add(1)
		rcM, outM := runBin(hncDir, "json_set.sh", "device_get", mac, "mark_id")
		if rcM == 0 {
			if existing, err := strconv.Atoi(strings.TrimSpace(outM)); err == nil && existing >= 1 && existing <= 99 {
				dm, found, err := rs.limitDeviceAndSlot(hncDir, mac)
				if err != nil {
					return 0, err
				}
				if found && anyToRuleInt(dm["mark_id"]) != existing {
					return 0, errLimitChanged
				}
				return existing, nil
			}
		}
		if _, err := os.Stat(filepath.Join(hncDir, "bin", "apply_device_rule.sh")); err == nil {
			rcA, outA := runBin(hncDir, "apply_device_rule.sh", "alloc_mid", mac)
			if rcA != 0 {
				return 0, fmt.Errorf("apply_device_rule.sh alloc_mid rc=%d: %s", rcA, strings.TrimSpace(outA))
			}
			mid, err := strconv.Atoi(strings.TrimSpace(outA))
			if err != nil || mid < 1 || mid > 99 {
				return 0, fmt.Errorf("alloc_mid returned invalid mid %q", strings.TrimSpace(outA))
			}
			rs.Invalidate(hncDir)
			return mid, nil
		}
	}

	var assigned int
	err := rs.Mutate(hncDir, func(root map[string]interface{}) error {
		mid, err := allocMarkIDFromRootLocked(hncDir, root, mac)
		if err != nil {
			return err
		}
		assigned = mid
		return nil
	})
	return assigned, err
}

// UpdateDeviceLimit 一次加锁原子完成 mark_id 复用/分配 + 限速字段(down_mbps, up_mbps, limit_enabled, ip, last_seen_persist)更新,
// 并保留该设备的 app_qos / delay_ms / sqm_enabled / whitelist 等全部既有未知字段。
func (rs *rulesStoreEngine) UpdateDeviceLimit(hncDir, mac, ipv4, downMbps, upMbps string, limitEnabled bool) (int, error) {
	return rs.writeDeviceLimit(hncDir, mac, ipv4, downMbps, upMbps, limitWrite{enabled: limitEnabled})
}

// 限速字段、待同步状态、待补挂上行目标在同一次规则事务中修改。
// 已执行内核操作时 expected 记录操作前的意图，避免旧操作覆盖并发写入。
type limitWrite struct {
	enabled, pending bool
	targetUp         string
	expected         map[string]any
	current          func() error
}

func (w limitWrite) matches(dm map[string]any) bool {
	if w.expected == nil {
		return true
	}
	for _, field := range []string{"mark_id", "limit_enabled", "down_mbps", "up_mbps", "limit_target_up_mbps", "limit_pending_sync", "delay_enabled", "sqm_enabled", "app_qos"} {
		// 旧版未存开关时，写后缓存可能仍缺字段，重新解码则推断为 true。
		// 只接受与该推断完全相同的布尔值，显式关闭或损坏仍视为冲突。
		if field == "limit_enabled" && legacyDeviceLimit(dm) != legacyDeviceLimit(w.expected) {
			if dm[field] == true || w.expected[field] == true {
				continue
			}
			return false
		}
		if anyToRuleString(dm[field]) != anyToRuleString(w.expected[field]) {
			return false
		}
	}
	return true
}

func (w limitWrite) setSchedule(dm map[string]any, stub bool) {
	if w.enabled && w.pending {
		dm["limit_pending_sync"] = true
	} else if stub {
		dm["limit_pending_sync"] = false
	} else {
		delete(dm, "limit_pending_sync")
	}
	if w.enabled && numberStringPositive(w.targetUp) {
		dm["limit_target_up_mbps"] = coerceAutoString(w.targetUp)
	} else if stub {
		dm["limit_target_up_mbps"] = 0
	} else {
		delete(dm, "limit_target_up_mbps")
	}
}

func (rs *rulesStoreEngine) writeDeviceLimit(hncDir, mac, ipv4, downMbps, upMbps string, w limitWrite) (int, error) {
	limitEnabled := w.enabled
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return 0, fmt.Errorf("rulesStore.UpdateDeviceLimit: invalid mac %q", mac)
	}
	if downMbps == "" {
		downMbps = "0"
	}
	if upMbps == "" {
		upMbps = "0"
	}
	if shouldDelegateJSONSetStub(hncDir) {
		if w.current != nil {
			if err := w.current(); err != nil {
				return 0, err
			}
		}
		var mid int
		if limitEnabled {
			m, err := rs.AllocMarkID(hncDir, mac)
			if err != nil {
				return 0, err
			}
			mid = m
		} else {
			if s, _ := rs.GetDeviceField(hncDir, mac, "mark_id"); s != "" {
				mid, _ = strconv.Atoi(s)
			}
		}
		batch := map[string]interface{}{
			"down_mbps":         coerceAutoString(downMbps),
			"up_mbps":           coerceAutoString(upMbps),
			"limit_enabled":     limitEnabled,
			"last_seen_persist": time.Now().Unix(),
		}
		if strings.TrimSpace(ipv4) != "" {
			batch["ip"] = strings.TrimSpace(ipv4)
		}
		w.setSchedule(batch, true)
		if err := rs.SetDeviceBatch(hncDir, mac, batch); err != nil {
			return 0, err
		}
		return mid, nil
	}

	var outMid int
	err := rs.Mutate(hncDir, func(root map[string]interface{}) error {
		if _, _, e := inspectDeviceSlots(root, mac); e != nil {
			return e
		}
		dm, _ := getOrEnsureDeviceEntryLocked(root, mac, true)
		if !w.matches(dm) {
			return errLimitChanged
		}
		if w.current != nil {
			if err := w.current(); err != nil {
				return err
			}
		}
		w.setSchedule(dm, false)
		if limitEnabled {
			mid, err := allocMarkIDFromRootLocked(hncDir, root, mac)
			if err != nil {
				return err
			}
			outMid = mid
		} else {
			outMid = anyToRuleInt(dm["mark_id"])
		}
		if ip := strings.TrimSpace(ipv4); ip != "" {
			dm["ip"] = ip
		}
		dm["down_mbps"] = coerceAutoString(downMbps)
		dm["up_mbps"] = coerceAutoString(upMbps)
		dm["limit_enabled"] = limitEnabled
		dm["last_seen_persist"] = json.Number(strconv.FormatInt(time.Now().Unix(), 10))
		return nil
	})
	return outMid, err
}

// SetBlacklist 原子增删顶层 blacklist 数组中的设备 MAC (去重且归一化为小写)。
func (rs *rulesStoreEngine) SetBlacklist(hncDir, mac string, blocked bool) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return fmt.Errorf("rulesStore.SetBlacklist: invalid mac %q", mac)
	}
	if shouldDelegateJSONSetStub(hncDir) {
		rs.stubDelegates.Add(1)
		cmd := "bl_del"
		if blocked {
			cmd = "bl_add"
		}
		rc, out := runBin(hncDir, "json_set.sh", cmd, mac)
		if rc != 0 {
			return fmt.Errorf("json_set.sh %s %s rc=%d: %s", cmd, mac, rc, strings.TrimSpace(out))
		}
		rs.Invalidate(hncDir)
		return nil
	}
	return rs.Mutate(hncDir, func(root map[string]interface{}) error {
		updateUniqueMACArrayLocked(root, "blacklist", mac, blocked)
		return nil
	})
}

// SetWhitelist 原子同步顶层 whitelist 数组与 devices[mac].whitelist 字段。
func (rs *rulesStoreEngine) SetWhitelist(hncDir, mac string, allowed bool) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return fmt.Errorf("rulesStore.SetWhitelist: invalid mac %q", mac)
	}
	if shouldDelegateJSONSetStub(hncDir) {
		return rs.SetDeviceField(hncDir, mac, "whitelist", strconv.FormatBool(allowed))
	}
	return rs.Mutate(hncDir, func(root map[string]interface{}) error {
		updateUniqueMACArrayLocked(root, "whitelist", mac, allowed)
		dm, _ := getOrEnsureDeviceEntryLocked(root, mac, true)
		dm["whitelist"] = allowed
		return nil
	})
}

// SetWhitelistMode 原子更新顶层 whitelist_mode 开关。
func (rs *rulesStoreEngine) SetWhitelistMode(hncDir string, enabled bool) error {
	return rs.SetTop(hncDir, "whitelist_mode", enabled)
}

// SetDeviceAppQoS 原子更新设备级 app_qos 开关(开启时若尚无 mark_id 自动在同一次事务或桩调用中完成分配)。
func (rs *rulesStoreEngine) SetDeviceAppQoS(hncDir, mac string, enabled bool) (int, error) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return 0, fmt.Errorf("rulesStore.SetDeviceAppQoS: invalid mac %q", mac)
	}
	if shouldDelegateJSONSetStub(hncDir) {
		var mid int
		if enabled {
			m, err := rs.AllocMarkID(hncDir, mac)
			if err != nil {
				return 0, err
			}
			mid = m
		}
		if err := rs.SetDeviceField(hncDir, mac, "app_qos", strconv.FormatBool(enabled)); err != nil {
			return 0, err
		}
		return mid, nil
	}

	var outMid int
	err := rs.Mutate(hncDir, func(root map[string]interface{}) error {
		dm, _ := getOrEnsureDeviceEntryLocked(root, mac, true)
		if enabled {
			mid, err := allocMarkIDFromRootLocked(hncDir, root, mac)
			if err != nil {
				return err
			}
			outMid = mid
		} else {
			outMid = anyToRuleInt(dm["mark_id"])
		}
		dm["app_qos"] = enabled
		return nil
	})
	return outMid, err
}

// IsBlacklisted 判断指定 MAC 当前是否处于顶层 blacklist 数组中。
func (rs *rulesStoreEngine) IsBlacklisted(hncDir, mac string) bool {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return false
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	root, err := rs.loadLocked(hncDir)
	if err != nil {
		return false
	}
	bl, _ := root["blacklist"].([]interface{})
	for _, item := range bl {
		if strings.EqualFold(strings.TrimSpace(anyToRuleString(item)), mac) {
			return true
		}
	}
	return false
}

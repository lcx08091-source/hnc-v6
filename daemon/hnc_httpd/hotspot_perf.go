package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RPS only steers packets received on the hotspot. It does not affect traffic
// bypassing the software stack, or the radio, CPU governors or TCP tunables.
type perfAP struct{ name, index string }

const (
	perfNoTools        = "需要 Android Root、调优脚本、flock 和系统文件命令"
	perfNoRestoreTools = "调优脚本或系统命令不可用，接收队列恢复待核实，已暂停写入"
)

type hotspotPerfController struct {
	mu                  sync.Mutex
	dir, root           string
	wake                chan struct{}
	available           bool // Android root capability; tools can disappear independently
	toolsReady          func() bool
	restoreFailures     int
	run                 func(...string) int
	temperature         func(*server) (float64, bool)
	status              featureStatus
	owned, stopped, hot bool
	suspended           bool // persistence failed; retry only restoration until an explicit save
	active, blocked     perfAP
	mask                string
	baselineAP          perfAP
	baseline            map[string]string // underlying RPS values before this opt-in took effect
}

// No command probes. The script is read by sh, and the individual tools
// must be executable on the helper's own PATH. Both writes and recovery
// require flock even on systems where legacy TC can operate without it.
func perfToolsReady(dir string, paths []string) bool {
	st, err := os.Lstat(filepath.Join(dir, "bin", "hnc_tc_tuning.sh"))
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Mode().Perm()&0444 == 0 {
		return false
	}
	for _, name := range []string{"sh", "flock", "cat", "mkdir", "mv", "rm"} {
		found := false
		for _, path := range paths {
			if st, err := os.Stat(filepath.Join(path, name)); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func newHotspotPerfController(dir string) *hotspotPerfController {
	c := &hotspotPerfController{dir: dir, root: "/", wake: make(chan struct{}, 1), temperature: perfTemperature}
	paths := filepath.SplitList(hncExecPATH)
	c.toolsReady = func() bool { return perfToolsReady(dir, paths) }
	c.run = func(args ...string) int {
		// Stop an in-flight application on shutdown. Restoration needs
		// its own bounded context, even after ordinary commands are canceled.
		ctx := context.Background()
		if args[0] == "perf-apply" {
			parent, done := httpCommands.acquire()
			defer done()
			ctx = parent
		}
		code, _ := execHelper(ctx, dir, "hnc_tc_tuning.sh", args, true, 3, 4096)
		return code
	}
	if runtime.GOOS == "android" && os.Geteuid() == 0 {
		c.available = true
		c.owned = c.hasRecords()
	}
	enabled, err := loadFeatureFlag(dir, "perf")
	c.status.Enabled = enabled
	if err != nil {
		c.set("error", "无法确认性能模式设置，请重新保存")
	} else if c.available && c.toolsReady() {
		c.set("waiting", "等待核对热点及处理器状态")
		if !c.status.Enabled && !c.owned {
			c.set("off", "性能模式已关闭")
		}
	} else {
		c.set("unsupported", perfNoTools)
	}
	return c
}

func (c *hotspotPerfController) bootDir() string {
	boot, ok := readSmallSysfsFile(filepath.Join(c.root, "proc/sys/kernel/random/boot_id"))
	if !ok || boot == "" || strings.Trim(boot, "0123456789abcdefABCDEF-") != "" {
		return ""
	}
	return filepath.Join(c.dir, "run", "tc_tuning", boot)
}

func (c *hotspotPerfController) hasRecords() bool {
	if err := backupDirCheck(filepath.Join(c.dir, "run", "tc_tuning"), false); err != nil {
		return !os.IsNotExist(err)
	}
	dir := c.bootDir()
	if dir == "" {
		return true // unreadable means the last write cannot be ruled out
	}
	// Glob silently discards directory I/O errors. An inaccessible snapshot
	// cannot count as evidence that cleanup succeeded.
	if err := backupDirCheck(dir, false); err != nil {
		return !os.IsNotExist(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return !os.IsNotExist(err)
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "if.") {
			continue
		}
		if !entry.IsDir() {
			return true
		}
		files, err := os.ReadDir(filepath.Join(dir, entry.Name()))
		if err != nil {
			return true
		}
		for _, file := range files {
			if isPerfRecord(file.Name()) &&
				!removePerfTemp(dir, filepath.Join(dir, entry.Name(), file.Name())) {
				return true
			}
		}
	}
	return false
}

// Android exposes cpulists such as 0-3,5,7. Fail closed outside the single
// 32-bit group supported by the helper, and never expand unbounded ranges.
func perfCPUs(list string) (uint32, bool) {
	var mask uint32
	for _, part := range strings.Split(list, ",") {
		lo, hi, span := strings.Cut(part, "-")
		if !span {
			hi = lo
		}
		a, e1 := strconv.ParseUint(lo, 10, 5)
		b, e2 := strconv.ParseUint(hi, 10, 5)
		if e1 != nil || e2 != nil || a > b {
			return 0, false
		}
		for i := a; i <= b; i++ {
			mask |= 1 << i
		}
	}
	return mask, mask != 0
}

// Prefer architectural CPU capacity. Only fall back to maximum frequency
// when the complete online set has no comparable capacity data. Leave the
// lowest tier and single prime cores alone.
func perfCluster(root string) string {
	sys := filepath.Join(root, "sys/devices/system/cpu")
	list, _ := readSmallSysfsFile(filepath.Join(sys, "online"))
	online, ok := perfCPUs(list)
	if !ok {
		return ""
	}
	if iso, ok := readSmallSysfsFile(filepath.Join(sys, "isolated")); ok && iso != "" {
		isolated, ok := perfCPUs(iso)
		if !ok {
			return ""
		}
		online &^= isolated
	}
	for _, attr := range []string{"cpu_capacity", "cpufreq/cpuinfo_max_freq"} {
		groups := make(map[int]uint32)
		low := 0
		for i := 0; i < 32; i++ {
			if online&(1<<i) == 0 {
				continue
			}
			raw, _ := readSmallSysfsFile(filepath.Join(sys, "cpu"+strconv.Itoa(i), attr))
			capacity, err := strconv.Atoi(raw)
			if err != nil || capacity <= 0 {
				groups = nil
				break
			}
			if low == 0 || capacity < low {
				low = capacity
			}
			groups[capacity] |= 1 << i
		}
		if groups == nil {
			continue
		}
		best := low
		for capacity, mask := range groups {
			if capacity > best && mask&(mask-1) != 0 {
				best = capacity
			}
		}
		if best > low {
			return strconv.FormatUint(uint64(groups[best]), 16)
		}
		return ""
	}
	return ""
}

func perfTemperature(s *server) (float64, bool) {
	rd := s.v6State().thermo.ReadBatteryFromSysfs()
	q := s.peekThermoQuickState()
	return rd.TempC, rd.Available && !rd.BatterySpoofSuspected && q.RawThermalStage == 0 && q.EffectiveStage == 0 && !q.Stage2ShaperActive
}

func (c *hotspotPerfController) hotspot() perfAP {
	if _, err := os.Lstat(filepath.Join(c.dir, "data", "hnc.paused")); !os.IsNotExist(err) || cleanupRulesSuppressed(c.dir) {
		return perfAP{}
	}
	name := readLiveHotspotState(c.dir).iface
	if name == "" {
		return perfAP{}
	}
	if !isAPIfaceName(name) {
		// wlan* may also be a secondary station. A user interface
		// override alone is not sufficient proof of tethering here.
		d := readIfaceDetect(c.dir)
		if d.Iface != name || !(hncAPMaybeIfaceRE.MatchString(name) || name == "wlan0" && d.Wlan0AP) {
			return perfAP{}
		}
		switch d.Method {
		case "tethering", "tetherctrl", "wifi_softap":
		default:
			return perfAP{}
		}
	}
	if _, auth := v6ReadIfaceDetectDefaultWANs(c.dir); auth != name {
		return perfAP{}
	}
	net := filepath.Join(c.root, "sys/class/net", name)
	link, _ := readSmallSysfsFile(filepath.Join(net, "operstate"))
	idx, _ := readSmallSysfsFile(filepath.Join(net, "ifindex"))
	if n, err := strconv.ParseUint(idx, 10, 31); link != "up" || err != nil || n == 0 {
		return perfAP{}
	}
	return perfAP{name, idx}
}

// Match the helper's 32-bit cpumask boundary. Commas separate groups,
// so "7,0" must never be read as a low-word mask of 0x70.
func perfQueueMask(raw string) (string, bool) {
	for {
		hi, rest, more := strings.Cut(raw, ",")
		if !more {
			break
		}
		if hi == "" || strings.Trim(hi, "0") != "" {
			return "", false
		}
		raw = rest
	}
	value, err := strconv.ParseUint(raw, 16, 32)
	return strconv.FormatUint(value, 16), err == nil && len(raw) <= 8
}

func (c *hotspotPerfController) queueMasks(ap perfAP) map[string]string {
	queues, err := filepath.Glob(filepath.Join(c.root, "sys/class/net", ap.name, "queues", "rx-*"))
	if err != nil || len(queues) == 0 || len(queues) > 64 {
		return nil
	}
	masks := make(map[string]string, len(queues))
	for _, q := range queues {
		raw, _ := readSmallSysfsFile(filepath.Join(q, "rps_cpus"))
		value, ok := perfQueueMask(raw)
		if !ok {
			return nil
		}
		masks[filepath.Base(q)] = value
	}
	return masks
}

// Compare the underlying values across thermal pauses and other temporary
// restores. TC may validly add/remove its own zero-mask layer in between.
func (c *hotspotPerfController) originalQueues(ap perfAP, applied string) map[string]string {
	dir := c.bootDir()
	if dir == "" {
		return nil
	}
	dir = filepath.Join(dir, "if."+ap.name+"."+ap.index)
	queues := c.queueMasks(ap)
	for name, value := range queues {
		if applied != "" {
			// A successful write needs a usable rollback record for every
			// live queue of this exact interface, not merely any old record.
			b, _, err := readBackupRegular(filepath.Join(dir, "perf."+name), 128)
			line, complete := strings.CutSuffix(string(b), "\n")
			before, target, pair := strings.Cut(line, " ")
			if err != nil || value != applied || !complete || !pair || target != applied {
				return nil
			}
			var ok bool
			value, ok = perfQueueMask(before)
			if !ok {
				return nil
			}
			queues[name] = value
		}
		if value != "0" {
			continue
		}
		b, _, err := readBackupRegular(filepath.Join(dir, name), 128)
		if os.IsNotExist(err) {
			continue
		}
		mask, ok := perfQueueMask(strings.TrimSpace(string(b)))
		if err != nil || !ok {
			return nil
		}
		queues[name] = mask
	}
	return queues
}

func (c *hotspotPerfController) set(state, detail string) {
	c.status = featureStatus{Enabled: c.status.Enabled, Available: c.available && state != "unsupported", Active: state == "active", State: state, Detail: detail}
}

func (c *hotspotPerfController) activeConfirmed() bool {
	return c.mask != "" && c.active == c.baselineAP && len(c.baseline) > 0 &&
		maps.Equal(c.baseline, c.originalQueues(c.active, c.mask))
}

// The helper only sees records that still exist. If a record disappeared,
// its zero exit code cannot prove that a previously changed live queue was
// restored. Never use the in-memory comparison baseline as a write source.
func (c *hotspotPerfController) unverifiedRestore() bool {
	if c.mask == "" || c.active != c.baselineAP || len(c.baseline) == 0 {
		return false // no prior application known to this process
	}
	net := filepath.Join(c.root, "sys/class/net", c.active.name)
	if _, err := os.Lstat(net); os.IsNotExist(err) {
		return false
	}
	idx, _ := readSmallSysfsFile(filepath.Join(net, "ifindex"))
	if n, err := strconv.ParseUint(idx, 10, 31); err != nil || n == 0 {
		return true
	}
	if idx != c.active.index {
		return false // a new interface with the same name owns its own queues
	}
	queues := c.queueMasks(c.active)
	if len(queues) == 0 {
		return true
	}
	for name, before := range c.baseline {
		if queues[name] != c.mask {
			continue
		}
		if before != c.mask {
			return true
		}
		// A target equal to the original mask was a no-op unless TC
		// now owns the queue, in which case its zero layer is expected.
		dir := c.bootDir()
		if dir == "" {
			return true
		}
		if _, err := os.Lstat(filepath.Join(dir, "if."+c.active.name+"."+idx, name)); !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

// A partial multi-queue write may own records even if it timed out. The
// helper records before writing and never undoes an external modification.
func (c *hotspotPerfController) restore() bool {
	if !c.owned {
		return true
	}
	if c.mask == "" || c.hasRecords() {
		if !c.toolsReady() {
			c.set("restore_pending", perfNoRestoreTools)
			c.status.Available = false
			return false
		}
		rc := c.run("perf-restore")
		if rc != 0 && rc != 12 || c.hasRecords() {
			c.restoreFailures++
			c.set("restore_pending", "暂未确认接收队列恢复，保留记录并重试")
			return false
		}
	}
	if c.unverifiedRestore() {
		c.set("restore_pending", "接收队列恢复待核实，当前无可用记录，已暂停写入")
		c.status.Available = false
		return false
	}
	c.restoreFailures = 0
	// 恢复脚本按每条快照的实际实例登记外部修改，当前热点可能已经换口。
	c.owned = false
	c.active = perfAP{}
	c.mask = ""
	return true
}

func (c *hotspotPerfController) suspend(state, detail string) {
	if c.restore() {
		c.set(state, detail)
	}
}

const perfSaveFailure = "开关保存失败，本次运行暂停调优。重启后可能恢复旧设置，请重试保存。"

func (c *hotspotPerfController) save(enabled bool) error {
	err := saveFeatureFlag(c.dir, "perf", enabled)
	c.suspended = err != nil
	if err != nil {
		if stored, readErr := loadFeatureFlag(c.dir, "perf"); readErr == nil {
			c.status.Enabled = stored
		}
		c.suspend("error", perfSaveFailure)
		return err
	}
	c.status.Enabled = enabled
	return nil
}

// Recheck on both sides of potentially slow helper commands. Shutdown and
// consent changes still permit recovery of a partially written queue set.
func (c *hotspotPerfController) permitted(s *server) bool {
	if c.suspended {
		c.suspend("error", perfSaveFailure)
		return false
	}
	enabled, err := loadFeatureFlag(c.dir, "perf")
	c.status.Enabled = enabled
	if err != nil {
		c.suspend("error", "无法确认性能模式设置，已暂停")
		return false
	}
	if !c.available || !c.toolsReady() {
		c.suspend("unsupported", perfNoTools)
		return false
	}
	if !enabled || c.stopped || s.draining.Load() {
		c.suspend("off", "性能模式未运行")
		if !c.owned {
			if !enabled && c.clearExternalChanges() != nil {
				c.set("error", "无法清除外部调整标记，请重新关闭性能模式")
				return false
			}
			c.blocked = perfAP{}
			c.baselineAP, c.baseline = perfAP{}, nil
		}
		return false
	}
	return true
}

func (c *hotspotPerfController) cool(s *server) bool {
	temp, valid := c.temperature(s)
	paused := !valid || temp >= thermoDefaultStage1TempC
	path, marked, err := c.pauseMarker(perfAP{}, paused)
	c.hot = c.hot || marked || paused
	if err != nil {
		c.suspend("error", "无法核对本次开机的温控暂停标记，已停止调优")
		return false
	}
	if paused || c.hot && temp > thermoDefaultStage1TempC-thermoHysteresisC {
		c.suspend("thermal", "温度较高或温控数据不可用，已暂停性能模式")
		return false
	}
	if marked && os.Remove(path) != nil {
		c.suspend("error", "无法清除温控暂停标记，已停止调优")
		return false
	}
	c.hot = false
	return true
}

// 控制器还会发现快照遗失、暂停期间队列变化等恢复脚本无法看见的情况。
func (c *hotspotPerfController) externalChange(ap perfAP, observed bool) bool {
	if observed {
		c.blocked = ap
	}
	_, marked, err := c.pauseMarker(ap, c.blocked == ap)
	if err != nil {
		c.suspend("error", "无法核对接收队列的外部调整标记，已停止调优")
		return true
	}
	if marked {
		c.blocked = ap
		c.suspend("changed", "接收队列或恢复记录已变化，关闭后重新开启可重试")
	}
	return marked
}

// Called under mu. Steady state only reads local files; no recurring shell or
// network commands. A manual queue change wins until toggled or AP replaced.
func (c *hotspotPerfController) reconcile(s *server) {
	if !c.permitted(s) {
		return
	}
	ap := c.hotspot()
	if ap.name == "" {
		c.suspend("waiting", "等待已确认且在线的 Wi-Fi 热点接口")
		return
	}
	monitoring := c.active == ap && c.mask != ""
	if c.externalChange(ap, monitoring && c.blocked != ap && !c.activeConfirmed()) {
		return
	}
	if !c.cool(s) {
		return
	}
	mask := perfCluster(c.root)
	if mask == "" {
		c.suspend("unsupported", "未找到可用的性能核组或热点 RPS 队列")
		return
	}
	if c.active == ap && c.mask == mask && c.status.Active {
		return
	}
	if c.owned && (!c.restore() || !c.permitted(s) || !c.cool(s)) {
		return
	}
	original := c.originalQueues(ap, "")
	if original == nil {
		c.set("unsupported", "无法核对热点接收队列或恢复记录")
		return
	}
	if c.externalChange(ap, c.baselineAP == ap && !maps.Equal(c.baseline, original)) {
		return
	}
	if s.draining.Load() || c.hotspot() != ap {
		c.set("waiting", "等待核对热点接口与服务状态")
		return
	}
	if !c.toolsReady() {
		c.set("unsupported", perfNoTools)
		return
	}
	c.owned = true
	c.active = ap
	rc := c.run("perf-apply", ap.name, ap.index, mask)
	if rc == 0 {
		c.mask, c.baselineAP, c.baseline = mask, ap, original
		if !c.permitted(s) || !c.cool(s) {
			return
		}
	}
	switch {
	case rc == 0 && c.hotspot() == ap && c.activeConfirmed():
		c.set("active", fmt.Sprintf("%s 接收队列已回读确认，RPS 掩码 0x%s", ap.name, mask))
	case rc == 11:
		c.owned = false // lock busy, the helper made no writes
		c.active = perfAP{}
		c.set("waiting", "队列调优忙，稍后重试")
	case rc == 12:
		c.externalChange(ap, true)
	default:
		c.suspend("error", "无法确认所有接收队列生效，已停止调优并保留外部修改")
	}
}

// Storage can change between reconciliation ticks. Project a revoked
// preference immediately while leaving queue restoration to the controller.
func (c *hotspotPerfController) savedStatusLocked() featureStatus {
	st := c.status
	if !st.Enabled || c.suspended {
		return st
	}
	enabled, err := loadFeatureFlag(c.dir, "perf")
	if !enabled {
		st.Enabled, st.Active = false, false
		switch {
		case c.owned:
			st.State, st.Detail = "restore_pending", "性能模式开关已关闭或无法核实，等待接收队列恢复"
		case err != nil:
			st.State, st.Detail = "error", "无法确认性能模式设置，请重新保存"
		default:
			st.State, st.Detail = "off", "性能模式已关闭"
		}
	}
	return st
}

func (s *server) hotspotPerfStatus() featureStatus {
	c := s.hotspotPerf
	if c == nil {
		return featureStatus{State: "unsupported", Detail: "性能模式不可用"}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.available && !c.stopped && !c.toolsReady() {
		st := c.savedStatusLocked()
		st.Active, st.Available = false, false
		if c.owned {
			st.State, st.Detail = "restore_pending", perfNoRestoreTools
		} else if st.State != "error" {
			st.State, st.Detail = "unsupported", perfNoTools
		}
		return st
	}
	// While disabled there is no timer. A new AP or freshly online CPUs can
	// make the switch available again without restarting the service.
	if c.available && !c.stopped && !c.status.Enabled && (c.status.State == "off" || c.status.State == "unsupported") {
		ap := c.hotspot()
		if perfCluster(c.root) == "" || ap.name != "" && c.queueMasks(ap) == nil {
			c.set("unsupported", "未找到可用的性能核组或热点 RPS 队列")
		} else {
			c.set("off", "性能模式已关闭")
		}
	}
	// Never tune on a GET, or present a previous interface or mask as active.
	st := c.savedStatusLocked()
	if st.Active && (c.hotspot() != c.active || !c.activeConfirmed()) {
		st.Active, st.State, st.Detail = false, "waiting", "热点接口、接收队列或恢复记录已变化，等待重新核对"
	}
	return st
}

func (s *server) setHotspotPerf(enabled bool) error {
	return s.setHotspotPerfContext(context.Background(), enabled)
}

func (s *server) setHotspotPerfContext(request context.Context, enabled bool) error {
	c := s.hotspotPerf
	if c == nil {
		return errors.New("性能模式不可用")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if request.Err() != nil {
		return request.Err()
	}
	if c.stopped || s.draining.Load() {
		return errors.New("服务正在停止")
	}
	defer func() {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}()
	if enabled && (!c.available || !c.toolsReady()) {
		c.suspend("unsupported", perfNoTools)
		return errors.New(c.status.Detail)
	}
	if enabled && perfCluster(c.root) == "" {
		c.suspend("unsupported", "当前系统无法确认性能核组或调优能力")
		return errors.New(c.status.Detail)
	}
	wasEnabled := c.savedStatusLocked().Enabled
	if err := c.save(enabled); err != nil {
		return err
	}
	c.reconcile(s)
	if enabled && !wasEnabled && (c.status.State == "error" || c.status.State == "unsupported" || c.status.State == "restore_pending") {
		if err := c.save(false); err != nil {
			return err
		}
	}
	if c.status.State == "error" || c.status.State == "restore_pending" || enabled && c.status.State == "unsupported" {
		return errors.New(c.status.Detail)
	}
	return nil
}

func (s *server) hotspotPerfLoop(stop <-chan struct{}) {
	c := s.hotspotPerf
	if c == nil {
		return
	}
	recheck := true
	for {
		c.mu.Lock()
		select {
		case <-stop:
			c.stopped = true
			c.suspend("off", "服务已停止")
			c.mu.Unlock()
			return
		default:
		}
		if recheck {
			// A tick can fire while the setter holds mu. Its queued
			// notification supersedes that tick. Start a fresh interval
			// instead of retrying a timed-out restore immediately.
			select {
			case <-c.wake:
			default:
				c.reconcile(s)
			}
		}
		var tick <-chan time.Time
		if c.status.Enabled && c.available && !c.suspended || c.owned {
			delay := 15 * time.Second
			// Give transient lock contention two prompt retries. A broken
			// helper must not be relaunched every 15 seconds indefinitely.
			if c.status.State == "error" || c.status.State == "unsupported" ||
				c.status.State == "restore_pending" && (!c.status.Available || c.restoreFailures >= 3) {
				delay = time.Minute
			}
			tick = time.After(delay)
		}
		c.mu.Unlock()
		select {
		case <-stop:
		case <-c.wake:
			recheck = false // setter already reconciled under the same lock
		case <-tick:
			recheck = true
		}
	}
}

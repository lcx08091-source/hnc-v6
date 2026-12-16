package main

import (
	"context"
	"errors"
	"fmt"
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

type hotspotPerfController struct {
	mu                  sync.Mutex
	dir, root           string
	wake                chan struct{}
	available           bool
	run                 func(...string) int
	temperature         func(*server) (float64, bool)
	status              featureStatus
	owned, stopped, hot bool
	suspended           bool // persistence failed; retry only restoration until an explicit save
	active, blocked     perfAP
	mask                string
}

func newHotspotPerfController(dir string) *hotspotPerfController {
	c := &hotspotPerfController{dir: dir, root: "/", wake: make(chan struct{}, 1), temperature: perfTemperature}
	c.run = func(args ...string) int {
		code, _ := execHelper(context.Background(), dir, "hnc_tc_tuning.sh", args, true, 3, 4096)
		return code
	}
	if runtime.GOOS == "android" && os.Geteuid() == 0 {
		c.owned = c.hasRecords()
		for _, p := range filepath.SplitList(hncExecPATH) {
			if st, err := os.Stat(filepath.Join(p, "flock")); err == nil && st.Mode().IsRegular() && st.Mode()&0111 != 0 {
				c.available = true
				break
			}
		}
	}
	enabled, err := loadFeatureFlag(dir, "perf")
	c.status.Enabled = enabled
	if err != nil {
		c.set("error", "无法确认性能模式设置，请重新保存")
	} else if c.available {
		c.set("waiting", "等待核对热点及处理器状态")
		if !c.status.Enabled && !c.owned {
			c.set("off", "性能模式已关闭")
		}
	} else {
		c.set("unsupported", "需要 Android Root 和可用的 flock")
	}
	return c
}

func (c *hotspotPerfController) hasRecords() bool {
	dir := filepath.Join(c.dir, "run", "tc_tuning")
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return false
	}
	boot, ok := readSmallSysfsFile(filepath.Join(c.root, "proc/sys/kernel/random/boot_id"))
	if !ok || boot == "" || strings.Trim(boot, "0123456789abcdefABCDEF-") != "" {
		return true // unreadable means the last write cannot be ruled out
	}
	files, err := filepath.Glob(filepath.Join(dir, boot, "if.*", "perf.rx-*"))
	return err != nil || len(files) > 0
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
	if _, err := os.Stat(filepath.Join(c.dir, "data", "hnc.paused")); !os.IsNotExist(err) || cleanupRulesSuppressed(c.dir) {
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

func (c *hotspotPerfController) queuesMatch(ap perfAP, mask string) bool {
	queues, err := filepath.Glob(filepath.Join(c.root, "sys/class/net", ap.name, "queues", "rx-*"))
	if err != nil || len(queues) == 0 || len(queues) > 64 {
		return false
	}
	for _, q := range queues {
		raw, ok := readSmallSysfsFile(filepath.Join(q, "rps_cpus"))
		value, err := strconv.ParseUint(strings.ReplaceAll(raw, ",", ""), 16, 32)
		if !ok || err != nil || mask != "" && strconv.FormatUint(value, 16) != mask {
			return false
		}
	}
	return true
}

func (c *hotspotPerfController) set(state, detail string) {
	c.status = featureStatus{Enabled: c.status.Enabled, Available: c.available && state != "unsupported", Active: state == "active", State: state, Detail: detail}
}

// A partial multi-queue write may own records even if it timed out. The
// helper records before writing and never undoes an external modification.
func (c *hotspotPerfController) restore() bool {
	if !c.owned {
		return true
	}
	rc := c.run("perf-restore")
	if rc != 0 && rc != 12 || c.hasRecords() {
		c.set("restore_pending", "暂未确认接收队列恢复，保留记录并重试")
		return false
	}
	if rc == 12 {
		c.blocked = c.active
		if c.blocked.name == "" {
			c.blocked = c.hotspot()
		}
	}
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

// Called under mu. Steady state only reads sysfs; no recurring shell or
// network commands. A manual queue change wins until toggled or AP replaced.
func (c *hotspotPerfController) reconcile(s *server) {
	if c.suspended {
		c.suspend("error", perfSaveFailure)
		return
	}
	enabled, err := loadFeatureFlag(c.dir, "perf")
	c.status.Enabled = enabled
	if err != nil {
		c.suspend("error", "无法确认性能模式设置，已暂停")
		return
	}
	if !c.available {
		c.suspend("unsupported", "需要 Android Root 和可用的 flock")
		return
	}
	if !enabled || c.stopped {
		c.suspend("off", "性能模式未运行")
		c.blocked = perfAP{}
		return
	}
	ap := c.hotspot()
	if ap.name == "" {
		c.suspend("waiting", "等待已确认且在线的 Wi-Fi 热点接口")
		return
	}
	monitoring := c.active == ap && c.mask != ""
	if monitoring && !c.queuesMatch(ap, c.mask) {
		c.blocked = ap
	}
	if c.blocked == ap {
		c.suspend("changed", "接收队列已被其他组件修改，关闭后重新开启可重试")
		return
	}
	temp, valid := c.temperature(s)
	if !valid || temp >= thermoDefaultStage1TempC || c.hot && temp > thermoDefaultStage1TempC-thermoHysteresisC {
		c.hot = true
		c.suspend("thermal", "温度较高或温控数据不可用，已暂停性能模式")
		return
	}
	c.hot = false
	mask := perfCluster(c.root)
	if mask == "" || !monitoring && !c.queuesMatch(ap, "") {
		c.suspend("unsupported", "未找到可用的性能核组或热点 RPS 队列")
		return
	}
	if c.active == ap && c.mask == mask && c.status.Active {
		return
	}
	if !c.restore() {
		return
	}
	if c.blocked == ap {
		c.set("changed", "已保留外部调整，请关闭后重新开启")
		return
	}
	c.owned = true
	c.active = ap
	rc := c.run("perf-apply", ap.name, ap.index, mask)
	switch {
	case rc == 0 && c.hotspot() == ap && c.queuesMatch(ap, mask) && c.hasRecords():
		c.mask = mask
		c.set("active", fmt.Sprintf("%s 接收队列已回读确认，RPS 掩码 0x%s", ap.name, mask))
	case rc == 11:
		c.owned = false // lock busy, the helper made no writes
		c.active = perfAP{}
		c.set("waiting", "队列调优忙，稍后重试")
	case rc == 12:
		c.blocked = ap
		c.suspend("changed", "已保留外部调整，请关闭后重新开启")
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
	// While disabled there is no timer. A new AP or freshly online CPUs can
	// make the switch available again without restarting the service.
	if c.available && !c.stopped && !c.status.Enabled && (c.status.State == "off" || c.status.State == "unsupported") {
		ap := c.hotspot()
		if perfCluster(c.root) == "" || ap.name != "" && !c.queuesMatch(ap, "") {
			c.set("unsupported", "未找到可用的性能核组或热点 RPS 队列")
		} else {
			c.set("off", "性能模式已关闭")
		}
	}
	// Never tune on a GET, or present a previous interface or mask as active.
	st := c.savedStatusLocked()
	if st.Active && (c.hotspot() != c.active || !c.queuesMatch(c.active, c.mask)) {
		st.Active, st.State, st.Detail = false, "waiting", "热点接口或接收队列已变化，等待重新核对"
	}
	return st
}

func (s *server) setHotspotPerf(enabled bool) error {
	c := s.hotspotPerf
	if c == nil {
		return errors.New("性能模式不可用")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped || s.draining.Load() {
		return errors.New("服务正在停止")
	}
	defer func() {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}()
	if enabled && (!c.available || perfCluster(c.root) == "") {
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
			c.reconcile(s)
		}
		var tick <-chan time.Time
		if c.status.Enabled && c.available && !c.suspended || c.owned {
			delay := 15 * time.Second
			if c.status.State == "error" || c.status.State == "unsupported" {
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

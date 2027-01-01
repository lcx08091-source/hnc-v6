// power_stats.go — v5.22 功耗自测: HNC 自己的进程花了多少 CPU / 线程被调度了多少次。
//
// 每 5 分钟(以及活动档位变化时, 间隔 ≥60s; 以及 /api/power?refresh=1, 间隔 ≥10s)采一次
// /proc/<pid>/stat 的 utime+stime+cutime+cstime(含已回收子进程 —— shell 守护进程的开销几乎
// 全在它 fork 出的 sed/grep/ip 里)+ 仍存活后代进程的同样四项, 以及 /proc/<pid>/task/*/schedstat
// 第三列(被调度上 CPU 的次数, 不反映整机唤醒)。环形保留最近 32 个样本。
//
// 输出 run/power_stats.json 与 GET /api/power:
//
//	{
//	  "ts", "sample_every_s", "samples",
//	  "activity": {...Activity...}, "level", "level_label",
//	  "processes": [{"name","label","pid","alive","cpu_pct_5m","cpu_pct_1h","cpu_pct_since_start",
//	                 "cpu_sec_per_hour","basis","wakeups_per_min","rss_kb","window_5m_s","window_1h_s"}],
//	  "total": {"cpu_pct_5m","cpu_pct_1h","cpu_sec_per_hour","wakeups_per_min"},
//	  "by_level": [{"level","label","seconds","cpu_sec","cpu_sec_per_hour"}],
//	  "loops": [...powerLoopView...],
//	  "tips": ["..."]
//	}
//
// cpu_pct 以「单核百分比」计(多核时可超过 100); cpu_sec_per_hour = 每小时消耗的 CPU 秒数
// (优先 1 小时窗口, 不足 30 分钟退 5 分钟窗口, 再退进程启动以来平均)。
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/procfind" // v5.26 T3: 进程检测唯一权威
	"hnc.io/dpid/shm"
)

const (
	powerSampleEvery    = 5 * time.Minute
	powerRingMax        = 32
	powerSampleMaxAge   = 2 * powerSampleEvery
	powerMinOnDemand    = 10 * time.Second
	powerMinOnChange    = 60 * time.Second
	powerWarnSecPerHour = 180.0 // 合计 ≥180 CPU 秒/小时(≈单核 5%)算偏高
)

type powerProcDef struct {
	Name  string // = procfind.Spec 的名字(pidfile / 关键字都从那里取)
	Label string
}

// v5.26 T3: 进程定义统一在 procfind.Spec, 这里只留展示名。
var powerProcDefs = []powerProcDef{
	{"hnc_httpd", "hnc_httpd(含它拉起的脚本)"},
	{"hotspotd", "hotspotd"},
	{"hnc_dpid", "hnc_dpid"},
	{"dpid_guard", "dpid 守护(C launcher)"},
	{"watchdog", "watchdog(含它拉起的脚本: offload 兜底 / clsact 修复等)"},
}

type powerProcSample struct {
	PID     int
	Start   uint64            // starttime(ticks), 与 PID 一起识别同一进程
	Ticks   uint64            // 自身 + 已回收子进程 + 存活后代
	Slices  uint64            // 各线程被调度次数之和
	Threads map[string]uint64 // 任一线程不可读时为 nil，避免把部分计数当成完整数据
	RSSKB   int64
}

type powerSample struct {
	At      time.Time // 含单调时钟
	Wall    int64
	BootNS  int64 // 含深睡的开机时长，和 CPU 计量窗口的 /proc/uptime 同源
	UptimeS float64
	Level   string
	Procs   map[string]powerProcSample
}

// powerFS 读 /proc 的入口(测试注入)
type powerFS struct {
	ReadFile func(string) ([]byte, error)
	ReadDir  func(string) ([]string, error)
	SelfPID  int
	BootNS   func() int64
}

func osPowerFS() powerFS {
	return powerFS{
		ReadFile: os.ReadFile,
		ReadDir: func(p string) ([]string, error) {
			ents, err := os.ReadDir(p)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(ents))
			for _, e := range ents {
				out = append(out, e.Name())
			}
			return out, nil
		},
		SelfPID: os.Getpid(),
		BootNS:  shm.MonotonicNs,
	}
}

// procStatFields 已并入共享包 procfind.StatFields(v5.26 T3)。

// parseSchedstatSlices /proc/<pid>/task/<tid>/schedstat "run_ns wait_ns timeslices" → timeslices
func parseSchedstatSlices(s string) (uint64, bool) {
	f := strings.Fields(s)
	if len(f) < 3 {
		return 0, false
	}
	n, err := strconv.ParseUint(f[2], 10, 64)
	return n, err == nil
}

func (fs powerFS) readTrim(p string) string {
	b, err := fs.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// procFS 适配到共享包 procfind(v5.26 T3: 进程检测唯一权威)。
func (fs powerFS) procFS() procfind.FS {
	return procfind.FS{ReadFile: fs.ReadFile, ReadDir: fs.ReadDir, SelfPID: fs.SelfPID}
}

// procTable 一次扫描 /proc: pid → Row(ppid / own / child / start)
func (fs powerFS) procTable() map[int]procfind.Row {
	return fs.procFS().Table()
}

func (fs powerFS) findPID(d powerProcDef, hncDir string, tab map[int]procfind.Row) int {
	return fs.procFS().FindPID(procfind.Spec(d.Name), hncDir, tab)
}

// descTicks 存活后代进程的 Own+Child 之和(不含 root 自己; 遇到其他独立在榜守护进程立即剪枝防双计)
func descTicks(root int, tab map[int]procfind.Row, skip map[int]bool) uint64 {
	kids := map[int][]int{}
	for pid, r := range tab {
		kids[r.PPID] = append(kids[r.PPID], pid)
	}
	var sum uint64
	seen := map[int]bool{root: true}
	stack := append([]int(nil), kids[root]...)
	for len(stack) > 0 {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[p] || (p != root && skip[p]) {
			continue
		}
		seen[p] = true
		r := tab[p]
		sum += r.Own + r.Child
		stack = append(stack, kids[p]...)
	}
	return sum
}

func (fs powerFS) threadSlices(pid int) (uint64, map[string]uint64) {
	tids, err := fs.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil || len(tids) == 0 {
		// 主线程计数不能替代整个进程，仅保留原始读数供内部诊断。
		n, _ := parseSchedstatSlices(fs.readTrim(fmt.Sprintf("/proc/%d/schedstat", pid)))
		return n, nil
	}
	counts := make(map[string]uint64, len(tids))
	var sum uint64
	for _, t := range tids {
		n, ok := parseSchedstatSlices(fs.readTrim(fmt.Sprintf("/proc/%d/task/%s/schedstat", pid, t)))
		if !ok {
			return 0, nil
		}
		counts[t] = n
		sum += n
	}
	return sum, counts
}

// 新线程从 0 起算。旧线程退出或计数被重置时无法补回缺失的调度次数。
func validScheduleDelta(prev, cur powerProcSample) bool {
	if len(prev.Threads) == 0 || len(cur.Threads) == 0 || cur.Slices < prev.Slices {
		return false
	}
	for tid, before := range prev.Threads {
		if after, ok := cur.Threads[tid]; !ok || after < before {
			return false
		}
	}
	return true
}

// 墙钟跳变只影响样本时间戳。两次采样的间隔按含深睡的经过时间计算。
func (fs powerFS) age(now time.Time, sample powerSample) time.Duration {
	if sample.BootNS > 0 && fs.BootNS != nil {
		if ns := fs.BootNS(); ns >= sample.BootNS {
			return time.Duration(ns - sample.BootNS)
		}
	}
	return now.Sub(sample.At)
}

// takePowerSample 采一次(纯 I/O, 无全局状态)
func takePowerSample(fs powerFS, hncDir string, now time.Time, level string) powerSample {
	smp := powerSample{At: now, Wall: now.Unix(), Level: level, Procs: map[string]powerProcSample{}}
	if fs.BootNS != nil {
		smp.BootNS = fs.BootNS()
	}
	tab := fs.procTable()
	if f := strings.Fields(fs.readTrim("/proc/uptime")); len(f) > 0 {
		smp.UptimeS, _ = strconv.ParseFloat(f[0], 64)
	}
	type foundProc struct {
		def powerProcDef
		pid int
		row procfind.Row
	}
	found := make([]foundProc, 0, len(powerProcDefs))
	daemonPIDs := make(map[int]bool, len(powerProcDefs))
	for _, d := range powerProcDefs {
		pid := fs.findPID(d, hncDir, tab)
		r, ok := tab[pid]
		if pid <= 0 || !ok {
			continue
		}
		found = append(found, foundProc{def: d, pid: pid, row: r})
		daemonPIDs[pid] = true
	}
	for _, fp := range found {
		var ticks uint64
		if fp.def.Name == "dpid_guard" {
			// C launcher(hnc_launcher)仅负责拉起并 waitpid 子进程 hnc_dpid, 仅计自身 Own,
			// 严禁把 hnc_dpid 存活后代或回收后的 cutime/cstime(Child) 重复算入!
			ticks = fp.row.Own
		} else {
			ticks = fp.row.Own + fp.row.Child + descTicks(fp.pid, tab, daemonPIDs)
		}
		ps := powerProcSample{PID: fp.pid, Start: fp.row.Start, Ticks: ticks}
		ps.Slices, ps.Threads = fs.threadSlices(fp.pid)
		ps.RSSKB = scParseVmRSS(fs.readTrim(fmt.Sprintf("/proc/%d/status", fp.pid)))
		smp.Procs[fp.def.Name] = ps
	}
	return smp
}

// ─── 计算 ─────────────────────────────────────────────────────────

// Android 的单调时钟可能跳过深度休眠。按 /proc/uptime 计算整段耗时，避免夸大息屏负载。
func sampleElapsed(prev, cur powerSample) time.Duration {
	if prev.UptimeS > 0 && cur.UptimeS > 0 {
		// /proc/uptime 精确到百分之一秒。先还原整数再相减，避免整分钟被截短。
		return time.Duration(math.Round(cur.UptimeS*100)-math.Round(prev.UptimeS*100)) * (time.Second / 100)
	}
	if prev.BootNS > 0 && cur.BootNS > prev.BootNS {
		return time.Duration(cur.BootNS - prev.BootNS)
	}
	return cur.At.Sub(prev.At)
}

// powerWindow 在 ring(旧→新)里找与 latest 同一进程、相隔约 span 的样本。
// 优先「最新的一个 ≤ latest-span」; 没有时退最老的同进程样本(要求 ≥60s)。
func powerWindow(ring []powerSample, name string, latest powerSample, span time.Duration) (dTicks, dSlices uint64, dt float64, schedOK, ok bool) {
	cur, have := latest.Procs[name]
	if !have {
		return
	}
	var base *powerSample
	for i := len(ring) - 1; i >= 0; i-- {
		s := &ring[i]
		p, h := s.Procs[name]
		if !h || p.PID != cur.PID || p.Start != cur.Start || !s.At.Before(latest.At) {
			continue
		}
		if sampleElapsed(*s, latest) >= span {
			base = s
			break
		}
	}
	if base == nil {
		for i := 0; i < len(ring); i++ {
			s := &ring[i]
			p, h := s.Procs[name]
			if h && p.PID == cur.PID && p.Start == cur.Start && sampleElapsed(*s, latest) >= time.Minute {
				base = s
				break
			}
		}
	}
	if base == nil {
		return
	}
	p := base.Procs[name]
	if cur.Ticks < p.Ticks {
		return
	}
	dTicks = cur.Ticks - p.Ticks
	if schedOK = validScheduleDelta(p, cur); schedOK {
		dSlices = cur.Slices - p.Slices
	}
	dt = sampleElapsed(*base, latest).Seconds()
	return dTicks, dSlices, dt, schedOK, dt > 0
}

func round3(f float64) float64 { return float64(int64(f*1000+0.5)) / 1000 }

func cpuPct(dTicks uint64, dt float64) float64 {
	if dt <= 0 {
		return 0
	}
	return float64(dTicks) / userHZ / dt * 100
}

type powerProcView struct {
	Name              string  `json:"name"`
	Label             string  `json:"label"`
	PID               int     `json:"pid"`
	Alive             bool    `json:"alive"`
	CPU5m             float64 `json:"cpu_pct_5m"`
	CPU1h             float64 `json:"cpu_pct_1h"`
	CPUSinceStart     float64 `json:"cpu_pct_since_start"`
	CPUSecPerHour     float64 `json:"cpu_sec_per_hour"`
	Basis             string  `json:"basis"`           // 1h | 5m | since_start | none
	WakeupsPerMin     float64 `json:"wakeups_per_min"` // 保留旧字段名，单位是线程调度次数/分钟
	ScheduleAvailable bool    `json:"schedule_available"`
	RSSKB             int64   `json:"rss_kb"`
	Window5mS         int64   `json:"window_5m_s"`
	Window1hS         int64   `json:"window_1h_s"`
}

type powerTotal struct {
	CPUAvailable      bool    `json:"cpu_available"`
	CPU5m             float64 `json:"cpu_pct_5m"`
	CPU1h             float64 `json:"cpu_pct_1h"`
	CPUSecPerHour     float64 `json:"cpu_sec_per_hour"`
	WakeupsPerMin     float64 `json:"wakeups_per_min"` // 保留旧字段名，单位是线程调度次数/分钟
	ScheduleAvailable bool    `json:"schedule_available"`
	RSSKB             int64   `json:"rss_kb"`
}

type powerLevelView struct {
	Level         string  `json:"level"`
	Label         string  `json:"label"`
	Seconds       int64   `json:"seconds"`
	CPUSec        float64 `json:"cpu_sec"`
	CPUSecPerHour float64 `json:"cpu_sec_per_hour"`
}

// powerProcViews 由样本环算各进程视图(纯函数)
func powerProcViews(ring []powerSample) ([]powerProcView, powerTotal) {
	var tot powerTotal
	out := make([]powerProcView, 0, len(powerProcDefs))
	if len(ring) == 0 {
		for _, d := range powerProcDefs {
			out = append(out, powerProcView{Name: d.Name, Label: d.Label, Basis: "none"})
		}
		return out, tot
	}
	latest := ring[len(ring)-1]
	hist := ring[:len(ring)-1]
	// httpd 是采样者，必须可见。短暂重启或刚上线的进程不能用启动以来的均值冒充近期窗口。
	_, tot.CPUAvailable = latest.Procs["hnc_httpd"]
	tot.ScheduleAvailable = tot.CPUAvailable
	for _, d := range powerProcDefs {
		v := powerProcView{Name: d.Name, Label: d.Label, Basis: "none"}
		cur, ok := latest.Procs[d.Name]
		if !ok {
			out = append(out, v)
			continue
		}
		v.PID, v.Alive, v.RSSKB = cur.PID, true, cur.RSSKB
		tot.RSSKB += cur.RSSKB
		var p5, p1, ps float64
		if dT, dS, dt, schedOK, ok := powerWindow(hist, d.Name, latest, powerSampleEvery); ok {
			v.ScheduleAvailable = schedOK
			p5, v.Window5mS = cpuPct(dT, dt), int64(dt)
			v.WakeupsPerMin = round2(float64(dS) / dt * 60)
			tot.CPU5m += p5
			tot.WakeupsPerMin += float64(dS) / dt * 60
		}
		tot.CPUAvailable = tot.CPUAvailable && v.Window5mS >= 60
		tot.ScheduleAvailable = tot.ScheduleAvailable && v.ScheduleAvailable
		if dT, _, dt, _, ok := powerWindow(hist, d.Name, latest, time.Hour); ok {
			p1, v.Window1hS = cpuPct(dT, dt), int64(dt)
			tot.CPU1h += p1
		}
		life := -1.0
		if latest.UptimeS > 0 {
			if life = latest.UptimeS - float64(cur.Start)/userHZ; life > 0 {
				ps = float64(cur.Ticks) / userHZ / life * 100
			}
		}
		v.CPU5m, v.CPU1h, v.CPUSinceStart = round3(p5), round3(p1), round3(ps)
		var sph float64
		switch {
		case v.Window1hS >= 1800:
			sph, v.Basis = p1*36, "1h"
		case v.Window5mS > 0:
			sph, v.Basis = p5*36, "5m"
		case life > 0:
			sph, v.Basis = ps*36, "since_start"
		}
		v.CPUSecPerHour = round2(sph)
		tot.CPUSecPerHour += sph
		out = append(out, v)
	}
	tot.CPU5m, tot.CPU1h = round3(tot.CPU5m), round3(tot.CPU1h)
	tot.CPUSecPerHour, tot.WakeupsPerMin = round2(tot.CPUSecPerHour), round2(tot.WakeupsPerMin)
	return out, tot
}

// powerLevelAcc 按档位累计(相邻两样本的增量记到前一个样本的档位 —— 档位变化会触发采样)
type powerLevelAcc struct {
	Seconds float64
	Ticks   uint64
}

func powerAccumulate(acc map[string]*powerLevelAcc, prev, cur powerSample) {
	dt := sampleElapsed(prev, cur).Seconds()
	if dt <= 0 || prev.Level == "" {
		return
	}
	if len(cur.Procs) == 0 || len(cur.Procs) != len(prev.Procs) {
		return
	}
	var dT uint64
	for name, c := range cur.Procs {
		p, ok := prev.Procs[name]
		if !ok || p.PID != c.PID || p.Start != c.Start || c.Ticks < p.Ticks {
			return
		}
		dT += c.Ticks - p.Ticks
	}
	a := acc[prev.Level]
	if a == nil {
		a = &powerLevelAcc{}
		acc[prev.Level] = a
	}
	a.Seconds += dt
	a.Ticks += dT
}

func powerLevelViews(acc map[string]*powerLevelAcc) []powerLevelView {
	out := []powerLevelView{}
	for _, lvl := range []string{lvlActive, lvlBackground, lvlNoClients, lvlHotspotOff, lvlUnknown} {
		a := acc[lvl]
		if a == nil || a.Seconds <= 0 {
			continue
		}
		sec := float64(a.Ticks) / userHZ
		out = append(out, powerLevelView{Level: lvl, Label: activityLevelLabel[lvl], Seconds: int64(a.Seconds),
			CPUSec: round2(sec), CPUSecPerHour: round2(sec / a.Seconds * 3600)})
	}
	return out
}

// powerTips 建议(纯函数)
func powerTips(a Activity, procs []powerProcView, tot powerTotal, f loopFlags) []string {
	var tips []string
	if tot.CPUSecPerHour >= powerWarnSecPerHour {
		top := ""
		best := -1.0
		for _, p := range procs {
			if p.CPUSecPerHour > best {
				best, top = p.CPUSecPerHour, p.Label
			}
		}
		tips = append(tips, fmt.Sprintf("HNC 合计约 %.0f CPU 秒/小时, 偏高; 占用最多的是 %s", tot.CPUSecPerHour, top))
	}
	if a.Known && !a.ScreenKnown {
		tips = append(tips, "无法判断亮/熄屏(无背光节点且 dumpsys 不可用): 与熄屏相关的降频不生效(热点/设备相关的仍有效)")
	} else if a.ScreenSource == "power" || a.ScreenSource == "display" {
		tips = append(tips, "亮/熄屏靠 dumpsys 判定(背光节点缺失或与系统不一致), 每分钟多一次轻量进程开销")
	}
	if !f.CtPrecise {
		tips = append(tips, "conntrack 事件订阅不可用: 后台时按应用流量采样无法从 10s 放慢到 30s(放慢会漏短连接)")
	}
	if f.Enforcing && a.computeLevel() == lvlBackground {
		tips = append(tips, "已配置应用时长上限/封锁: 为保证执法及时, 后台时按应用采样保持 10s")
	}
	if a.WebUIActive {
		tips = append(tips, "界面打开时速率按 2s 刷新; 关掉界面 1 分钟后自动降到 20s")
	}
	for _, p := range procs {
		if p.Name == "hnc_dpid" && a.Known && !a.HotspotActive && p.CPU5m >= 1 {
			tips = append(tips, fmt.Sprintf("热点未开时 dpid 仍占 %.1f%% CPU, 可检查「分析 → DPI 与自训」的本机采集设置", p.CPU5m))
		}
	}
	if len(tips) == 0 {
		tips = append(tips, "当前采样进程的 CPU 负载在正常范围内")
	}
	return tips
}

// 自检、健康卡和实时接口共用有效性标准。状态来自采样时间，不能用请求时间替代。
func powerSampleIssue(now time.Time, at, count int64, valid bool) string {
	switch {
	case at <= 0 || at > now.Unix() || count < 0:
		return "power_stats_invalid"
	case now.Unix()-at > int64(powerSampleMaxAge/time.Second):
		return "power_stats_stale"
	case count < 2 || !valid:
		return "power_stats_pending"
	default:
		return ""
	}
}

func readPowerTotals(m map[string]any, now time.Time) (powerTotal, string) {
	var t powerTotal
	if m == nil {
		return t, "power_stats_missing"
	}
	if m["reason_code"] == "power_stats_read_failed" {
		return t, "power_stats_read_failed"
	}
	total, _ := m["total"].(map[string]any)
	at, okAt := toInt64(m["sampled_at"])
	n, okCount := toInt64(m["samples"])
	cpu, okCPU := total["cpu_sec_per_hour"].(float64)
	valid, okValid := total["cpu_available"].(bool)
	if !okAt || !okCount || !okCPU || cpu < 0 || !okValid {
		return t, "power_stats_invalid"
	}
	if issue := powerSampleIssue(now, at, n, valid); issue != "" {
		return t, issue
	}
	t.CPUAvailable, t.CPUSecPerHour = true, cpu
	if rate, ok := total["wakeups_per_min"].(float64); ok && rate >= 0 && total["schedule_available"] == true {
		t.ScheduleAvailable, t.WakeupsPerMin = true, rate
	}
	return t, ""
}

var powerIssueText = map[string]string{
	"power_stats_read_failed": "无法读取采样进程的负载数据",
	"power_stats_missing":     "暂无后台负载样本",
	"power_stats_invalid":     "后台负载样本字段异常或时间无效",
	"power_stats_stale":       "后台负载样本已过期",
	"power_stats_pending":     "有效样本不足，等待下一次后台负载采样",
}

// ─── 采样器 + API ─────────────────────────────────────────────────

var powerSt struct {
	mu     sync.Mutex
	ring   []powerSample
	levels map[string]*powerLevelAcc
	fs     powerFS
}

func (s *server) powerSampleNow(now time.Time, minGap time.Duration) bool {
	powerSt.mu.Lock()
	defer powerSt.mu.Unlock()
	if n := len(powerSt.ring); n > 0 {
		last := powerSt.ring[n-1]
		// 合并十秒内的重复请求。校时后旧时间戳已失效时允许手动补采，
		// 但不能让等待锁的旧请求抢在新样本后面倒写。
		invalid := last.Wall > now.Unix() || now.Unix()-last.Wall > int64(powerSampleMaxAge/time.Second)
		if now.Before(last.At) || (powerSt.fs.age(now, last) < minGap && !(minGap == powerMinOnDemand && invalid)) {
			return false
		}
	}
	if powerSt.fs.ReadFile == nil {
		powerSt.fs = osPowerFS()
	}
	if powerSt.levels == nil {
		powerSt.levels = map[string]*powerLevelAcc{}
	}
	smp := takePowerSample(powerSt.fs, s.hncDir, now, activityNow().computeLevel())
	if n := len(powerSt.ring); n > 0 {
		powerAccumulate(powerSt.levels, powerSt.ring[n-1], smp)
	}
	powerSt.ring = append(powerSt.ring, smp)
	if len(powerSt.ring) > powerRingMax {
		powerSt.ring = append([]powerSample(nil), powerSt.ring[len(powerSt.ring)-powerRingMax:]...)
	}
	return true
}

func (s *server) powerReport(now time.Time) map[string]interface{} {
	powerSt.mu.Lock()
	ring := append([]powerSample(nil), powerSt.ring...)
	var age time.Duration
	if len(ring) > 0 {
		age = powerSt.fs.age(now, ring[len(ring)-1])
	}
	levels := powerLevelViews(powerSt.levels)
	powerSt.mu.Unlock()
	a := activityNow()
	f := s.appUsageFlags()
	procs, tot := powerProcViews(ring)
	// 读取失败也要遵守限频，不能用失败时间替换最近一次有效观测时间。
	var sampledAt int64
	issue := "power_stats_missing"
	if len(ring) > 0 {
		last := ring[len(ring)-1]
		for i := len(ring) - 1; i >= 0; i-- {
			if _, ok := ring[i].Procs["hnc_httpd"]; ok {
				sampledAt = ring[i].Wall
				break
			}
		}
		issue = powerSampleIssue(now, sampledAt, int64(len(ring)), tot.CPUAvailable)
		if _, ok := last.Procs["hnc_httpd"]; !ok {
			issue = "power_stats_read_failed"
		} else if age > powerSampleMaxAge {
			issue = "power_stats_stale"
		}
	}
	tips := []string{powerIssueText[issue]}
	if issue == "" {
		tips = powerTips(a, procs, tot, f)
	}
	loops := powerLoopsView(a, f, now)
	// 镜像条目里只有 shell 知道的状态: offload guard 兜底中时永远 60s 重申
	if offloadIntervening(currentOffloadGuard(s.hncDir, now)) {
		for i := range loops {
			if loops[i].Name == "offload_guard" {
				loops[i].CurrentS, loops[i].Multiplier = loops[i].BaseS, 1
				loops[i].Reason = "兜底策略按基础周期复核，实际效果需看流量统计"
			}
		}
	}
	return map[string]interface{}{
		"ts":               now.Unix(),
		"sampled_at":       sampledAt,
		"sample_every_s":   int(powerSampleEvery / time.Second),
		"samples":          len(ring),
		"activity":         a,
		"level":            a.computeLevel(),
		"level_label":      activityLevelLabel[a.computeLevel()],
		"processes":        procs,
		"total":            tot,
		"by_level":         levels,
		"loops":            loops,
		"tips":             tips,
		"available":        issue == "",
		"reason_code":      issue,
		"watchdog_actions": readWatchdogActionsRaw(s.hncDir, now), // v5.28 A2: 看门狗动作记账转出(nil = 无数据)
	}
}

func (s *server) writePowerStats(report map[string]any) error {
	b, err := json.Marshal(report)
	if err != nil {
		return err
	}
	p := filepath.Join(s.hncDir, "run", "power_stats.json")
	return writeFileAtomic(p, b)
}

// 所有等待都锚定在最近一次实际采样。广播也可能只是屏幕、仿真或
// 界面状态变化，不能凭此重复扫描 /proc 或把既有的五分钟截止点往后推。
func powerSampleWait() (wait, gap time.Duration) {
	powerSt.mu.Lock()
	defer powerSt.mu.Unlock()
	n := len(powerSt.ring)
	if n == 0 {
		return 0, 0
	}
	last := powerSt.ring[n-1]
	gap = powerSampleEvery
	if last.Level != activityNow().computeLevel() {
		gap = powerMinOnChange
	}
	return gap - powerSt.fs.age(time.Now(), last), gap
}

// PowerSamplerLoop 每 5 分钟采样; 活动档位变化时(间隔 ≥60s)也采, 让 by_level 分得清。
func (s *server) PowerSamplerLoop(stop <-chan struct{}) {
	for !powerStopping(stop) && !s.draining.Load() {
		ch := activityChanged()
		wait, minGap := powerSampleWait()
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-stop:
				t.Stop()
				return
			case <-t.C:
			case <-ch:
				t.Stop()
			}
			// 手动采样或短暂变档后又返回原档都可能改变下一轮期限。
			continue
		}
		if powerStopping(stop) || s.draining.Load() {
			return
		}
		now := time.Now()
		if s.powerSampleNow(now, minGap) {
			_ = s.writePowerStats(s.powerReport(now))
			powerRecord("power_sampler", powerSampleEvery, "固定(档位变化时加采)", now)
		}
	}
}

// apiPower GET /api/power[?refresh=1]
func (s *server) apiPower(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	refresh := r.URL.Query().Get("refresh") == "1"
	attempted := refresh && s.powerSampleNow(time.Now(), powerMinOnDemand)
	report := s.powerReport(time.Now())
	if attempted {
		report["persisted"] = s.writePowerStats(report) == nil
	}
	if refresh {
		issue := report["reason_code"]
		report["refreshed"] = attempted && (issue == "" || issue == "power_stats_pending")
	}
	writeJSON(w, http.StatusOK, report)
}

// ─── 自检 ─────────────────────────────────────────────────────────

// scPowerItem 自检「进程与资源」里的「功耗」汇总(读 run/power_stats.json)
func scPowerItem(c *scCtx) scItem {
	it := scItem{ID: "power", Label: "功耗"}
	m := c.readJSON(c.hnc("run", "power_stats.json"))
	tot, issue := readPowerTotals(m, c.env.Now())
	if issue != "" {
		it.Status, it.Value = scInfo, powerIssueText[issue]
		it.Detail = "每 5 分钟自动采样，可在守护进程功耗自测中手动刷新"
		return it
	}
	sph := tot.CPUSecPerHour
	label := asString(m["level_label"])
	it.Status = scOK
	it.Value = fmt.Sprintf("约 %.0f CPU 秒/小时", sph)
	if tot.ScheduleAvailable {
		it.Value += fmt.Sprintf(" · 线程调度 %.0f 次/分钟", tot.WakeupsPerMin)
	} else {
		it.Value += " · 线程调度数据不可用"
	}
	if label != "" {
		it.Value += " · " + label
	}
	var parts []string
	if procs, ok := m["processes"].([]interface{}); ok {
		for _, raw := range procs {
			p, _ := raw.(map[string]interface{})
			if p == nil || p["alive"] != true {
				continue
			}
			v, _ := p["cpu_sec_per_hour"].(float64)
			parts = append(parts, fmt.Sprintf("%s %.0fs", asString(p["name"]), v))
		}
	}
	if len(parts) > 0 {
		it.Detail = "每小时 CPU 秒: " + strings.Join(parts, " / ")
	}
	if sph >= powerWarnSecPerHour {
		it.Status = scWarn
		it.Fix = "打开「功耗」详情(/api/power)查看占用最多的进程与各循环当前间隔"
	}
	return it
}

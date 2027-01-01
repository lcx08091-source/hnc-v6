// 按日记账前先用含挂起的开机时间核验日期，再检查单个写入器的计数基线。
// 未确认的跨日前跳不能推进高水位、重置配额或删除历史。校时恢复后，
// 写入器从上一次可信采样继续。冷启动和脚本共读 data/clock_anchor。
// 自动对时需经过稳定观察才能确认新日期，手动设置沿用六小时自愈窗口。

package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/clockhwm" // v5.26 T6: 时钟可信规则唯一权威
)

const (
	clockMinYear         = 2025
	clockJumpThreshold   = 10 * time.Minute
	clockBackTolerance   = 10 * time.Minute
	clockHWMHealAfter    = 6 * time.Hour
	clockHWMPersistEvery = 5 * time.Minute
	// clockTrustAfterBoot v5.25: 系统开着「自动确定时间」且开机已满这么久(NTP / 运营商时间
	// 早该校准过)时, 落后高水位视为「高水位是错的」, 立即重置, 不再干等 6 小时。
	clockTrustAfterBoot = 10 * time.Minute
	clockAutoTimeTTL    = 10 * time.Minute
)

// clockVerdict 一次采样的时钟判定
type clockVerdict int

const (
	clockOK     clockVerdict = iota // 正常记账
	clockInsane                     // 时钟不可信: 整轮跳过, 不消费计数器
	clockJump                       // 刚发生跳变(或长时间不可信后恢复): 重建基线, 本轮不记账
)

func (v clockVerdict) String() string {
	switch v {
	case clockOK:
		return "ok"
	case clockInsane:
		return "insane"
	case clockJump:
		return "jump"
	}
	return "?"
}

var monoStart = time.Now()

// monoNow 进程内单调时钟(不受墙钟调整影响)
func monoNow() time.Duration { return time.Since(monoStart) }

// bootUptime v5.25: 开机以来的时长(/proc/uptime, CLOCK_BOOTTIME, 含深睡眠, 不受改时间影响)。
// 读不到时退回进程单调时钟。落后时间从本进程观察到同一份异常水位时算起。
func bootUptime() time.Duration {
	if up, ok := clockhwm.Uptime(); ok {
		return up
	}
	return monoNow()
}

// ─── 系统「自动确定时间」开关(缓存, 绝不阻塞调用方) ───────────────────────

var clockAutoTimeState struct {
	sync.Mutex
	on, known, running bool
	at                 time.Time
}

// 过期或查询失败时不能沿用旧的自动对时授权重置水位，后台刷新不阻塞记账。
// 测试可替换。
var clockAutoTime = func() (on, known bool) {
	st := &clockAutoTimeState
	st.Lock()
	defer st.Unlock()
	if st.at.IsZero() || time.Since(st.at) > clockAutoTimeTTL {
		if st.running {
			return false, false
		}
		st.running = true
		go func() {
			out, ok := puRunCmd("settings", "get", "global", "auto_time")
			st.Lock()
			st.running, st.at = false, time.Now()
			v := strings.TrimSpace(out)
			st.known = ok && (v == "1" || v == "0")
			st.on = st.known && v == "1"
			st.Unlock()
		}()
		return false, false
	}
	return st.on, st.known
}

// clockBootUp 开机时长来源(测试可替换)
var clockBootUp = bootUptime

// clockSaneAt 纯函数: v5.26 T6 起委托 clockhwm.Sane(唯一权威)。
// 注: 旧实现按本地年份判 2025 边界, 现统一为 UTC 时间戳(MinUnix)——
// 本地 2025-01-01 00:00~08:00 时段的行为从 sane 变 insane, 更严格且
// 与 hnc_clock.sh / hnc_watchdog 完全一致。
func clockSaneAt(now time.Time, hwm int64) bool {
	return clockhwm.Sane(now.Unix(), hwm)
}

// 高水位状态(同一 hncDir 下所有写入器共享; 按目录分开只为测试隔离, 生产只有一个)
type clockDirState struct {
	path           string // data/clock_hwm
	statePath      string // run/clock_state.json
	hwm            int64
	savedHWM       int64
	source         clockhwm.Snapshot
	sourceErr      error
	anchor         clockhwm.Anchor
	anchorErr      error
	candidate      clockhwm.Anchor // 只供稳定性复核；绝不作为清理或换期日期
	loaded         bool
	persistPending bool
	behindSince    time.Duration // 年份合法但落后高水位的起点(单调); -1 = 未落后
	lastSane       int           // -1 未知 / 0 不可信 / 1 可信, 仅用于状态变化时写 run/clock_state.json
	jumps          int
	lastJumpAt     int64
	lastJumpDlt    int64
	// v5.25: 最近一次高水位重置(给自检显示「为什么恢复了」)
	resetReason string
	resetAt     int64
	resetFrom   int64
}

func (st *clockDirState) noteReset(reason string, now time.Time) {
	st.resetReason, st.resetAt, st.resetFrom = reason, now.Unix(), st.hwm
	st.lastSane = -1 // 强制下一次 publish 写 clock_state.json
}

var clockStates = struct {
	mu   sync.Mutex
	dirs map[string]*clockDirState
}{dirs: map[string]*clockDirState{}}

// clockMono 写入器取单调时钟的入口(测试可替换)
var clockMono = monoNow

// 每个目录保留未落盘的五分钟水位，同时跟进脚本原子改名提交的新水位。
// 读失败只暂停写入，不重置内存水位。存储修复后原地恢复。
func clockDirLocked(hncDir string) *clockDirState {
	st := clockStates.dirs[hncDir]
	if st == nil {
		st = &clockDirState{
			path:        filepath.Join(hncDir, "data", "clock_hwm"),
			statePath:   filepath.Join(hncDir, "run", "clock_state.json"),
			behindSince: -1, lastSane: -1,
		}
		clockStates.dirs[hncDir] = st
	}
	if !st.loaded || st.anchorErr != nil || !st.source.Current(st.path) {
		st.source, st.sourceErr = clockhwm.Load(st.path)
		if st.sourceErr == nil || st.sourceErr == clockhwm.ErrInvalid {
			st.anchor, st.anchorErr = clockhwm.LoadAnchor(filepath.Dir(st.path))
		}
		st.loaded = st.sourceErr == nil || st.sourceErr == clockhwm.ErrInvalid
		st.behindSince = -1
		if st.sourceErr == nil {
			st.savedHWM = st.source.Unix
			st.hwm = max(st.hwm, st.savedHWM)
		}
	}
	return st
}

// clockForget 测试用: 丢弃某目录的内存状态(下次重新读盘)
func clockForget(hncDir string) {
	clockStates.mu.Lock()
	delete(clockStates.dirs, hncDir)
	clockStates.mu.Unlock()
}

func clockPoint(now time.Time, boot time.Duration) clockhwm.Anchor {
	return clockhwm.Anchor{Wall: now.Unix(), Up: int64(boot / time.Second), Boot: clockhwm.BootID()}
}

// 同日大幅校时仍按原有契约重建采样基线，但只有开机经过时间能证明的
// 日期才可换期。未经佐证的时间不能用作下一次判断前跳的基准。
func (st *clockDirState) checkForward(now time.Time, cur clockhwm.Anchor) (allowed, aligned bool) {
	expected, _, rollback := st.anchor.DateBounds(now, cur, st.hwm)
	if rollback {
		st.candidate = clockhwm.Anchor{}
		return false, false
	}
	delta := cur.Wall - expected
	sameDate := clockhwm.DateOK(now, expected)
	// 短重启后即使仍在同日，也要开始观察新一代开机时间。否则每次
	// 更新水位都会清空观察起点，到午夜仍只有上一代的时间对。
	aligned = sameDate && delta <= clockhwm.BackTolerance
	if aligned && (st.anchor.Wall == 0 || st.anchor.SameBoot(cur)) {
		st.candidate = clockhwm.Anchor{}
		return true, true
	}
	p := st.candidate
	drift := (cur.Wall - p.Wall) - (cur.Up - p.Up)
	if p.Wall == 0 || p.Boot != cur.Boot || cur.Up < p.Up || drift > 2 || drift < -2 {
		st.candidate = cur
		return sameDate, aligned
	}
	stable := time.Duration(cur.Up-p.Up) * time.Second
	confirmed := stable >= clockHWMHealAfter
	if !confirmed && stable >= clockTrustAfterBoot {
		on, known := clockAutoTime()
		confirmed = on && known
	}
	if confirmed && st.commit(cur.Wall, cur) {
		st.hwm = cur.Wall
		st.candidate = clockhwm.Anchor{}
		return true, true
	}
	return sameDate, aligned
}

func clockObserve(hncDir string, now time.Time, boot time.Duration) (bool, bool) {
	clockStates.mu.Lock()
	defer clockStates.mu.Unlock()
	st := clockDirLocked(hncDir)
	if !clockSaneAt(now, 0) || !st.loaded || st.anchorErr != nil {
		st.behindSince = -1
		st.publish(false, now)
		return false, false
	}
	cur := clockPoint(now, boot)
	ok := st.sourceErr == nil && clockSaneAt(now, st.hwm)
	aligned := false
	if ok {
		st.behindSince = -1
		ok, aligned = st.checkForward(now, cur)
	} else {
		st.candidate = clockhwm.Anchor{}
		if st.behindSince < 0 || boot < st.behindSince {
			st.behindSince = boot
		}
		reason := ""
		if on, known := clockAutoTime(); on && known && boot >= clockTrustAfterBoot {
			reason = "auto_time"
		} else if boot-st.behindSince >= clockHWMHealAfter {
			reason = "behind_6h"
		}
		if reason != "" && st.commit(now.Unix(), cur) {
			log.Printf("时钟高水位已重置，原因 %s，原值 %d，新值 %d", reason, st.hwm, now.Unix())
			st.noteReset(reason, now)
			st.hwm = now.Unix()
			st.behindSince = -1
			ok, aligned = true, true
		}
	}
	st.publish(ok, now)
	return ok, aligned
}

func clockSaneMono(hncDir string, now time.Time, mono time.Duration) bool {
	ok, _ := clockObserve(hncDir, now, clockBootUp())
	return ok
}

func clockSane(hncDir string, now time.Time) bool {
	return clockSaneMono(hncDir, now, clockMono())
}

func clockNote(hncDir string, now time.Time) {
	clockNoteAt(hncDir, now, clockBootUp())
}

// 单独调用也要重核时间。小幅校时可在同日推进水位，不能把提前的几分钟
// 记成已经走过的开机时长，否则下一拍恰好越过午夜时仍会提前删账。
func clockNoteAt(hncDir string, now time.Time, boot time.Duration) {
	clockStates.mu.Lock()
	defer clockStates.mu.Unlock()
	st := clockDirLocked(hncDir)
	if st.sourceErr != nil || st.anchorErr != nil || !clockSaneAt(now, st.hwm) {
		return
	}
	cur := clockPoint(now, boot)
	expected, _, rollback := st.anchor.DateBounds(now, cur, st.hwm)
	if rollback || !clockhwm.DateOK(now, expected) || cur.Wall-expected > clockhwm.BackTolerance {
		return
	}
	next := st.anchor
	if next.Wall == 0 || cur.Wall <= expected {
		next = cur
	}
	st.hwm = max(st.hwm, now.Unix())
	// 可信新日的首拍立即保存，避免在五分钟节流窗口内重启并回拨时重开旧账。
	if st.savedHWM > 0 && st.hwm-st.savedHWM < int64(clockHWMPersistEvery/time.Second) && clockhwm.DateOK(now, st.savedHWM) {
		return
	}
	prev := st.persistPending
	st.persistPending = !st.commit(st.hwm, next)
	if st.anchor.Wall == 0 && st.persistPending {
		st.anchor = next
	}
	if prev != st.persistPending {
		st.lastSane = -1
		st.publish(true, now)
	}
}

// clockReportAt 在首次采样之前也可调用。查询不确认候选时间、不推进水位，
// 只在跨日证据不足或时钟异常时沿用最后可信时刻，避免暂时显示下一期的零用量。
func clockReportAt(hncDir string, now time.Time) (time.Time, bool) {
	cur := clockPoint(now, clockBootUp())
	clockStates.mu.Lock()
	defer clockStates.mu.Unlock()
	st := clockDirLocked(hncDir)
	expected, known, rollback := st.anchor.DateBounds(now, cur, st.hwm)
	if known <= 0 || !rollback && st.sourceErr == nil && st.anchorErr == nil &&
		clockSaneAt(now, st.hwm) && clockhwm.DateOK(now, expected) {
		return now, false
	}
	return time.Unix(known, 0).In(now.Location()), true
}

// clockHighWater 当前高水位(unix 秒, 0 = 无)
func clockHighWater(hncDir string) int64 {
	clockStates.mu.Lock()
	defer clockStates.mu.Unlock()
	return clockDirLocked(hncDir).hwm
}

// 与 ./bin/hnc_clock.sh 使用同一个 data 目录锁，锁忙留给下一次采样。
// 持锁重验源文件并读回新值，失败时不报告恢复，不改动内存中的已提交水位。
func (st *clockDirState) commit(target int64, anchor clockhwm.Anchor) bool {
	if !st.loaded || !clockhwm.Sane(target, 0) {
		return false
	}
	dir := filepath.Dir(st.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return false
	}
	fd, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer fd.Close()
	if syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false
	}
	if !st.source.Current(st.path) {
		return false
	}
	// 先提交经核验的时间对。两次改名之间崩溃，旧高水位仍然有效。
	if err := writeFileAtomicWithPerm(filepath.Join(dir, clockhwm.AnchorName), []byte(anchor.String()+"\n"), 0600); err != nil {
		return false
	}
	if err := writeFileAtomicWithPerm(st.path, []byte(strconv.FormatInt(target, 10)+"\n"), 0600); err != nil {
		return false
	}
	current, err := clockhwm.Load(st.path)
	if err != nil || current.Unix != target {
		return false
	}
	st.source, st.sourceErr, st.savedHWM = current, nil, target
	st.anchor = anchor
	st.persistPending = false
	return true
}

// publish 可信性变化时写 run/clock_state.json(给自检/界面), 平时不写
func (st *clockDirState) publish(sane bool, now time.Time) {
	v := 0
	if sane {
		v = 1
	}
	if v == st.lastSane {
		return
	}
	prev := st.lastSane
	st.lastSane = v
	if !sane {
		log.Printf("clock: wall clock %s is not trustworthy (min year %d, high-water %d); day-file writers paused",
			now.Format(time.RFC3339), clockMinYear, st.hwm)
	} else if prev == 0 {
		log.Printf("clock: wall clock trusted again (%s)", now.Format(time.RFC3339))
	}
	st.writeState(sane, now)
}

func (st *clockDirState) writeState(sane bool, now time.Time) {
	b, _ := json.Marshal(map[string]interface{}{
		"sane":                sane,
		"now":                 now.Unix(),
		"high_water":          st.hwm,
		"hwm_persist_pending": st.persistPending,
		"hwm_readable":        st.sourceErr == nil && st.anchorErr == nil,
		"forward_pending":     st.candidate.Wall != 0,
		"min_year":            clockMinYear,
		"jumps":               st.jumps,
		"last_jump_at":        st.lastJumpAt,
		"last_jump_secs":      st.lastJumpDlt,
		"hwm_reset":           st.resetReason,
		"hwm_reset_at":        st.resetAt,
		"hwm_reset_from":      st.resetFrom,
	})
	_ = discoverWriteAtomic(st.statePath, b)
}

func clockRecordJump(hncDir string, now time.Time, delta time.Duration, who string) {
	clockStates.mu.Lock()
	defer clockStates.mu.Unlock()
	st := clockDirLocked(hncDir)
	st.jumps++
	st.lastJumpAt = now.Unix()
	st.lastJumpDlt = int64(delta / time.Second)
	log.Printf("clock: %s: wall clock jumped %s relative to monotonic, re-baselining counters", who, delta.Round(time.Second))
	st.writeState(st.lastSane != 0, now)
}

// clockGuard 单个写入器的跳变检测器(调用方自行加锁)
type clockGuard struct {
	name        string
	have        bool
	lastWall    time.Time
	lastMono    time.Duration
	lastBoot    time.Duration
	insane      bool
	insaneSince time.Duration
}

// check 判定本次采样。now = 墙钟, mono = 单调时钟读数。
//   - 时钟不可信 → clockInsane(不更新基准; 记录不可信起点)
//   - 与上次可信采样相比 墙钟间隔 − 单调间隔 超过阈值 → clockJump
//   - 不可信持续超过阈值后恢复 → clockJump(积压的差分跨度太长, 不能记进一个桶)
//   - 否则 clockOK, 并推进全局高水位
func (g *clockGuard) check(hncDir string, now time.Time, mono time.Duration) clockVerdict {
	boot := clockBootUp()
	ok, aligned := clockObserve(hncDir, now, boot)
	if !ok || !aligned && g.have && now.Round(0).Before(g.lastWall.Add(-clockJumpThreshold)) {
		if !g.insane {
			g.insane, g.insaneSince = true, mono
		}
		return clockInsane
	}
	v := clockOK
	var delta time.Duration
	if g.insane {
		if mono-g.insaneSince > clockJumpThreshold {
			v, delta = clockJump, mono-g.insaneSince
		}
		g.insane = false
	}
	if v == clockOK && g.have {
		wall := now.Round(0).Sub(g.lastWall)
		// CLOCK_MONOTONIC 不含深睡，/proc/uptime 包含。读取暂时失败或
		// 退回进程时钟时仍以已知清醒时长为下限。
		mon := max(mono-g.lastMono, boot-g.lastBoot)
		if d := wall - mon; d > clockJumpThreshold || d < -clockJumpThreshold {
			v, delta = clockJump, d
		}
	}
	g.have, g.lastWall, g.lastMono, g.lastBoot = true, now.Round(0), mono, boot
	if v == clockJump {
		clockRecordJump(hncDir, now, delta, g.name)
	} else if aligned {
		clockNoteAt(hncDir, now, boot)
	}
	return v
}

// step 生产入口: check + 进程单调时钟(测试可替换 clockMono)
func (g *clockGuard) step(hncDir string, now time.Time) clockVerdict {
	return g.check(hncDir, now, clockMono())
}

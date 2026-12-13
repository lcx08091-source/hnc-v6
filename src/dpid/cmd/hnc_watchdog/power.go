// power.go — v5.25 省电: 热点关着时让主循环休眠, 由内核事件唤醒。
//
// 背景(v5.24 真机自检): 热点未开时 watchdog 约 232 CPU 秒/小时。原因是主循环每 10 秒
// 都 fork 两次完整的 watchdog.sh(probe_hotspot + prune_dup_hotspotd, 每次解释 1400 行),
// 另有 is_doze 每 30 秒一次。v5.22 的「热点未开放慢」只写在 shell 版 watchdog.sh 里,
// 而真机跑的是这个 Go 版, 从没生效过。
//
// 做法:
//   - 订阅 NETLINK_ROUTE 的网卡 / IPv4 地址变化(RTMGRP_LINK | RTMGRP_IPV4_IFADDR)。
//     开热点必然伴随热点口 up + 分到私网地址, 内核会主动通知 → 立刻探测, 不用轮询。
//   - httpd 的 run/activity.json 说「热点未开」时, 探测兜底间隔从 10 秒放宽到 120 秒;
//     activity 不新鲜(httpd 挂了)时一律按旧间隔, 行为不变。
//   - 定时开关热点 / 只在充电时开热点(bin/hotspot_schedule.sh): 旧 Go 版从没调用过它,
//     这里补上 —— 时段开关在边界时刻精确唤醒执行, 充电模式每 60 秒查一次, 都没开则不跑。
//
// 不受影响: 热点开着时的健康检查 / 规则恢复 / v6 同步 / 统计采样节拍不变; 子进程保活
// 每轮照做; 告警扫描、按应用限速循环独立运行(后者热点未开时暂停, 开热点后 30 秒内恢复)。
package main

import (
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/runfs"
	"hnc.io/dpid/tzlocal"
)

const (
	// intervalIdleProbe 热点未开(activity 新鲜可信)时的探测兜底间隔。
	// 真正的「热点开了」靠网卡事件即时唤醒, 这里只防事件丢失。
	intervalIdleProbe = 120 * time.Second
	// eventSettle 网卡事件到达后稍等再探测: 热点口先 up、几百毫秒后才分到地址。
	eventSettle = 1500 * time.Millisecond
	// eventMinGap 两次事件触发的探测至少间隔(移动数据口频繁变化时防抖)。
	eventMinGap = 5 * time.Second
	// pruneDupEvery hotspotd 重复进程清理(纯防御)的间隔, 原来每轮都跑。
	pruneDupEvery = 10 * time.Minute
	// scheduleChargeEvery 「只在充电时开热点」开启时的检查间隔。
	scheduleChargeEvery = 60 * time.Second
	// scheduleFallback 时段开关的兜底执行间隔(边界唤醒之外)。
	scheduleFallback = 10 * time.Minute
)

// RTMGRP_* 组掩码(linux/rtnetlink.h); syscall 包没有导出。
const (
	rtmgrpLink       = 0x1
	rtmgrpIPv4Ifaddr = 0x10
)

var actReader = activity.NewReader(runDir)

// hotspotIdle activity 新鲜且明确是「热点未开」。不新鲜 / 未知 → false(按旧行为)。
func hotspotIdle() bool {
	s := actReader.Get()
	return s.OK && s.Level == activity.LevelHotspotOff
}

// ─── 网卡事件 ──────────────────────────────────────────────────────────

// linkWake 有网卡 / 地址变化时收到一个信号(容量 1, 合并突发)。
var linkWake = make(chan struct{}, 1)

// startLinkWatch 后台订阅网卡事件; 失败只记日志, 主循环照旧按间隔轮询。
func startLinkWatch(workers *sync.WaitGroup) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		logf("link watch: socket: %v (fall back to polling)", err)
		return
	}
	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: rtmgrpLink | rtmgrpIPv4Ifaddr}
	if err := syscall.Bind(fd, sa); err != nil {
		logf("link watch: bind: %v (fall back to polling)", err)
		_ = syscall.Close(fd)
		return
	}
	f := os.NewFile(uintptr(fd), "wdg-netlink-route")
	if f == nil {
		_ = syscall.Close(fd)
		return
	}
	logf("link watch: subscribed to link/addr events")
	var closeOnce sync.Once
	closeWatch := func() {
		closeOnce.Do(func() { _ = f.Close() })
	}
	done := make(chan struct{})
	workers.Go(func() {
		select {
		case <-stopCh:
			closeWatch()
		case <-done:
		}
	})
	workers.Go(func() {
		defer close(done)
		defer closeWatch()
		buf := make([]byte, 32<<10)
		for {
			n, err := f.Read(buf)
			if err != nil {
				select {
				case <-stopCh:
					return
				default:
				}
				if errors.Is(err, os.ErrClosed) {
					return
				}
				if errors.Is(err, syscall.EINTR) {
					continue
				}
				if errors.Is(err, syscall.ENOBUFS) {
					// ENOBUFS: 事件积压溢出 —— 有变化但丢了细节, 唤醒一次并短退避防热循环。
					wakeMain()
					tmr := time.NewTimer(100 * time.Millisecond)
					select {
					case <-tmr.C:
					case <-stopCh:
						tmr.Stop()
						return
					}
					continue
				}
				logf("link watch: recv: %v (stopped, fall back to polling)", err)
				return
			}
			if n > 0 && netlinkHasLinkOrAddr(buf[:n]) {
				wakeMain()
			}
		}
	})
}

func wakeMain() {
	select {
	case linkWake <- struct{}{}:
	default:
	}
}

// 只排除 ./bin/hnc_iface.sh 已知的蜂窝、隧道和内部设备。wlan0 可被
// 单网卡机型复用，桥接和厂商自定义口也可能承载热点，都必须保留。
var idleNonAP = regexp.MustCompile(`^(lo|ifb[0-9]+|dummy[0-9]+|rmnet(_data)?[0-9]+|ccmni[0-9]+|seth_[a-z]+[0-9]+|sipa_eth[0-9]+|gti[0-9]+|wwan[0-9]+|tun[0-9]+|wg[0-9]+|ipsec[0-9]+)$`)

// 仅在活动快照和状态机均确认待机时过滤。状态缺失、写入中和
// ACTIVE 必须保留上游变化通知，避免耽误规则恢复和热点迁移。
func linkWatchIdle(s activity.Snapshot, statePath string) bool {
	if !s.HotspotOff() || s.Level != activity.LevelHotspotOff {
		return false
	}
	b, err := readWDFile(statePath, 128)
	return err == nil && strings.TrimSpace(string(b)) == "PENDING"
}

func canSkipIdleLinkEvents() bool {
	if !linkWatchIdle(actSnapshotFn(), stateFil) {
		return false
	}
	// 复用定时开关的配置缓存，显式指定特殊热点口时仍按原路径探测。
	hsSched.mu.Lock()
	defer hsSched.mu.Unlock()
	return hsSched.config(nowFn()).filterNonAP
}

// 旧内核可能没有 IFA_LABEL。口名缺失、含别名或报文截断都保守唤醒。
func linkEventIface(m *syscall.NetlinkMessage) string {
	headerLen, attrType := syscall.SizeofIfInfomsg, uint16(syscall.IFLA_IFNAME)
	if m.Header.Type == syscall.RTM_NEWADDR || m.Header.Type == syscall.RTM_DELADDR {
		headerLen, attrType = syscall.SizeofIfAddrmsg, syscall.IFA_LABEL
	}
	// ParseNetlinkRouteAttr 直接按固定长度切片，先校验最短长度和属性对齐。
	if len(m.Data) < headerLen || len(m.Data)%4 != 0 {
		return ""
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(m)
	if err != nil {
		return ""
	}
	name := ""
	for _, a := range attrs {
		if a.Attr.Type == attrType {
			v := a.Value
			if name != "" || len(v) < 2 || len(v) > syscall.IFNAMSIZ || v[len(v)-1] != 0 {
				return ""
			}
			name = string(v[:len(v)-1])
		}
	}
	return name
}

func netlinkHasLinkOrAddr(b []byte) bool {
	return linkBatchNeedsWake(b, canSkipIdleLinkEvents)
}

// 同一批里有任何可能的热点事件就唤醒，只有全是无关口时才读一次待机状态。
func linkBatchNeedsWake(b []byte, canSkip func() bool) bool {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil || len(msgs) == 0 {
		return true // 解析不了就保守地当作有变化
	}
	hasNonAP := false
	remaining := len(b)
	for _, m := range msgs {
		remaining -= (int(m.Header.Len) + 3) &^ 3
		switch m.Header.Type {
		case syscall.NLMSG_ERROR, syscall.NLMSG_OVERRUN:
			return true
		case syscall.RTM_NEWLINK, syscall.RTM_DELLINK, syscall.RTM_NEWADDR, syscall.RTM_DELADDR:
			if !idleNonAP.MatchString(linkEventIface(&m)) {
				return true
			}
			hasNonAP = true
		}
	}
	// ParseNetlinkMessage 会忽略不足一条消息头的尾部，截断帧可能包含热点变化。
	return remaining != 0 || (hasNonAP && !canSkip())
}

// sleepOrWake 睡 d, 或被网卡事件提前叫醒。返回 (继续运行, 是否被事件叫醒)。
// 事件叫醒时先等 eventSettle(热点口拿到地址), 且距上次事件触发至少 eventMinGap;
// 若在 5s 防抖期内收到事件, 将剩余睡眠缩短至 eventMinGap - elapsed, 不丢事件。
var lastEventRound time.Time

func sleepOrWake(d time.Duration) (bool, bool) {
	deadline := time.Now().Add(d)
	t := time.NewTimer(d)
	defer t.Stop()
	deferredWake := false
	for {
		select {
		case <-stopCh:
			return false, false
		case <-t.C:
			if deferredWake {
				if !sleepUntil(eventSettle) {
					return false, false
				}
				// 合并 settle 期间又到的事件
				select {
				case <-linkWake:
				default:
				}
				lastEventRound = time.Now()
				return true, true
			}
			return true, false
		case <-linkWake:
			if !lastEventRound.IsZero() {
				if elapsed := time.Since(lastEventRound); elapsed >= 0 && elapsed < eventMinGap {
					rem := eventMinGap - elapsed
					if target := time.Now().Add(rem); target.Before(deadline) {
						if !t.Stop() {
							select {
							case <-t.C:
							default:
							}
						}
						t.Reset(rem)
						deadline = target
						deferredWake = true
					}
					continue // 防抖期内缩短等待至窗口期满, 不丢事件
				}
			}
			if !sleepUntil(eventSettle) {
				return false, false
			}
			// 合并 settle 期间又到的事件
			select {
			case <-linkWake:
			default:
			}
			lastEventRound = time.Now()
			return true, true
		}
	}
}

// ─── 定时开关热点 ─────────────────────────────────────────────────────

// scheduleCfg 定时开关和待机网卡过滤共用 rules.json 的缓存。
type scheduleCfg struct {
	TimeOn      bool
	Start       int // 当天分钟数, -1 = 非法
	End         int
	ChargeOn    bool
	filterNonAP bool // 成功读取配置且没有把待过滤的接口显式指定为热点口
}

func parseHHMM(s string) int {
	h, m, ok := strings.Cut(s, ":")
	if !ok || len(h) < 1 || len(h) > 2 || len(m) != 2 || strings.Trim(h+m, "0123456789") != "" {
		return -1
	}
	hh, e1 := strconv.Atoi(h)
	mm, e2 := strconv.Atoi(m)
	if e1 != nil || e2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return -1
	}
	return hh*60 + mm
}

func parseScheduleCfg(b []byte) scheduleCfg {
	var f struct {
		TimeOn   json.RawMessage `json:"hotspot_time_enable"`
		Start    string          `json:"hotspot_time_start"`
		End      string          `json:"hotspot_time_end"`
		ChargeOn json.RawMessage `json:"hotspot_charging_only"`
		Override json.RawMessage `json:"hotspot_iface"`
	}
	c := scheduleCfg{Start: -1, End: -1}
	if json.Unmarshal(b, &f) != nil {
		return c
	}
	enabled := func(raw json.RawMessage) (bool, bool) {
		switch string(raw) {
		case "true", `"true"`:
			return true, true
		case "", "false", `"false"`:
			return false, true
		}
		return false, false
	}
	t, tok := enabled(f.TimeOn)
	charge, cok := enabled(f.ChargeOn)
	if !tok || !cok {
		return c
	}
	c.TimeOn, c.ChargeOn = t, charge
	c.Start, c.End = parseHHMM(f.Start), parseHHMM(f.End)
	var iface string
	if len(f.Override) == 0 || json.Unmarshal(f.Override, &iface) == nil {
		c.filterNonAP = !idleNonAP.MatchString(strings.TrimSpace(iface))
	}
	return c
}

// nextBoundary 距下一个时段边界(开始或结束)的时长; 边界后多等 2 秒, 保证脚本判定已跨过。
// 无合法边界返回 -1。
func (c scheduleCfg) nextBoundary(now time.Time) time.Duration {
	if !c.TimeOn || c.Start < 0 || c.End < 0 {
		return -1
	}
	// 与 ./bin/hotspot_schedule.sh 的本地钟表区间一致。将查询时刻
	// 先回移两秒，避免跳时后、脚本尚未唤醒的两秒内错过边界。
	const lag = 2 * time.Second
	after := now.Add(-lag)
	cursor := after
	for {
		_, offset := cursor.Zone()
		_, end := cursor.ZoneBounds()
		// 每一段时区偏移固定。仅在段内使用 24 小时换算，跨段重新计算。
		base := tzlocal.CivilDate(cursor, 0).Add(-time.Duration(offset) * time.Second)
		var best time.Time
		for _, m := range []int{c.Start, c.End} {
			at := base.Add(time.Duration(m) * time.Minute)
			if !at.After(after) || at.Before(cursor) {
				at = at.Add(24 * time.Hour)
			}
			if best.IsZero() || at.Before(best) {
				best = at
			}
		}
		if end.IsZero() || !end.After(cursor) || best.Before(end) {
			return best.Sub(after)
		}
		// 跳过不存在的时刻，重复时段可有两条边沿。只有钟表跳变
		// 实际改变开关状态，才需要在切换瞬间唤醒脚本。
		if c.inWindow(end.Add(-time.Nanosecond)) != c.inWindow(end) {
			return end.Sub(after)
		}
		cursor = end
	}
}

func (c scheduleCfg) inWindow(t time.Time) bool {
	m := t.Hour()*60 + t.Minute()
	if c.Start < c.End {
		return m >= c.Start && m < c.End
	}
	return m >= c.Start || m < c.End
}

type hotspotScheduler struct {
	mu      sync.Mutex
	lastRun time.Time
	cfg     scheduleCfg
	cfgAt   time.Time
	cfgFile os.FileInfo
	workers *sync.WaitGroup
	running bool
	retryAt time.Time
	retried bool
	root    string
}

var hsSched = &hotspotScheduler{root: hncDir}

func (h *hotspotScheduler) config(now time.Time) scheduleCfg {
	base := h.root
	if base == "" {
		base = hncDir
	}
	path := base + "/data/rules.json"
	st, err := os.Lstat(path)
	const maxRules = 8 << 20
	if err != nil || !runfs.ValidRegular(st) || st.Size() <= 0 || st.Size() > maxRules {
		h.cfgFile = nil
		h.cfg = scheduleCfg{Start: -1, End: -1}
		return h.cfg
	}
	if h.cfgFile != nil && os.SameFile(st, h.cfgFile) && st.Size() == h.cfgFile.Size() &&
		st.ModTime().Equal(h.cfgFile.ModTime()) && !now.Before(h.cfgAt) && now.Sub(h.cfgAt) < 10*time.Minute {
		return h.cfg
	}
	// 设备状态同秒写入、同长度替换也必须重新读取。只按定时字段变化安排首轮检查。
	b, err := runfs.ReadRegularTail(path, st, maxRules)
	if err != nil {
		h.cfgFile = nil
		h.cfg = scheduleCfg{Start: -1, End: -1}
		return h.cfg
	}
	c := parseScheduleCfg(b)
	if c.TimeOn != h.cfg.TimeOn || c.ChargeOn != h.cfg.ChargeOn || c.Start != h.cfg.Start || c.End != h.cfg.End {
		h.lastRun, h.retryAt, h.retried = time.Time{}, time.Time{}, false
	}
	h.cfg, h.cfgFile, h.cfgAt = c, st, now
	return h.cfg
}

// 定时与充电条件可以同时打开。取较早的边界或补偿时刻；没有调度工作时不附加唤醒。
func (h *hotspotScheduler) maxSleep(now time.Time) time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.config(now)
	if h.running || !c.TimeOn && !c.ChargeOn {
		return -1
	}
	best := c.nextBoundary(now)
	if h.lastRun.IsZero() || h.lastRun.After(now) {
		return time.Second
	}
	if c.ChargeOn || !h.retryAt.IsZero() {
		left := scheduleChargeEvery - now.Sub(h.lastRun)
		if !h.retryAt.IsZero() {
			left = h.retryAt.Sub(now)
		}
		if left < time.Second {
			left = time.Second
		}
		if best < 0 || left < best {
			best = left
		}
	}
	return best
}

func scheduleGeneration(path string) (string, error) {
	b, err := runfs.ReadRegular(path, 33)
	if os.IsNotExist(err) {
		return "none", nil
	}
	if err != nil {
		return "", err
	}
	token := strings.TrimSuffix(string(b), "\n")
	if len(token) != 32 || strings.Trim(token, "0123456789abcdef") != "" {
		return "", errors.New("invalid hotspot cancellation generation")
	}
	return token, nil
}

// 只由主循环调用。返回前将按需启动的任务加入同一个 WaitGroup，
// 这样主循环退出后不会与等待回收的 Wait 并发添加新任务。
func (h *hotspotScheduler) runIfDue(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.config(now)
	if h.running || h.workers == nil || !c.TimeOn && !c.ChargeOn {
		return
	}
	boundary := c.TimeOn && crossedBoundary(c, h.lastRun, now)
	retry := !h.retryAt.IsZero() && !h.retryAt.After(now)
	due := boundary || retry || h.lastRun.IsZero() || h.lastRun.After(now) ||
		c.ChargeOn && now.Sub(h.lastRun) >= scheduleChargeEvery-2*time.Second ||
		c.TimeOn && now.Sub(h.lastRun) >= scheduleFallback
	if !due || !boundary && h.retryAt.After(now) || watchdogShouldStop() {
		return
	}
	h.lastRun, h.running, h.retryAt = now, true, time.Time{}
	if boundary {
		h.retried = false
	}
	root := h.root
	if root == "" {
		root = hncDir
	}
	script := root + "/bin/hotspot_schedule.sh"
	generation, err := scheduleGeneration(root + "/run/hotspot.cancel")
	if isWatchdogStopping() {
		h.running = false
		return
	}
	h.workers.Go(func() {
		if err == nil && !watchdogShouldStop() {
			if st, e := os.Lstat(script); e != nil || !runfs.ValidRegular(st) {
				err = errors.New("hotspot scheduler script missing or invalid")
			} else {
				// 系统热点初始化可能超过普通脚本的 15 秒上限。
				// 整组子进程跟随看门狗取消，主循环仍然可以处理其他网络事件。
				err = runBoundedShellScript(120*time.Second, script, "--edge", generation)
			}
		}
		if err != nil && !isWatchdogStopping() {
			logf("hotspot schedule: %v", err)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.running = false
		if !h.lastRun.Equal(now) {
			return
		}
		if err != nil && !h.retried {
			h.retryAt = now.Add(scheduleChargeEvery)
			h.retried = true
		} else {
			h.retried = false
		}
	})
}

// crossedBoundary 上次执行到现在之间是否跨过了某个时段边界。
func crossedBoundary(c scheduleCfg, last, now time.Time) bool {
	if last.IsZero() {
		return true
	}
	d := c.nextBoundary(last)
	return d >= 0 && !last.Add(d).After(now)
}

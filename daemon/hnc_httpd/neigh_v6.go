// neigh_v6.go — v5.20 IPv6 邻居事件驱动的 v6 filter 同步
//
// 问题: IPv6 上行限速靠 ifb0 上的 u32 src 过滤器(ifb 在 netfilter 之前, 拿不到
// iptables 的 MAC mark), 过滤器由 ./bin/v6_sync.sh 按 `ip -6 neigh` 的地址逐条装。
// 客户端按 RFC 4941 轮换临时地址后, 新地址在下次周期同步(watchdog 每 60s)之前
// 完全不受上行限速。
//
// 方案(选 b: httpd 内的 Go netlink 监听, 而不是改 C 的 hotspotd):
//   - hotspotd 目前只处理 AF_INET 邻居, 要加 v6 需改 C + NDK 重编 + CI 重打二进制;
//     它的 netlink 回调是单线程主循环, 注释里明确"绝对不能阻塞"(否则 ENOBUFS 丢
//     设备上下线事件)——在里面 fork shell 去跑 tc 风险更高;
//   - httpd 已有同样模式的纯 Go netlink 订阅(ct_events.go, CGO_ENABLED=0), 能直接
//     读 rules.json / limit_policies.json 判断哪些 MAC 有规则, 失败只影响本功能,
//     退化为原来的 60s 周期同步(周期同步不变, 作为兜底对账)。
//
// 流程: 订阅 RTMGRP_NEIGH → 只看 AF_INET6 + 热点口 + REACHABLE/STALE/DELAY + 非
// fe80:: + MAC 有限速/拉黑/配额规则 → (MAC, 地址) 是新的才触发 → 500ms 固定窗口
// 合并 → 一次 `./bin/v6_sync.sh sync_macs <mac>...`(串行执行, 执行期间来的事件并入下一批)。
// 撤销时依受管快照登记宽限期限。到期合入同一队列，由脚本重读邻居。
// 接收队列溢出(ENOBUFS)→ 请求一次全量 `./bin/v6_sync.sh sync`。
//
// 拉黑: ip6tables HNC_CTRL 里是 `-m mac --mac-source <mac> -j DROP`(+ TCP RESET),
// 与地址无关, 新地址天然被拦, 不依赖本同步(这里仍触发是为了限速过滤器)。
//
// 状态: run/v6_neigh.json(订阅是否在线、事件/触发/执行计数、最近一次执行结果)。

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
)

const (
	rtmgrpNeigh        = 0x4 // RTMGRP_NEIGH
	ndaDst             = 1   // NDA_DST
	ndaLLAddr          = 2   // NDA_LLADDR
	nudReachable       = 0x02
	nudStale           = 0x04
	nudDelay           = 0x08
	nudIncomplete      = 0x01
	nudFailed          = 0x20
	v6Debounce         = 500 * time.Millisecond
	v6KnownTTL         = 10 * time.Minute
	v6KnownMax         = 4096
	v6InterestTTL      = 2 * time.Second
	v6RunTimeout       = 30 * time.Second
	v6NeighRetry       = 60 * time.Second
	v6NeighRcvBuf      = 1 << 20
	v6IfindexRefresh   = 5 * time.Second
	v6StatusWriteEvery = 30 * time.Second
)

// neighEvent 解析后的一条邻居消息
type neighEvent struct {
	Del     bool
	Family  uint8
	Ifindex int
	State   uint16
	IP      net.IP
	MAC     string
}

// parseNeighMsg 解析 RTM_NEWNEIGH / RTM_DELNEIGH 的消息体(nlmsghdr 之后):
// struct ndmsg { u8 family; u8 pad1; u16 pad2; s32 ifindex; u16 state; u8 flags; u8 type; } + rtattr
func parseNeighMsg(msgType uint16, b []byte) (neighEvent, bool) {
	if msgType != syscall.RTM_NEWNEIGH && msgType != syscall.RTM_DELNEIGH {
		return neighEvent{}, false
	}
	if len(b) < 12 {
		return neighEvent{}, false
	}
	ev := neighEvent{
		Del:     msgType == syscall.RTM_DELNEIGH,
		Family:  b[0],
		Ifindex: int(int32(binary.LittleEndian.Uint32(b[4:8]))),
		State:   binary.LittleEndian.Uint16(b[8:10]),
	}
	nlAttrs(b[12:], func(t uint16, v []byte) {
		switch {
		case t == ndaDst && len(v) == 16:
			ev.IP = net.IP(append([]byte(nil), v...))
		case t == ndaDst && len(v) == 4:
			ev.IP = net.IP(append([]byte(nil), v...))
		case t == ndaLLAddr && len(v) == 6:
			ev.MAC = net.HardwareAddr(v).String()
		}
	})
	return ev, ev.IP != nil
}

// neighUsable 这条 v6 邻居是否是「设备正在用的全局地址」
func neighUsable(ev neighEvent) bool {
	if ev.Del || ev.Family != syscall.AF_INET6 || ev.IP.To4() != nil || ev.MAC == "" {
		return false
	}
	if ev.IP.IsLinkLocalUnicast() || ev.IP.IsMulticast() || ev.IP.IsUnspecified() || ev.IP.IsLoopback() {
		return false
	}
	return ev.State&(nudReachable|nudStale|nudDelay) != 0
}

// ─── 合并/去抖队列 ───────────────────────────────────────────────

// v6SyncQueue 把一段时间内的触发合并成一次执行; 执行串行, 执行期间的触发并入下一批。
// 固定窗口(从本批第一个触发起算 debounce), 不是滑动窗口 —— 事件风暴里延迟也有上界。
type v6SyncQueue struct {
	debounce time.Duration
	run      func(full bool, macs []string)

	mu      sync.Mutex
	pending map[string]bool
	full    bool
	kick    chan struct{}
	filter  *v6NeighFilter
	changed chan struct{}
}

func newV6SyncQueue(debounce time.Duration, run func(full bool, macs []string)) *v6SyncQueue {
	return &v6SyncQueue{debounce: debounce, run: run, pending: map[string]bool{}, kick: make(chan struct{}, 1)}
}

func (q *v6SyncQueue) signal() {
	select {
	case q.kick <- struct{}{}:
	default:
	}
}

// Add 请求同步一台设备
func (q *v6SyncQueue) Add(mac string) {
	q.mu.Lock()
	q.pending[strings.ToLower(mac)] = true
	q.mu.Unlock()
	q.signal()
}

// AddFull 请求一次全量同步(丢事件后)
func (q *v6SyncQueue) AddFull() {
	q.mu.Lock()
	q.full = true
	q.mu.Unlock()
	q.signal()
}

func (q *v6SyncQueue) take() (bool, []string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	full := q.full
	macs := make([]string, 0, len(q.pending))
	for m := range q.pending {
		macs = append(macs, m)
	}
	sort.Strings(macs)
	q.pending, q.full = map[string]bool{}, false
	return full, macs
}

// 所有待复核地址共用一个单次计时器。没有待办时只等事件，空闲时
// 暂停计时，恢复后按含深睡的开机时长重新计算剩余宽限。
func (q *v6SyncQueue) wait(stop <-chan struct{}) bool {
	for {
		var activity <-chan struct{}
		var alarm <-chan time.Time
		var timer *time.Timer
		if q.filter != nil {
			if d := q.filter.reviewDelay(); d >= 0 {
				activity = activityChanged()
				if lvl := activityNow().Level; lvl != lvlHotspotOff && lvl != lvlNoClients {
					timer = time.NewTimer(d)
					alarm = timer.C
				}
			}
		}
		ready := false
		select {
		case <-stop:
		case <-q.changed:
		case <-activity:
		case <-q.kick:
			ready = true
		case <-alarm:
			ready = true
		}
		if timer != nil {
			timer.Stop()
		}
		select {
		case <-stop:
			return false
		default:
		}
		if ready {
			return true
		}
	}
}

// Loop 运行到 stop 关闭
func (q *v6SyncQueue) Loop(stop <-chan struct{}) {
	if q.filter != nil {
		defer q.filter.ResetKnown()
	}
	for q.wait(stop) {
		t := time.NewTimer(q.debounce)
	wait:
		for {
			select {
			case <-stop:
				t.Stop()
				return
			case <-q.kick: // 同一窗口内的触发: 已在 pending 里, 不延长窗口
			case <-t.C:
				break wait
			}
		}
		full, macs := q.take()
		if !full && len(macs) == 0 && q.filter == nil {
			continue
		}
		select {
		case <-stop:
			return
		default:
		}
		q.run(full, macs)
	}
}

// ─── 事件过滤(有规则的 MAC、新地址才触发)──────────────────────

type v6NeighFilter struct {
	hncDir string
	now    func() time.Time // 单调比较用(time.Now 带 monotonic)
	iface  func() string

	mu         sync.Mutex
	known      map[string]time.Time // "mac|ip" → 最近一次触发
	session    string
	reviews    map[string]v6Review // 与 known 使用同一地址键，重现时只取消该地址
	changed    chan struct{}
	uptime     func() time.Duration
	grace      time.Duration
	interest   map[string]bool
	interestAt time.Time
	ifName     string
	ifIndex    int
	ifAt       time.Time
	// 测试注入
	interestFn func() map[string]bool
	ifindexFn  func(name string) int
}

func v6GracePeriod() time.Duration {
	raw := os.Getenv("HNC_V6_GRACE")
	if raw == "" {
		return 300 * time.Second
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return -1
	}
	return time.Duration(n) * time.Second
}

func newV6NeighFilter(hncDir string, iface func() string) *v6NeighFilter {
	return &v6NeighFilter{hncDir: hncDir, now: time.Now, iface: iface, known: map[string]time.Time{},
		uptime: bootUptime, grace: v6GracePeriod(), reviews: map[string]v6Review{}}
}

type v6Review struct {
	due    time.Duration
	header string
}

type v6SyncBatch struct {
	full    bool
	macs    []string
	session string
	owners  []string // 每行是 MAC 和原快照头，脚本持锁后复核
}

func (f *v6NeighFilter) syncQueue(debounce time.Duration, run func(v6SyncBatch)) *v6SyncQueue {
	q := newV6SyncQueue(debounce, func(full bool, macs []string) {
		b := v6SyncBatch{full: full, macs: macs}
		f.mergeReviews(&b)
		if b.full || len(b.macs) != 0 {
			run(b)
		}
	})
	f.changed = make(chan struct{}, 1)
	q.filter, q.changed = f, f.changed
	return q
}

func (f *v6NeighFilter) notifyLocked() {
	select {
	case f.changed <- struct{}{}:
	default:
	}
}

func (f *v6NeighFilter) reviewDelay() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reviews) == 0 {
		return -1
	}
	next := time.Duration(1<<63 - 1)
	for _, r := range f.reviews {
		next = min(next, r.due)
	}
	return max(0, next-f.uptime())
}

// 只接受 ./bin/v6_sync.sh 和原生恢复写出的同代、带索引快照。
// 纯上行的 ifindex 为 0，必须有 apindex 才能定位原热点。
func (f *v6NeighFilter) readReviewLocked(key string, up time.Duration) (v6Review, bool) {
	mac, ip, _ := strings.Cut(key, "|")
	if !validMAC(mac) || f.grace < 0 || f.session == "" || f.session == runfs.LegacySession {
		return v6Review{}, false
	}
	// 同名同索引的热点也可能重启。文件时间只用于排除会话开始前的
	// 快照，宽限期限始终使用文件内的开机秒。
	path := filepath.Join(f.hncDir, "run", "v6", mac)
	st, err := statusFileInfo(path, 16<<10)
	if err != nil || !sessionCovers(f.session, st.ModTime().UnixNano()) {
		return v6Review{}, false
	}
	b, err := readCurrentConfig(path, st)
	if err != nil {
		return v6Review{}, false
	}
	header, rows, _ := strings.Cut(string(b), "\n")
	var name string
	var mid, ing, idx, ifb int
	const format = "#hnc_v6 iface=%s mark=%d ing=%d ifindex=%d ifbindex=%d"
	if _, err := fmt.Sscanf(header, format, &name, &mid, &ing, &idx, &ifb); err != nil ||
		name != f.ifName || mid < 1 || mid > 99 || idx != 0 && idx != f.ifIndex {
		return v6Review{}, false
	}
	downOnly := ing == 0 && ifb == 0 && idx != 0
	withUp := ing == 1 && ifb > 0 && ifb != f.ifIndex && f.index("ifb0") == ifb
	if !downOnly && !withUp {
		return v6Review{}, false
	}
	want := fmt.Sprintf(format, name, mid, ing, idx, ifb)
	if idx == 0 {
		want += " apindex=" + strconv.Itoa(f.ifIndex)
	}
	if header != want {
		return v6Review{}, false
	}
	var r v6Review
	for row := range strings.Lines(rows) {
		fields := strings.Fields(row)
		if len(fields) != 2 {
			return v6Review{}, false
		}
		addr := net.ParseIP(fields[0])
		stamp, err := strconv.ParseUint(fields[1], 10, 63)
		if err != nil || !isSubtreeGlobalOrULAIPv6(addr) || stamp > uint64(up/time.Second) {
			return v6Review{}, false
		}
		if addr.String() == ip {
			r.header = header
			r.due = max(r.due, time.Duration(stamp)*time.Second+f.grace)
		}
	}
	return r, r.header != ""
}

func (f *v6NeighFilter) withdrawLocked(key string) {
	delete(f.known, key)
	if f.changed == nil || len(f.reviews) >= v6KnownMax {
		return
	}
	if r, ok := f.readReviewLocked(key, f.uptime()); ok && f.reviews[key] != r {
		f.reviews[key] = r
		f.notifyLocked()
	}
}

// 合并窗口结束后再取到期项。实时新增和全量对账优先，重复的 MAC
// 只跑一次。快照消失、时间已刷新或归属变动时不复用旧授权。
func (f *v6NeighFilter) mergeReviews(b *v6SyncBatch) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reviews) == 0 {
		return
	}
	if lvl := activityNow().Level; lvl == lvlHotspotOff || lvl == lvlNoClients {
		return
	}
	up := f.uptime()
	var owners map[string]bool
	for key, r := range f.reviews {
		if r.due > up {
			continue
		}
		delete(f.reviews, key)
		if b.full {
			continue
		}
		if owners == nil {
			if readHotspotIfaceName(f.hncDir) != f.ifName || f.index(f.ifName) != f.ifIndex || dpiSession(f.hncDir) != f.session {
				f.resetLocked()
				return
			}
			owners = make(map[string]bool)
			for _, mac := range b.macs {
				owners[mac] = true
			}
		}
		mac, _, _ := strings.Cut(key, "|")
		if owners[mac] {
			continue
		}
		if cur, ok := f.readReviewLocked(key, up); !ok || cur != r {
			continue
		}
		owners[mac] = true
		b.macs = append(b.macs, mac)
		b.owners = append(b.owners, mac+" "+r.header)
		b.session = f.session
	}
	if len(b.owners) != 0 {
		sort.Strings(b.macs)
		sort.Strings(b.owners)
	}
}

// v6InterestMACs 有限速 / 拉黑 / 配额或分时段策略的 MAC(小写)
func v6InterestMACs(hncDir string) map[string]bool {
	out := map[string]bool{}
	if obs, _, ok := readObserved(hncDir); ok {
		for mac, r := range obs {
			if r.DownKbit > 0 || r.UpKbit > 0 || r.Blocked {
				out[mac] = true
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(hncDir, "data", "limit_policies.json")); err == nil {
		var pf policyFile
		if json.Unmarshal(b, &pf) == nil {
			for mac, p := range pf.Devices {
				if p != nil && (p.Quota != nil || len(p.Schedule) > 0) {
					out[strings.ToLower(mac)] = true
				}
			}
		}
	}
	// 已有 v6 快照的设备(v6_sync 正在为它维护过滤器)也算
	if ents, err := os.ReadDir(filepath.Join(hncDir, "run", "v6")); err == nil {
		for _, e := range ents {
			if n := strings.ToLower(e.Name()); validMAC(n) {
				out[n] = true
			}
		}
	}
	return out
}

func sysIfindex(name string) int {
	b, err := os.ReadFile(filepath.Join("/sys/class/net", name, "ifindex"))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func (f *v6NeighFilter) index(name string) int {
	if f.ifindexFn != nil {
		return f.ifindexFn(name)
	}
	return sysIfindex(name)
}

func (f *v6NeighFilter) hotspotIfindexLocked(now time.Time) int {
	if f.ifAt.IsZero() || now.Sub(f.ifAt) >= v6IfindexRefresh || now.Before(f.ifAt) {
		name := ""
		if f.iface != nil {
			name = f.iface()
		}
		idx := 0
		if name != "" {
			idx = f.index(name)
		}
		session := dpiSession(f.hncDir)
		if name != f.ifName || idx != f.ifIndex || session != f.session {
			f.resetLocked()
		}
		f.session = session
		f.ifName, f.ifIndex, f.ifAt = name, idx, now
	}
	return f.ifIndex
}

func (f *v6NeighFilter) interestLocked(now time.Time) map[string]bool {
	if f.interest == nil || now.Sub(f.interestAt) >= v6InterestTTL || now.Before(f.interestAt) {
		if f.interestFn != nil {
			f.interest = f.interestFn()
		} else {
			f.interest = v6InterestMACs(f.hncDir)
		}
		f.interestAt = now
	}
	return f.interest
}

// Handle 处理一条邻居事件; 返回需要触发同步的 MAC(空串 = 不触发)
func (f *v6NeighFilter) Handle(ev neighEvent) string {
	if ev.Family != syscall.AF_INET6 || !isSubtreeGlobalOrULAIPv6(ev.IP) {
		return ""
	}
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	withdraw := ev.Del || ev.State&(nudFailed|nudIncomplete) != 0
	if withdraw && ev.Ifindex == f.ifIndex {
		f.ifAt = time.Time{} // 登记前不沿用热点代次缓存
	}
	idx := f.hotspotIfindexLocked(now)
	if idx == 0 || ev.Ifindex != idx {
		return ""
	}
	key := strings.ToLower(ev.MAC) + "|" + ev.IP.String()
	if withdraw {
		if ev.MAC != "" {
			f.withdrawLocked(key)
		} else {
			ip := "|" + ev.IP.String()
			for k := range f.known {
				if strings.HasSuffix(k, ip) {
					f.withdrawLocked(k)
				}
			}
		}
		return ""
	}
	if _, pending := f.reviews[key]; pending && ipv6NeighStateRank(ev.State) > 0 {
		delete(f.reviews, key)
		f.notifyLocked()
	}
	if !neighUsable(ev) {
		return ""
	}
	mac := strings.ToLower(ev.MAC)
	if !f.interestLocked(now)[mac] {
		return ""
	}
	if t, ok := f.known[key]; ok && now.Sub(t) < v6KnownTTL && !now.Before(t) {
		return "" // 已同步过的地址: REACHABLE↔STALE 来回切换不重复触发
	}
	if len(f.known) >= v6KnownMax {
		for k, t := range f.known {
			if now.Sub(t) >= v6KnownTTL || now.Before(t) {
				delete(f.known, k)
			}
		}
		if len(f.known) >= v6KnownMax {
			f.known = map[string]time.Time{}
		}
	}
	f.known[key] = now
	return mac
}

// ─── 状态 / 执行 ─────────────────────────────────────────────────

var v6NeighStat struct {
	mu        sync.Mutex
	Active    bool   `json:"active"`
	Err       string `json:"err,omitempty"`
	Events    uint64 `json:"events"`
	Triggers  uint64 `json:"triggers"`
	Runs      uint64 `json:"runs"`
	FullRuns  uint64 `json:"full_runs"`
	Lost      uint64 `json:"lost"`
	LastRunAt int64  `json:"last_run_at,omitempty"`
	LastMACs  string `json:"last_macs,omitempty"`
	LastRC    int    `json:"last_rc"`
	LastMs    int64  `json:"last_ms,omitempty"`
	writtenAt time.Time
}

func v6NeighStatWrite(hncDir string, force bool) {
	v6NeighStat.mu.Lock()
	defer v6NeighStat.mu.Unlock()
	now := time.Now()
	if !force && now.Sub(v6NeighStat.writtenAt) < v6StatusWriteEvery {
		return
	}
	v6NeighStat.writtenAt = now
	b, err := json.Marshal(map[string]interface{}{
		"active": v6NeighStat.Active, "err": v6NeighStat.Err, "events": v6NeighStat.Events,
		"triggers": v6NeighStat.Triggers, "runs": v6NeighStat.Runs, "full_runs": v6NeighStat.FullRuns,
		"lost": v6NeighStat.Lost, "last_run_at": v6NeighStat.LastRunAt, "last_macs": v6NeighStat.LastMACs,
		"last_rc": v6NeighStat.LastRC, "last_ms": v6NeighStat.LastMs, "debounce_ms": v6Debounce.Milliseconds(),
		"updated": now.Unix(),
	})
	if err == nil {
		_ = discoverWriteAtomic(filepath.Join(hncDir, "run", "v6_neigh.json"), b)
	}
}

// runV6SyncScript 执行 ./bin/v6_sync.sh(全量: sync; 否则 sync_macs <mac>...)
func runV6SyncScript(parent context.Context, hncDir string, batch v6SyncBatch) {
	full, macs := batch.full, batch.macs
	args := []string{hncDir + "/bin/v6_sync.sh"}
	if full {
		args = append(args, "sync")
	} else {
		args = append(args, "sync_macs")
		args = append(args, macs...)
	}
	ctx, cancel := context.WithTimeout(parent, v6RunTimeout)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, "sh", args...))
	cmd.Env = []string{
		"HNC_DIR=" + hncDir,
		"HNC=" + hncDir,
		"PATH=/system/bin:/system/xbin:/vendor/bin:/usr/bin:/bin",
	}
	if len(batch.owners) != 0 {
		cmd.Env = append(cmd.Env, "HNC_V6_RECHECK_SESSION="+batch.session, "HNC_V6_RECHECK="+strings.Join(batch.owners, "\n"))
	}
	if grace := v6GracePeriod(); grace >= 0 {
		cmd.Env = append(cmd.Env, "HNC_V6_GRACE="+strconv.FormatInt(int64(grace/time.Second), 10))
	}
	cmd.Stdout, cmd.Stderr = nil, nil // /dev/null: 脚本日志自己写 logs/v6_sync.log
	start := time.Now()
	err := cmd.Run()
	if parent.Err() != nil {
		return // 已结束的订阅不再发布结果
	}
	rc := 0
	if err != nil {
		rc = -1
		var ee *exec.ExitError
		if ctx.Err() == context.DeadlineExceeded {
			rc = 124
		} else if errors.As(err, &ee) {
			rc = ee.ExitCode()
		}
		log.Printf("v6neigh: v6_sync.sh %v rc=%d: %v", args[1:], rc, err)
	}
	v6NeighStat.mu.Lock()
	v6NeighStat.Triggers += uint64(len(batch.owners))
	v6NeighStat.Runs++
	if full {
		v6NeighStat.FullRuns++
	}
	v6NeighStat.LastRunAt = start.Unix()
	v6NeighStat.LastMACs = strings.Join(macs, " ")
	if full {
		v6NeighStat.LastMACs = "*"
	}
	v6NeighStat.LastRC = rc
	v6NeighStat.LastMs = time.Since(start).Milliseconds()
	v6NeighStat.mu.Unlock()
	v6NeighStatWrite(hncDir, false)
}

func (f *v6NeighFilter) resetLocked() {
	clear(f.known)
	if len(f.reviews) != 0 {
		clear(f.reviews)
		f.notifyLocked()
	}
	f.interest = nil
	f.ifAt = time.Time{}
}

func (f *v6NeighFilter) ResetKnown() {
	f.mu.Lock()
	f.resetLocked()
	f.mu.Unlock()
}

func v6NeighSetState(hncDir string, active bool, errStr string) {
	v6NeighStat.mu.Lock()
	changed := v6NeighStat.Active != active || v6NeighStat.Err != errStr
	v6NeighStat.Active, v6NeighStat.Err = active, errStr
	v6NeighStat.mu.Unlock()
	v6NeighStatWrite(hncDir, changed)
}

func v6NeighEnterStandby(hncDir string) {
	v6NeighStat.mu.Lock()
	v6NeighStat.Active = false
	v6NeighStat.Err = ""
	v6NeighStat.writtenAt = time.Time{}
	v6NeighStat.mu.Unlock()
	if hncDir != "" {
		_ = os.Remove(filepath.Join(hncDir, "run", "v6_neigh.json"))
	}
}

var v6OpenNeighSubFn = func() (*netlinkSubConn, error) {
	return openNetlinkSubConn(syscall.NETLINK_ROUTE, rtmgrpNeigh, v6NeighRcvBuf, "netlink-rtm-neigh")
}

// V6NeighLoop 订阅邻居事件并驱动 v6 同步:
//   - 热点关闭待机(lvlHotspotOff 且非仿真态)时主动关闭 socket 并阻塞在 activityChanged(), 0 唤醒;
//   - 连接期走 SOCK_NONBLOCK + Go runtime epoll netpoll, 移除 1s SO_RCVTIMEO 轮询。
func (s *server) V6NeighLoop(stop <-chan struct{}) {
	if os.Getenv("HNC_V6_NEIGH_DISABLE") == "1" {
		v6NeighSetState(s.hncDir, false, "disabled by HNC_V6_NEIGH_DISABLE")
		return
	}
	buf := make([]byte, 64*1024)
	lastErr := ""
	for {
		select {
		case <-stop:
			return
		default:
		}
		if s.netlinkShouldSleep() {
			v6NeighEnterStandby(s.hncDir)
			ch := activityChanged()
			if s.netlinkShouldSleep() {
				select {
				case <-stop:
					return
				case <-ch:
					continue
				}
			}
		}

		conn, err := v6OpenNeighSubFn()
		if err != nil {
			v6NeighSetState(s.hncDir, false, err.Error())
			if err.Error() != lastErr {
				lastErr = err.Error()
				log.Printf("v6neigh: neighbor events unavailable (%v), periodic v6 sync only", err)
			}
			if !waitNetlinkRetryOrWake(stop, v6NeighRetry) {
				return
			}
			continue
		}

		lastErr = ""
		v6NeighSetState(s.hncDir, true, "")
		log.Printf("v6neigh: subscribed to RTMGRP_NEIGH (event-driven IPv6 filter sync, debounce %s)", v6Debounce)
		sessDone := make(chan struct{})
		// 每次订阅独占队列，收包中断、待机和退出都先取消脚本再回收队列。
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			s.watchNetlinkSession(stop, sessDone, conn)
			cancel()
		}()
		filter := newV6NeighFilter(s.hncDir, s.currentHotspotIface)
		q := filter.syncQueue(v6Debounce, func(batch v6SyncBatch) {
			runV6SyncScript(ctx, s.hncDir, batch)
		})
		queueDone := make(chan struct{})
		go func() {
			defer close(queueDone)
			q.Loop(ctx.Done())
		}()
		recvFailed := false
	receive:
		for {
			n, rerr := conn.f.Read(buf)
			if rerr != nil {
				select {
				case <-stop:
					break receive
				default:
				}
				if s.netlinkShouldSleep() || isNetlinkStopOrClosedErr(rerr) {
					break
				}
				switch {
				case errors.Is(rerr, syscall.EAGAIN), errors.Is(rerr, syscall.EINTR):
					continue
				case errors.Is(rerr, syscall.ENOBUFS):
					// 内核丢了事件: 不知道漏了哪些地址 -> 重置已知表并全量同步一次
					v6NeighStat.mu.Lock()
					v6NeighStat.Lost++
					v6NeighStat.mu.Unlock()
					filter.ResetKnown()
					q.AddFull()
					continue
				default:
					v6NeighSetState(s.hncDir, false, rerr.Error())
					log.Printf("v6neigh: recv: %v, resubscribing in %s", rerr, v6NeighRetry)
					recvFailed = true
				}
				break
			}
			if n <= 0 {
				continue
			}
			msgs, perr := syscall.ParseNetlinkMessage(buf[:n])
			if perr != nil {
				continue
			}
			for _, m := range msgs {
				select {
				case <-ctx.Done():
					break receive
				default:
				}
				ev, ok := parseNeighMsg(m.Header.Type, m.Data)
				if !ok || ev.Family != syscall.AF_INET6 {
					continue
				}
				v6NeighStat.mu.Lock()
				v6NeighStat.Events++
				v6NeighStat.mu.Unlock()
				if mac := filter.Handle(ev); mac != "" {
					v6NeighStat.mu.Lock()
					v6NeighStat.Triggers++
					v6NeighStat.mu.Unlock()
					q.Add(mac)
				}
			}
		}

		cancel()
		close(sessDone)
		_ = conn.Close()
		<-queueDone
		if !recvFailed {
			continue
		}
		if !waitNetlinkRetryOrWake(stop, v6NeighRetry) {
			return
		}
	}
}

// Package devscan —— v5.31 T1(迁移 M4 方案 A): Go 版设备发现的核心表逻辑。
//
// 沿用热点服务的 90 秒离线期限和 devices.json 的字段与取值。
// 同一 MAC 多个表项(换 IP 期间旧表项还在)挑 IP:
// 内核最近一次确认可达的那条(NDA_CACHEINFO 的 confirmed), 打平时才看状态
// REACHABLE > DELAY > PROBE > STALE。v5.32 审查前是「状态优先」—— 模拟设备上
// 换 IP 后网关还有流量去找旧 IP 时, 旧表项进 PROBE(排在 STALE 前)就把 IP 抢回去,
// 旧表项随后 FAILED 的通知不带 MAC、认不出是谁, 设备就一直报着那个失效的 IP。
// PROBE / DELAY 只说明网关在怀疑这条表项, 不是设备在用它的证据; 只有「确认」是。
// v5.32 起 hotspotd 的事件路径与全量重扫也按同一条规则(hotspotd.c ip_should_switch)。
//
// 本包只做表逻辑(纯内存 + 可注入的解析钩子), 不碰 socket / 文件 / 时钟:
//   - Apply: 一条邻居表事件(netlink 订阅)→ 表更新;
//   - FullSync: 全量快照补漏。相同状态只接受新确认，离线后不重复接纳静默条目;
//   - EvictOffline: 每 30 秒一次的离线检查(90 秒未活跃 → 移出);
//   - RenderJSON: 渲染 devices.json 内容(只含在线设备, 字段与 C 相同)。
//
// 名字解析通过钩子注入(Fast / Full), 由看门狗的 m4_owner.go 提供(T2 起接
// src/dpid/devname); 单测注入假实现。订阅 / 去抖 / 写文件都在看门狗侧,
// 本包保持纯逻辑。
package devscan

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/neigh"
)

// 与 hotspotd 同名同值的语义常量(这是跨文件约定, 改动需同时改 C 侧并过 T5 影子比对)。
const (
	// OfflineThreshold 90 秒未活跃 = 离线(hotspotd.c OFFLINE_THRESHOLD)。
	OfflineThreshold = 90 * time.Second
	// MaxDevices 设备表上限(hotspotd.c MAX_DEVICES); 满了淘汰最旧条目。
	MaxDevices = 128
	// 只保留仍在同一接口快照中的旧地址，给换地址留余量，防止长期占用持续增长。
	maxExpiredNeighbors = MaxDevices * 8
	// ReResolveWindow 已知设备重新解析名字的窗口(hnc_should_re_resolve: >= 60 秒)。
	ReResolveWindow = 60 * time.Second
	// PendingBreathingRoom pending 设备派发异步解析前的喘息
	// (hnc_helpers.h HNC_PENDING_BREATHING_ROOM_SEC = 1 秒, 给 netlink 事件留缓冲)。
	PendingBreathingRoom = 1 * time.Second
	// MaxAsyncResolveRetries 同 IP 下针对 mac/oui/cache-* 设备的后台异步重查上限(换 IP 或清手动名重置)。
	MaxAsyncResolveRetries = 2
)

// Linux 邻居表状态(netlink ndmsg.ndm_state, 内核 ABI 值)。neigh 包只导出了
// Usable() 一个判断, 这里的值与 include/uapi/linux/neighbour.h 一致。
const (
	nudReachable = 0x02
	nudStale     = 0x04
	nudDelay     = 0x08
	nudProbe     = 0x10
	nudFailed    = 0x20
)

// Device devices.json 里一台设备的字段(顺序、名字与 hotspotd.c write_json 相同)。
type Device struct {
	IP          string `json:"ip"`
	MAC         string `json:"mac"`
	Hostname    string `json:"hostname"`
	HostnameSrc string `json:"hostname_src"`
	Iface       string `json:"iface"`
	RXBytes     int64  `json:"rx_bytes"`
	TXBytes     int64  `json:"tx_bytes"`
	Status      string `json:"status"`
	LastSeen    int64  `json:"last_seen"`

	// 仅看门狗的实测快照附带。旧脚本逐行读扁平对象，避免嵌套。
	// last_seen 可能只来自 IPv6，不能用来延长旧 IPv4 的有效期。
	IPv4Generation uint64 `json:"ipv4_generation,omitempty"`
	IPv4IfIndex    int    `json:"ipv4_ifindex,omitempty"`
	IPv4Session    string `json:"ipv4_session,omitempty"`
	IPv4Confirmed  int64  `json:"ipv4_confirmed,omitempty"`
	IPv4Withdrawn  bool   `json:"ipv4_withdrawn,omitempty"`
}

// device Device 加上不进 JSON 的记账字段。
type device struct {
	Device
	stats           bindingStats
	lastActivity    time.Time // 保留内核单调读数和亚秒精度，LastSeen 只用于对外展示和持久化
	lastResolve     time.Time // 保留亚秒和单调时钟，避免跨整秒提前重查
	pendingSince    time.Time // 进入 pending 的时刻，零值表示未排队
	bindingEpoch    uint64    // 网卡重建或主地址切换时使在途结果失效（包括 A → B → A）
	reResolveForce  bool      // 手动名被删除后允许用新解析结果替换
	resolveRetryIP  string    // 当前异步重查计数绑定的主 IP
	resolveRetries  int       // 同 IP 下已消耗的后台异步重试次数(<= MaxAsyncResolveRetries)
	initialResolved bool      // 是否已完成首次全链解析(区分新设备首次解析与非首次后台重查)
}

// cand 一个 (MAC, IP) 表项的候选状态(换 IP 期间旧表项还在)。
type cand struct {
	state     uint16
	lastEvent time.Time // 同状态取最近一次确认的(内核 NDA_CACHEINFO 的 confirmed; 没有就是事件时刻)
}

type neighborKey struct{ mac, ip string }
type expiredNeighbor struct {
	state    uint16
	observed time.Time
}

// Table 设备表: MAC(小写)→ 设备, 外加每个 MAC 的候选表项集合。
type Table struct {
	mu             sync.Mutex
	iface          string
	ifIndex        int
	peers          map[int]string // 与主热点共享一次完整观测的附加 Wi-Fi 口
	addressSession string
	devs           map[string]*device
	cands          map[string]map[string]cand
	withdrawn      map[string]withdrawnIPv4
	expired        map[neighborKey]expiredNeighbor // 仅记录被移出地址的状态和最后观测，绝不参与主地址选择

	// Fast 新设备的快速解析(manual → MAC 兜底), 对齐 hnc_resolve_hostname_fast:
	// 事件回调里同步调, 必须快(不许碰网络 / 子进程)。
	Fast func(mac string) (hostname, src string)
	// Full pending 设备的完整解析链(manual → DHCP → mDNS → 缓存 → 厂商 → MAC,
	// 对齐 resolve_hostname 的 1–6 级)。异步调用, 不在事件循环里。
	Full func(mac, ip string) (hostname, src string)
	// Quiet 息屏静默期判断钩子: 返回 true 时暂停非首次后台重查(新设备首次解析不受影响)。
	Quiet func() bool
}

// NewTable 建表。iface 是热点网卡名; ifIndex 0 = 还不知道(事件不按 ifindex 过滤)。
func NewTable(iface string, ifIndex int) *Table {
	return &Table{
		iface:   iface,
		ifIndex: ifIndex,
		devs:    map[string]*device{},
		cands:   map[string]map[string]cand{},
	}
}

// SetIface 热点网卡重建(同名不同 ifindex)时跟上(hotspotd refresh_hotspot_iface 的教训)。
func (t *Table) SetIface(iface string, ifIndex int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if iface != t.iface || ifIndex != t.ifIndex {
		t.expired = nil
		t.withdrawn = nil
		if len(t.peers) != 0 {
			for mac, d := range t.devs {
				if d.Iface != t.iface {
					delete(t.devs, mac)
				}
			}
			t.peers = nil
		}
		if t.iface != iface || t.ifIndex != 0 {
			// 真正换口时，旧口的候选不能作为新口的解析依据。保留展示行，等待新观测。
			clear(t.cands)
		}
		for _, d := range t.devs {
			d.bindingEpoch++
		}
	}
	t.iface, t.ifIndex = iface, ifIndex
}

// SetAddressSession 记录本次发布对应的抓包会话。锁文件在表锁外读取。
func (t *Table) SetAddressSession(session string) {
	t.mu.Lock()
	t.addressSession = session
	t.mu.Unlock()
}

// Iface 返回当前网卡名与 ifindex。
func (t *Table) Iface() (string, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.iface, t.ifIndex
}

// 主口兼容旧的无编号观测。存在多个口时绝不猜测来源。
func (t *Table) acceptsIndexLocked(idx int) bool {
	return idx == t.ifIndex || idx == 0 && len(t.peers) == 0 || t.ifIndex == 0 || t.peers[idx] != ""
}

func (t *Table) ifaceForLocked(idx int) string {
	if name := t.peers[idx]; name != "" {
		return name
	}
	return t.iface
}

// Count 当前在线设备数(给 STATUS 用, 对齐 hotspotd 的 g_ndev)。
func (t *Table) Count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.devs)
}

// normMAC 事件里的 MAC 规范化: 小写、去空白; 非法(长度不对 / 全零)返回空串。
func normMAC(mac string) string {
	m := strings.ToLower(strings.TrimSpace(mac))
	if len(m) != 17 || m == "00:00:00:00:00:00" {
		return ""
	}
	return m
}

// entryIP 事件的 IPv4(字符串); 非 IPv4 / 空 → ""(主条目 IP 只认 IPv4)。
func entryIP(e neigh.Entry) string {
	if e.IP == nil || e.IP.To4() == nil {
		return ""
	}
	return e.IP.To4().String()
}

func isIPv6Entry(e neigh.Entry) bool {
	return len(e.IP) > 0 && e.IP.To4() == nil && e.IP.To16() != nil && !e.IP.IsUnspecified() && !e.IP.IsMulticast()
}

// 同一设备可能同时有多个地址。较老的确认不能覆盖新值，墙钟回拨后的新证据可以纠正未来时间。
func (d *device) observe(at, now time.Time) bool {
	prev := d.lastActivity
	if !at.After(prev) && !prev.After(now) {
		return false
	}
	d.LastSeen, d.lastActivity = at.Unix(), at
	return d.LastSeen != prev.Unix()
}

// 可达的 IPv6 邻居可刷新已知设备的 LastSeen，包括暂时没有 IPv4 的设备。
// 不据此创建设备、恢复旧 IPv4 或计入该地址的流量。
func (t *Table) refreshIPv6OnlineLocked(mac string, e neigh.Entry, now time.Time) bool {
	if mac == "" || e.State&nudReachable == 0 || e.ConfirmedAgo < 0 || e.ConfirmedAgo > OfflineThreshold {
		return false
	}
	d := t.devs[mac]
	if d == nil || len(t.peers) != 0 && d.Iface != t.ifaceForLocked(e.IfIndex) {
		return false
	}
	seen := now
	if e.ConfirmedAgo > 0 {
		seen = now.Add(-e.ConfirmedAgo)
	}
	d.Iface = t.ifaceForLocked(e.IfIndex)
	changed := d.observe(seen, now)
	if d.HostnameSrc == "manual" && now.Sub(d.lastResolve) >= ReResolveWindow {
		return t.refreshManualLocked(d, now) || changed
	}
	return changed
}

func (d *device) syncMainIP(best string, now time.Time) bool {
	if best == "" || best == d.IP {
		if d.resolveRetryIP == "" && best != "" {
			d.resolveRetryIP = best
		}
		return false
	}
	d.IP = best
	d.bindingEpoch++
	if d.isPending() {
		d.pendingSince = now // 新地址也要留足获取租约的时间
	}
	if d.resolveRetryIP != best {
		d.resolveRetryIP = best
		d.resolveRetries = 0
	}
	return true
}

// stateRank 状态优先级(WORK-v5.31 §4 T1): REACHABLE > DELAY > PROBE > STALE。
// v5.32 审查起只在确认时刻打平时用(见 pickIP)。
func stateRank(s uint16) int {
	switch s {
	case nudReachable:
		return 4
	case nudStale:
		return 3
	case nudDelay:
		return 2
	case nudProbe:
		return 1
	}
	return 0
}

// pickIP 从候选表项里挑 IP: 内核最近一次确认可达的那条; 确认时刻相同再看状态,
// 再相同取 IP 字典序小的(只为结果确定, 与 map 遍历顺序无关)。
func pickIP(cs map[string]cand) string {
	best, bestRank, bestAt := "", -1, time.Time{}
	for ip, c := range cs {
		r := stateRank(c.state)
		if best == "" || c.lastEvent.After(bestAt) ||
			(c.lastEvent.Equal(bestAt) && (r > bestRank || (r == bestRank && ip < best))) {
			best, bestRank, bestAt = ip, r, c.lastEvent
		}
	}
	return best
}

// Apply 只返回展示行是否变化。发布统计的写者使用 ApplyEvent 同时接收复核信号。
func (t *Table) Apply(e neigh.Entry, now time.Time) bool {
	changed, _ := t.ApplyEvent(e, now)
	return changed
}

// ApplyEvent 返回展示行变化和需要完整复核的信号。多口新增须一起确认。
// 最后一个 IPv4 候选被回收时立即停止统计和解析，等完整快照再撤下展示地址。
//
// 语义对齐 hotspotd.c nl_process:
//   - 非热点 ifindex 忽略; 全零 MAC 忽略;
//   - 同热点口可达 IPv6 邻居仅刷新已知设备的 LastSeen(禁建空 IP 条目);
//   - IPv4 表项可用(REACHABLE / STALE / DELAY / PROBE)→ 上线或更新: 刷新
//     last_seen、重挑 IP、按 60 秒窗口与同 IP 重试上限重解析名字;
//   - FAILED → 去掉这条候选, 一条不剩才下线(通知不带 MAC 时按 IP 找, 见
//     failIPLocked; v5.32 审查);
//   - 表项被回收(RTM_DELNEIGH, 非 FAILED)→ 只去掉这条候选, 不下线, 剩余候选重挑主 IP。
func (t *Table) ApplyEvent(e neigh.Entry, now time.Time) (changed, recheck bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.acceptsIndexLocked(e.IfIndex) {
		return false, false // 非热点网卡
	}
	mac := normMAC(e.MAC)
	ip := entryIP(e)
	if !e.Deleted && e.Usable() {
		if mac == "" {
			return false, false
		}
		if ip == "" {
			if isIPv6Entry(e) && e.State&nudReachable != 0 {
				return t.refreshIPv6OnlineLocked(mac, e, now), false
			}
			return false, false
		}
		// 单口通知可能在排队时跨过扩容。两口齐备后只采信完整归属。
		if len(t.peers) != 0 {
			return false, true
		}
		return t.observeIPv4Locked(mac, ip, e, now, false), false
	}
	// 已看到旧表项消失。即使下次快照中该地址仍无内核时间，也能辨认出它是新建的。
	if ip != "" && len(t.expired) > 0 && (e.Deleted || e.State&nudFailed != 0) {
		if mac != "" {
			delete(t.expired, neighborKey{mac, ip})
		} else {
			for key := range t.expired {
				if key.ip == ip {
					delete(t.expired, key)
				}
			}
		}
	}
	// 下线路径: FAILED(网关去找它, 没人应答)移除候选并按需下线/切 IP。
	if e.State&nudFailed != 0 {
		return t.failIPLocked(mac, ip, e.IfIndex, now), false
	}
	// 表项被回收(RTM_DELNEIGH, 内核常不带 NDA_LLADDR 即 mac==""): 按 IP 清理所有候选并重挑主 IP。
	if e.Deleted && ip != "" {
		for m, cs := range t.cands {
			if mac != "" && m != mac || len(t.peers) != 0 && t.devs[m].Iface != t.ifaceForLocked(e.IfIndex) {
				continue
			}
			if c, ok := cs[ip]; ok {
				t.withdrawIPv4Locked(m, ip, c, now)
				delete(cs, ip)
				if len(cs) == 0 {
					delete(t.cands, m)
					recheck = true
				} else if d := t.devs[m]; d != nil && d.syncMainIP(pickIP(cs), now) {
					changed = true
				}
			}
		}
	}
	return changed, recheck
}

// NeedsIPv4Check 用于取消已重连设备的补扫。仅在收到回收信号后查询。
func (t *Table) NeedsIPv4Check() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for mac, d := range t.devs {
		if d.IP != "" && len(t.cands[mac]) == 0 {
			return true
		}
	}
	return false
}

// failIPLocked 一条 FAILED(调用方持锁)。v5.32 审查: 内核在表项失效时不带链路地址,
// 通知里没有 MAC(模拟设备上实测)—— 原来按 MAC 找、找不到就丢, FAILED 从没生效过,
// 走了的设备只能等 90 秒离线; 换 IP 后旧 IP 被网关探测失效也认不出是谁。现在没有
// MAC 时按 IP 找: 当前 IP 或候选里有这个 IP 的设备都去掉这条候选; 一条不剩就下线,
// 否则重挑(典型: 刚换了 IP, 旧 IP 失效 → 用新 IP)。与 hotspotd 的 mark_ip_failed +
// 核实扫描同一语义。
func (t *Table) failIPLocked(mac, ip string, idx int, now time.Time) bool {
	if ip == "" {
		return false
	}
	var macs []string
	if mac != "" {
		d := t.devs[mac]
		if _, candidate := t.cands[mac][ip]; d != nil && (d.IP == ip || candidate) {
			macs = append(macs, mac)
		}
	} else {
		for m, d := range t.devs {
			if _, ok := t.cands[m][ip]; ok || d.IP == ip {
				macs = append(macs, m)
			}
		}
	}
	changed := false
	for _, m := range macs {
		d, cs := t.devs[m], t.cands[m]
		if len(t.peers) != 0 && d.Iface != t.ifaceForLocked(idx) {
			continue
		}
		delete(cs, ip)
		if len(cs) == 0 {
			delete(t.devs, m)
			delete(t.cands, m)
			changed = true
			continue
		}
		// 还有别的表项(典型: 刚换了 IP, 旧表项 FAILED): 重挑, 不下线。
		if best := pickIP(cs); d.syncMainIP(best, now) {
			changed = true
		}
	}
	return changed
}

// candidateSeenTime 返回用于比较同一设备多个地址的确认时刻。
// v5.31 审查修复: 原来一律记成 now —— 全量扫(起写者 / 30 秒兜底)时新旧两条 STALE 表项
// 「同状态同时刻」, 挑哪个 IP 看 map 遍历顺序, 换过 IP 的设备随机报旧 IP。
// candidateSeenTime 解决免费 ARP 新表项 ndm_confirmed=-60s 惩罚与旧表项 DELAY/PROBE 时钟抖动反超问题:
// 1. 新建 NUD_STALE 表项(如设备换 IP 发的免费 ARP): 内核 neigh_alloc 把 confirmed 设在 60 秒前, 改用 UpdatedAgo 还原真实到包时刻;
// 2. 已存在表项进入 STALE/DELAY/PROBE(老化或网关单向探测, 无对端应答): 严格冻结已有 lastEvent, 绝不因通道调度延迟推进时间戳。
func candidateSeenTime(prev cand, exists bool, e neigh.Entry, now time.Time) time.Time {
	if e.State&nudReachable != 0 {
		seen := now.Add(-e.ConfirmedAgo)
		if exists && seen.Sub(prev.lastEvent) > 0 && seen.Sub(prev.lastEvent) < 250*time.Millisecond && prev.state&nudReachable != 0 {
			return prev.lastEvent
		}
		return seen
	}
	if !exists {
		if e.State&nudStale != 0 && e.HasCacheInfo {
			return now.Add(-e.UpdatedAgo)
		}
		return now.Add(-e.ConfirmedAgo)
	}
	return prev.lastEvent
}

// 没有内核时间时，持续不变的 /proc/net/arp 记录只算一次发现。
// 过期记录已满时，等新确认、订阅事件或旧记录消失，不靠重扫刷新未记录的旧地址。
func (t *Table) admitDumpLocked(key neighborKey, e neigh.Entry, seen, now time.Time) bool {
	old, ok := t.expired[key]
	if !ok {
		return e.HasCacheInfo || len(t.expired) < maxExpiredNeighbors
	}
	if e.HasCacheInfo {
		// 补到的确认可能早于淘汰动作，仍应与设备当时的最后观测比较。
		// 旧表项被动转入 STALE 时仅 updated 变新，不能据此再接纳。
		return old.observed.After(now) || (seen.After(old.observed) && now.Add(-e.ConfirmedAgo).After(old.observed))
	}
	if old.state != e.State {
		if e.State&nudReachable != 0 {
			return true
		}
		old.state = e.State
		t.expired[key] = old
	}
	return false
}

// 订阅事件本身有时序。快照可能反复读到同一次确认，甚至在离线后仍保留相同的 ARP 表项。
func (t *Table) observeIPv4Locked(mac, ip string, e neigh.Entry, now time.Time, dump bool) bool {
	prev, known := t.cands[mac][ip]
	same := dump && known && prev.state == e.State
	if same && (!e.HasCacheInfo || e.State&nudReachable == 0) {
		// 不带单调分量的外部时间也可用内核邻居年龄校正。只有这条
		// 静默地址是最后一次活动时才使用，不能抹掉较新的 NDP 或其他地址确认。
		if e.HasCacheInfo && e.State == nudStale && len(t.cands[mac]) == 1 {
			age := min(e.UpdatedAgo, e.ConfirmedAgo)
			if d := t.devs[mac]; d != nil && age > OfflineThreshold && d.lastActivity.Equal(prev.lastEvent) && now.Sub(d.lastActivity) <= OfflineThreshold {
				d.lastActivity = now.Add(-age)
			}
		}
		return false
	}
	if e.ConfirmedAgo < 0 || e.UpdatedAgo < 0 {
		return false
	}
	seen := candidateSeenTime(prev, known, e, now)
	observed := now
	if e.HasCacheInfo {
		// 表项更新可能只是网关发起探测，不以读取时刻代替对端最后一次确认。
		if seen.After(now) || now.Sub(seen) > OfflineThreshold {
			return false
		}
		if same && !seen.After(prev.lastEvent) && !prev.lastEvent.After(now) {
			return false
		}
		observed = seen
	}
	key := neighborKey{mac, ip}
	if dump && !known && !t.admitDumpLocked(key, e, seen, now) {
		return false
	}
	if !known && !t.claimIPLocked(mac, ip, e, seen, now, dump) {
		return false
	}
	delete(t.expired, key)
	delete(t.withdrawn, ip)
	return t.applyOnlineLocked(mac, ip, e, now, seen, observed)
}

// 移除候选后只保留该 IPv4 地址的确认时间，不能用其他 IPv4 或 IPv6
// 活动刷新的 LastSeen 判断地址转让。记录不参与显示、选址和流量统计。
type withdrawnIPv4 struct {
	mac       string
	confirmed time.Time
}

func (t *Table) withdrawIPv4Locked(mac, ip string, c cand, now time.Time) {
	if c.lastEvent.After(now) || now.Sub(c.lastEvent) > OfflineThreshold {
		return
	}
	if t.withdrawn == nil {
		t.withdrawn = make(map[string]withdrawnIPv4)
	}
	if len(t.withdrawn) >= maxExpiredNeighbors {
		// 删除通知可能先于下一次全量同步到来。地址持续轮换时仍然有硬上限。
		var oldest string
		for key, prior := range t.withdrawn {
			if oldest == "" || prior.confirmed.Before(t.withdrawn[oldest].confirmed) {
				oldest = key
			}
		}
		delete(t.withdrawn, oldest)
	}
	t.withdrawn[ip] = withdrawnIPv4{mac, c.lastEvent}
}

func confirmsTransfer(e neigh.Entry, confirmed, seen, now time.Time, dump bool) bool {
	if confirmed.After(now) {
		return true
	}
	if !seen.After(confirmed) || e.State&(nudDelay|nudProbe) != 0 {
		return false
	}
	if e.HasCacheInfo {
		return now.Add(-e.ConfirmedAgo).After(confirmed)
	}
	return dump || e.State&nudReachable != 0
}

// 同一热点接口上的一个 IPv4 地址只能有一个归属。仅新候选需要检查其他行。
// 旧邻居转为 DELAY / PROBE 不是新确认，不能据此把地址从现任设备抢回。
func (t *Table) claimIPLocked(mac, ip string, e neigh.Entry, seen, now time.Time, dump bool) bool {
	if prior, ok := t.withdrawn[ip]; ok && prior.mac != mac && now.Sub(prior.confirmed) <= OfflineThreshold &&
		!confirmsTransfer(e, prior.confirmed, seen, now, dump) {
		return false
	}
	for m, d := range t.devs {
		if m == mac {
			continue
		}
		cs := t.cands[m]
		prev, exists := cs[ip]
		if !exists && d.IP != ip {
			continue
		}
		if exists && !confirmsTransfer(e, prev.lastEvent, seen, now, dump) {
			return false
		}
		delete(cs, ip)
		if len(cs) > 0 {
			d.syncMainIP(pickIP(cs), now)
		} else {
			// 保留 MAC 和最后活动时间直到自然离线，但不能重复计算新设备的流量。
			delete(t.cands, m)
			d.clearAddress(now)
		}
	}
	return true
}

// 保留同址重连的重试额度与冷却起点，只有实际换址才重置。
func (d *device) clearAddress(now time.Time) {
	// 外部时钟没有单调分量时，回拨后最多再保留一个离线窗口。撤销
	// 地址本身不算新活动，不改写对外展示的 LastSeen。
	if d.lastActivity.After(now) {
		d.lastActivity = now
	}
	d.IP = ""
	d.bindingEpoch++
}

// hostnameSrcRank 主机名来源优先级(数值越高越可信), 用于重解析防降级。
func hostnameSrcRank(src string) int {
	switch {
	case src == "manual":
		return 5
	case src == "dhcp", src == "dhcpv6", src == "mdns", src == "nbns":
		return 4
	case strings.HasPrefix(src, "cache-"):
		return 3
	case src == "oui":
		return 2
	case src == "mac":
		return 1
	default: // "", "pending"
		return 0
	}
}

func (d *device) isPending() bool {
	return d.HostnameSrc == "pending" || !d.pendingSince.IsZero()
}

// 名称表更新后复核已有备注，不必等到下一次 IPv4 确认或冷却结束。
func (t *Table) RefreshManualNames(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	changed := false
	for _, d := range t.devs {
		if d.HostnameSrc == "manual" && t.refreshManualLocked(d, now) {
			changed = true
		}
	}
	return changed
}

func (t *Table) refreshManualLocked(d *device, now time.Time) bool {
	if t.Fast == nil {
		return false
	}
	hn, src := t.Fast(d.MAC)
	if hn == "" || src == "" {
		return false
	}
	d.lastResolve = now
	if src == "mac" {
		d.clearManualName(hn, now)
		return true
	}
	changed := hn != d.Hostname || src != d.HostnameSrc
	d.Hostname, d.HostnameSrc = hn, src
	return changed
}

func (d *device) clearManualName(fallback string, now time.Time) {
	d.Hostname, d.HostnameSrc = fallback, "mac"
	d.pendingSince = now
	d.reResolveForce = true
	d.resolveRetries = 0
	d.resolveRetryIP = d.IP
}

func (t *Table) applyOnlineLocked(mac, ip string, e neigh.Entry, now, seen, observed time.Time) bool {
	cs := t.cands[mac]
	if cs == nil {
		cs = map[string]cand{}
		t.cands[mac] = cs
	}
	returning := len(cs) == 0
	cs[ip] = cand{state: e.State, lastEvent: seen}
	best := pickIP(cs)

	d := t.devs[mac]
	if d == nil {
		if len(t.devs) >= MaxDevices {
			t.evictOldestLocked()
		}
		d = &device{Device: Device{MAC: mac, Iface: t.iface}}
		if best != "" {
			d.IP = best
			d.resolveRetryIP = best
		}
		hn, src := "00000000", "mac"
		if t.Fast != nil {
			hn, src = t.Fast(mac)
		}
		if src == "mac" {
			src = "pending" // 对齐 C: mac 兜底 → 挂 pending, 等首次异步解析
			d.pendingSince = now
			d.initialResolved = false
		} else {
			d.initialResolved = true
		}
		d.Hostname, d.HostnameSrc = hn, src
		d.lastResolve = now
		t.devs[mac] = d
	} else {
		if returning {
			// 最后一个候选被回收过。同地址重连也不能沿用原来的统计和在途查询。
			d.bindingEpoch++
			if d.isPending() {
				d.pendingSince = now
			}
		}
		if best != "" {
			d.syncMainIP(best, now)
		}
		if now.Sub(d.lastResolve) >= ReResolveWindow {
			quiet := t.Quiet != nil && t.Quiet()
			// 严格遵守 60s ReResolveWindow 冷却; 已有有效主机名时不降级为 MAC 兜底/pending。
			hn, src := "00000000", "mac"
			if t.Fast != nil {
				hn, src = t.Fast(mac)
			}
			if src != "mac" {
				d.Hostname, d.HostnameSrc = hn, src
				d.pendingSince = time.Time{}
				d.reResolveForce = false
				d.initialResolved = true
				d.resolveRetries = 0
				d.resolveRetryIP = d.IP
			} else if d.HostnameSrc == "" || d.HostnameSrc == "pending" {
				d.Hostname, d.HostnameSrc = hn, "pending"
				if d.pendingSince.IsZero() {
					d.pendingSince = now
				}
			} else if d.HostnameSrc == "manual" {
				d.clearManualName(hn, now)
			} else if d.HostnameSrc == "mac" || hostnameSrcRank(d.HostnameSrc) < 4 {
				// mac / oui / cache-* 后台重查: 同 IP 最多重试 MaxAsyncResolveRetries(2) 次, 息屏静默期暂停非首次重查
				if d.resolveRetryIP != d.IP {
					d.resolveRetryIP = d.IP
					d.resolveRetries = 0
				}
				if !quiet && d.resolveRetries < MaxAsyncResolveRetries {
					if d.pendingSince.IsZero() {
						d.pendingSince = now
					}
				}
			}
			d.lastResolve = now
		}
	}
	d.Iface = t.ifaceForLocked(e.IfIndex)
	d.observe(observed, now)
	return true
}

// evictOldestLocked 表满淘汰最旧条目(对齐 alloc_device 的表满路径)。
func (t *Table) evictOldestLocked() {
	oldestMac := ""
	var oldest time.Time
	for mac, d := range t.devs {
		if oldestMac == "" || d.lastActivity.Before(oldest) {
			oldestMac, oldest = mac, d.lastActivity
		}
	}
	if oldestMac != "" {
		t.retireLocked(oldestMac)
	}
}

// 离线和容量淘汰共用退表逻辑，下一轮快照不能把相同的旧地址作为新发现。
func (t *Table) retireLocked(mac string) {
	observed := t.devs[mac].lastActivity
	for ip, c := range t.cands[mac] {
		if len(t.expired) >= maxExpiredNeighbors {
			break
		}
		if t.expired == nil {
			t.expired = make(map[neighborKey]expiredNeighbor)
		}
		t.expired[neighborKey{mac, ip}] = expiredNeighbor{state: c.state, observed: observed}
	}
	delete(t.devs, mac)
	delete(t.cands, mac)
}

// FullSync 一次全量 dump 补漏(每 30 秒; 事件丢了也能追上)。
//
// 已知地址接受内核提供的新确认时间，不用扫表时间刷新静默设备。
// 快照里的 FAILED 表项走下线路径(丢事件兜底); 快照中已消失的
// 旧 IPv4 候选从 cands 剔除并重挑剩余有效主 IP。
func (t *Table) FullSync(es []neigh.Entry, now time.Time) bool {
	changed, _ := t.FullSyncIf(0, es, now)
	return changed
}

// FullSyncIf 在提交完整快照时复核读取前的接口编号。旧接口的空表不能撤销新接口地址。
// 第二个返回值表示快照属于当前接口，编号 0 供不涉及异步读取的 FullSync 使用。
func (t *Table) FullSyncIf(ifIndex int, es []neigh.Entry, now time.Time) (bool, bool) {
	return t.FullSyncPorts(ifIndex, nil, es, now)
}

// FullSyncPorts 在同一把锁内合并全部受管口。peers 是本轮核实过的只读附加接口表。
// 只有先合并再确认缺失，才不会用一口的空表撤掉另一口地址。
func (t *Table) FullSyncPorts(ifIndex int, peers map[int]string, es []neigh.Entry, now time.Time) (bool, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ifIndex != 0 && ifIndex != t.ifIndex {
		return false, false
	}
	changed := false
	for idx, name := range t.peers {
		if peers[idx] == name {
			continue
		}
		// 退役口的地址、待解析任务与计数不能归给同名重建的接口。
		for mac, d := range t.devs {
			if d.Iface == name {
				delete(t.devs, mac)
				delete(t.cands, mac)
				changed = true
			}
		}
	}
	t.peers = peers
	for ip, prior := range t.withdrawn {
		if prior.confirmed.After(now) || now.Sub(prior.confirmed) > OfflineThreshold {
			delete(t.withdrawn, ip)
		}
	}
	// 同一份快照若把同一个 IP 同时给了两台设备，两条都不能作为确认。
	// 先做一次只读归并，避免按遍历顺序认领，下一份无歧义的观测会恢复。
	owners := make(map[string]string)
	ports := make(map[string]int)
	for _, e := range es {
		if e.Deleted || !e.Usable() || !t.acceptsIndexLocked(e.IfIndex) {
			continue
		}
		ip, mac := entryIP(e), normMAC(e.MAC)
		if ip == "" || mac == "" {
			continue
		}
		if len(peers) > 0 {
			if first, ok := ports[mac]; ok && first != e.IfIndex {
				ports[mac] = -1
			} else {
				ports[mac] = e.IfIndex
			}
		}
		if prior, ok := owners[ip]; ok && prior != mac {
			owners[ip] = ""
		} else {
			owners[ip] = mac
		}
	}
	// 同 MAC 跨口冲突时两侧都不绑定。确认迁移即使 IP 未变也须撤销旧计数和解析凭据。
	for mac, idx := range ports {
		if d := t.devs[mac]; d != nil && idx > 0 && d.Iface != t.ifaceForLocked(idx) {
			delete(t.cands, mac)
			d.clearAddress(now)
			changed = true
		}
	}
	present := make(map[string]map[string]struct{})
	sawIPv4 := false
	for _, e := range es {
		mac := normMAC(e.MAC)
		if !t.acceptsIndexLocked(e.IfIndex) {
			continue
		}
		ip := entryIP(e)
		if ip != "" {
			sawIPv4 = true
		}
		if e.Deleted || !e.Usable() {
			// FAILED 且还有设备认这个 IP → 补一次 FAILED(事件丢了也能追上; FAILED
			// 表项不带 MAC, 按 IP 找, 见 failIPLocked)。已处理过的再遇到是空操作。
			if e.State&nudFailed != 0 && t.failIPLocked(mac, ip, e.IfIndex, now) {
				changed = true
			}
			continue
		}
		if mac == "" {
			continue
		}
		if ip == "" {
			// NDP 只旁证已知设备。缺少确认时刻的重复快照不能充当新事件。
			if isIPv6Entry(e) && e.HasCacheInfo && t.refreshIPv6OnlineLocked(mac, e, now) {
				changed = true
			}
			continue
		}
		if owners[ip] != mac || ports[mac] == -1 {
			continue
		}
		pm := present[mac]
		if pm == nil {
			pm = make(map[string]struct{})
			present[mac] = pm
		}
		pm[ip] = struct{}{}
		if t.observeIPv4Locked(mac, ip, e, now, true) {
			changed = true
		}
	}

	// 成功读到的空表可以确认缺失。仅有其他接口或 IPv6 的非空切片不能撤回 IPv4。
	if sawIPv4 || len(es) == 0 {
		for key := range t.expired {
			if _, exists := present[key.mac][key.ip]; !exists {
				delete(t.expired, key)
			}
		}
		for m, cs := range t.cands {
			pm := present[m]
			removed := false
			for cip, c := range cs {
				if _, ok := pm[cip]; !ok {
					t.withdrawIPv4Locked(m, cip, c, now)
					delete(cs, cip)
					removed = true
				}
			}
			if len(cs) == 0 {
				delete(t.cands, m)
				continue
			}
			if removed {
				if d := t.devs[m]; d != nil {
					if best := pickIP(cs); d.syncMainIP(best, now) {
						changed = true
					}
				}
			}
		}
		// 冲突中原持有者也需新的确认。清空来源，不删除该 IPv4 的确认时间。
		for ip, prior := range t.withdrawn {
			if owner, ok := owners[ip]; ok && owner == "" && prior.mac != "" {
				prior.mac = ""
				t.withdrawn[ip] = prior
				changed = true
			}
		}
		// 备用地址已经重选。无剩余候选的设备保留身份，撤销旧地址。
		// DELNEIGH 或接口重建可能已经清空候选，不能只遍历 cands。
		for mac, d := range t.devs {
			if d.IP != "" && len(t.cands[mac]) == 0 {
				d.clearAddress(now)
				changed = true
			}
		}
	}
	return changed, true
}

// EvictOffline 离线检查(每 30 秒一次; 语义 = hotspotd 主循环
// R-13: now - last_seen > OfflineThreshold 的设备移出)。返回移出数量。
func (t *Table) EvictOffline(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for mac, d := range t.devs {
		if now.Sub(d.lastActivity) > OfflineThreshold {
			t.retireLocked(mac)
			n++
		}
	}
	return n
}

// PendingDue 找一个该派发异步解析的 pending 设备(对齐 process_pending_mdns:
// 挂 pending >= 1 秒、取最老的; 一次只派一个)。返回 (mac, ip, ok)。
func (t *Table) PendingDue(now time.Time) (string, string, bool) {
	job, ok := t.PendingResolution(now)
	return job.MAC, job.IP, ok
}

// Resolution 是一次派发的快照。持有设备实例以识别同一 MAC、同一 IP 断开后的重连。
// 异步使用者应将完整快照交给 CommitResolution，不在锁外读取设备字段。
type Resolution struct {
	MAC, IP string
	entry   *device
	epoch   uint64
	since   time.Time
}

// 清除备注后，即便仅剩 IPv6 续期也能按 MAC 查被动识别、DHCP 和缓存。
// 此时 IP 必须为空，不能对已收回的地址发起 mDNS 查询。
func (t *Table) canResolveLocked(d *device) bool {
	if d.IP == "" {
		return d.reResolveForce
	}
	_, present := t.cands[d.MAC][d.IP]
	return present
}

// PendingResolution 返回已等待足够久的最老请求。挑选与读取代次在同一把锁内。
func (t *Table) PendingResolution(now time.Time) (Resolution, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	quiet := t.Quiet != nil && t.Quiet()
	var job Resolution
	for m, d := range t.devs {
		if !t.canResolveLocked(d) || !d.isPending() || now.Sub(d.lastActivity) > OfflineThreshold {
			continue
		}
		if quiet && d.initialResolved && !d.reResolveForce {
			// 息屏静默期停非首次重查, 撤销排队恢复慢拍且不消耗重试配额
			d.pendingSince = time.Time{}
			continue
		}
		if now.Sub(d.pendingSince) < PendingBreathingRoom {
			continue
		}
		if job.entry == nil || d.pendingSince.Before(job.since) {
			job = Resolution{MAC: m, IP: d.IP, entry: d, epoch: d.bindingEpoch, since: d.pendingSince}
		}
	}
	return job, job.entry != nil
}

// HasPending 表里是否还有 pending 设备(还没解析出名字的)。
// v5.32 T4: 写者主循环用它判断「有待解析的名字」→ 保持 200ms 快拍。
func (t *Table) HasPending() bool {
	return t.HasPendingAt(time.Time{})
}

// HasPendingAt 与派发使用相同的离线阈值，等待下一次清扫时不必维持快拍。
// 零值时间仅查询是否挂起，保留 HasPending 的语义。
func (t *Table) HasPendingAt(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	quiet := t.Quiet != nil && t.Quiet()
	for _, d := range t.devs {
		if !t.canResolveLocked(d) || !d.isPending() || now.Sub(d.lastActivity) > OfflineThreshold {
			continue
		}
		if quiet && d.initialResolved && !d.reResolveForce {
			continue
		}
		return true
	}
	return false
}

// CommitResolution 校验归属后再回填，返回展示是否有变化和结果是否被接纳。
// 旧请求不得动新请求的计时、重试额度或缓存。相同的合法结果仍可刷新缓存。
func (t *Table) CommitResolution(job Resolution, hostname, src string, now time.Time) (changed, accepted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	d := t.devs[job.MAC]
	if d == nil || !t.canResolveLocked(d) || d != job.entry || d.IP != job.IP || d.bindingEpoch != job.epoch ||
		!d.isPending() || d.pendingSince != job.since || now.Sub(d.lastActivity) > OfflineThreshold {
		return false, false
	}
	return d.applyResolutionLocked(hostname, src, now)
}

// ApplyResolution 仅同步回填。异步回填必须用 CommitResolution。名字级别 / 取值由调用方
// (devname)保证与本表语义一致(manual/dhcp/mdns/cache-*/oui/mac)。
func (t *Table) ApplyResolution(mac, hostname, src string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := normMAC(mac)
	d := t.devs[m]
	if d == nil {
		return false
	}
	changed, _ := d.applyResolutionLocked(hostname, src, now)
	return changed
}

func (d *device) applyResolutionLocked(hostname, src string, now time.Time) (bool, bool) {
	wasInitial := !d.initialResolved
	wasForce := d.reResolveForce
	if hostname == "" || src == "" {
		if !wasInitial {
			d.pendingSince = time.Time{}
			d.lastResolve = now
			if !wasForce && d.resolveRetryIP == d.IP && d.resolveRetries < MaxAsyncResolveRetries {
				d.resolveRetries++
			}
		}
		return false, false // 结果为空
	}
	d.pendingSince = time.Time{}
	d.lastResolve = now
	d.initialResolved = true
	if d.resolveRetryIP == "" {
		d.resolveRetryIP = d.IP
	}
	if !wasInitial && !wasForce {
		if hostnameSrcRank(src) >= 4 {
			d.resolveRetries = 0
		} else if d.resolveRetryIP == d.IP {
			d.resolveRetries++
		}
	} else {
		d.resolveRetries = 0
		d.resolveRetryIP = d.IP
	}
	if !d.reResolveForce && hostnameSrcRank(d.HostnameSrc) >= 2 && hostnameSrcRank(src) < hostnameSrcRank(d.HostnameSrc) {
		return false, false // 重解析不降级已有有效主机名
	}
	d.reResolveForce = false
	changed := d.Hostname != hostname || d.HostnameSrc != src
	d.Hostname, d.HostnameSrc = hostname, src
	return changed, true
}

// StatsOwners 保存一次流量采样时的地址归属，不序列化。引用只保留到下一次成功采样。
type StatsOwners map[string]statsOwner
type statsOwner struct {
	cached    bool
	sampledAt int64
	families  *FamilyStats
	entry     *device
	epoch     uint64
}

// SnapshotStatsOwners 在开始采样前记录实例和地址代次，防止缓存期内换址串账。
func (t *Table) SnapshotStatsOwners() StatsOwners {
	t.mu.Lock()
	defer t.mu.Unlock()
	owners := make(StatsOwners, len(t.devs))
	for mac, d := range t.devs {
		if _, ok := t.cands[mac][d.IP]; ok {
			owners[d.IP] = statsOwner{entry: d, epoch: d.bindingEpoch}
		}
	}
	return owners
}

// RenderJSON 渲染 devices.json 内容(只含在线设备; 字段与 hotspotd.c write_json
// 相同; MAC 小写; 按 MAC 排序输出 —— C 是槽位序, JSON 对象无序, 解析方不受
// 影响, 排序是为了「内容没变不写」的去抖比对确定)。stats 按 IP 填 rx/tx
// (对齐 C 的 update_traffic_stats 匹配方式), blacklist 命中 → status=blocked。
func (t *Table) RenderJSON(stats map[string][2]int64, blacklist map[string]bool) []byte {
	return t.RenderBoundJSON(stats, blacklist, nil)
}

// RenderBoundJSON 仅在归属未变时回放缓存。同步调用者传 nil 时直接使用给定统计。
func (t *Table) RenderBoundJSON(stats map[string][2]int64, blacklist map[string]bool, owners StatsOwners) []byte {
	return t.renderJSON(stats, blacklist, owners, false)
}

// RenderObservedJSON 供看门狗写盘。首次采样失败或设备换址后无法复用旧样本时，
// 仍发布设备信息，但省略未知计数，避免下游将其当成真实的零点。
func (t *Table) RenderObservedJSON(stats map[string][2]int64, blacklist map[string]bool, owners StatsOwners) []byte {
	return t.renderJSON(stats, blacklist, owners, true)
}

// RenderObservedSnapshot 让权威表和三列派生表在同一次加锁期间取值。
// 在两次独立读取之间转租地址会使发布完成的两份文件也指向不同的设备。
func (t *Table) RenderObservedSnapshot(stats map[string][2]int64, blacklist map[string]bool, owners StatsOwners) ([]byte, []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.renderJSONLocked(stats, blacklist, owners, true), t.renderFlatLocked()
}

func (t *Table) renderJSON(stats map[string][2]int64, blacklist map[string]bool, owners StatsOwners, observed bool) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.renderJSONLocked(stats, blacklist, owners, observed)
}

func (t *Table) renderJSONLocked(stats map[string][2]int64, blacklist map[string]bool, owners StatsOwners, observed bool) []byte {
	type unmeasured struct {
		observedDevice
		RX *int64 `json:"rx_bytes,omitempty"`
		TX *int64 `json:"tx_bytes,omitempty"`
	}
	out := make(map[string]any, len(t.devs))
	for mac, d := range t.devs {
		c := d.Device
		candidate, present := t.cands[mac][c.IP]
		if observed {
			c.IPv4Generation, c.IPv4IfIndex = d.bindingEpoch+1, t.ifIndex
			if d.Iface != t.iface {
				for idx, name := range t.peers {
					if d.Iface == name {
						c.IPv4IfIndex = idx
						break
					}
				}
			}
			c.IPv4Session, c.IPv4Withdrawn = t.addressSession, !present
			if present {
				c.IPv4Confirmed = candidate.lastEvent.Unix()
			}
		}
		owner := owners[c.IP]
		sameOwner := owner.entry == d && owner.epoch == d.bindingEpoch
		if blacklist[mac] {
			c.Status = "blocked"
		} else {
			c.Status = "allowed"
		}
		if s, ok := stats[c.IP]; ok && present && (sameOwner || !observed && owners == nil) {
			c.RXBytes, c.TXBytes = s[0], s[1]
		} else if observed {
			out[mac] = unmeasured{observedDevice: d.observation(c, statsOwner{})}
			continue
		}
		if observed {
			out[mac] = d.observation(c, owner)
		} else {
			out[mac] = c
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // C 的 hnc_json_escape 不转义 <>&, 保持一致
	if err := enc.Encode(out); err != nil {
		return []byte("{}")
	}
	b := buf.Bytes()
	return b[:len(b)-1] // Encoder 会补一个换行, 去掉(C 的输出没有)
}

// SnapshotLastSeen 仅复制在线表已有的观测时间，不把计数刷新和改名当成活跃。
func (t *Table) SnapshotLastSeen() map[string]int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]int64, len(t.devs))
	for mac, d := range t.devs {
		out[mac] = d.LastSeen
	}
	return out
}

// SnapshotMACIP 返回设备展示的地址，包括等待完整快照复核的旧地址。
func (t *Table) SnapshotMACIP() map[string]string {
	return t.snapshotMACIP(false)
}

// SnapshotStatsMACIP 仅返回仍有候选的地址，供统计聚合双栈字节。
func (t *Table) SnapshotStatsMACIP() map[string]string {
	return t.snapshotMACIP(true)
}

func (t *Table) snapshotMACIP(forStats bool) map[string]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]string, len(t.devs))
	for mac, d := range t.devs {
		if _, present := t.cands[mac][d.IP]; mac != "" && d.IP != "" && (!forStats || present) {
			out[mac] = d.IP
		}
	}
	return out
}

// RenderFlat 渲染三列纯文本 "<mac>\t<ipv4>\t<iface>\n"(按 MAC 字典序排序, 过滤非法控制字符),
// 供 Shell 脚本经 read 零正则高速读取。
func (t *Table) RenderFlat() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.renderFlatLocked()
}

func (t *Table) renderFlatLocked() []byte {
	if len(t.devs) == 0 {
		return nil
	}
	macs := make([]string, 0, len(t.devs))
	for mac := range t.devs {
		macs = append(macs, mac)
	}
	sort.Strings(macs)
	var buf bytes.Buffer
	for _, mac := range macs {
		d := t.devs[mac]
		cm := sanitizeFlatField(mac)
		cip := sanitizeFlatField(d.IP)
		cif := sanitizeFlatField(d.Iface)
		if cm == "" || cip == "" {
			continue
		}
		buf.WriteString(cm)
		buf.WriteByte('\t')
		buf.WriteString(cip)
		buf.WriteByte('\t')
		buf.WriteString(cif)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func sanitizeFlatField(s string) string {
	return strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

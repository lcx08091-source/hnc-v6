// phone_usage.go — 本月流量 / 本机与热点用量(手机自身的月度流量, 按网络、按卡、按"谁用的"拆分)
//
// 数据源: /proc/net/dev(每 60 秒一次 + 停机时一次), 对每个接口的累计 rx/tx 做差分。
// 与 app_usage.go(conntrack, 只看热点客户端)不同, 这里看的是整机网卡计数 ——
// 和运营商计费最接近的口径。
//
// 接口分类(puClassifyIface):
//   - cell    蜂窝: rmnet_data* / rmnetN / ccmni* / seth_lte* / sipa_eth* / wwan*(iface_patterns.go)
//             不计: v4-rmnet*(clat 464xlat 的 IPv4 虚拟口, 其流量翻译成 IPv6 后
//             还会再过一次 rmnet_data*, 两边都计就翻倍 —— 统一只计底层 rmnet_data*,
//             它也正是运营商实际计费的 IPv6 字节), r_rmnet*(反向 rmnet, IMS/WFC),
//             rmnet_ipa* / rmnet_mhi* / rmnet_usb*(高通物理聚合口, 是所有
//             rmnet_data* 之和, 计了会重复)。
//   - wifi    Wi-Fi 客户端(STA): wlan0 且不是当前热点口。
//   - hotspot 热点口: 与 /api/live 同源的 currentHotspotIface()(hnc_state →
//             iface.cache → rules.json); 取不到时按 ap* / softap* / swlan* 命名兜底。
//   - 其他(lo / dummy / tun* / ifb* / p2p* / wlan1+ 等)忽略。
//
// 计数器复位: 本次值 < 上次值(重启 / 接口重建)或 ifindex 变了 → 视为复位, 增量 = 本次值。
// 进程重启: 上次计数器连同 boot_id 存在 run/phone_usage_state.json; 同一次开机
// 续上差分, 换了 boot_id(手机重启)则把开机以来的计数全算作增量(开机→httpd 起来
// 之间的流量不丢); 从未有过状态文件(首次安装)只建基线, 不把历史计数算进今天。
// run/ 常为 tmpfs。data/phone_usage_boot.json 仅在启动、告警或写入失败恢复时更新。
//
// 本机 vs 热点(近似, 见 puSplitLocal):
//   热点字节 = 热点口字节, 存为"客户端视角": hotspot[0]=客户端下载(=热点口 tx),
//   hotspot[1]=客户端上传(=热点口 rx)。热点流量走上游出去, 所以
//     本机蜂窝 ≈ 蜂窝 − 热点(当上游是蜂窝), 本机 Wi-Fi ≈ Wi-Fi − 热点(当上游是 Wi-Fi),
//   逐方向相减, 小于 0 截为 0。误差来源(都会让"本机"略偏小): 热点口计数含以太网
//   帧头(约 1-3%)、客户端访问手机本身(DNS / WebUI)不走上游、clat 的 v4→v6 包头差。
//   上游判定: `ip route get 1.1.1.1` 的出口(root 无 fwmark 走默认网络), 再用本轮增量
//   交叉校验(路由说 Wi-Fi 但 Wi-Fi 增量远小于热点增量、蜂窝却够 → 改判蜂窝), 见
//   puResolveUpstream。
//   v5.20.1: 手机开 VPN 时 `ip route get` 是 tun0 —— 改为优先用 iface_detect.json 的
//   tethering 上游(phone_usage_upstream.go); tun* 不计数, 本机经 VPN 的字节计在物理口上。
//
// 按卡归属: 默认卡最长缓存 5 分钟，双卡有新增蜂窝流量或路由变化时提前复核。
// 无法确认归属的过渡段保留在原始未知桶，报表、告警和校准共用同一份归属证据。
//
// 存储(跨月历史账单迁出 32M tmpfs 至 data/, 兼容回退读旧 run/ 并平滑迁移):
//   data/phone_usage.YYYYMMDD.json  一天一个, 保留 400 天(兼容回退读旧 run/phone_usage.YYYYMMDD.json)
//   run/phone_usage_state.json      上次计数器 + boot_id + 已发告警(去重)
//   data/phone_usage_config.json    计费日 / 每卡套餐 / 预警百分比(独立文件,
//                                   与 alerts_config.json 同款; 不写 rules.json,
//                                   避免和 shell 侧 json_set.sh 抢同一文件)
//
// API:
//   GET /api/phone_usage?period=cycle|month|today|7d|30d   (默认 cycle)
//   action phone_usage_set {billing_day, plan_sim1_gb, plan_sim2_gb, warn_percent}
//     全部可选, 只改传了的; 数值以字符串传(与其他 action 一致)。
// 告警: 某卡本计费周期用量跨过 warn_percent 或 100% 套餐 → 往 run/alerts.jsonl 追加
// 一条 kind="phone_quota"(每卡每档每周期一次)。同轮成功写入后只发送一个配额通知信号。

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"log"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hnc.io/dpid/alert"
	"hnc.io/dpid/notify"
	"hnc.io/dpid/runfs"
	"hnc.io/dpid/tzlocal"
)

const (
	puEvery        = 60 * time.Second
	puCoverageGap  = 10 * time.Minute // 允许 power_sched 的 300 秒低频采样
	puSimRefresh   = 5 * time.Minute
	puKeepDays     = 400
	puUnknownSIM   = "蜂窝(未知卡)"
	puManualKey    = "0|补采待核验"
	puAlertKind    = "phone_quota"
	puGiB          = 1024 * 1024 * 1024
	puDefaultWarn  = 80
	puMaxPlanGB    = 100000
	puClassCell    = "cell"
	puClassWifi    = "wifi"
	puClassHotspot = "hotspot"
)

// ─── 接口分类 ─────────────────────────────────────────────────────

// v5.20: 蜂窝 / AP 名字表统一到 iface_patterns.go(与 bin/hnc_iface.sh 同一份),
// 补上展锐 sipa_ethN / seth_*N 与 Android 12+ 双频桥接 ap_br_*。
var (
	puCellRE = hncCellIfaceRE
	puAPRE   = hncAPIfaceRE
)

// puClassifyIface 返回 cell / wifi / hotspot / ""(忽略)。hotspotIface 为当前热点口(可空)。
func puClassifyIface(name, hotspotIface string) string {
	if name == "" {
		return ""
	}
	if hotspotIface != "" && name == hotspotIface {
		return puClassHotspot
	}
	if hotspotIface == "" && puAPRE.MatchString(name) {
		return puClassHotspot
	}
	if name == "wlan0" {
		return puClassWifi
	}
	if puCellRE.MatchString(name) {
		return puClassCell
	}
	return ""
}

// ─── /proc/net/dev 解析与差分 ─────────────────────────────────────

// puParseNetDev 解析 /proc/net/dev → iface → [rx_bytes, tx_bytes]
func puParseNetDev(b []byte) map[string][2]uint64 {
	out, _ := puNetDevSnapshot(b)
	return out
}

// 诊断只取可读的接口。计费必须同时核对整帧，残行或空表不能当成接口消失。
func puNetDevSnapshot(b []byte) (map[string][2]uint64, bool) {
	complete := true
	out := map[string][2]uint64{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	// 短读数无需每次都申请完整的 4 KiB 扫描缓冲，保留长行原有限制。
	sc.Buffer(make([]byte, 0, min(len(b)+1, 4096)), bufio.MaxScanTokenSize)
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, ':')
		if i < 0 {
			if strings.TrimSpace(line) != "" && !strings.Contains(line, "|") {
				complete = false
			}
			continue
		}
		name := strings.TrimSpace(line[:i])
		f := strings.Fields(line[i+1:])
		if name == "" || len(f) < 9 {
			complete = false
			continue
		}
		rx, e1 := strconv.ParseUint(f[0], 10, 64)
		tx, e2 := strconv.ParseUint(f[8], 10, 64)
		if e1 != nil || e2 != nil {
			complete = false
			continue
		}
		// 只读诊断可以显示已读到的两个字段。计费还须确认 tx 后有包数列，
		// 避免把截在 tx 数字中间的前缀误判为计数器复位。重名接口也不能覆盖基线。
		if _, duplicate := out[name]; duplicate || len(f) < 10 {
			complete = false
		} else if _, err := strconv.ParseUint(f[9], 10, 64); err != nil {
			complete = false
		}
		out[name] = [2]uint64{rx, tx}
	}
	return out, complete && sc.Err() == nil && len(out) > 0
}

// puCtr 一个接口上次看到的计数器
type puCtr struct {
	MissingAt   int64  `json:"missing_at,omitempty"`
	Ifindex     int    `json:"ifindex,omitempty"`
	Rx          uint64 `json:"rx"`
	Tx          uint64 `json:"tx"`
	CellAt      int64  `json:"cell_at,omitempty"`
	CellSlot    int    `json:"cell_slot,omitempty"`
	CellSubID   int    `json:"cell_sub_id,omitempty"`
	CellChanged bool   `json:"cell_changed,omitempty"`
}

// puCounterDelta 计数器差分: 变小视为复位(重启/接口重建), 增量 = 当前值
func puCounterDelta(prev, cur uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return cur
}

// puStepCounters 纯函数: 上次计数器 + 本次读数 → 各接口增量 + 新的"上次"。
// baseline=true 表示 prev 可信(已建基线): prev 里没有的接口是新出现的, 全部字节算增量;
// baseline=false 只建基线, 不产生增量。
func puStepCounters(prev map[string]puCtr, cur map[string]puCtr, baseline bool) (map[string][2]uint64, map[string]puCtr) {
	deltas := map[string][2]uint64{}
	next := make(map[string]puCtr, len(cur))
	for name, c := range cur {
		next[name] = c
		if !baseline {
			continue
		}
		p := prev[name] // 新出现的接口从零算起。
		if p.Ifindex != 0 && c.Ifindex != 0 && p.Ifindex != c.Ifindex {
			p = puCtr{} // 同名重建，两方向都从零算起。
		}
		d := [2]uint64{puCounterDelta(p.Rx, c.Rx), puCounterDelta(p.Tx, c.Tx)}
		if d != ([2]uint64{}) {
			deltas[name] = d
		}
	}
	return deltas, next
}

// ─── 本机 / 热点拆分 ──────────────────────────────────────────────

func puSub(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return 0
}

func puAdd2(a *[2]uint64, b [2]uint64) {
	a[0] += b[0]
	a[1] += b[1]
}

func puBytes(v [2]uint64) uint64 { return v[0] + v[1] }

func puAddEntry(m map[string][2]uint64, k string, delta [2]uint64) {
	v := m[k]
	puAdd2(&v, delta)
	m[k] = v
}

// 路由已知时，只有另一个上游独自满足热点流量的 80% 才纠正。
// 路由未知时取增量大的一边，没发生热点流量或没有候选则不猜。
func puResolveUpstream(routeClass string, cell, wifi, hs uint64) string {
	enough := func(v uint64) bool { return v*10 >= hs*8 }
	switch routeClass {
	case puClassCell:
		if !enough(cell) && enough(wifi) {
			return puClassWifi
		}
	case puClassWifi:
		if !enough(wifi) && enough(cell) {
			return puClassCell
		}
	default:
		if hs == 0 || cell == 0 && wifi == 0 {
			return ""
		}
		if cell >= wifi {
			return puClassCell
		}
		return puClassWifi
	}
	return routeClass
}

// puSplitLocal 本机 = 上游总量 − 热点(客户端视角 [下载, 上传] 对应上游 [rx, tx]),
// 逐方向截 0。upstream 不是本类别时原样返回(热点没走这条路)。
func puSplitLocal(total [2]uint64, hsClient [2]uint64, isUpstream bool) [2]uint64 {
	if !isUpstream {
		return total
	}
	return [2]uint64{puSub(total[0], hsClient[0]), puSub(total[1], hsClient[1])}
}

// ─── 按天存储 ─────────────────────────────────────────────────────

// 同一小时内的未知蜂窝量保留覆盖区间，跨小时的差分不得缩短到最后一分钟。
type puPendingCell struct {
	From  int64  `json:"from"`
	Until int64  `json:"until"`
	Bytes uint64 `json:"bytes"`
}

type puHour struct {
	Manual    puPendingCell  `json:"manual_cell,omitzero"`
	Pending   *puPendingCell `json:"pending_cell,omitempty"`
	Cell      [2]uint64      `json:"cell"`
	Wifi      [2]uint64      `json:"wifi"`
	Hotspot   [2]uint64      `json:"hotspot"`
	Local     [2]uint64      `json:"local"`
	LocalCell [2]uint64      `json:"local_cell"`
	LocalWifi [2]uint64      `json:"local_wifi"`
}

// 系统按订阅累计，本机按物理槽累计。只记发生过流量的槽号和订阅号，不保存卡号。
type puCellBinding struct {
	Slot  int `json:"slot"`
	SubID int `json:"sub_id"`
}

func (b puCellBinding) conflicts(sim puSIM) bool {
	return b.Slot > 0 && sim.Slot > 0 && b.Slot != sim.Slot ||
		b.SubID > 0 && sim.SubID > 0 && b.SubID != sim.SubID
}

func puSlotChanges(days []*puDay, present map[int]puSIM) map[int]bool {
	bySlot, bySub := puSlotOwners{}, puSlotOwners{}
	for _, d := range days {
		for _, b := range d.CellBindings {
			bySlot.claim(b.Slot, b.SubID)
			bySub.claim(b.SubID, b.Slot)
		}
	}
	for slot, sim := range present {
		if sim.SubID > 0 {
			bySlot.claim(slot, sim.SubID)
			bySub.claim(sim.SubID, slot)
		}
	}
	changed := map[int]bool{}
	for slot, subID := range bySlot {
		if subID == 0 || bySub[subID] == 0 {
			changed[slot] = true
		}
	}
	return changed
}

// 同轮其他接口可能已连续采样。只有迟到的这部分差分不能精确分期。
type puCellGap struct {
	From  int64     `json:"from"`
	Until int64     `json:"until"`
	Key   string    `json:"key"`
	Bytes [2]uint64 `json:"bytes"`
}

// puDay 一天的累计。所有 [2]uint64 都是 [rx, tx](hotspot 是客户端视角 [下载, 上传])。
type puDay struct {
	Manual            puCellBinding        `json:"manual_slot,omitzero"`
	ManualChecks      []int                `json:"manual_checks,omitempty"` // 每批补采核验后的槽位，0 表示仍无法归属
	LedgerID          string               `json:"ledger_id,omitempty"`
	CellBindings      []puCellBinding      `json:"cell_bindings,omitempty"`
	HistoryIncomplete bool                 `json:"history_incomplete,omitempty"`
	DayStart          int64                `json:"day_start,omitempty"`
	DayEnd            int64                `json:"day_end,omitempty"`
	DateUncertain     bool                 `json:"date_uncertain,omitempty"`
	CellGaps          []puCellGap          `json:"cell_gaps,omitempty"`
	ConfirmedCell     map[string][2]uint64 `json:"confirmed_cell,omitempty"` // 同日可独立确认的增量
	Version           int                  `json:"version,omitempty"`
	Checkpoint        int64                `json:"checkpoint,omitempty"` // 与当次已提交计数一致，防止重放更旧的恢复副本
	// 旧版曾把未知桶写入默认卡，保留当时的去向与转入量，用于还原校准基数。
	MergedSlot  int                  `json:"merged_slot,omitempty"`
	MergedBytes uint64               `json:"merged_bytes,omitempty"`
	Date        string               `json:"date"`                  // YYYYMMDD 本地
	Cell        map[string][2]uint64 `json:"cell"`                  // "<slot>|<carrier>" → 蜂窝总量(含热点)
	Wifi        [2]uint64            `json:"wifi"`                  // Wi-Fi 客户端总量(含热点)
	Hotspot     [2]uint64            `json:"hotspot"`               // 热点客户端合计
	LocalCell   [2]uint64            `json:"local_cell"`            // 本机蜂窝(近似)
	LocalWifi   [2]uint64            `json:"local_wifi"`            // 本机 Wi-Fi(近似)
	LocalSIM    map[string][2]uint64 `json:"local_cell_by_sim"`     // 本机蜂窝按卡
	HsVia       map[string][2]uint64 `json:"hotspot_via,omitempty"` // 热点走的上游 cell/wifi/unknown
	Hours       map[string]*puHour   `json:"hours,omitempty"`       // "0".."23"
}

func newPuDay(date string) *puDay {
	return &puDay{Version: 1, Date: date, Cell: map[string][2]uint64{}, LocalSIM: map[string][2]uint64{},
		HsVia: map[string][2]uint64{}, Hours: map[string]*puHour{}}
}

func (d *puDay) normalize(date string) {
	d.Date = date
	if d.Cell == nil {
		d.Cell = map[string][2]uint64{}
	}
	if d.LocalSIM == nil {
		d.LocalSIM = map[string][2]uint64{}
	}
	if d.HsVia == nil {
		d.HsVia = map[string][2]uint64{}
	}
	if d.Hours == nil {
		d.Hours = map[string]*puHour{}
	}
}

func (d *puDay) clone() *puDay {
	x := *d
	x.ConfirmedCell = maps.Clone(d.ConfirmedCell)
	x.CellBindings = slices.Clone(d.CellBindings)
	x.ManualChecks = slices.Clone(d.ManualChecks)
	x.CellGaps = slices.Clone(d.CellGaps)
	x.Cell, x.LocalSIM, x.HsVia = maps.Clone(d.Cell), maps.Clone(d.LocalSIM), maps.Clone(d.HsVia)
	x.Hours = make(map[string]*puHour, len(d.Hours))
	for k, h := range d.Hours {
		if h != nil {
			v := *h
			// 查询与落盘释放 e.mu 后继续读快照，不能共享采样端正累加的待确认区间。
			if h.Pending != nil {
				window := *h.Pending
				v.Pending = &window
			}
			x.Hours[k] = &v
		}
	}
	return &x
}

func puDayPath(hncDir, date string) string {
	return filepath.Join(hncDir, "data", "phone_usage."+date+".json")
}

func puLegacyDayPath(hncDir, date string) string {
	return filepath.Join(hncDir, "run", "phone_usage."+date+".json")
}

func puDecodeDay(b []byte, date string) *puDay {
	var d *puDay
	if json.Unmarshal(b, &d) != nil || d == nil || (d.Date != "" && d.Date != date) {
		return nil
	}
	d.normalize(date)
	return d
}

// 返回日账与是否已存在。缺文件才建立空日账。不可读、损坏或串日时
// 返回 nil，禁止覆盖原文件或回退到可能更旧的 run 副本。
func puLoadDay(hncDir, date string) (*puDay, bool) {
	for _, p := range []string{puDayPath(hncDir, date), puLegacyDayPath(hncDir, date)} {
		b, err := os.ReadFile(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, false
		}
		d := puDecodeDay(b, date)
		return d, d != nil
	}
	return newPuDay(date), false
}

// 日账和待重试快照共用写入、同步及回收，只清理自己成功创建的临时文件。
func puWriteAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return runfs.WriteAtomic(path, b, 0o644, false)
}

func puSaveDay(hncDir string, d *puDay) error {
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return puWriteAtomic(puDayPath(hncDir, d.Date), b)
}

func puIsAllDigits8(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < 8; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// puMigrateLegacyRunDays 平滑迁移旧版残留在 run/(32M tmpfs)下的 phone_usage.YYYYMMDD.json 至 data/。
func puMigrateLegacyRunDays(hncDir, cutDate string) {
	if hncDir == "" {
		return
	}
	runDir := filepath.Join(hncDir, "run")
	ents, err := os.ReadDir(runDir)
	if err != nil || len(ents) == 0 {
		return
	}
	dataDir := filepath.Join(hncDir, "data")
	_ = os.MkdirAll(dataDir, 0o755)
	for _, en := range ents {
		if en.IsDir() {
			continue
		}
		n := en.Name()
		if !strings.HasPrefix(n, "phone_usage.") || !strings.HasSuffix(n, ".json") {
			continue
		}
		date := strings.TrimSuffix(strings.TrimPrefix(n, "phone_usage."), ".json")
		if !puIsAllDigits8(date) {
			continue
		}
		src := filepath.Join(runDir, n)
		if cutDate != "" && date < cutDate {
			_ = os.Remove(src)
			continue
		}
		dst := filepath.Join(dataDir, n)
		if dstBytes, err := os.ReadFile(dst); !os.IsNotExist(err) {
			if err == nil && puDecodeDay(dstBytes, date) != nil {
				_ = os.Remove(src)
			}
			continue
		}
		srcBytes, err := os.ReadFile(src)
		if err != nil || puDecodeDay(srcBytes, date) == nil {
			continue
		}
		if puWriteAtomic(dst, srcBytes) == nil {
			_ = os.Remove(src)
		}
	}
}

// ─── 配置 ─────────────────────────────────────────────────────────

// puAnchorCut 只记录录入当日的原始分界。早于该日的完整账单在计算
// 增量时一并扣除，即使之后才查到卡槽，也不会追收录入前的流量。
type puAnchorCut struct {
	ManualCheck int    `json:"manual_check,omitempty"`
	ManualBytes uint64 `json:"manual_bytes,omitempty"`
	LedgerID    string `json:"ledger_id,omitempty"`
	At          int64  `json:"at"`
	Date        string `json:"date"`
	Assigned    uint64 `json:"assigned"`
	Unknown     uint64 `json:"unknown,omitempty"`
	Merged      uint64 `json:"merged,omitempty"`
}

type puConfig struct {
	AnchorCut    map[string]puAnchorCut `json:"anchor_cut,omitempty"`
	BillingDay   int                    `json:"billing_day"`              // 1-28
	PlanGB       map[string]float64     `json:"plan_gb"`                  // "1"/"2" -> GB(0 = 无套餐)
	AnchorGB     map[string]float64     `json:"anchor_gb,omitempty"`      // v5.38.0: 运营商掌厅手动校准锚点 GB
	AnchorBase   map[string]uint64      `json:"anchor_base,omitempty"`    // v5.38.0: 设置校准锚点时的 HNC 周期累计基准字节
	AnchorNsBase map[string]uint64      `json:"anchor_ns_base,omitempty"` // 兼容旧配置保存的系统周期基准。重新录入只使用 AnchorAt 后的窗口。
	AnchorAt     map[string]int64       `json:"anchor_at,omitempty"`      // v6.1.0: 设置校准锚点时的 Unix 秒时间戳
	AnchorCycle  string                 `json:"anchor_cycle,omitempty"`   // YYYYMMDD
	WarnPercent  int                    `json:"warn_percent"`             // 1-100
	UseNetstats  string                 `json:"use_netstats,omitempty"`   // v5.21: auto|prefer|off(stats_calibration.go)
}

func puConfigPath(hncDir string) string {
	return filepath.Join(hncDir, "data", "phone_usage_config.json")
}

func puDefaultConfig() puConfig {
	return puConfig{BillingDay: 1, PlanGB: map[string]float64{"1": 0, "2": 0}, WarnPercent: puDefaultWarn}
}

// 与 encoding/json 的结构体匹配规则一致。旧版大小写变体不能在清除校准后
// 作为扩展字段写回，否则下一次读取会再次加载已经清除的值。
func phoneConfigField(key string) string {
	for _, name := range [...]string{"billing_day", "plan_gb", "anchor_gb", "anchor_base", "anchor_ns_base", "anchor_at", "anchor_cut", "anchor_cycle", "warn_percent", "use_netstats"} {
		if strings.EqualFold(key, name) {
			return name
		}
	}
	return ""
}

// RC2 在只改提醒时也会把原字段和规范字段一起写回。套餐有两个为零的
// 默认槽位，校准则要区分缺失与显式零。字节基线不能经 float64 比较。
func samePhoneField(name string, a, b json.RawMessage) bool {
	if bytes.Equal(a, b) {
		return true
	}
	if name == "plan_gb" || name == "anchor_gb" {
		var x, y map[string]float64
		if name == "plan_gb" {
			x, y = puDefaultConfig().PlanGB, puDefaultConfig().PlanGB
		}
		return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && (x == nil) == (y == nil) && maps.Equal(x, y)
	}
	x, y := jsontext.Value(a).Clone(), jsontext.Value(b).Clone()
	order := jsontext.ReorderRawObjects(true)
	return x.Format(order) == nil && y.Format(order) == nil && bytes.Equal(x, y)
}

// 备份、读取和局部修改共用同一份定义，缺字段才使用默认值。
// 字段损坏时返回错误，不能把一整份套餐和校准锚点都清空。
func decodePhoneConfig(raw []byte) (puConfig, map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	bad := func(key string) (puConfig, map[string]json.RawMessage, error) {
		return puConfig{}, nil, fmt.Errorf("本机流量配置字段无效 %s", key)
	}
	if jsonv2.Unmarshal(raw, &fields) != nil || fields == nil || !validBillingDayKey(fields) {
		return bad("root")
	}
	for key, value := range fields {
		name := phoneConfigField(key)
		if name == "" || name == key {
			continue
		}
		if old, exists := fields[name]; exists {
			if !samePhoneField(name, old, value) {
				return bad(name)
			}
		} else {
			fields[name] = value
		}
		delete(fields, key)
	}
	if day, exists := fields["billing_day"]; exists {
		var v any
		if json.Unmarshal(day, &v) != nil {
			return bad("billing_day")
		}
		n := checkedBillingDay(v, 28)
		if n == 0 {
			return bad("billing_day")
		}
		// 旧文件可能使用数字字符串，按相同的整数口径读入。
		if string(day) != strconv.Itoa(n) {
			fields["billing_day"] = json.RawMessage(strconv.Itoa(n))
			var err error
			raw, err = json.Marshal(fields)
			if err != nil {
				return puConfig{}, nil, err
			}
		}
	}
	c := puDefaultConfig()
	if err := json.Unmarshal(raw, &c); err != nil {
		return puConfig{}, nil, err
	}
	if c.WarnPercent < 1 || c.WarnPercent > 100 || string(fields["warn_percent"]) == "null" {
		return bad("warn_percent")
	}
	switch c.UseNetstats {
	case "", "auto", "prefer", "off":
	default:
		return bad("use_netstats")
	}
	if c.PlanGB == nil {
		c.PlanGB = puDefaultConfig().PlanGB
	}
	for _, entry := range []struct {
		key   string
		slots map[string]float64
	}{{"plan_gb", c.PlanGB}, {"anchor_gb", c.AnchorGB}} {
		for _, v := range entry.slots {
			if v < 0 || v > puMaxPlanGB {
				return bad(entry.key)
			}
		}
	}
	return c, fields, nil
}

// 采样器运行时复用设备控制器已载入的来源。首拍之前只读持久记录，不创建控制器。
func previousPhoneBillingSource(hncDir string) (string, error) {
	if e := activePhoneUsage(hncDir); e != nil && e.env.billingSource != nil {
		if source, loaded := e.env.billingSource(); loaded {
			return source, nil
		}
	}
	raw, _, err := readBackupRegular(filepath.Join(hncDir, "data", backupLocalCtlState), v6BackupMaxBodyBytes)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	previous, err := decodePolicyState(raw)
	return previous.BillingSource, err
}

// 明确设置新结算日时仍校验原套餐文件，但不依赖待替换的旧结算日来源。
func readPhoneConfig(hncDir string, explicitDay bool) (puConfig, map[string]json.RawMessage, error) {
	b, _, err := readBackupRegular(puConfigPath(hncDir), v6BackupMaxBodyBytes)
	c := puDefaultConfig()
	var fields map[string]json.RawMessage
	if err == nil {
		c, fields, err = decodePhoneConfig(b)
	}
	if err != nil && !os.IsNotExist(err) {
		return puConfig{}, nil, err
	}
	if !explicitDay && fields["billing_day"] == nil {
		previous, err := previousPhoneBillingSource(hncDir)
		if err != nil {
			return puConfig{}, nil, err
		}
		// 套餐与计费日必须来自同一份文件。已确认本次没有独立计费日，
		// 只读继承来源，避免再次打开时读到下一份配置的计费日。
		inherited, _ := inheritedBillingSnapshot(hncDir, nil, previous)
		day := inherited.day
		if day == 0 {
			return puConfig{}, nil, fmt.Errorf("无法确认原计费日")
		}
		// 仅兼容手机套餐也允许的 1 至 28 日。历史设备配额的 29 至 31 日
		// 仍按自身的月末规则执行，不能用手机套餐的缺省值覆盖。
		if day <= 28 {
			c.BillingDay = day
		}
	}
	return c, fields, nil
}

// 旧字段没有自己的结算日时仍继承 rules.json。保存其他设置不能隐式
// 改成每月 1 日，未知扩展字段必须留给原来的写者。
func encodePhoneConfig(c puConfig, old map[string]json.RawMessage, explicitDay bool) ([]byte, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	if !explicitDay && old["billing_day"] == nil {
		delete(fields, "billing_day")
	}
	for k, v := range old {
		if phoneConfigField(k) == "" {
			fields[k] = v
		}
	}
	return json.MarshalIndent(fields, "", "  ")
}

// 不可读时 BillingDay 为 0，后台对账与告警均暂停。
func puLoadConfig(hncDir string) puConfig {
	c, _, err := readPhoneConfig(hncDir, false)
	if err != nil {
		return puConfig{}
	}
	return c
}

func (c puConfig) planBytes(slot int) uint64 {
	gb := c.PlanGB[strconv.Itoa(slot)]
	if gb <= 0 {
		return 0
	}
	return uint64(math.Round(gb * puGiB))
}

// actionPhoneUsageSet 部分更新配置: 只改传了的字段, 非法值整体拒绝(不写半截)。
func actionPhoneUsageSet(hncDir string, p map[string]string) actionResp {
	return actionPhoneUsageSetAt(hncDir, p, time.Now())
}

func puCutForDay(d *puDay, slot int) (assigned, unknown uint64) {
	for key, v := range d.Cell {
		s, _ := puSplitKey(key)
		switch s {
		case slot:
			assigned += puBytes(v)
		case 0:
			unknown += puBytes(v)
		}
	}
	return
}

func puNewAnchorCut(days []*puDay, slot int, now time.Time) (cut puAnchorCut, provisional uint64) {
	cut = puAnchorCut{At: now.Unix(), Date: now.Format("20060102")}
	for _, d := range days {
		if d.Date == cut.Date {
			cut.LedgerID = d.LedgerID
			cut.Assigned, cut.Unknown = puCutForDay(d, slot)
			cut.Merged = d.MergedBytes
			if d.Manual.Slot > 0 {
				cut.ManualCheck = len(d.ManualChecks) + 1
				cut.ManualBytes = puBytes(d.Cell[puManualKey])
				if d.Manual.Slot == slot {
					provisional = cut.ManualBytes
				}
			}
			break
		}
	}
	return cut, provisional
}

// 按本轮与面板、告警相同的归并口径计算录入前用量。只改调用者刚读取的
// 配置副本。旧版没有日期分界，继续用原 AnchorBase，不能猜测录入时的用量。
func (c puConfig) alignAnchorBases(days []*puDay, target int) {
	for key, cut := range c.AnchorCut {
		slot, err := strconv.Atoi(key)
		if err != nil || slot < 1 || slot > 2 || !puIsAllDigits8(cut.Date) ||
			cut.At <= 0 || cut.At != c.AnchorAt[key] || c.AnchorBase == nil {
			continue
		}
		var base uint64
		for _, d := range days {
			// 跨过校准时刻的延迟差分只计入原始实测量。
			for _, g := range d.CellGaps {
				if g.From < cut.At && cut.At < g.Until {
					s, _ := puSplitKey(g.Key)
					if s == slot || s == 0 && target == slot {
						base += puBytes(g.Bytes)
					}
				}
			}
			// 配置备份不含日账。同名新账不能抵扣旧账的录入基数。
			if d.Date > cut.Date || d.Date == cut.Date && d.LedgerID != cut.LedgerID {
				continue
			}
			assigned, unknown, merged := cut.Assigned, cut.Unknown, cut.Merged
			if d.Date < cut.Date {
				assigned, unknown = puCutForDay(d, slot)
				merged = d.MergedBytes
			} else if cut.ManualCheck > 0 && cut.ManualCheck <= len(d.ManualChecks) {
				// 同一批可能多次校准。只移动各自录入前已补采的字节。
				if checked := d.ManualChecks[cut.ManualCheck-1]; checked > 0 {
					unknown = puSub(unknown, cut.ManualBytes)
					if checked == slot {
						assigned += cut.ManualBytes
					}
				}
			}
			// 旧账曾把未确认量写入默认卡。录入前的基数也按本次归属还原。
			if d.MergedSlot == slot {
				assigned = puSub(assigned, merged)
			}
			base += assigned
			if target == slot {
				base += unknown + merged
			}
		}
		c.AnchorBase[key] = base
	}
}

// 录入两张卡或更改账期时，同一个日期区间只读取和归并一次。
func puAnchorTotals(e *puEngine, days []*puDay, r *calResult) map[int]*puSimAgg {
	if len(days) == 0 {
		return map[int]*puSimAgg{}
	}
	p := e.simSnapshot()
	snapshot, _ := p.filterSlots(r, days)
	return p.slotTotals(days, snapshot).bySlot
}

func (c *puConfig) clearAnchor(slot string) {
	delete(c.AnchorCut, slot)
	delete(c.AnchorGB, slot)
	delete(c.AnchorBase, slot)
	delete(c.AnchorNsBase, slot)
	delete(c.AnchorAt, slot)
}

// 旧配置可能只保存过部分锚点字段，各字段按需补齐。
func puPutAnchor[T any](m *map[string]T, slot string, value T) {
	if *m == nil {
		*m = make(map[string]T)
	}
	(*m)[slot] = value
}

// 两个账期起点之间取左闭右开的整日区间。缩短账期时，被移出的日期不能借用新账期的系统证据。
func puMovedAnchorTotals(dir string, old, start time.Time, r *calResult) (map[int]*puSimAgg, error) {
	from, to := start, old
	if start.After(old) {
		from, to, r = old, start, nil
	}
	e := activePhoneUsage(dir)
	days, err := puReadDays(dir, e, from, to.Add(-time.Second))
	if err != nil {
		return nil, err
	}
	return puAnchorTotals(e, days, r), nil
}

// 仅清理新账期之前的锚点，仍生效的锚点按同一分界调整录入基数。
func puMigrateCycleAnchors(hncDir string, c *puConfig, prevCycleStr string, newCycStart, now time.Time) error {
	newCycStr := newCycStart.Format("20060102")
	if prevCycleStr == newCycStr {
		return nil
	}
	old, known := calDayTime(prevCycleStr, now.Location())
	cal := calSnapshot(hncDir).forUsage(*c, newCycStart, now)
	var moved map[int]*puSimAgg
	for i, slot := range []string{"1", "2"} {
		at := c.AnchorAt[slot]
		if _, ok := c.AnchorGB[slot]; !ok || at < newCycStart.Unix() {
			c.clearAnchor(slot)
			continue
		}
		base := c.AnchorBase[slot]
		if !known {
			// 旧版没有可用的原账期，须按每张卡自己的录入时刻截断。
			e := activePhoneUsage(hncDir)
			days, err := puReadDays(hncDir, e, newCycStart, time.Unix(at, 0).In(now.Location()))
			if err != nil {
				return err
			}
			base = puAnchorTotals(e, days, cal)[i+1].billable()
		} else if !newCycStart.Equal(old) {
			if moved == nil {
				var err error
				moved, err = puMovedAnchorTotals(hncDir, old, newCycStart, cal)
				if err != nil {
					return err
				}
			}
			diff := moved[i+1].billable()
			if newCycStart.After(old) {
				base = puSub(base, diff)
			} else {
				base += diff
			}
		}
		puPutAnchor(&c.AnchorBase, slot, base)
		delete(c.AnchorNsBase, slot)
	}
	if len(c.AnchorGB) > 0 || prevCycleStr != "" {
		c.AnchorCycle = newCycStr
	}
	return nil
}

type puConfigEdit struct {
	changed, needAnchor bool
	anchors             [2]struct {
		present, clear bool
		gb             float64
	}
}

func puParseGB(s string) (float64, bool) {
	v, err := strconv.ParseFloat(s, 64)
	return v, err == nil && v >= 0 && v <= puMaxPlanGB
}

// 校验全部输入后才能补采或迁移。缺省锚点保持原值，显式空串表示清除。
func (edit *puConfigEdit) parse(c *puConfig, p map[string]string) string {
	if v := strings.TrimSpace(p["billing_day"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 28 {
			return "billing_day must be 1-28"
		}
		c.BillingDay, edit.changed = n, true
	}
	for i, key := range []string{"plan_sim1_gb", "plan_sim2_gb"} {
		if v := strings.TrimSpace(p[key]); v != "" {
			n, ok := puParseGB(v)
			if !ok {
				return key + " must be 0-100000 (GB, 0 = no plan)"
			}
			c.PlanGB[strconv.Itoa(i+1)], edit.changed = n, true
		}
	}
	if v := strings.TrimSpace(p["warn_percent"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			return "warn_percent must be 1-100"
		}
		c.WarnPercent, edit.changed = n, true
	}
	if v := strings.ToLower(strings.TrimSpace(p["use_netstats"])); v != "" {
		switch v {
		case "auto", "prefer", "off":
			c.UseNetstats, edit.changed = v, true
		default:
			return "use_netstats must be auto|prefer|off"
		}
	}
	for i, key := range []string{"anchor_sim1_gb", "anchor_sim2_gb"} {
		v, ok := p[key]
		if !ok {
			continue
		}
		a := &edit.anchors[i]
		a.present, edit.changed = true, true
		v = strings.TrimSpace(v)
		if v == "" || v == "-1" || strings.EqualFold(v, "clear") {
			a.clear = true
			continue
		}
		a.gb, ok = puParseGB(v)
		if !ok {
			return key + " must be 0-100000 or -1 to clear"
		}
		edit.needAnchor = true
	}
	return ""
}

func (edit puConfigEdit) applyAnchors(c *puConfig, days []*puDay, totals map[int]*puSimAgg, start, now time.Time) {
	for i, a := range edit.anchors {
		if !a.present {
			continue
		}
		slot := strconv.Itoa(i + 1)
		if a.clear {
			c.clearAnchor(slot)
			continue
		}
		c.AnchorCycle = start.Format("20060102")
		puPutAnchor(&c.AnchorGB, slot, a.gb)
		cut, provisional := puNewAnchorCut(days, i+1, now)
		puPutAnchor(&c.AnchorBase, slot, totals[i+1].billable()+provisional)
		puPutAnchor(&c.AnchorAt, slot, now.Unix())
		puPutAnchor(&c.AnchorCut, slot, cut)
		// 后台 CheckedAt 仅标记任务开始，不是录入时的系统基准。
		// AnchorAt 后的系统窗口就绪前，使用刚记录的 HNC 同源差分。
		delete(c.AnchorNsBase, slot)
	}
}

func actionPhoneUsageSetAt(hncDir string, p map[string]string, now time.Time) actionResp {
	if err := checkConfigWriteTarget(hncDir); err != nil {
		return actionResp{OK: false, Error: "config_unavailable", Detail: err.Error()}
	}
	// 账期换算可能耗时。先记录原件，完成计算后再在配置锁内校验代次并发布。
	source, err := os.Lstat(puConfigPath(hncDir))
	if err != nil && !os.IsNotExist(err) {
		return actionResp{Error: "config_unavailable", Detail: "本机流量配置不可读"}
	}
	explicitDay := strings.TrimSpace(p["billing_day"]) != ""
	c, old, err := readPhoneConfig(hncDir, explicitDay)
	if err != nil {
		return actionResp{Error: "config_unavailable", Detail: "套餐配置或计费日不可读，已保留原件，请恢复配置后重试"}
	}
	var edit puConfigEdit
	if detail := edit.parse(&c, p); detail != "" {
		return actionResp{Error: "bad params", Detail: detail}
	}
	prevCycleStr := c.AnchorCycle

	eng := activePhoneUsage(hncDir)
	if edit.needAnchor && eng != nil {
		// 掌厅校准要补采最新计数。后台已在采样时，先报告忙碌，
		// 不在配置锁内等待外部命令，也不用上一轮的时间窗口。
		if !eng.sampleMu.TryLock() {
			return actionResp{Error: "usage_busy", Detail: "正在采样流量，请稍后重试，未更改配置"}
		}
		defer eng.sampleMu.Unlock()
	}
	now, err = puBillingAt(hncDir, eng, now)
	if err != nil && (edit.needAnchor || prevCycleStr != "") {
		return actionResp{Error: "usage_unavailable", Detail: err.Error()}
	}
	now, pending := clockReportAt(hncDir, now)
	if pending && edit.needAnchor {
		return actionResp{Error: "usage_unavailable", Detail: "系统时间待确认，暂时无法校准"}
	}
	cycStart := puCycleStart(now, c.BillingDay)

	var cycDays []*puDay
	var calRes *calResult
	if edit.needAnchor {
		if eng != nil {
			if eng.tickSample(now, true) == nil {
				return actionResp{Error: "usage_unavailable", Detail: "未能读取最新流量，请稍后重试，未更改配置"}
			}
			if err := eng.persist(now); err != nil {
				return actionResp{Error: "usage_unavailable", Detail: "流量账单保存失败，未更改配置，请检查存储后重试"}
			}
		}
		calRes = calSnapshot(hncDir).forUsage(c, cycStart, now)
		cycDays, err = puReadDays(hncDir, eng, cycStart, now)
		if err != nil {
			return actionResp{Error: "usage_unavailable", Detail: err.Error()}
		}
	}
	if err := puMigrateCycleAnchors(hncDir, &c, prevCycleStr, cycStart, now); err != nil {
		return actionResp{Error: "usage_unavailable", Detail: err.Error()}
	}

	var totals map[int]*puSimAgg
	if edit.needAnchor {
		totals = puAnchorTotals(eng, cycDays, calRes)
	}
	edit.applyAnchors(&c, cycDays, totals, cycStart, now)
	if !edit.changed {
		return actionResp{OK: false, Error: "bad params", Detail: "nothing to set (billing_day / plan_sim1_gb / plan_sim2_gb / warn_percent / use_netstats)"}
	}
	return c.publish(hncDir, old, explicitDay, source)
}

// 耗时的采样和账期换算已结束，配置锁只覆盖版本复核与原子替换。
func (c puConfig) publish(hncDir string, old map[string]json.RawMessage, explicitDay bool, source os.FileInfo) actionResp {
	b, err := encodePhoneConfig(c, old, explicitDay)
	if err != nil {
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	release, err := acquireConfigWriteLock(hncDir)
	if err != nil {
		return actionResp{Error: "config_unavailable", Detail: err.Error()}
	}
	current, statErr := os.Lstat(puConfigPath(hncDir))
	if statErr != nil && !os.IsNotExist(statErr) || !sameStatusFile(source, current) {
		release()
		return actionResp{Error: "config_unavailable", Detail: "本机流量配置已变化，请刷新后重试"}
	}
	err = writeFileAtomicWithPerm(puConfigPath(hncDir), b, 0600)
	release()
	if err != nil {
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	invalidateJSONCaches(puConfigPath(hncDir))
	invalidateUsageCache()
	calKick(hncDir) // v5.21: 计费日/对账模式/锚点变了, 后台尽快重新对账
	return actionResp{OK: true, Detail: fmt.Sprintf("billing_day=%d sim1=%gGB sim2=%gGB warn=%d%% use_netstats=%s",
		c.BillingDay, c.PlanGB["1"], c.PlanGB["2"], c.WarnPercent, c.netstatsMode())}
}

// ─── 周期计算 ─────────────────────────────────────────────────────

// puCycleStart 计费周期起点(本地零点)。billingDay 1-28, 所以每个月都存在这一天,
// 不会有 2 月 30 号之类的溢出。
func puCycleStart(now time.Time, billingDay int) time.Time {
	if billingDay < 1 || billingDay > 28 {
		billingDay = 1
	}
	return billingPeriodStart(now, billingDay)
}

// puCycleEnd 下一个周期起点(不含)
func puCycleEnd(start time.Time) time.Time {
	return tzlocal.DateStart(start.Year(), start.Month()+1, start.Day(), start.Location())
}

func puMidnight(t time.Time) time.Time {
	return localDayStart(t)
}

// puPeriodStart period → 起点(本地零点)。未知 period 当 cycle。
func puPeriodStart(period string, now time.Time, billingDay int) (string, time.Time) {
	switch period {
	case "month":
		return period, tzlocal.DateStart(now.Year(), now.Month(), 1, now.Location())
	case "today":
		return period, puMidnight(now)
	case "7d":
		return period, tzlocal.DayStart(now, -6)
	case "30d":
		return period, tzlocal.DayStart(now, -29)
	default:
		return "cycle", puCycleStart(now, billingDay)
	}
}

// ─── 引擎 ─────────────────────────────────────────────────────────

// puEnv 外部依赖(测试注入)
type puEnv struct {
	readNetDev   func() ([]byte, error)
	ifindex      func(name string) int
	hotspotIface func() string
	upstream     func() string // 默认路由出口接口名(可空)
	// v5.20.1: 热点上游 / 本机出口 / VPN(优先于 upstream; nil 时退回 upstream)
	upstreamInfo func() puUpInfo
	sim          func() puSIM
	simProbe     func() puSIMProbe // v6.1.0: 完整双卡在位与自定义名探测(优先于 sim)
	bootID       func() string
	emitAlert    func(a alert.Alert) error
	emitNotify   func(hncDir, category string)
	alertsOn     func() bool
	// 模拟环境(sim_merge.go): 今天模拟设备的热点流量, 客户端视角 [下载, 上传] 按小时;
	// ok=false 表示关闭。只在 report 里叠加到今天的副本上, 不进 e.day、不落盘、不参与告警。
	simHotspot func(now time.Time) ([24][2]uint64, bool)
	// 来源与是否已成功加载设备账。
	billingSource func() (string, bool)
}

type puState struct {
	Zone       *puBillingZone   `json:"billing_zone,omitempty"`
	Coverage   puCoverage       `json:"coverage,omitzero"`
	Checkpoint int64            `json:"checkpoint,omitempty"`
	Days       []*puDay         `json:"pending_days,omitempty"`
	BootID     string           `json:"boot_id"`
	At         int64            `json:"at"`
	Counters   map[string]puCtr `json:"counters"`
	Fired      map[string]int64 `json:"fired"` // "<slot>|<cycle YYYYMMDD>|warn|over" -> ts
}

type puIfaceInfo struct {
	Name  string `json:"name"`
	Class string `json:"class"`
}

// puEngine 整机与按卡流量统计引擎。
type puEngine struct {
	loaded       atomic.Bool // 首轮成功恢复后只置位一次，查询和采样共用。
	sampleMu     sync.Mutex  // 后台采样与手动校准共用，查询不持此锁。
	mu           sync.Mutex
	hncDir       string
	env          puEnv
	day          *puDay
	dirty        bool
	pendingDays  map[string]*puDay // 跨零点尚未成功落盘的历史脏日快照(写失败保留重试)
	zone         *puBillingZone
	coverage     puCoverage
	prev         map[string]puCtr
	baseline     bool
	checkpoint   int64
	bootRecorded bool // 冷启动标记与本轮告警均已持久化
	bootID       string
	fired        map[string]int64
	alerting     bool // 仅内存中的本轮写入占位，不能被并发 flush 持久化为已发。

	sim           puSIM
	simSlots      map[int]puSIM
	simSlotsKnown bool
	maxSlots      int
	simAt         time.Time
	lastUp        string // 最近一次判定的热点上游类别
	lastUpIf      puUpInfo
	lastIfs       []puIfaceInfo
	lastHS        string
	lastTick      time.Time
	lastErr       string
	guard         clockGuard // v5.20: 时钟不可信/跳变检测(clock_guard.go)
}

func newPuEngine(hncDir string, env puEnv) *puEngine {
	return &puEngine{
		hncDir:      hncDir,
		env:         env,
		pendingDays: map[string]*puDay{},
		fired:       map[string]int64{},
		maxSlots:    2,
	}
}

func puStatePath(hncDir string) string {
	return filepath.Join(hncDir, "run", "phone_usage_state.json")
}

// 首轮采样先在锁外读取恢复候选，取得 e.mu 后再核对是否已有其他调用完成恢复。
func (e *puEngine) initialState() (boot string, st *puState, err error) {
	if e.env.bootID != nil {
		boot = e.env.bootID()
	}
	st, err = puReadState(e.hncDir)
	return
}

func (e *puEngine) applyLoadedStateLocked(boot string, st *puState, readErr error) {
	if readErr != nil {
		e.lastErr = "无法读取流量采样状态，已保留原文件"
		return
	}
	e.loaded.Store(true)
	e.bootID = boot
	if st == nil {
		return
	}
	e.checkpoint = st.Checkpoint
	e.zone = st.Zone
	for _, d := range st.Days {
		e.pendingDays[d.Date] = d
	}
	if st.Fired != nil {
		e.fired = st.Fired
	}
	if st.BootID != "" && e.bootID != "" && st.BootID != e.bootID {
		e.prev = map[string]puCtr{} // 确认手机重启，计入开机到首次采样之间的流量
	} else if st.Counters != nil {
		e.prev = st.Counters // 同次开机或 boot_id 暂不可读，按接口复位规则续算
		if e.bootID != "" && e.bootID == st.BootID {
			e.coverage = st.Coverage
		}
	} else {
		return // 只有冷启动标记且不能证明换了 boot，不重复收取整机累计
	}
	e.baseline = true
}

// probeSIMOutsideLock 在互斥锁外执行 SIM 探测(死定律四: 严禁持锁执行阻塞子进程)。
func (e *puEngine) probeSIMOutsideLock() (puSIMProbe, bool) {
	if e.env.simProbe != nil {
		p := e.env.simProbe()
		if p.MaxSlots <= 0 {
			p.MaxSlots = 2
		}
		return p, true
	}
	if e.env.sim != nil {
		s := e.env.sim()
		slots := map[int]puSIM{}
		if s.Slot >= 1 && s.Slot <= 2 {
			slots[s.Slot] = s
		}
		return puSIMProbe{
			Active:     s,
			Slots:      slots,
			SlotsKnown: false,
			MaxSlots:   2,
		}, true
	}
	return puSIMProbe{MaxSlots: 2}, false
}

func (e *puEngine) applySIMProbeLocked(p puSIMProbe, now time.Time) {
	if p.MaxSlots >= 1 {
		e.maxSlots = p.MaxSlots
	} else if e.maxSlots <= 0 {
		e.maxSlots = 2
	}
	e.sim = p.Active
	// 残帧或接口缺行期间也可能先切卡再切回。每个接口独立保留冲突，直至更新基线。
	for name, c := range e.prev {
		b := puCellBinding{Slot: c.CellSlot, SubID: c.CellSubID}
		if c.CellAt > 0 && b.conflicts(e.sim) {
			c.CellChanged = true
			e.prev[name] = c
		}
	}
	e.simSlots = make(map[int]puSIM, len(p.Slots))
	for k, v := range p.Slots {
		if k >= 1 && k <= e.maxSlots {
			e.simSlots[k] = v
		}
	}
	if e.sim.Slot >= 1 && e.sim.Slot <= e.maxSlots {
		if _, ok := e.simSlots[e.sim.Slot]; !ok {
			e.simSlots[e.sim.Slot] = e.sim
		}
	}
	e.simSlotsKnown = p.SlotsKnown || e.maxSlots == 1
	e.simAt = now
}

func (e *puEngine) effMaxSlotsLocked() int {
	if e.maxSlots >= 1 {
		return e.maxSlots
	}
	return 2
}

// 同一锁内复制活动卡及在位卡，供信号、报表、套餐告警和校准共用。
func (e *puEngine) simSnapshotLocked() puSIMProbe {
	n := e.effMaxSlotsLocked()
	p := puSIMProbe{Active: e.sim, MaxSlots: n, SlotsKnown: e.simSlotsKnown || n == 1}
	// applySIMProbeLocked 已按物理槽过滤。
	if len(e.simSlots) > 0 {
		p.Slots = maps.Clone(e.simSlots)
	}
	return p
}

func (e *puEngine) simSnapshot() puSIMProbe {
	if e == nil {
		return puSIMProbe{MaxSlots: 2}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.simSnapshotLocked()
}

func (e *puEngine) simTopologySnapshot() (int, map[int]puSIM, bool) {
	p := e.simSnapshot()
	return p.MaxSlots, p.Slots, p.SlotsKnown
}

// 同一蜂窝口也可能切换数据卡。时刻、卡槽和基线在同一锁内判断，外部探测仍在锁外。
func (e *puEngine) needsSIMProbe(now time.Time, s *puSample, complete bool) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	at, last := now.UnixNano(), e.simAt.UnixNano()
	// 探测成功后，即便没有在位卡也会留下非 nil 的卡槽表。
	if len(e.coverage.ManualDays) > 0 || e.simSlots == nil || last == 0 || at < last || at-last >= int64(puSimRefresh) {
		return true
	}
	if complete && s.up.routeIface() != e.lastUpIf.routeIface() {
		return true
	}
	for name, c := range s.cur {
		if puClassifyIface(name, s.hs) != puClassCell {
			continue
		}
		if e.sim.Slot <= 0 && (c.Rx != 0 || c.Tx != 0) {
			return true
		}
		p := e.prev[name]
		if complete && (c.Rx != p.Rx || c.Tx != p.Tx || c.Ifindex != p.Ifindex) {
			return true
		}
	}
	return false
}

func (e *puEngine) snapshotPendingDaysLocked() []*puDay {
	if len(e.pendingDays) == 0 {
		return nil
	}
	dates := make([]string, 0, len(e.pendingDays))
	for dt := range e.pendingDays {
		dates = append(dates, dt)
	}
	sort.Strings(dates)
	snaps := make([]*puDay, 0, len(dates))
	for _, dt := range dates {
		if d := e.pendingDays[dt]; d != nil && !(e.day != nil && e.dirty && e.day.Date == dt) {
			snaps = append(snaps, d.clone())
		}
	}
	return snaps
}

// tick 采一次样并记账。返回本轮各类增量(测试用)。
// 死定律四: 所有可能阻塞的外部命令(upstreamInfo / upstream / sim / simProbe)严格在 e.mu.Lock() 之前完成!
func (e *puEngine) tick(now time.Time) map[string][2]uint64 {
	return e.tickSample(now, false)
}

type puSample struct {
	cur    map[string]puCtr
	hs     string
	up     puUpInfo
	probe  puSIMProbe
	probed bool
}

func (e *puEngine) ifaceIndex(name string) int {
	if e.env.ifindex != nil {
		return e.env.ifindex(name)
	}
	return 0
}

// 所有外部命令都在 e.mu 外。手动校准只补读接口计数，待下一次后台探测核验卡槽。
func (e *puEngine) sampleInputs(now time.Time, manual bool, parsed map[string][2]uint64, complete bool) puSample {
	s := puSample{cur: make(map[string]puCtr, len(parsed))}
	if manual {
		e.mu.Lock()
		s.hs, s.up = e.lastHS, e.lastUpIf
		e.mu.Unlock()
	} else if e.env.hotspotIface != nil {
		s.hs = e.env.hotspotIface()
	}
	for name, v := range parsed {
		s.cur[name] = puCtr{Ifindex: e.ifaceIndex(name), Rx: v[0], Tx: v[1]}
	}
	if manual {
		s.up = s.up.normalized()
		return s
	}
	if e.env.upstreamInfo != nil {
		s.up = e.env.upstreamInfo()
	} else if e.env.upstream != nil {
		s.up.Local = e.env.upstream()
	}
	s.up = s.up.normalized()
	if e.needsSIMProbe(now, &s, complete) {
		s.probe, s.probed = e.probeSIMOutsideLock()
	}
	return s
}

// SIM 拓扑可独立刷新。残帧和未确认时钟不消费计数，跳变只重建基线。
func (e *puEngine) prepareSampleLocked(now time.Time, s *puSample, complete bool) bool {
	if s.probed {
		e.applySIMProbeLocked(s.probe, now)
	}
	if !complete {
		e.coverage.From = 0
		e.lastErr = "网络接口计数不完整，已保留上次采样基线"
		return false
	}
	e.guard.name = "phone_usage"
	switch e.guard.step(e.hncDir, now) {
	case clockInsane:
		e.lastErr = "系统时间待确认，已保留上次采样基线"
		return false
	case clockJump:
		e.prev, e.baseline = s.cur, true
		e.coverage = puCoverage{}
		e.lastErr = "系统时间发生跳变，已重建采样基线"
		return false
	}
	if e.zone == nil {
		e.zone = puFirstZone(now)
		e.bootRecorded = false
	}
	return true
}

func (e *puEngine) tickSample(now time.Time, manual bool) map[string][2]uint64 {
	raw, readErr := e.env.readNetDev()
	parsed, complete := puNetDevSnapshot(raw)
	complete = complete && readErr == nil
	s := e.sampleInputs(now, manual, parsed, complete)
	var boot string
	var saved *puState
	var stateErr error
	if !e.loaded.Load() {
		boot, saved, stateErr = e.initialState()
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastTick, e.lastErr = now, ""
	if !e.loaded.Load() {
		e.applyLoadedStateLocked(boot, saved, stateErr)
		if !e.loaded.Load() {
			return nil
		}
	}
	if e.zone != nil {
		now = now.In(e.zone.loc)
	}
	valid := e.prepareSampleLocked(now, &s, complete)
	if s.probed && !e.verifyManualLocked(now, valid) {
		return nil
	}
	if !valid {
		if readErr != nil {
			e.lastErr = readErr.Error()
		}
		return nil
	}

	midnight := puMidnight(now).Unix()
	delta, next := e.sampleDeltaLocked(now, midnight, &s, manual)
	if delta.cell == ([2]uint64{}) && delta.wifi == ([2]uint64{}) && delta.hotspot == ([2]uint64{}) {
		e.acceptCounters(now, next, nil, midnight, 0)
	} else {
		// 先确认日账可写入内存。坏账未修复时，下一轮仍能从原基线续算。
		if !e.selectDayLocked(now.Format("20060102")) {
			return nil
		}
		e.acceptCounters(now, next, e.day, midnight, delta.from)
		pending := slices.Contains(e.coverage.ManualDays, midnight)
		if e.day.Manual.Slot > 0 && (!pending || e.day.Manual != delta.sim.binding()) {
			// 同次开机的差分基线已丢失或订阅变化，不能借用新一批的结果。
			e.day.resolveManual(puSIM{})
		}
		e.day.record(now, &delta)
		if e.day.Manual.Slot > 0 && !pending {
			e.coverage.ManualDays = append(e.coverage.ManualDays, midnight)
		}
		e.dirty = true
	}
	return map[string][2]uint64{"cell": delta.cell, "wifi": delta.wifi, "hotspot": delta.hotspot,
		"local_cell": delta.localCell, "local_wifi": delta.localWifi}
}

// 同一次开机下保留缺行蜂窝口的最后读数。新接口接替时，仍需核对最近的卡槽和订阅。
func (e *puEngine) retainMissingLocked(now int64, hs string, next map[string]puCtr) (recent puCtr) {
	for name, prev := range e.prev {
		if prev.CellAt > recent.CellAt {
			recent = prev
		}
		if _, seen := next[name]; seen || puClassifyIface(name, e.lastHS) == "" && puClassifyIface(name, hs) == "" {
			continue
		}
		idx := e.ifaceIndex(name)
		prev.MissingAt = cmp.Or(prev.MissingAt, now)
		fresh := now-prev.MissingAt <= int64(puCoverageGap/time.Second)
		if idx > 0 && prev.Ifindex > 0 {
			if idx != prev.Ifindex {
				continue
			}
		} else if prev.CellAt == 0 && !fresh {
			continue
		}
		next[name] = prev
		if fresh {
			e.lastErr = "网络接口统计缺行，已保留上次计数"
		}
	}
	return recent
}

type puCellDelta struct {
	bytes, confirmed [2]uint64
	from             int64
	key              string
}

type puSampleDelta struct {
	cell, wifi, hotspot, localCell, localWifi [2]uint64
	active, unknown                           puCellDelta
	upstream                                  string
	sim                                       puSIM
	from                                      int64
	gaps                                      []puCellGap
}

// 缺行、跨日和换卡逐接口判断。两端订阅不同时，只保留该接口的过渡量待核实。
func (d *puSampleDelta) addCell(prev puCtr, v [2]uint64, through, midnight, now int64) {
	c := &d.active
	b := puCellBinding{Slot: prev.CellSlot, SubID: prev.CellSubID}
	if d.sim.Slot <= 0 || prev.CellChanged || b.conflicts(d.sim) {
		c = &d.unknown
	}
	from := cmp.Or(prev.CellAt, through)
	if d.from == 0 || from < d.from {
		d.from = from
	}
	if c.from == 0 || from < c.from {
		c.from = from
	}
	cross := puSpansDay(from, midnight, now)
	if cross || prev.MissingAt > 0 {
		d.gaps = append(d.gaps, puCellGap{From: from, Until: now, Key: c.key, Bytes: v})
	}
	if !cross {
		puAdd2(&c.confirmed, v)
	}
	puAdd2(&c.bytes, v)
	puAdd2(&d.cell, v)
}

func (e *puEngine) sampleDeltaLocked(now time.Time, midnight int64, s *puSample, manual bool) (puSampleDelta, map[string]puCtr) {
	deltas, next := puStepCounters(e.prev, s.cur, e.baseline)
	recent := e.retainMissingLocked(now.Unix(), s.hs, next)
	d := puSampleDelta{sim: e.sim}
	// 同次开机重载后可能先补采。只沿用上一拍的候选，不把它发布为当前卡。
	if manual && e.simSlots == nil && !recent.CellChanged && recent.CellAt > 0 && recent.CellAt == e.coverage.Through {
		d.sim = puSIM{Slot: recent.CellSlot, SubID: recent.CellSubID}
	}
	if d.sim.Slot > e.effMaxSlotsLocked() {
		d.sim = puSIM{}
	}
	d.active.key, d.unknown.key = d.sim.key(), puSIM{}.key()
	if manual {
		d.active.key = puManualKey
	}
	e.lastHS, e.lastUpIf = s.hs, s.up
	e.lastIfs = e.lastIfs[:0]
	for name, c := range s.cur {
		cls := puClassifyIface(name, s.hs)
		if cls == "" {
			continue
		}
		e.lastIfs = append(e.lastIfs, puIfaceInfo{Name: name, Class: cls})
		v := deltas[name]
		switch cls {
		case puClassCell:
			c.CellAt, c.CellSlot, c.CellSubID = now.Unix(), d.sim.Slot, d.sim.SubID
			next[name] = c
			if v == ([2]uint64{}) {
				continue
			}
			prev := e.prev[name]
			if prev.CellAt == 0 {
				prev = recent
			}
			d.addCell(prev, v, e.coverage.Through, midnight, now.Unix())
		case puClassWifi:
			puAdd2(&d.wifi, v)
		case puClassHotspot:
			puAdd2(&d.hotspot, [2]uint64{v[1], v[0]}) // 热点口 tx 是客户端下载
		}
	}
	slices.SortFunc(e.lastIfs, func(a, b puIfaceInfo) int { return strings.Compare(a.Name, b.Name) })
	route := puClassifyIface(strings.TrimPrefix(s.up.routeIface(), "v4-"), s.hs)
	d.upstream = puResolveUpstream(route, puBytes(d.cell), puBytes(d.wifi), puBytes(d.hotspot))
	e.lastUp = cmp.Or(d.upstream, e.lastUp)
	d.localCell = puSplitLocal(d.cell, d.hotspot, d.upstream == puClassCell)
	d.localWifi = puSplitLocal(d.wifi, d.hotspot, d.upstream == puClassWifi)
	return d, next
}

// 跨日先找可用的日账，再将旧脏账排入重试。落盘前不能丢弃昨天的快照。
func (e *puEngine) selectDayLocked(date string) bool {
	if e.day != nil && e.day.Date == date {
		return true
	}
	var day *puDay
	if pd := e.pendingDays[date]; pd != nil {
		day = pd.clone()
	} else {
		var exists bool
		day, exists = puLoadDay(e.hncDir, date)
		if day == nil {
			e.lastErr = date + " 流量账单不可读，已保留原文件和采样基线"
			return false
		}
		if !exists {
			day.LedgerID = rand.Text()
			day.HistoryIncomplete = e.coverage.Recorded[date]
		}
	}
	if e.day != nil && e.dirty {
		if e.pendingDays == nil {
			e.pendingDays = map[string]*puDay{}
		}
		e.pendingDays[e.day.Date] = e.day.clone()
		if len(e.pendingDays) > 32 {
			oldest := ""
			for k := range e.pendingDays {
				if oldest == "" || k < oldest {
					oldest = k
				}
			}
			if oldest != "" && oldest != e.day.Date {
				delete(e.pendingDays, oldest)
			}
		}
	}
	e.day = day
	return true
}

func (s puSIM) binding() puCellBinding {
	return puCellBinding{Slot: s.Slot, SubID: s.SubID}
}

func (d *puDay) bind(sim puSIM) {
	binding := sim.binding()
	if sim.Slot > 0 && sim.SubID > 0 && !slices.Contains(d.CellBindings, binding) {
		d.CellBindings = append(d.CellBindings, binding)
	}
}

func (d *puDay) recordCell(c puCellDelta, local [2]uint64) {
	puAddEntry(d.Cell, c.key, c.bytes)
	puAddEntry(d.LocalSIM, c.key, local)
	if d.DateUncertain && c.confirmed != ([2]uint64{}) {
		if d.ConfirmedCell == nil {
			d.ConfirmedCell = map[string][2]uint64{}
		}
		puAddEntry(d.ConfirmedCell, c.key, c.confirmed)
	}
}

func (p *puPendingCell) add(from, until int64, n uint64) {
	if p.Bytes == 0 || from < p.From {
		p.From = from
	}
	p.Until = max(p.Until, until)
	p.Bytes += n
}

func (h *puHour) addPending(from, until int64, n uint64) {
	if h.Pending == nil {
		h.Pending = &puPendingCell{}
	}
	h.Pending.add(from, until, n)
}

// 残帧不能确认归属，但独立探测发现换卡时，应立即将冲突的补采量转为未知。
func (e *puEngine) verifyManualLocked(now time.Time, valid bool) bool {
	for _, midnight := range e.coverage.ManualDays {
		date := time.Unix(midnight, 0).In(now.Location()).Format("20060102")
		if !e.selectDayLocked(date) {
			if date >= now.Format("20060102") {
				return false
			}
			e.lastErr = date + " 流量账单不可读，未核验该日补采"
			continue
		}
		b := e.day.Manual
		if b.Slot > 0 && (valid || b.conflicts(e.sim)) {
			e.day.resolveManual(e.sim)
			e.dirty = true
		}
	}
	if valid {
		e.coverage.ManualDays = nil
	}
	return true
}

// 只调整待核验桶，不改小时、整机和热点合计。两端卡槽或订阅不一致时保留未知量。
func (d *puDay) resolveManual(sim puSIM) {
	if sim.binding() != d.Manual {
		sim = puSIM{}
	}
	d.bind(sim)
	key := sim.key()
	for _, m := range []map[string][2]uint64{d.Cell, d.LocalSIM, d.ConfirmedCell} {
		if v, ok := m[puManualKey]; ok {
			puAddEntry(m, key, v)
			delete(m, puManualKey)
		}
	}
	for i, g := range d.CellGaps {
		if g.Key == puManualKey {
			d.CellGaps[i].Key = key
		}
	}
	for _, h := range d.Hours {
		if h.Manual.Bytes != 0 {
			if sim.Slot == 0 {
				h.addPending(h.Manual.From, h.Manual.Until, h.Manual.Bytes)
			}
			h.Manual = puPendingCell{}
		}
	}
	d.ManualChecks = append(d.ManualChecks, sim.Slot)
	d.Manual = puCellBinding{}
}

func (d *puDay) record(now time.Time, x *puSampleDelta) {
	k := strconv.Itoa(now.Hour())
	h := d.Hours[k]
	if h == nil {
		h = &puHour{}
		d.Hours[k] = h
	}
	if x.cell != ([2]uint64{}) {
		// 热点先在活动卡逐方向扣减，剩余本机字节保留在未归属桶。
		activeLocal := puSplitLocal(x.active.bytes, x.hotspot, x.upstream == puClassCell)
		if x.active.bytes != ([2]uint64{}) {
			if x.active.key == puManualKey {
				d.Manual = x.sim.binding()
				h.Manual.add(x.active.from, now.Unix(), puBytes(x.active.bytes))
			} else {
				d.bind(x.sim)
			}
			d.recordCell(x.active, activeLocal)
		}
		if x.unknown.bytes != ([2]uint64{}) {
			d.recordCell(x.unknown, [2]uint64{puSub(x.localCell[0], activeLocal[0]), puSub(x.localCell[1], activeLocal[1])})
			h.addPending(x.unknown.from, now.Unix(), puBytes(x.unknown.bytes))
		}
		d.CellGaps = append(d.CellGaps, x.gaps...)
		puAdd2(&h.Cell, x.cell)
	}
	if x.hotspot != ([2]uint64{}) {
		puAddEntry(d.HsVia, cmp.Or(x.upstream, "unknown"), x.hotspot)
	}
	puAdd2(&d.Wifi, x.wifi)
	puAdd2(&d.Hotspot, x.hotspot)
	puAdd2(&d.LocalCell, x.localCell)
	puAdd2(&d.LocalWifi, x.localWifi)
	puAdd2(&h.Wifi, x.wifi)
	puAdd2(&h.Hotspot, x.hotspot)
	puAdd2(&h.Local, x.localCell)
	puAdd2(&h.Local, x.localWifi)
	puAdd2(&h.LocalCell, x.localCell)
	puAdd2(&h.LocalWifi, x.localWifi)
}

// flush 落盘待重试跨日账单 + 当天 + 状态, 平滑迁移旧 run/ 账单并清理 400 天前的文件
func (e *puEngine) flush(now time.Time) {
	now, err := puBillingAt(e.hncDir, e, now)
	if err != nil || !clockSane(e.hncDir, now) {
		return
	}
	if e.loaded.Load() {
		if err := e.persist(now); err != nil {
			e.mu.Lock()
			e.lastErr = "流量账单待重试，请检查存储"
			e.mu.Unlock()
			log.Printf("phone_usage: persist: %v", err)
			return
		}
	}
	cut := tzlocal.CivilDate(now, -puKeepDays).Format("20060102")
	puMigrateLegacyRunDays(e.hncDir, cut)
	ents, _ := os.ReadDir(filepath.Join(e.hncDir, "data"))
	for _, en := range ents {
		n := en.Name()
		if strings.HasPrefix(n, "phone_usage.") && strings.HasSuffix(n, ".json") {
			date := strings.TrimSuffix(strings.TrimPrefix(n, "phone_usage."), ".json")
			if puIsAllDigits8(date) && date < cut {
				_ = os.Remove(filepath.Join(e.hncDir, "data", n))
			}
		}
	}
}

func reflectDayEqual(a, b *puDay) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Date != b.Date || a.MergedSlot != b.MergedSlot || a.MergedBytes != b.MergedBytes || a.Wifi != b.Wifi || a.Hotspot != b.Hotspot ||
		a.LocalCell != b.LocalCell || a.LocalWifi != b.LocalWifi || len(a.Cell) != len(b.Cell) {
		return false
	}
	for k, v := range a.Cell {
		if b.Cell[k] != v {
			return false
		}
	}
	return true
}

// days 读 [from, to] 每天(含), 今天及尚未成功落盘的跨零点脏天优先取内存里的最新值。缺失的天跳过。
func (e *puEngine) days(from, to time.Time) ([]*puDay, error) {
	return puReadDays(e.hncDir, e, from, to)
}

func puReadDays(hncDir string, e *puEngine, from, to time.Time) ([]*puDay, error) {
	var out []*puDay
	// 首拍之前也可能有校准或查询。恢复候选不可读时不得用旧日账代替。
	var recovering map[string]*puDay
	if e == nil || !e.loaded.Load() {
		st, err := puReadState(hncDir)
		if err != nil {
			return nil, fmt.Errorf("流量采样状态不可读，已保留原件：%w", err)
		}
		if st != nil && len(st.Days) > 0 {
			recovering = make(map[string]*puDay, len(st.Days))
			for _, day := range st.Days {
				recovering[day.Date] = day
			}
		}
	}
	for t := puMidnight(from); !t.After(to); {
		dayStart := t
		t = tzlocal.DayStart(t, 1)
		date := dayStart.Format("20060102")
		d := recovering[date]
		if e != nil {
			e.mu.Lock()
			if e.day != nil && e.day.Date == date {
				d = e.day.clone()
			} else if pd := e.pendingDays[date]; pd != nil {
				d = pd.clone()
			}
			e.mu.Unlock()
		}
		if d == nil {
			var ok bool
			d, ok = puLoadDay(hncDir, date)
			if d == nil {
				return nil, fmt.Errorf("%s 流量账单不可读，请保留原文件并检查存储", date)
			}
			if !ok {
				continue
			}
		}
		if d.uncertainBounds(dayStart.Unix(), t.Unix()) {
			d.DateUncertain = true
			d.ConfirmedCell = nil
		}
		out = append(out, d)
	}
	return out, nil
}

// 展示区间和账期共用同一份原始日账。先读展示区间，保留坏账的报错顺序，
// 仅在账期更长时补读前段，避免同一天前后两次查询恰好跨过一轮采样。
type puReportWindow struct {
	days, cycle  []*puDay
	preview      [2]uint64
	previewHours [24]uint64
	simulated    bool
}

func (e *puEngine) reportWindow(period string, since, start, now time.Time) (puReportWindow, error) {
	days, err := e.days(since, now)
	if err != nil {
		return puReportWindow{}, err
	}
	w := puReportWindow{days: days, cycle: days}
	if e.env.simHotspot != nil && !now.Before(puMidnight(since)) {
		if hours, ok := e.env.simHotspot(now); ok {
			w.addPreview(now.Format("20060102"), hours)
		}
	}
	switch {
	case period == "cycle":
		w.cycle = w.days
	case since.After(start):
		earlier, err := e.days(start, since.Add(-time.Second))
		if err != nil {
			return puReportWindow{}, err
		}
		w.cycle = append(earlier, days...)
	case since.Before(start):
		key := start.Format("20060102")
		for len(w.cycle) > 0 && w.cycle[0].Date < key {
			w.cycle = w.cycle[1:]
		}
	}
	return w, nil
}

// 模拟量只用于输出。日账和小时桶都保留实测值，避免混入归属、对账和校准。
func (w *puReportWindow) addPreview(date string, hours [24][2]uint64) {
	w.simulated = true
	if len(w.days) == 0 || w.days[len(w.days)-1].Date != date {
		w.days = append(w.days, newPuDay(date))
	}
	for h, v := range hours {
		puAdd2(&w.preview, v)
		w.previewHours[h] = puBytes(v)
	}
}

// ─── 聚合与未知卡确定性归并 ────────────────────────────────────────

// puSplitKey "<slot>|<carrier>" -> slot, carrier
func puSplitKey(k string) (int, string) {
	i := strings.IndexByte(k, '|')
	if i < 0 {
		return 0, k
	}
	n, _ := strconv.Atoi(k[:i])
	return n, k[i+1:]
}

type puPendingHour struct {
	puPendingCell
	observed uint64 // 该小时的全部实测量，包含已归属的部分
}

type puSimAgg struct {
	// 旧账只记录了归并总量。保留原始收发方向，套餐另计转入、转出，不能猜测方向。
	legacyIn, legacyOut      uint64
	pending                  []puPendingHour
	awaitingProbe            bool
	Rx, Tx, LocalRx, LocalTx uint64
	Carrier                  string
	Carriers                 map[string]bool
}

func (a *puSimAgg) billable() uint64 {
	if a == nil {
		return 0
	}
	return puSub(a.Rx+a.Tx, a.legacyOut) + a.legacyIn
}

func puSlotBucket(m map[int]*puSimAgg, slot int) *puSimAgg {
	a := m[slot]
	if a == nil {
		a = &puSimAgg{Carriers: map[string]bool{}}
		m[slot] = a
	}
	return a
}

// puAggSIM 按卡槽合计(同一卡槽换过卡/改过名的多条 key 合并, carrier 取最后出现的)
func puAggSIM(days []*puDay) map[int]*puSimAgg {
	out := map[int]*puSimAgg{}
	keys := make([]string, 0, 2)
	for _, d := range days {
		keys = keys[:0]
		for k := range d.Cell {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			slot, carrier := puSplitKey(k)
			a := puSlotBucket(out, slot)
			if k == puManualKey {
				a.awaitingProbe = true
			}
			v, lv := d.Cell[k], d.LocalSIM[k]
			a.Rx += v[0]
			a.Tx += v[1]
			a.LocalRx += lv[0]
			a.LocalTx += lv[1]
			a.Carrier = carrier
			a.Carriers[carrier] = true
		}
		if d.MergedBytes > 0 && d.MergedSlot > 0 {
			if assigned, _ := puCutForDay(d, d.MergedSlot); assigned >= d.MergedBytes {
				out[d.MergedSlot].legacyOut += d.MergedBytes
				puSlotBucket(out, 0).legacyIn += d.MergedBytes
			}
		}
		if unknown := out[0]; unknown != nil {
			for _, h := range d.Hours {
				if h != nil && h.Pending != nil {
					unknown.pending = append(unknown.pending, puPendingHour{*h.Pending, puBytes(h.Cell)})
				}
			}
		}
	}
	if unknown := out[0]; unknown != nil && len(unknown.pending) > 1 {
		sort.Slice(unknown.pending, func(i, j int) bool {
			return unknown.pending[i].From < unknown.pending[j].From
		})
	}
	return out
}

// 系统统计只用实际覆盖整个差分区间的非零桶作证。一个桶可覆盖多个采样段，
// 但其字节不能重复使用。旧日账没有时刻，只能依赖覆盖完整账期的证据。
func puUnknownCovered(unknown *puSimAgg, c *calCellSim, cal *calResult) bool {
	remaining := unknown.billable()
	consumed := map[int]uint64{}
	for _, p := range unknown.pending {
		if p.From < cal.CycleStart || p.From >= p.Until || p.Until > cal.CheckedAt || p.Bytes > remaining {
			return false
		}
		covered, need := p.From, max(p.Bytes, p.observed)
		for i, b := range c.buckets {
			if b.From > covered || b.From >= p.Until {
				break
			}
			if b.Until <= p.From {
				continue
			}
			covered = max(covered, b.Until)
			take := min(need, b.Bytes-consumed[i])
			consumed[i] += take
			need -= take
		}
		if covered < p.Until || need != 0 {
			return false
		}
		remaining -= p.Bytes
	}
	return remaining == 0 || cal.WindowFull && cal.WindowStart == cal.CycleStart
}

// 归属必须看整个账期。局部窗口只有一张卡耗流，或现在只剩一张卡，
// 都无法证明更早的未知量属于这张卡。
func puPickUniqueCellSlot(cal *calResult, maxSlots int, present map[int]puSIM, slotsKnown bool, used map[int]*puSimAgg) (int, string) {
	unknown := used[0]
	if unknown == nil || unknown.awaitingProbe || cal == nil || !cal.NetstatsOK || cal.Stale {
		return 0, ""
	}
	var selected *calCellSim
	for i := range cal.NetstatsCellBySim {
		c := &cal.NetstatsCellBySim[i]
		if c.Total == 0 && c.WindowTotal == 0 && c.TodayTotal == 0 {
			continue
		}
		if _, here := present[c.Slot]; c.Slot < 1 || c.Slot > maxSlots || slotsKnown && !here {
			return 0, ""
		}
		if selected == nil {
			selected = c
			continue
		}
		// 仅旧版整周期账沿用副卡驻网信令阈值，主卡总量还须和自采账完全吻合。
		const noise = 65536
		if len(unknown.pending) != 0 || !cal.WindowFull || (selected.Total < noise) == (c.Total < noise) {
			return 0, ""
		}
		if c.Total > selected.Total {
			selected = c
		}
	}
	if selected == nil || !puUnknownCovered(unknown, selected, cal) {
		return 0, ""
	}
	need := unknown.billable()
	for slot, a := range used {
		if slot == selected.Slot {
			need += a.billable()
		} else if slot > 0 && a.billable() > 0 && len(unknown.pending) > 0 {
			// 本机另有实测卡，系统仅一个订阅的记录不足以确定归属。
			return 0, ""
		}
	}
	if selected.Total < need || (len(unknown.pending) == 0 || unknown.legacyIn > 0) && selected.Total != need {
		return 0, ""
	}
	return selected.Slot, cmp.Or(selected.Carrier, present[selected.Slot].Carrier)
}

// puReconcileAndStripInvalidSlots 执行确定性 slot=0 流量归并, 并剥离一切 slot <= 0 或 slot > maxSlots 的非法桶,
// 分别返回原始收发和套餐口径下无法归属的字节数。
func puReconcileAndStripInvalidSlots(m map[int]*puSimAgg, maxSlots int, targetSlot int, carrierHint string) (raw, billing uint64) {
	if maxSlots <= 0 {
		maxSlots = 2
	}
	if targetSlot >= 1 && targetSlot <= maxSlots {
		if unk := m[0]; unk != nil && (unk.billable() > 0 || unk.LocalRx > 0 || unk.LocalTx > 0) {
			dst := puSlotBucket(m, targetSlot)
			dst.legacyIn += unk.legacyIn
			dst.Rx += unk.Rx
			dst.Tx += unk.Tx
			dst.LocalRx += unk.LocalRx
			dst.LocalTx += unk.LocalTx
			if dst.Carrier == "" && carrierHint != "" {
				dst.Carrier = carrierHint
				dst.Carriers[carrierHint] = true
			}
			delete(m, 0)
		}
	}
	for s, a := range m {
		if s < 1 || s > maxSlots {
			if a != nil {
				raw += a.Rx + a.Tx
				billing += a.billable()
			}
			delete(m, s)
		}
	}
	return raw, billing
}

// 切卡或换槽的证据取自原始日账。可用于提醒的字节可能只是这些日账的子集。
func (p puSIMProbe) filterSlots(r *calResult, days []*puDay) (*calResult, map[int]bool) {
	changed := puSlotChanges(days, p.Slots)
	return r.forSlots(p.MaxSlots, p.Slots, p.SlotsKnown, changed), changed
}

type puSlotTotals struct {
	bySlot                    map[int]*puSimAgg
	target                    int
	carrier                   string
	rawUnknown, billedUnknown uint64
}

func (p puSIMProbe) slotTotals(days []*puDay, r *calResult) puSlotTotals {
	t := puSlotTotals{bySlot: puAggSIM(days)}
	t.target, t.carrier = puPickUniqueCellSlot(r, p.MaxSlots, p.Slots, p.SlotsKnown, t.bySlot)
	t.rawUnknown, t.billedUnknown = puReconcileAndStripInvalidSlots(t.bySlot, p.MaxSlots, t.target, t.carrier)
	return t
}

type puAlertOut struct {
	Slot    int
	Level   string // warn | over
	Used    uint64
	Plan    uint64
	Carrier string
	Key     string
}

// puAlertDecision 只读取已成功追加的告警。写入失败的卡和档位留给下轮重试。
func puAlertDecision(cycleStart time.Time, used map[int]*puSimAgg, cfg puConfig, fired map[string]int64) []puAlertOut {
	var out []puAlertOut
	cyc := cycleStart.Format("20060102")
	for _, slot := range []int{1, 2} {
		plan := cfg.planBytes(slot)
		a := used[slot]
		if plan == 0 || a == nil {
			continue
		}
		u := a.billable()
		level := ""
		if u >= plan {
			level = "over"
		} else if u*100 >= plan*uint64(cfg.WarnPercent) {
			level = "warn"
		}
		if level == "" {
			continue
		}
		key := fmt.Sprintf("%d|%s|%s", slot, cyc, level)
		if _, done := fired[key]; done {
			continue
		}
		out = append(out, puAlertOut{Slot: slot, Level: level, Used: u, Plan: plan, Carrier: a.Carrier, Key: key})
	}
	return out
}

func puFmtBytes(n uint64) string {
	switch {
	case n >= puGiB:
		return fmt.Sprintf("%.2f GB", float64(n)/puGiB)
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%.0f KB", float64(n)/1024)
	}
}

// 跨期差分可能几天后才到。只在确需剔除时复制受影响的日账，保留后续同账期跨日量。
func puConfirmedDays(days []*puDay, start time.Time) ([]*puDay, bool) {
	var certain []*puDay
	for i, d := range days {
		if !d.crossesCycleStart(start) {
			continue
		}
		if certain == nil {
			certain = slices.Clone(days)
		}
		day := *d
		if d.DateUncertain {
			day.Cell = make(map[string][2]uint64, len(d.ConfirmedCell))
			maps.Copy(day.Cell, d.ConfirmedCell)
			day.MergedSlot, day.MergedBytes = 0, 0
		} else {
			day.Cell = maps.Clone(d.Cell)
		}
		for _, g := range d.CellGaps {
			// 只有长缺口未写入 ConfirmedCell。短缺口已计入，按接口扣除跨期份额。
			if d.DateUncertain && puSpansDay(g.From, d.DayStart, g.Until) {
				if g.From >= start.Unix() {
					puAddEntry(day.Cell, g.Key, g.Bytes)
				}
			} else if g.crosses(start.Unix()) {
				v := day.Cell[g.Key]
				day.Cell[g.Key] = [2]uint64{puSub(v[0], g.Bytes[0]), puSub(v[1], g.Bytes[1])}
			}
		}
		certain[i] = &day
	}
	if certain == nil {
		return days, false
	}
	return certain, true
}

func (e *puEngine) alertUsage(days []*puDay, cfg puConfig, start, now time.Time) (map[int]*puSimAgg, map[int]puSIM) {
	confirmed, clipped := puConfirmedDays(days, start)
	p := e.simSnapshot()
	snapshot, _ := p.filterSlots(calSnapshot(e.hncDir), days)
	usable := snapshot.forUsage(cfg, start, now)
	t := p.slotTotals(confirmed, usable)
	cfg.alignAnchorBases(days, t.target)
	cycle := start.Format("20060102")
	if clipped && cfg.AnchorCycle == cycle && len(cfg.AnchorCut) > 0 {
		// 锚点基数已包含录入前的跨期量。差分两端必须用同一份日账，否则会扣两次。
		full := puAggSIM(days)
		puReconcileAndStripInvalidSlots(full, p.MaxSlots, t.target, t.carrier)
		for slot, a := range full {
			key := strconv.Itoa(slot)
			cut := cfg.AnchorCut[key]
			if _, anchored := cfg.AnchorGB[key]; anchored && cut.At > 0 && cut.At == cfg.AnchorAt[key] && cut.Date >= cycle {
				t.bySlot[slot] = a
			}
		}
	}
	used := puCalPreferUsed(usable, cfg, start, now, t.bySlot)
	// 恢复的校准可为本机没有的卡槽建行。与面板使用同一物理上限。
	puReconcileAndStripInvalidSlots(used, p.MaxSlots, 0, "")
	return used, p.Slots
}

func (o puAlertOut) alert(present puSIM, warn int, start, now time.Time) alert.Alert {
	carrier := cmp.Or(o.Carrier, present.Carrier)
	if carrier == "" {
		carrier = "SIM" + strconv.Itoa(o.Slot)
	}
	detail := fmt.Sprintf("卡%d（%s）本计费周期已用 %s，", o.Slot, carrier, puFmtBytes(o.Used))
	switch {
	case o.Used == o.Plan:
		detail += "已达套餐上限"
	case o.Used > o.Plan:
		detail += "已超出套餐上限（" + puFmtBytes(o.Plan) + "）"
	default:
		detail += fmt.Sprintf("达到套餐 %s 的 %d%%", puFmtBytes(o.Plan), warn)
	}
	return alert.Alert{
		ID:     fmt.Sprintf("%s_%s_sim%d_%s", puAlertKind, o.Level, o.Slot, start.Format("20060102")),
		Ts:     now.Unix(),
		Kind:   puAlertKind,
		Detail: detail,
		Extra: map[string]interface{}{
			"slot": o.Slot, "carrier": carrier, "level": o.Level,
			"used_bytes": o.Used, "plan_bytes": o.Plan,
			"cycle_start": start.Unix(), "warn_percent": warn,
		},
	}
}

// checkAlerts 本周期套餐预警。
func (e *puEngine) checkAlerts(now time.Time) int {
	if e.env.alertsOn != nil && !e.env.alertsOn() {
		return 0
	}
	now, err := puBillingAt(e.hncDir, e, now)
	if err != nil || !clockSane(e.hncDir, now) { // 周期与去重键必须使用同一计费时区
		return 0
	}
	cfg := puLoadConfig(e.hncDir)
	if cfg.BillingDay == 0 || cfg.planBytes(1) == 0 && cfg.planBytes(2) == 0 {
		return 0
	}
	e.mu.Lock()
	if !e.loaded.Load() {
		e.applyLoadedStateLocked(e.initialState())
	}
	loaded := e.loaded.Load()
	e.mu.Unlock()
	if !loaded {
		return 0
	}
	start := puCycleStart(now, cfg.BillingDay)
	cycleDays, err := e.days(start, now)
	if err != nil {
		return 0
	}
	used, presentSlots := e.alertUsage(cycleDays, cfg, start, now)
	e.mu.Lock()
	if e.alerting || e.env.emitAlert == nil {
		e.mu.Unlock()
		return 0
	}
	outs := puAlertDecision(start, used, cfg, e.fired)
	e.alerting = len(outs) > 0
	e.mu.Unlock()
	if len(outs) == 0 {
		return 0
	}

	// 站内写入可能等待文件锁，不能阻塞采样或查询。
	written := outs[:0]
	for _, o := range outs {
		a := o.alert(presentSlots[o.Slot], cfg.WarnPercent, start, now)
		if err := e.env.emitAlert(a); err != nil {
			log.Printf("phone_usage: emit alert: %v", err)
			continue
		}
		written = append(written, o)
	}

	e.sampleMu.Lock()
	e.mu.Lock()
	e.alerting = false
	for _, o := range written {
		e.fired[o.Key] = now.Unix()
		if o.Level == "over" {
			// 直接超出套餐后不再补发预警。超限写失败时不应占用预警档。
			e.fired[fmt.Sprintf("%d|%s|warn", o.Slot, start.Format("20060102"))] = now.Unix()
		}
	}
	if len(written) > 0 {
		e.bootRecorded = false
		_, stateErr := e.saveStateLocked(now)
		bootErr := e.recordBootLocked(now)
		if stateErr != nil || bootErr != nil {
			e.lastErr = "流量告警状态待重试，请检查存储"
			log.Printf("phone_usage: save alert state: runtime=%v boot=%v", stateErr, bootErr)
		}
	}
	e.mu.Unlock()
	e.sampleMu.Unlock()
	if len(written) > 0 && e.env.emitNotify != nil {
		e.env.emitNotify(e.hncDir, "quota")
	}
	return len(written)
}

// ─── API ──────────────────────────────────────────────────────────

type puRxTx struct {
	Rx    uint64 `json:"rx"`
	Tx    uint64 `json:"tx"`
	Total uint64 `json:"total"`
}

func mkRxTx(v [2]uint64) puRxTx { return puRxTx{Rx: v[0], Tx: v[1], Total: puBytes(v)} }

type puDayRow struct {
	Date      string `json:"date"`
	Cell      uint64 `json:"cell"`
	Wifi      uint64 `json:"wifi"`
	Hotspot   uint64 `json:"hotspot"`
	Local     uint64 `json:"local"`
	LocalCell uint64 `json:"local_cell"`
	LocalWifi uint64 `json:"local_wifi"`
}

func (v puRxTx) plus(delta [2]uint64) puRxTx {
	return mkRxTx([2]uint64{v.Rx + delta[0], v.Tx + delta[1]})
}

func (w *puReportWindow) dayRows() (totals, via map[string]puRxTx, rows []puDayRow) {
	var cell, wifi, hs, local [2]uint64
	rows = make([]puDayRow, 0, len(w.days))
	via = map[string]puRxTx{}
	for i, d := range w.days {
		var dc [2]uint64
		for _, v := range d.Cell {
			puAdd2(&dc, v)
		}
		hotspot := d.Hotspot
		if w.simulated && i == len(w.days)-1 {
			puAdd2(&dc, w.preview)
			puAdd2(&hotspot, w.preview)
		}
		dl := d.LocalCell
		puAdd2(&dl, d.LocalWifi)
		puAdd2(&cell, dc)
		puAdd2(&wifi, d.Wifi)
		puAdd2(&hs, hotspot)
		puAdd2(&local, dl)
		for k, v := range d.HsVia {
			via[k] = via[k].plus(v)
		}
		ds := d.Date
		if len(ds) == 8 {
			ds = ds[:4] + "-" + ds[4:6] + "-" + ds[6:]
		}
		rows = append(rows, puDayRow{Date: ds, Cell: puBytes(dc), Wifi: puBytes(d.Wifi), Hotspot: puBytes(hotspot),
			Local: puBytes(dl), LocalCell: puBytes(d.LocalCell), LocalWifi: puBytes(d.LocalWifi)})
	}
	if w.preview != ([2]uint64{}) {
		via[puClassCell] = via[puClassCell].plus(w.preview)
	}
	totals = map[string]puRxTx{"cellular": mkRxTx(cell), "wifi": mkRxTx(wifi), "hotspot": mkRxTx(hs), "local": mkRxTx(local)}
	return
}

func (w *puReportWindow) hourRows() []map[string]any {
	var hours map[string]*puHour
	if len(w.days) > 0 {
		hours = w.days[len(w.days)-1].Hours
	}
	rows := make([]map[string]any, 24)
	for h := range rows {
		x := hours[strconv.Itoa(h)]
		if x == nil {
			x = &puHour{}
		}
		row := map[string]any{"h": h, "cell": puBytes(x.Cell) + w.previewHours[h], "wifi": puBytes(x.Wifi),
			"hotspot": puBytes(x.Hotspot) + w.previewHours[h], "local": puBytes(x.Local)}
		// 旧小时只有本机合计。升级前后的分量未覆盖整小时，就只提供合计。
		local := x.LocalCell
		puAdd2(&local, x.LocalWifi)
		if x.Local == local {
			row["local_cell"], row["local_wifi"] = puBytes(x.LocalCell), puBytes(x.LocalWifi)
		}
		rows[h] = row
	}
	return rows
}

func (c puConfig) anchorGB(slot, cycle string) any {
	if v, ok := c.AnchorGB[slot]; ok && c.AnchorCycle == cycle && v >= 0 {
		return v
	}
	return nil
}

func puUsedPct(used, plan uint64) any {
	if plan == 0 {
		return nil
	}
	return math.Round(float64(used)*1000/float64(plan)) / 10
}

// 只遍历物理槽。查询窗口只继承整期归属结论，不能凭局部用量猜卡，不能溯及上一期。
func (w *puReportWindow) simRows(p puSIMProbe, known bool, cfg puConfig, cycle puSlotTotals, since, start time.Time) (rows []map[string]any, unknown uint64, preview map[string]any) {
	agg, unknown := cycle.bySlot, cycle.rawUnknown
	if !since.Equal(start) {
		target, hint := cycle.target, cycle.carrier
		if since.Before(start) {
			target, hint = 0, ""
		}
		agg = puAggSIM(w.days)
		unknown, _ = puReconcileAndStripInvalidSlots(agg, p.MaxSlots, target, hint)
	}
	previewSlot := 0
	if w.preview != ([2]uint64{}) {
		previewSlot = p.Active.Slot
		if previewSlot < 1 || previewSlot > p.MaxSlots {
			previewSlot = 1
		}
	}
	rows = make([]map[string]any, 0, p.MaxSlots)
	for s := 1; s <= p.MaxSlots; s++ {
		a, c := agg[s], cycle.bySlot[s]
		present, here := p.Slots[s]
		current := known && p.Active.Slot == s
		plan := cfg.planBytes(s)
		if a == nil && c == nil && !here && !current && plan == 0 && s != previewSlot {
			continue
		}
		if a == nil {
			a = &puSimAgg{}
		}
		if c == nil {
			c = &puSimAgg{}
		}
		var active puSIM
		if current {
			active = p.Active
		}
		carrier := cmp.Or(present.Carrier, a.Carrier, c.Carrier, active.Carrier)
		if carrier == "" {
			carrier = "SIM" + strconv.Itoa(s)
		}
		carriers := []string{}
		for name := range a.Carriers {
			if name != "" && name != puUnknownSIM {
				carriers = append(carriers, name)
			}
		}
		sort.Strings(carriers)
		used := c.billable()
		row := map[string]any{
			"slot": s, "carrier": carrier, "carriers": carriers,
			"rx": a.Rx, "tx": a.Tx, "total": a.Rx + a.Tx,
			"local_rx": a.LocalRx, "local_tx": a.LocalTx,
			"hotspot_total": puSub(a.Rx+a.Tx, a.LocalRx+a.LocalTx),
			"cycle_used":    used, "plan_bytes": plan, "used_pct": puUsedPct(used, plan), "is_default_data": current,
		}
		if name := cmp.Or(present.CustomName, active.CustomName); name != "" && name != carrier {
			row["custom_name"] = name
		}
		if s == previewSlot {
			preview = row
		}
		rows = append(rows, row)
	}
	return
}

// 只在对账完成后给展示行叠加一次。保留系统、自采和校准前的原值。
func (w *puReportWindow) applyPreview(resp, row map[string]any) {
	if w.simulated {
		resp["sim_included"], resp["sim_hotspot"] = true, mkRxTx(w.preview)
	}
	if row == nil {
		return
	}
	row["rx"] = row["rx"].(uint64) + w.preview[0]
	row["tx"] = row["tx"].(uint64) + w.preview[1]
	extra := puBytes(w.preview)
	row["total"] = row["total"].(uint64) + extra
	row["hotspot_total"] = row["hotspot_total"].(uint64) + extra
	used := row["cycle_used"].(uint64) + extra
	row["cycle_used"], row["used_pct"] = used, puUsedPct(used, row["plan_bytes"].(uint64))
}

// 卡槽和诊断信息由同一拍采样提供。复制完成即释放锁，后续不持锁读账或校准。
func (e *puEngine) reportSources() (p puSIMProbe, known bool, src map[string]any, current any) {
	e.mu.Lock()
	p, known = e.simSnapshotLocked(), !e.simAt.IsZero()
	ifs := append([]puIfaceInfo(nil), e.lastIfs...)
	up, hs, lastErr, tick, route := e.lastUp, e.lastHS, e.lastErr, e.lastTick, e.lastUpIf
	e.mu.Unlock()

	sim := p.Active
	src = map[string]any{
		"sim_detect": "unknown", "sim_source": sim.Source, "ifaces": ifs, "hotspot_iface": hs,
		"upstream": up, "tether_upstream": route.Tether, "local_upstream": route.Local,
		"vpn_active": route.VPN, "counters": "/proc/net/dev",
	}
	if !tick.IsZero() {
		src["last_sample"] = tick.Unix()
	}
	if lastErr != "" {
		src["error"] = lastErr
	}
	if !known {
		return
	}
	if sim.Slot < 1 || sim.Slot > p.MaxSlots {
		current = map[string]any{"slot": 0, "carrier": puUnknownSIM, "sub_id": sim.SubID}
		return
	}
	src["sim_detect"] = "ok"
	row := map[string]any{"slot": sim.Slot, "carrier": sim.Carrier, "sub_id": sim.SubID}
	if sim.CustomName != "" && sim.CustomName != sim.Carrier {
		row["custom_name"] = sim.CustomName
	}
	return p, known, src, row
}

func (w *puReportWindow) historyNotes(src map[string]any, incomplete bool, changed map[int]bool, calRes *calResult) {
	var historyNote string
	if incomplete {
		historyNote = "本机采样未覆盖整个账期或有日账缺失。自采用量只含已记录的流量。"
	}
	if len(changed) > 0 {
		historyNote += "本期有换卡或换槽，相关卡槽保留本机按槽累计，不用单个订阅的系统总量覆盖。"
	} else if calRes != nil {
		for _, c := range calRes.NetstatsCellBySim {
			if c.Slot == 0 && c.Total > 0 {
				historyNote += "部分系统用量无法核对到本期卡槽，未用于分卡校准。"
				break
			}
		}
	}
	if historyNote != "" {
		src["history_incomplete"], src["history_note"] = true, historyNote
	}
	if puUncertainDays(w.days) || puUncertainDays(w.cycle) {
		src["date_uncertain"] = true
		src["date_note"] = "部分旧账或跨日用量无法精确分日，无法确认属于本账期的本机用量未用于提醒。"
	}
}

func (e *puEngine) report(period string, now time.Time) map[string]any {
	cfg, _, err := readPhoneConfig(e.hncDir, false)
	if err != nil {
		return map[string]any{"ok": false, "error": "config_unavailable", "detail": "套餐配置或计费日不可读，请恢复配置后重试"}
	}
	now, err = puBillingAt(e.hncDir, e, now)
	if err != nil {
		return map[string]any{"ok": false, "error": "usage_unavailable", "detail": err.Error()}
	}
	now, clockPending := clockReportAt(e.hncDir, now)
	period, since := puPeriodStart(period, now, cfg.BillingDay)
	start := puCycleStart(now, cfg.BillingDay)
	w, err := e.reportWindow(period, since, start, now)
	if err != nil {
		return map[string]any{"ok": false, "error": "usage_unavailable", "detail": err.Error()}
	}

	totals, via, byDay := w.dayRows()
	p, known, src, current := e.reportSources()
	snapshot, changed := p.filterSlots(calSnapshot(e.hncDir), w.cycle)
	usable := snapshot.forUsage(cfg, start, now)
	cycle := p.slotTotals(w.cycle, usable)
	bySim, unknown, preview := w.simRows(p, known, cfg, cycle, since, start)
	if clockPending {
		src["clock_pending"] = true
	}
	w.historyNotes(src, e.sampleCoverage().incomplete(start, now, w.cycle), changed, usable)

	end, cycStr := puCycleEnd(start), start.Format("20060102")
	_, offset := now.Zone()
	resp := map[string]any{
		"billing_timezone": now.Location().String(), "billing_offset_seconds": offset,
		"cycle_start_date": start.Format("2006-01-02"), "cycle_end_inclusive": end.Add(-time.Second).Format("2006-01-02"),
		"since_date": since.Format("2006-01-02"), "period": period, "since": since.Unix(), "until": now.Unix(),
		"billing_day": cfg.BillingDay, "cycle_start": start.Unix(), "cycle_end": end.Unix(), "max_slots": p.MaxSlots,
		"config": map[string]any{
			"billing_day": cfg.BillingDay, "warn_percent": cfg.WarnPercent,
			"plan_sim1_gb": cfg.PlanGB["1"], "plan_sim2_gb": cfg.PlanGB["2"],
			"anchor_sim1_gb": cfg.anchorGB("1", cycStr), "anchor_sim2_gb": cfg.anchorGB("2", cycStr),
			"use_netstats": cfg.netstatsMode(),
		},
		"totals": totals, "hotspot_via": via, "by_sim": bySim, "by_day": byDay,
		"unattributed_cell_bytes": unknown, "unattributed_cycle_bytes": cycle.billedUnknown,
		"default_sim": current, "sources": src,
		"hotspot_by_device": map[string]any{
			"endpoint": "/api/usage_month",
			"note":     "每台热点设备的本月 rx/tx 见 /api/usage_month(v5.26 起为计费月口径, 与设备卡「本月」同源)",
		},
	}
	cfg.alignAnchorBases(w.cycle, cycle.target)
	puCalAttach(snapshot, cfg, start, now, resp, bySim)
	w.applyPreview(resp, preview)
	if period == "today" {
		resp["by_hour"] = w.hourRows()
	}
	return resp
}

// ─── 接线 ─────────────────────────────────────────────────────────

var (
	puOnce sync.Once
	puEng  atomic.Pointer[puEngine]
)

// 手机套餐设置可能与信号采样、PhoneUsageLoop 的首次初始化并发。
// 配置读路径不启动采样器，仅采用同安装目录已完整初始化的单例。
func activePhoneUsage(hncDir string) *puEngine {
	eng := puEng.Load()
	if eng != nil && eng.hncDir == hncDir {
		return eng
	}
	return nil
}

func (s *server) phoneUsage() *puEngine {
	puOnce.Do(func() {
		hncDir := s.hncDir
		acfg := alert.NewConfig(hncDir)
		eng := newPuEngine(hncDir, puEnv{
			readNetDev: func() ([]byte, error) { return os.ReadFile("/proc/net/dev") },
			ifindex: func(name string) int {
				b, err := os.ReadFile(filepath.Join("/sys/class/net", name, "ifindex"))
				if err != nil {
					return 0
				}
				n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
				return n
			},
			hotspotIface: s.currentHotspotIface,
			upstream:     puDefaultRouteIface,
			upstreamInfo: func() puUpInfo {
				return puPickUpstream(readIfaceDetect(hncDir), time.Now().Unix(), puDefaultRouteIface())
			},
			sim:      puDetectSIM,
			simProbe: puDetectSIMProbe,
			bootID: func() string {
				b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
				return strings.TrimSpace(string(b))
			},
			emitNotify:    notify.Emit,
			emitAlert:     func(a alert.Alert) error { return alert.Append(acfg.AlertsJSONLPath, a) },
			alertsOn:      func() bool { return alert.LoadConfig(acfg.AlertsConfigPath).Enabled },
			simHotspot:    s.simHotspotHours,
			billingSource: s.limitCtl.billingSource,
		})
		puEng.Store(eng)
	})
	return puEng.Load()
}

// 原套餐告警追加副本 v5.26 T7 删除: 统一走 alert.Append(带 flock)。

func (e *puEngine) sampleAndFlush() time.Time {
	e.sampleMu.Lock()
	defer e.sampleMu.Unlock()
	now := time.Now()
	e.tick(now)
	e.flush(now)
	return now
}

// PhoneUsageLoop 每 60 秒采样+落盘, 每 5 分钟检查一次套餐告警; 停机时补采一次并落盘。
func (s *server) PhoneUsageLoop(stop <-chan struct{}) {
	e := s.phoneUsage()
	e.sampleAndFlush()
	lastAlert := time.Time{}
	// v5.22: 基准 puEvery(60s); 热点未开且熄屏无界面 300s(power_sched.go phone_usage)。
	// 计数器差分, 放慢不丢字节(只是小时桶归属更粗)。
	last := time.Now()
	for {
		if !powerWait(stop, "phone_usage", last, nil) {
			e.sampleAndFlush()
			return
		}
		now := e.sampleAndFlush()
		last = now
		if now.Sub(lastAlert) >= puSimRefresh {
			e.checkAlerts(now)
			lastAlert = now
		}
	}
}

func (s *server) apiPhoneUsage(w http.ResponseWriter, r *http.Request) {
	period := r.URL.Query().Get("period")
	switch period {
	case "", "cycle", "month", "today", "7d", "30d":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "period must be cycle|month|today|7d|30d"})
		return
	}
	out := s.phoneUsage().report(period, time.Now())
	if out["ok"] == false {
		writeJSON(w, http.StatusServiceUnavailable, out)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

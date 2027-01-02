// app_usage.go — v5.16 按应用的真实流量统计
//
// 为什么: dpid 的每应用字节数只来自它抓到的包 —— cBPF 只放行 DNS 与 TLS/QUIC
// 握手, 视频/下载的数据包根本不经过它, 所以"按应用流量"严重偏小(只有握手那点)。
// 真实字节在内核连接表(conntrack, nf_conntrack_acct=1)里: 每条连接都有双向
// 累计字节。这里后台每 10 秒读一次连接表, 按连接做字节差分, 按
// (设备, 应用, 小时) 累加 —— 和 iptables 全量统计同一个 netfilter 口径, 能对得上。
//
// 应用归属: 同 /api/connections —— ip_app_map(规则命中)优先, 否则 DNS/SNI
// 反查表归类(DNS 关联); 都没有记为「未识别」, 目的是局域网的记为「局域网」。
// 精确模式(v5.18, ct_events.go): 订阅 conntrack DESTROY 事件拿连接最终字节,
// 补上「两次采样之间开始又结束的短连接」和「连接结束前最后不到 10 秒」这两块。
// 订阅失败(权限/内核)时退回纯轮询, 那两类误差仍在(通常 < 1%)。API 带 precise。
//
// 存储: data/app_usage.YYYYMMDD.json(兼容旧 run/ 文件)(本地日期), 每分钟落盘一次(有变化才写),
// 保留 32 天。
//
//   GET /api/app_usage?days=1|3|7|30&mac=<可选>
//     → {total_up, total_down, by_app:[{id,name,category,up,down}], by_hour:[{h,up,down}],
//        by_device:[{mac,up,down}], days, since, acct, precise}

package main

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/runfs"
	"hnc.io/dpid/tzlocal"
)

const (
	appUsageEvery    = 10 * time.Second
	appUsageFlush    = 60 * time.Second
	appUsageKeepDays = 32
	appDayMaxBytes   = 32 << 20 // 与 runfs 单份 JSON 迁移预算一致
	appUnknownID     = "_unknown"
	appLocalID       = "_local"
)

// 一天的累计: hour(0-23) → "mac|app" → [up, down]
type appUsageDay struct {
	WriteGapAfter *int64                  `json:"write_gap_after,omitempty"`
	EventLoss     []usageLoss             `json:"event_loss,omitempty"`
	simApps       map[string]appUsageMeta // 只在查询副本上存在，按来源选择标签
	unknownGap    bool                    // 查询副本省略了无法区分真实与模拟字节的旧去向

	dir   string                          // 只用于进程内区分本机实例，不进 JSON
	blank bool                            // 本次启动时没有日表，不能据此推翻已有同日封锁证据
	Date  string                          `json:"date"` // YYYYMMDD(本地)
	Hours map[string]map[string][2]uint64 `json:"hours"`
	Apps  map[string]appUsageMeta         `json:"apps"`
	// v6.x 使用时长(app_time.go): hour → "mac|app" → 活跃秒数; "mac|app" → [首次, 最近] 活跃 unix。
	// 旧文件没有这些字段 → 解出来是 nil, 记账时按需创建(向后兼容)。
	Active map[string]map[string]uint32 `json:"active,omitempty"`
	Seen   map[string][2]int64          `json:"seen,omitempty"`
	// 未识别流量按目的(基础域名 / IP)聚合, 条数有上限(appUnknownMax)
	Unknown map[string]*appUnknownAgg `json:"unknown,omitempty"`
	// v5.21 共现推断(traffic_ident.go): "mac|app" → [up, down], 是 Hours 里该应用字节的子集
	Inferred map[string][2]uint64 `json:"inferred,omitempty"`
	// v6.x DPI v2(fp_learn.go): 按指纹(fp/seed)与用户纠正(user)归属的字节, "mac|app" → [up, down],
	// 都是 Hours 的子集; FPW = Σ 字节×置信度(/api/app_usage 用它算平均置信度)
	FP   map[string][2]uint64 `json:"fp,omitempty"`
	FPW  map[string]float64   `json:"fp_w,omitempty"`
	User map[string][2]uint64 `json:"user,omitempty"`
}

type appUsageMeta struct {
	Name     string `json:"name"`
	Category string `json:"category,omitempty"`
}

var appUsage struct {
	saveMu       sync.Mutex // 写者先取 saveMu 再取 mu，防止旧快照在达限或日切提交之后覆盖日表
	mu           sync.Mutex
	day          *appUsageDay
	pending      *appUsageDay // 日切后仍有跨日时长、暂缓字节或待重试的旧日表
	pendingDirty bool
	aliasDir     string // 曾经读到有效合并关系的实例
	dirty        bool
	prev         map[string][2]uint64 // 连接 key → 上次看到的 [up, down] 累计
	owners       map[string]string    // 前一轮客户端地址归属，防止 DHCP 复用时跨设备累计
	init         bool
	tails        usageTailWindow
	unbound      usageOwnerWindow
	guard        clockGuard // v5.20: 时钟不可信/跳变检测(clock_guard.go)

	sessionDir, session string
	since               time.Time // 本进程确认换代的时刻，旧连接表缓存不能作为新基线
}

func appUsagePath(hncDir, date string) string {
	return filepath.Join(hncDir, "data", "app_usage."+date+".json")
}

func appUsageLegacyPath(hncDir, date string) string {
	return filepath.Join(hncDir, "run", "app_usage."+date+".json")
}

var errAppDay = errors.New("invalid app usage day")

// JSON null 转整数时默认会变成 0。这里只接收明确的计量值，
// 有效值仍由标准解码器处理，包括上下行二元组的长度与数值边界。
func requireAppValue[T any](dec *jsontext.Decoder, _ *T) error {
	if dec.PeekKind() == 'n' {
		return errAppDay
	}
	return errors.ErrUnsupported
}

var appDayValues = jsonv2.WithUnmarshalers(jsonv2.JoinUnmarshalers(
	jsonv2.UnmarshalFromFunc(requireAppValue[uint32]),
	jsonv2.UnmarshalFromFunc(requireAppValue[uint64]),
	jsonv2.UnmarshalFromFunc(requireAppValue[[2]uint64]),
))

func validAppDate(date string) bool {
	_, err := time.Parse("20060102", date)
	return err == nil
}

// 老日表有补零小时。读取和保存时按数值判断同一表内的重复小时，
// 遇到冲突保留原文件，不能把相同用量加两次。流量和时长各自独立。
func validAppHours[T any](hours map[string]map[string]T) bool {
	var seen [24]bool
	for h, cells := range hours {
		i, err := strconv.Atoi(h)
		if err != nil || i < 0 || i >= len(seen) || seen[i] || cells == nil {
			return false
		}
		seen[i] = true
	}
	return true
}

// 给旧表继续记账时复用其原键，仅新小时使用当前的非补零格式。
func appHourKey[T any](hours map[string]map[string]T, hour int) string {
	key := strconv.Itoa(hour)
	if hours[key] != nil {
		return key
	}
	for h := range hours {
		if i, err := strconv.Atoi(h); err == nil && i == hour {
			return h
		}
	}
	return key
}

// out 为空时只校验。判定封锁时复用同一组边界，同时汇总有效秒数。
func sumAppActive(d *appUsageDay, out map[string]int) bool {
	if d == nil {
		return true
	}
	if d.Hours == nil || !validAppHours(d.Hours) || !validAppHours(d.Active) {
		return false
	}
	for _, cells := range d.Active {
		for key, sec := range cells {
			mac, app, ok := strings.Cut(key, "|")
			if !ok || mac == "" || app == "" || sec > 86400 {
				return false
			}
			// 旧日表中的模拟行仍须校验。当前预览用量由 simAddAppTimeUsed 单独添加。
			if out != nil && !isSimMAC(mac) {
				out[key] += int(sec)
			}
		}
	}
	return true
}

func validAppCells(d *appUsageDay) bool {
	if !sumAppActive(d, nil) || !validUsageLosses(d.EventLoss) || d.WriteGapAfter != nil && *d.WriteGapAfter < 0 {
		return false
	}
	for _, cells := range d.Hours {
		for key := range cells {
			_, app, ok := strings.Cut(key, "|")
			if !ok || app == "" {
				return false
			}
		}
	}
	for _, a := range d.Unknown {
		if a == nil {
			return false
		}
	}
	return true
}

func marshalAppDay(d *appUsageDay) ([]byte, error) {
	if !validAppDate(d.Date) || !validAppCells(d) {
		return nil, errAppDay
	}
	return json.Marshal(d)
}

// 只有主文件确实缺失时才查看旧目录。已有文件损坏、读失败或日期不符，
// 均不得用空白日表或旧副本覆盖。旧版只含 hours 的文件仍然可读。
func readAppDay(path, date string) (*appUsageDay, error) {
	st, err := statusFileInfo(path, appDayMaxBytes)
	if err != nil {
		return nil, err
	}
	b, err := runfs.ReadRegularTail(path, st, appDayMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("read app day: %w", err)
	}
	var d appUsageDay
	if jsonv2.Unmarshal(b, &d, jsonv2.MatchCaseInsensitiveNames(true), appDayValues) != nil || !validAppCells(&d) || d.Date != "" && d.Date != date {
		return nil, errAppDay
	}
	if d.Apps == nil {
		d.Apps = map[string]appUsageMeta{}
	}
	d.Date = date
	return &d, nil
}

func readAppUsageDay(dir, date string) (*appUsageDay, error) {
	if dir == "" || !validAppDate(date) {
		return nil, errAppDay
	}
	for _, path := range []string{appUsagePath(dir, date), appUsageLegacyPath(dir, date)} {
		d, err := readAppDay(path, date)
		if os.IsNotExist(err) {
			continue
		}
		if err == nil {
			d.dir = dir
		}
		return d, err
	}
	return nil, nil
}

func loadAppUsageDay(dir, date string) *appUsageDay {
	d, err := readAppUsageDay(dir, date)
	if d == nil && err == nil {
		d = &appUsageDay{dir: dir, blank: true, Date: date, Hours: map[string]map[string][2]uint64{}, Apps: map[string]appUsageMeta{}}
	}
	// 重启后失去了上次未提交的增量。新样本只能补在旧表上，不能清除旧缺口。
	if d != nil && d.WriteGapAfter == nil {
		d.WriteGapAfter = readAppWriteGap(dir, date)
	}
	return d
}

// 只有当前实例可消费内存表。旧版调用方直接构造的数据在第一次使用时绑定目录。
// 调用者持 appUsage.mu。
func (d *appUsageDay) belongsTo(dir string) bool {
	if d == nil {
		return false
	}
	if d.dir == "" {
		d.dir = dir
	}
	return d.dir == dir
}

func currentAppDayLocked(dir, date string) *appUsageDay {
	for _, d := range []*appUsageDay{appUsage.day, appUsage.pending} {
		if d.belongsTo(dir) && d.Date == date {
			return d
		}
	}
	return nil
}

// 已采到的暂缓字节仍归原设备。切换后即使五元组和 MAC 都没变，也不能
// 用新应用证据裁决旧流量，按未识别记入上一轮日表，不补算使用时长。
func rotateUsageSession(dir, session string, now, started time.Time) uint64 {
	added := settleHeldUsageLocked(dir)
	publishedUsage.Store(nil)
	identReset()
	fgSt.reset(now)
	fgSt.setSidechan(nil, nil)
	flowShapeReset()
	fcLiveMu.Lock()
	fcLive = nil
	fcLiveMu.Unlock()
	// 停止旧代的入队后再取走缺口。旧事件不跨代消费，缺口仍归原日。
	if losses := rotateCTFeed(); appUsage.sessionDir == dir {
		recordUsageLossLocked(now, losses)
	}
	appUsage.tails = usageTailWindow{}
	appUsage.unbound = usageOwnerWindow{}
	// 暂时无法核验 DPI 时，仍可按当前可信 MAC 记账，不把连接表全部重计。
	if session != "" || dir != appUsage.sessionDir {
		appTimeLastTick = time.Time{}
		appUsage.prev, appUsage.owners, appUsage.init = nil, nil, false
	}
	appUsage.sessionDir, appUsage.session, appUsage.since = dir, session, started
	return added
}

// 同一轮读表可能重复返回同一元组。只保留双向计数都不小于另一行的
// 实际读数。两行互相矛盾就等下一轮，不拼接不存在的计数对。
func (sn *ctSnapshot) forAppUsage() *ctSnapshot {
	if !sn.readable || sn.partial || sn.err != "" {
		return nil
	}
	// 完整表即使全缺计数也能确定五元组是否存在。缺计数行由
	// retainUsageBaselines 保留旧值或标记首次观测，不凭空补零。
	if !sn.acct || len(sn.counters) == len(sn.entries) {
		return sn
	}
	byKey := make(map[string]int, len(sn.entries))
	out := *sn
	out.entries = make([]ctEntry, 0, len(sn.entries))
	for _, e := range sn.entries {
		key := e.key()
		i, seen := byKey[key]
		if !seen {
			byKey[key] = len(out.entries)
			out.entries = append(out.entries, e)
			continue
		}
		// 先选上行最大的一行，同值取下行较大者。
		old := out.entries[i]
		if e.Acct && (!old.Acct || e.UpB > old.UpB || e.UpB == old.UpB && e.DnB > old.DnB) {
			out.entries[i] = e
		}
	}
	// 读完全部重复行再判断下行是否也最大，结果不依赖行序。
	if len(out.entries) != len(sn.entries) {
		for _, e := range sn.entries {
			if e.Acct && e.DnB > out.entries[byKey[e.key()]].DnB {
				return nil
			}
		}
	}
	return &out
}

// appUsageTick 读一次连接表, 把新增字节记到当天。返回本轮记入的字节数(测试用)。
func (s *server) appUsageTick(now time.Time) uint64 {
	run := filepath.Join(s.hncDir, "run")
	session := runfs.HotspotSession(run)
	started := time.Now()
	sn := conntrackSnapshot().forAppUsage()
	// 缺页不能表示连接已消失，保留上次完整基线和事件。
	if sn == nil {
		// 只撤销依赖本轮的实时展示和护航信号，完整基线仍可在恢复后继续差分。
		publishedUsage.Store(nil)
		return 0
	}
	book := s.realDeviceAddresses(started)
	owner := make(map[string]string, len(book.claims))
	for ip, claim := range book.claims {
		if !claim.ambiguous {
			owner[ip] = claim.mac
		}
	}
	var names map[string]ipName
	var apps map[string]ipApp
	fpSt := fpFor(s.hncDir)
	var fresh []fpFlowRec
	if session != "" {
		names, apps = s.loadIPNames(), s.loadIPApps()
		fresh = fpSt.tick(now, names)
	} else {
		dpiUserRulesRefresh(s.hncDir)
	}
	if session != runfs.HotspotSession(run) {
		return 0
	}
	// v5.27 T3 启动指纹(影子运行, 只产出启动事件): 新的 ClientHello 交给识别; 学习最多 30 分钟一次,
	// 只在本机抓包开着时做。都在 appUsage.mu / fpSt.mu 之外。
	sfp := startupFor(s.hncDir)
	sfp.observe(fresh, now)
	sfp.maybeLearn(now)

	appUsage.saveMu.Lock()
	defer appUsage.saveMu.Unlock()
	appUsage.mu.Lock()
	defer appUsage.mu.Unlock()
	// v5.20: 时钟不可信 → 整轮跳过(不消费连接表差分, 不写错日文件);
	// 跳变 → 重建基线(丢弃跨跳变的差分与积压事件), 不把一大坨字节记进一个桶/错的天。
	if appUsage.day != nil && !appUsage.day.belongsTo(s.hncDir) {
		// 同进程更换数据目录时，不得沿用另一个实例的计数器快照。
		appUsage.guard, appTimeLastTick = clockGuard{}, time.Time{}
		appUsage.prev, appUsage.owners, appUsage.init = nil, nil, false
		appUsage.day, appUsage.dirty = nil, false
	}
	if appUsage.pending != nil && !appUsage.pending.belongsTo(s.hncDir) {
		appUsage.pending, appUsage.pendingDirty = nil, false
	}
	appUsage.guard.name = "app_usage"
	clock := appUsage.guard.step(s.hncDir, now)
	if clock == clockInsane {
		return 0
	}
	var carried uint64
	if appUsage.sessionDir != s.hncDir || appUsage.session != session || clock == clockJump {
		carried = rotateUsageSession(s.hncDir, session, now, started)
		if clock == clockJump {
			// 单调时钟仍在缓存期限内时，缓存可能来自深睡或校时之前。
			// 跳变在本轮已消费，必须在任何快退之前使旧基线失效。
			appTimeLastTick = time.Time{}
			appUsage.init, appUsage.prev, appUsage.owners = false, nil, nil
		}
	}
	// 同一张连接表只消费一次。旧轮次不能覆盖新基线，也不能先取走队列里的尾段。
	if sn.at.Before(appUsage.since) || !sn.at.After(appUsage.tails.last) || now.Before(appTimeLastTick) {
		return carried
	}
	if clock == clockJump {
		appUsageAcctStep(&appUsage.prev, &appUsage.init, sn.entries, sn.at, nil, func(src string) bool { _, ok := owner[src]; return ok })
		appUsage.owners = retainUsageBaselines(sn.entries, nil, appUsage.prev, nil, owner, nil)
		appUsage.tails.last, appTimeLastTick = sn.at, now
		return carried
	}
	date := now.Format("20060102")
	defer func() {
		// 新日表读失败时，即使前日已保存，也要等本轮跨日计时完成再释放。
		if flushPendingAppDayLocked(s.hncDir) == nil && appUsage.day != nil && len(identSt.pending) == 0 && !appUsage.tails.needsDay(appUsage.pending, now) {
			appUsage.pending = nil
		}
	}()
	if appUsage.day == nil || appUsage.day.Date != date {
		if appUsage.pending != nil && appUsage.pending.Date == date {
			// 小幅回拨回到待写日期时，应继续使用内存中的完整版本。
			appUsage.day, appUsage.pending = appUsage.pending, appUsage.day
			appUsage.dirty, appUsage.pendingDirty = appUsage.pendingDirty, appUsage.dirty
		} else {
			if appUsage.day != nil {
				if flushPendingAppDayLocked(s.hncDir) != nil {
					return carried // 不用下一份日表覆盖仍未提交的旧日
				}
				// 即使前一轮刚刚保存成功，跨午夜采样也可能为旧日新增活跃秒数。
				appUsage.pending, appUsage.pendingDirty = appUsage.day, appUsage.dirty
			}
			appUsage.day = loadAppUsageDay(s.hncDir, date)
			if appUsage.day != nil && appUsage.day.blank && s.appHistoryGap(now, nil) != "" {
				// 热重启时已有当日达限凭据。禁止新建空表遮住正在恢复的日文件。
				appUsage.day = nil
			}
			appUsage.dirty = false
			if appUsage.day == nil {
				// 已有日表暂不可读，下轮重新加载；禁止以空日表开始并覆盖原数据。
				return carried
			}
		}
	}
	dscpMap, microMap, devHints := loadSidechanSnapshot(s.hncDir)
	if session != runfs.HotspotSession(run) {
		return carried
	}
	events, _, losses := takeCTEvents()
	newStarts, extra, _ := ctNewDrainUsage()
	if !appUsage.init {
		events, newStarts, extra = nil, nil, nil
	}
	keep := func(src string) bool { _, ok := owner[src]; return ok }
	// v5.21: 上一轮快照的连接(判「本轮新出现」); acct step 会从旧 map 里删掉有销毁事件的 key, 先记下
	prevKeys := appUsage.prev
	oldEv := map[string]bool{}
	// 接收时间在解码和入队之前。已读到的旧消息可能晚于换代清空才入队。
	current := events[:0]
	for _, ev := range events {
		if ev.Key == "" || ev.At.Before(appUsage.since) {
			continue
		}
		current = append(current, ev)
	}
	events = current
	for key, at := range newStarts {
		if at.Before(appUsage.since) {
			delete(newStarts, key)
			delete(extra, key)
		}
	}
	batch := usageBatch{
		snapshot: sn, baseline: prevKeys, starts: newStarts, extra: extra, claimed: oldEv,
		priorOwner: appUsage.owners, currentOwner: owner,
	}
	events, late, invalid := appUsage.tails.take(now, events, &batch)
	if invalid > 0 {
		if losses == nil {
			losses = map[string]uint64{}
		}
		losses["invalid_event"] += invalid
	}
	recordUsageLossLocked(now, losses)
	appUsage.unbound.observe(now, sn, book, prevKeys, newStarts)
	deltas := appUsageAcctStep(&appUsage.prev, &appUsage.init, sn.entries, sn.at, events, keep)
	appUsage.owners = retainUsageBaselines(sn.entries, prevKeys, appUsage.prev, batch.priorOwner, owner, oldEv)
	for _, ev := range events {
		if !ev.HasCnt && ev.At.After(sn.at) {
			delete(prevKeys, ev.Key)
			delete(appUsage.prev, ev.Key)
		}
	}
	origin := &usageOrigin{day: appUsage.day, at: now, seconds: appTimeTickSec(now)}
	appUsage.tails.advance(origin, &batch, appUsage.prev)
	deltas = stableOwnerDeltas(deltas, batch.priorOwner, owner)
	if session == "" {
		// 连接表与显式 IP 纠正独立于抓包。此时禁用域名、指纹、共现和侧信道。
		added := origin.record(append(deltas, late...), owner, nil, nil, nil)
		if added > 0 {
			appUsage.dirty = true
		}
		return added + carried
	}
	isNew := func(k string) bool { _, ok := prevKeys[k]; return !ok && !oldEv[k] }
	ix := identSt.observe(now, deltas, newStarts, isNew, owner, apps, names)
	// v6.x DPI v2: 指纹/用户纠正归属(fp_learn.go)
	ix.fp = fpSt
	flowShapeTick(sn.at, sn, events, owner, apps, names, isNew) // DPI v2: 流形态分类(flow_shape.go)
	flowClsTick(sn.at, s.hncDir)                                // v5.28 B3: 流量形状分类器收割/重训(flow_cls.go, 影子)
	fgSt.setSidechan(microMap, devHints)
	ix.dscpByMAC = dscpMap
	added := origin.record(append(deltas, late...), owner, apps, names, ix)
	if sn.acct || len(sn.entries) == 0 {
		publishedUsage.Store(&usageObservation{dir: s.hncDir, session: session, at: sn.at})
	} else {
		publishedUsage.Store(nil)
	}
	if len(deltas) > 0 || added > 0 {
		appUsage.dirty = true
	}
	return added + carried
}

// 已见五元组仍在，但该行缺计数或本轮没有设备归属。不能因一次缺失
// 丢掉基线，恢复时重记连接全部字节。旧 MAC 只供下一轮比较，不参与本轮归属。
func retainUsageBaselines(entries []ctEntry, prev, next map[string][2]uint64, previous, current map[string]string, ended map[string]bool) map[string]string {
	owners := current
	cloned := false
	for i := range entries {
		e := &entries[i]
		mac := current[e.Src]
		if mac != "" && e.Acct {
			continue
		}
		old, key := previous[e.Src], e.key()
		v, seen := prev[key]
		if !seen || ended[key] || old == "" || mac != "" && mac != old {
			// 首次看到连接时也可能没有归属或缺计数。用饱和差分上界标记
			// 这条已存在的连接，下次可信读数只建基线。其他新连接照常入账。
			next[key] = missingUsageBaseline()
			continue
		}
		next[key] = v
		if mac == "" {
			if !cloned {
				owners = maps.Clone(current)
				cloned = true
			}
			owners[e.Src] = old
		}
	}
	return owners
}

// 已切换归属的采样区间无法分摊，保留新基线，避免把前一台设备的流量计入新设备。
func stableOwnerDeltas(ds []appUsageDelta, prev, cur map[string]string) []appUsageDelta {
	if prev == nil {
		return ds
	}
	out := ds[:0]
	for _, d := range ds {
		// 新端口是独立连接，换主不影响它的整段增量。
		if old := prev[d.Src]; old == "" || old == cur[d.Src] || d.fresh {
			out = append(out, d)
		}
	}
	return out
}

// appUsageRecord 把一轮差分记到当天(调用方持 appUsage.mu; 无 I/O, 单测直接喂)。
// 字节按 (设备, 应用, 小时) 累加; 同时把本轮每个 (设备, 应用) 的字节交给
// appTimeStep 记使用时长, 未识别的目的交给 appUnknownAdd 聚合。
func appUsageRecord(d *appUsageDay, deltas []appUsageDelta, owner map[string]string,
	apps map[string]ipApp, names map[string]ipName, now time.Time, tickSec int) uint64 {
	return appUsageRecordIdent(d, deltas, owner, apps, names, now, tickSec, nil)
}

// appUsageRecordIdent v5.21: 同 appUsageRecord, ix 非 nil 时叠加 traffic_ident.go 的
// 隧道归属(_tunnel)、共现推断(记 d.Inferred)与新连接暂缓(ix.released 在本轮补记)。
func appUsageRecordIdent(d *appUsageDay, deltas []appUsageDelta, owner map[string]string,
	apps map[string]ipApp, names map[string]ipName, now time.Time, tickSec int, ix *identCtx) uint64 {
	origin := &usageOrigin{day: d, at: now, seconds: tickSec}
	return origin.record(deltas, owner, apps, names, ix)
}

func (origin *usageOrigin) record(deltas []appUsageDelta, owner map[string]string,
	apps map[string]ipApp, names map[string]ipName, ix *identCtx) uint64 {
	var added uint64
	d, now := origin.day, origin.at
	origin.hour, origin.tick = appHourKey(d.Hours, now.Hour()), map[string]uint64{}
	cats := map[string]string{}
	type window struct {
		origin   *usageOrigin
		mac, key string
	}
	var uncertain map[window]uint64
	var fobs []fgObs // DPI v2 前台模型(fg_model.go)的输入: 已定归属的差分
	if ix != nil && len(ix.released) > 0 {
		deltas = append(append([]appUsageDelta(nil), ix.released...), deltas...)
		ix.released = nil
	}
	for _, dl := range deltas {
		mac := owner[dl.Src]
		// 延迟裁决时发生换机/离线，仍归原设备，不读取新设备的域名或指纹。
		moved := dl.heldOwner != "" && dl.heldOwner != mac
		if moved {
			mac = dl.heldOwner
		}
		apps, names := dpiFlowEvidence(mac, dl.Src, dl.Dst, apps, names)
		flow := ix
		if ix != nil && (apps == nil || names == nil || ix.apps[dl.Dst].byClient != nil) {
			scoped := *ix
			scoped.apps, scoped.names = apps, names
			flow = &scoped
		}
		id, meta := appUnknownID, appUsageMeta{Name: "未识别"}
		inferred := false
		attrSrc, attrConf := "", 0.0 // v6.x DPI v2: "fp"/"seed"/"user" 单独计数
		if moved {
			flow, names = nil, nil
		} else if dl.Dst != "" && (isPrivateIP(dl.Dst) || owner[dl.Dst] != "") {
			id, meta = appLocalID, appUsageMeta{Name: "局域网"}
		} else if flow == nil && apps == nil && names == nil {
			if a, ok := dpiUserMatchIP(dl.Dst, dl.Dport, now, mac); ok {
				id, meta, attrSrc = a.ID, appUsageMeta{Name: a.Name, Category: a.Category}, "user"
			}
		} else if dl.heldOwner == "" && flow.hold(dl, origin) {
			continue // 新连接等共现窗口合上, 下一轮随 ix.released 补记
		} else if fa, ok := flow.fpClassify(dl); ok { // 用户纠正 > 规则库 > 指纹 > 共现/隧道启发式(fp_learn.go)
			id, meta, attrSrc, attrConf = fa.App.ID, appUsageMeta{Name: fa.App.Name, Category: fa.App.Category}, fa.Src, fa.Conf
		} else if xid, xm, xinf, ok := flow.classify(dl, mac); ok {
			id, meta, inferred = xid, xm, xinf
		} else if a, src, ok := appForIPSrc(dl.Dst, apps, names); ok {
			id, meta = a.ID, appUsageMeta{Name: a.Name, Category: a.Category}
			if src == "user" {
				attrSrc = "user"
			}
		}
		// DPI v2(ip_owner.go): 以上都没归上、且目的 IP 没有反查名 → 按 IP 归属库归到
		// 「XX系(未细分)」伪应用(只限消费级应用运营方; 云/CDN/运营商仍记未识别)。优先级最低。
		if !moved && id == appUnknownID && dl.Dst != "" && names[dl.Dst].Name == "" {
			if a, ok := orgAppForIP(dl.Dst); ok {
				id, meta = a.ID, appUsageMeta{Name: a.Name, Category: a.Category}
			}
		}
		d, hour := origin.day, origin.hour
		if o := dl.origin; o != nil {
			d, hour = o.day, o.hour
			if d == appUsage.pending {
				appUsage.pendingDirty = true
			} else if d == appUsage.day {
				appUsage.dirty = true
			}
		}
		if d.Hours[hour] == nil {
			d.Hours[hour] = map[string][2]uint64{}
		}
		mk := mac + "|" + id
		v := d.Hours[hour][mk]
		v[0] += dl.Up
		v[1] += dl.Dn
		d.Hours[hour][mk] = v
		if inferred {
			if d.Inferred == nil {
				d.Inferred = map[string][2]uint64{}
			}
			iv := d.Inferred[mk]
			iv[0] += dl.Up
			iv[1] += dl.Dn
			d.Inferred[mk] = iv
		}
		appUsageAddSrc(d, mk, attrSrc, attrConf, dl.Up, dl.Dn)
		if old, ok := d.Apps[id]; !ok || old.Name != meta.Name || old.Category != meta.Category {
			d.Apps[id] = meta
		}
		added += dl.Up + dl.Dn
		active := dl.Up + dl.Dn
		o := dl.origin
		if o == nil {
			o = origin
		}
		if dl.bucketGap {
			o.noteUnsettled()
		}
		if bounds := dl.timing; bounds != nil && !moved {
			active = bounds.low
			if bounds.high > active {
				if uncertain == nil {
					uncertain = make(map[window]uint64)
				}
				uncertain[window{o, mac, mk}] += bounds.high - active
			}
		}
		if dl.origin != nil {
			if !moved {
				dl.origin.addActive(mk, id, meta.Category, active)
			}
		} else {
			origin.tick[mk] += active
			cats[id] = meta.Category
			if !dl.Closing && origin == appUsage.tails.origin {
				if state, ok := appUsage.tails.awaitNew[dl.Key]; ok && state.app != id {
					state.app = id
					appUsage.tails.awaitNew[dl.Key] = state
				}
			}
		}
		if id == appUnknownID && dl.Dst != "" {
			appUnknownAdd(d, dl.Dst, names[dl.Dst].Name, mac, dl.Up+dl.Dn)
		}
		if flow != nil && mac != "" && id != appUnknownID && id != appLocalID {
			var dscpCls uint8
			if ix.dscpByMAC != nil {
				dscpCls = dscpClassForDelta(ix.dscpByMAC[mac], dl.Proto, dl.Dst, dl.Dport)
			}
			fobs = append(fobs, fgObs{
				MAC: mac, ID: id, Name: meta.Name, Category: meta.Category, Key: dl.Key,
				Up: dl.Up, Dn: dl.Dn, Inferred: inferred,
				IsIPv6: dl.IsIPv6, Closing: dl.Closing, DSCPClass: dscpCls,
			})
		}
	}
	appTimeStep(d, origin.tick, cats, now, origin.seconds)
	for item, possible := range uncertain {
		o := item.origin
		if n := o.tick[item.key]; !appTimeActive(n, o.seconds) && appTimeActive(n+possible, o.seconds) {
			o.noteTimeLoss(item.mac)
		}
	}
	if ix != nil { // 只在真实采样路径(appUsageTick)上推进前台模型
		fgSt.step(now, fobs, "")
	}
	return added
}

// appUsageDelta 一条连接本轮新增的字节
type appUsageDelta struct {
	timing    *usageTimeRange
	heldOwner string // 共现暂缓前的设备归属
	origin    *usageOrigin
	bucketGap bool // 终值合计已知，但不能证明分时段的数额
	fresh     bool // 仅上次完整快照中没有的独立连接
	Src, Dst  string
	Up, Dn    uint64
	Key       string // v5.21: 连接五元组 key(ctEntry.key() 格式), 给 VPN 识别/共现推断用; 单测可留空
	Proto     string
	Dport     int
	IsIPv6    bool
	Closing   bool
}

func isTCPClosingState(st string) bool {
	switch st {
	case "CLOSE", "FIN_WAIT", "TIME_WAIT", "CLOSE_WAIT", "LAST_ACK":
		return true
	default:
		return false
	}
}

func satSub(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return 0
}

// appUsageAcctStep 纯记账逻辑(无 I/O, 单测直接喂数据)。
//
//	prev:   上一轮快照里各连接的 [up, down] 累计(只含 keep 的连接), 本函数会替换它
//	init:   是否已建立基线; 第一轮只建基线, 历史字节与此前缓冲的事件都不算
//	entries/snapAt: 本轮 /proc 快照及其开始读取的时间
//	events: 自上一轮以来收到的 DESTROY 事件(带最终字节)
//
// 规则(保证不重复计数):
//  1. 事件的 key 在 prev 里 → 记「最终 − 上次快照」(连接的尾巴), 并从 prev 删掉;
//     不在 prev 里 → 这条连接从没被快照看到过, 记它的全部字节。
//  2. 本轮快照里某 key 有销毁事件且事件晚于快照开始时间 → 快照里这条是已死连接
//     的旧读数(字节已由事件记完), 跳过、也不进新 prev; 事件早于快照 → 同五元组
//     新建的连接, 按新连接处理(prev 已被规则 1 删掉 → 记全部字节)。
//  3. 其余照旧: 在 prev 里记差分(计数器变小按 0), 不在 prev 里(非首轮)记全部。
func appUsageAcctStep(prev *map[string][2]uint64, init *bool, entries []ctEntry, snapAt time.Time,
	events []ctDestroy, keep func(src string) bool) []appUsageDelta {
	next := make(map[string][2]uint64, len(entries))
	if !*init {
		for i := range entries {
			e := &entries[i]
			if keep(e.Src) {
				next[e.key()] = [2]uint64{e.UpB, e.DnB}
			}
		}
		*prev, *init = next, true
		return nil
	}
	if *prev == nil {
		*prev = map[string][2]uint64{}
	}
	var out []appUsageDelta
	dead := map[string]time.Time{}
	for _, ev := range events {
		if !keep(ev.Src) {
			continue
		}
		if !ev.HasCnt {
			// 已确认旧流结束，只缺终值。保留快照中能证明的部分。
			if !ev.At.After(snapAt) {
				delete(*prev, ev.Key)
			}
			continue
		}
		if t, ok := dead[ev.Key]; !ok || ev.At.After(t) {
			dead[ev.Key] = ev.At
		}
		out = append(out, ev.delta((*prev)[ev.Key]))
		delete(*prev, ev.Key)
	}
	for i := range entries {
		e := &entries[i]
		if !keep(e.Src) {
			continue
		}
		k := e.key()
		if t, ok := dead[k]; ok && t.After(snapAt) {
			continue // 旧读数, 连接已由事件结清
		}
		cur := [2]uint64{e.UpB, e.DnB}
		next[k] = cur
		du, dd := cur[0], cur[1] // 两次采样之间新建的连接: 全部字节都发生在这段时间里
		p, seen := (*prev)[k]
		if seen {
			du, dd = satSub(cur[0], p[0]), satSub(cur[1], p[1])
		}
		closing := isTCPClosingState(e.State)
		if du != 0 || dd != 0 || closing {
			out = append(out, appUsageDelta{
				Src: e.Src, Dst: e.Dst, Up: du, Dn: dd, Key: k,
				Proto: e.Proto, Dport: e.Dport, IsIPv6: e.Family == "ipv6", Closing: closing, fresh: !seen,
			})
		}
	}
	*prev = next
	return out
}

func saveAppUsageDay(dir string, d *appUsageDay) error {
	if dir == "" || d == nil || d.dir != "" && d.dir != dir {
		return errAppDay
	}
	b, err := marshalAppDay(d)
	return commitAppDay(dir, d.Date, b, err)
}

func writeAppDay(dir, date string, b []byte) error {
	if !validAppDate(date) || len(b) == 0 || len(b) > appDayMaxBytes {
		return errAppDay
	}
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0755); err != nil {
		return err
	}
	path := appUsagePath(dir, date)
	if _, err := readAppDay(path, date); err != nil && !os.IsNotExist(err) {
		return err
	}
	return writeFileAtomicWithPerm(path, b, 0600)
}

func migrateAndPruneAppUsageFiles(dir, cutDate string) {
	if dir == "" || cutDate != "" && !validAppDate(cutDate) {
		return
	}
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0755); err != nil || backupDirCheck(dataDir, false) != nil {
		return
	}
	for _, root := range []string{filepath.Join(dir, "run"), dataDir} {
		if backupDirCheck(root, false) != nil {
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasPrefix(name, "app_usage.") {
				continue
			}
			base := strings.TrimPrefix(name, "app_usage.")
			date, marker := strings.CutSuffix(base, appWriteErrorSuffix)
			if !marker {
				if !strings.HasSuffix(base, ".json") {
					continue
				}
				date = strings.TrimSuffix(base, ".json")
			}
			if !validAppDate(date) {
				continue
			}
			src := filepath.Join(root, name)
			st, err := os.Lstat(src)
			if err != nil || !runfs.ValidRegular(st) {
				continue
			}
			if cutDate != "" && date < cutDate {
				if runfs.StillSource(src, st) {
					_ = os.Remove(src)
				}
				continue
			}
			if root == dataDir {
				continue
			}
			if marker {
				migrateAppWriteGap(src, filepath.Join(dataDir, name), st)
				continue
			}
			if _, err := readAppDay(src, date); err != nil {
				continue
			}
			dst := appUsagePath(dir, date)
			if _, err = readAppDay(dst, date); os.IsNotExist(err) {
				// 原样保留旧版本扩展字段，删除前复核来源仍然相同。
				var raw []byte
				if raw, err = runfs.ReadRegularTail(src, st, appDayMaxBytes); err == nil && runfs.StillSource(src, st) {
					if err = writeAppDay(dir, date, raw); err == nil {
						_, err = readAppDay(dst, date)
					}
				} else {
					continue
				}
			}
			if err == nil && runfs.StillSource(src, st) {
				_ = os.Remove(src)
			}
		}
	}
}

// 持 appUsage.mu。前日可能还要接收本轮释放的暂缓字节，不能在锁外读取可变日表。
func flushPendingAppDayLocked(dir string) error {
	if appUsage.pending.belongsTo(dir) && appUsage.pendingDirty {
		if err := saveAppUsageDay(dir, appUsage.pending); err != nil {
			return err
		}
		appUsage.pendingDirty = false
	}
	return nil
}

// date 为空表示周期刷新，否则只在新达限回执前提交对应日期。
func flushAppUsageDays(dir, date string) error {
	appUsage.saveMu.Lock()
	defer appUsage.saveMu.Unlock()
	appUsage.mu.Lock()
	var previous error
	if date == "" {
		previous = flushPendingAppDayLocked(dir)
	}
	current := appUsage.day
	if !appUsage.dirty || !current.belongsTo(dir) || date != "" && current.Date != date {
		appUsage.mu.Unlock()
		return previous
	}
	snapshot, err := marshalAppDay(current)
	if err == nil {
		appUsage.dirty = false
	}
	appUsage.mu.Unlock()
	if err = commitAppDay(dir, current.Date, snapshot, err); err != nil {
		appUsage.mu.Lock()
		appUsage.dirty = true
		appUsage.mu.Unlock()
	}
	return errors.Join(previous, err)
}

func (s *server) appUsageFlush(now time.Time) error {
	err := flushAppUsageDays(s.hncDir, "")
	fgSt.flush(now)
	if clockSane(s.hncDir, now) {
		migrateAndPruneAppUsageFiles(s.hncDir, tzlocal.CivilDate(now, -appUsageKeepDays).Format("20060102"))
	}
	return err
}

// AppUsageLoop 后台采样(基准 10s, v5.22 按活动状态自适应, 见 power_sched.go)与落盘(60s)
func (s *server) AppUsageLoop(stop <-chan struct{}) {
	last := time.Now()
	lastFlush := last
	if clockSane(s.hncDir, last) {
		migrateAndPruneAppUsageFiles(s.hncDir, tzlocal.CivilDate(last, -appUsageKeepDays).Format("20060102"))
	}
	fgSt.load(s.hncDir, last)  // DPI v2: 载入今天已有的前台时间线
	setStartupHMMDir(s.hncDir) // v5.27 T4: 前台 HMM 读本目录的启动事件(startup_fp.go)
	window := newAppUsageWindow()
	for {
		if !powerWaitObserved(stop, "app_usage", last, s.appUsageFlags, window.observe) {
			if err := s.finishAppUsage(time.Now()); err != nil {
				log.Printf("应用用量停止时未提交：%v", err)
			}
			return
		}
		now := time.Now()
		window.prepare(now.Sub(last))
		window = newAppUsageWindow()
		last = now
		s.appUsageTick(now)
		s.appTimeEnforce(now) // v6.x: 应用时长上限 → 告警(封锁由下一行的派生封锁项落地)
		s.connBlockRefresh()  // v5.16: 域名封锁跟随反查表更新 IP
		if now.Sub(lastFlush) >= appUsageFlush {
			if err := s.appUsageFlush(now); err != nil {
				log.Printf("应用用量未提交，等待重试：%v", err)
			}
			lastFlush = now
		}
	}
}

// ─── 查询 ─────────────────────────────────────────────────────────────

// readable/acct 只描述当前连接表。历史查询另行报告日表与设备归属是否完整，
// 即使实时采集不可用，也可查看已可靠保存的历史。
type appHistoryStatus struct {
	timeMAC      func(string) string // 只在查询活跃时长时解析计时缺口的设备别名
	lastCommit   map[string]int64
	losses       []usageLoss
	selected     string
	reason       string
	found, byMAC bool
	samples      []appDaySample
}

// 一个日期只进一类。只计算通过同一 MAC 过滤和指标筛选的单元格，
// 有时长不代表有字节，缺单元格也不能当成一条零值记录。
type appDaySample struct {
	date                   string
	failed, found, nonzero bool
}

func (a *appDaySample) add(nonzero bool) {
	a.found = true
	a.nonzero = a.nonzero || nonzero
}

func (h appHistoryStatus) coverage() map[string]any {
	recorded, zero, missing, failed := []string{}, []string{}, []string{}, []string{}
	for _, a := range h.samples {
		switch {
		case a.failed:
			failed = append(failed, a.date)
		case a.nonzero:
			recorded = append(recorded, a.date)
		case a.found:
			zero = append(zero, a.date)
		default:
			missing = append(missing, a.date)
		}
	}
	return map[string]any{
		"total_days": len(h.samples), "covered_days": len(recorded) + len(zero),
		"recorded_dates": recorded, "zero_dates": zero,
		"missing_dates": missing, "error_dates": failed,
	}
}

func (h *appHistoryStatus) resolver(dir string) func(string) string {
	al, _, err := appUsageAliases(dir)
	if err != nil {
		h.reason = "aliases_unavailable"
	}
	return func(m string) string { return resolveMACAlias(al, m) }
}

func (h *appHistoryStatus) day(s *server, date string, now time.Time) (*appUsageDay, *appDaySample) {
	d, err := copyAppUsageDay(s.hncDir, date)
	failed := err != nil || h.byMAC && h.reason == "aliases_unavailable"
	if err == nil && date == now.Format("20060102") {
		gap := s.appHistoryGap(now, d)
		if h.reason == "" {
			h.reason = gap
		}
		failed = failed || gap != ""
	}
	if err != nil && h.reason == "" {
		h.reason = "read_failed"
		if errors.Is(err, errAppDay) {
			h.reason = "invalid_day"
		}
	}
	if !isSimMAC(h.selected) {
		if d != nil {
			h.addLosses(d)
		}
		if h.recordWriteGap(s.hncDir, date, d) {
			failed = true
		}
	}
	d = s.simMergeAppUsageDay(d, date, h.selected)
	if h.samples == nil {
		if d != nil && (len(d.Hours) > 0 || len(d.Active) > 0 || len(d.Unknown) > 0) {
			h.found = true
		}
		return d, nil
	}
	h.samples = append(h.samples, appDaySample{date: date, failed: failed})
	return d, &h.samples[len(h.samples)-1]
}

func (h appHistoryStatus) report(out map[string]interface{}) {
	// 带覆盖信息的查询，以筛选设备和指标后的样本为准。
	for _, sample := range h.samples {
		if sample.found {
			h.found = true
			break
		}
	}
	status := "available"
	if len(h.lastCommit) > 0 {
		out["history_last_commit"] = h.lastCommit
		if h.reason == "" {
			h.reason = "writer_failed"
		}
	}
	out["events_lost"] = len(h.losses) > 0
	if len(h.losses) > 0 {
		out["event_loss"] = h.losses
		if h.reason == "" {
			h.reason = "events_lost"
		}
	}
	switch {
	case h.reason != "" && (!h.found || h.byMAC && h.reason == "aliases_unavailable"):
		status = "unavailable"
	case h.reason != "":
		status = "partial"
	case !h.found:
		status, h.reason = "empty", "no_samples"
	}
	out["history_status"], out["history_reason"] = status, h.reason
	if h.samples != nil {
		out["coverage"] = h.coverage()
	}
}

func (s *server) apiAppUsage(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 {
		days = 1
	}
	if days > 31 {
		days = 31
	}
	mac := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mac")))
	if mac != "" && !validMAC(mac) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mac"})
		return
	}
	hist := appHistoryStatus{byMAC: mac != "", samples: make([]appDaySample, 0, days)}
	resolve := hist.resolver(s.hncDir)
	if mac != "" {
		mac = resolve(mac)
		hist.selected = mac
	}
	now, pending := clockReportAt(s.hncDir, time.Now())
	byApp := map[string]*usageTotals{}
	byDev := map[string]*usageTotals{}
	var byHour [24]usageTotals
	meta := map[string]appUsageMeta{}
	activeByApp := map[string]uint64{}
	inferredByApp := map[string]uint64{} // v5.21 共现推断的字节
	var total usageTotals
	var totInferred uint64
	srcAgg := newAppUsageSrcAgg() // v6.x DPI v2: 指纹/用户纠正字节(fp_learn.go)
	since := ""
	for i := days - 1; i >= 0; i-- {
		date := tzlocal.CivilDate(now, -i).Format("20060102")
		d, sample := hist.day(s, date, now)
		if d == nil {
			continue
		}
		if since == "" {
			since = date
		}
		srcAgg.addDay(d, mac, resolve)
		for mk, v := range d.Inferred {
			sep := strings.IndexByte(mk, '|')
			if sep < 0 || (mac != "" && resolve(mk[:sep]) != mac) {
				continue
			}
			inferredByApp[mk[sep+1:]] += v[0] + v[1]
			totInferred += v[0] + v[1]
		}
		for _, cells := range d.Active { // v6.x 使用时长
			for mk, sec := range cells {
				sep := strings.IndexByte(mk, '|')
				if sep < 0 || (mac != "" && resolve(mk[:sep]) != mac) {
					continue
				}
				activeByApp[mk[sep+1:]] += uint64(sec)
			}
		}
		for h, cells := range d.Hours {
			hi, _ := strconv.Atoi(h)
			for mk, v := range cells {
				sep := strings.IndexByte(mk, '|')
				if sep < 0 {
					continue
				}
				m, id := resolve(mk[:sep]), mk[sep+1:]
				if mac != "" && m != mac {
					continue
				}
				sim := isSimMAC(mk[:sep])
				d.useLabel(meta, id, sim)
				if byApp[id] == nil {
					byApp[id] = &usageTotals{}
				}
				if byDev[m] == nil {
					byDev[m] = &usageTotals{}
				}
				byApp[id].add(v, sim)
				byDev[m].add(v, sim)
				if hi >= 0 && hi < 24 {
					byHour[hi].add(v, sim)
				}
				sample.add(v[0] != 0 || v[1] != 0)
				total.add(v, sim)
			}
		}
	}
	apps := make([]map[string]interface{}, 0, len(byApp))
	for id, a := range byApp {
		m := meta[id]
		name := m.Name
		if name == "" {
			name = id
		}
		apps = append(apps, srcAgg.annotate(id, a.mark(map[string]interface{}{"id": id, "name": name, "category": m.Category,
			"up": a.up, "down": a.dn, "sdk": appTier(m.Category) == tierHidden,
			"active_sec": activeByApp[id], "inferred_bytes": inferredByApp[id]})))
	}
	sort.Slice(apps, func(i, j int) bool {
		ti := apps[i]["up"].(uint64) + apps[i]["down"].(uint64)
		tj := apps[j]["up"].(uint64) + apps[j]["down"].(uint64)
		if ti != tj {
			return ti > tj
		}
		return fmt.Sprint(apps[i]["id"]) < fmt.Sprint(apps[j]["id"])
	})
	devs := make([]map[string]interface{}, 0, len(byDev))
	for m, a := range byDev {
		devs = append(devs, a.mark(map[string]interface{}{"mac": m, "up": a.up, "down": a.dn}))
	}
	sort.Slice(devs, func(i, j int) bool {
		return devs[i]["up"].(uint64)+devs[i]["down"].(uint64) > devs[j]["up"].(uint64)+devs[j]["down"].(uint64)
	})
	hours := make([]map[string]interface{}, 24)
	for h := 0; h < 24; h++ {
		hours[h] = byHour[h].mark(map[string]interface{}{"h": h, "up": byHour[h].up, "down": byHour[h].dn})
	}
	sn := conntrackSnapshot()
	resp := map[string]interface{}{
		"ok": true, "days": days, "mac": mac, "since": since,
		"total_up": total.up, "total_down": total.dn,
		// v5.21: inferred_bytes = 其中按共现推断归到应用的字节(界面标「推测」)
		"by_app": apps, "by_device": devs, "by_hour": hours, "inferred_bytes": totInferred,
		"readable": sn.readable, "acct": sn.acct,
		// v6.x DPI v2: fp_bytes = 按学习指纹归属的字节(界面标「指纹识别」), user_bytes = 按用户纠正归属的字节
		"fp_bytes": srcAgg.totFP, "user_bytes": srcAgg.totUser,
		// v5.18: true = conntrack DESTROY 事件订阅在线(短连接/连接尾巴也计入)
		"precise": sn.acct && len(sn.counters) == len(sn.entries) && sn.forAppUsage() != nil && ctEventsPrecise(),
	}
	if mac == "" {
		resp["pending_owner_flows"] = s.pendingUsageOwners(time.Now())
	}
	total.mark(resp)
	hist.report(resp)
	if pending {
		resp["clock_pending"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

func ctKeyProtoDport(k string) (string, int) {
	parts := strings.Split(k, "|")
	if len(parts) == 5 {
		dport := 0
		for i := 0; i < len(parts[4]); i++ {
			c := parts[4][i]
			if c < '0' || c > '9' {
				dport = 0
				break
			}
			dport = dport*10 + int(c-'0')
		}
		return parts[0], dport
	}
	return "", 0
}

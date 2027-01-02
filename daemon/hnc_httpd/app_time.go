// app_time.go — v6.x DPI 增强: 应用使用时长 / 每日时长上限 / 按类别封锁 / 未识别流量
//
// 1. 使用时长(使用时长): app_usage.go 每 10 秒一轮的连接表差分里, 某 (设备, 应用)
//    本轮字节 ≥ appActiveMinBytes(按实际间隔折算, 10 秒 8 KB ≈ 0.8 KB/s)且应用属于
//    「真应用」档(appTier == tierApp; 广告/SDK/CDN/系统服务不算)→ 这一轮记为活跃,
//    活跃秒数按 (mac, app, 小时) 累加进同一个日文件(appUsageDay.Active/Seen, 可选字段,
//    旧文件照常加载)。
// 2. 每日时长上限(应用时长上限): data/app_controls.json 的 time_limits。今天活跃秒数
//    达到上限 → 这台设备的这个应用被封锁到本地次日 0 点: 不写 conn_blocks.json, 而是
//    展开时现算「派生封锁项」(connBlock.Source="app_time", Until=次日 0 点), 由现有
//    conn_blocks 机制(IP 层 + DNS 层)落地; 过了 0 点当天用量归零, 派生项自然消失,
//    后台 10 秒一次的 connBlockRefresh 发现展开结果变了就重跑脚本 → 自动解封。
//    告警: 用完一次、提前 5 分钟预警一次, 每 (设备, 应用, 天) 各一次。
// 3. 按类别封锁(按类别封锁): category_blocks, 同样是派生封锁项(Source="category")。
// 4. 未识别流量: app 归不上的连接按目的(反查名的基础域名, 否则 IP)聚合今天的字节,
//    条数有上限, 给用户「教规则」用。
//
// 模拟设备(MAC 前缀 02:5e:00, 模拟 agent 造的假设备)永远不下发 iptables。
//
//   GET /api/app_time?mac=&days=1..31
//   GET /api/dpi_unknown?days=1..31
//   动作 app_time_limit_set {mac, app_id, minutes}   minutes=0 等同删除
//        app_time_limit_del {mac, app_id}
//        category_block_set {mac, category, enabled}

package main

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/alert"
	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
	"hnc.io/dpid/tzlocal"
)

const (
	// 活跃阈值: 每 10 秒 8 KB。微信/QQ 等后台心跳通常 < 1 KB/分钟, 推送偶发几 KB;
	// 刷短视频/看视频/打游戏远超此值; 前台文字聊天、看图文一般也能过(图片/表情包)。
	appActiveMinBytes = 8 * 1024
	appTimeMaxTickSec = 20     // 两轮间隔异常长(休眠/卡顿)时最多记 20 秒, 不凭空多算
	appTimeWarnSec    = 5 * 60 // 提前 5 分钟预警
	appTimeMaxMinutes = 24 * 60

	appUnknownMax     = 300 // 每天最多聚合多少个未识别目的
	appUnknownPruneTo = 200 // 满了裁到多少(按字节保留大的)
	appUnknownMaxMACs = 8   // 每个目的最多记几台设备

	appCtlMaxLimits    = 200
	appCtlMaxCatBlocks = 100

	appBlockMaxDomains    = 256  // 单个应用最多展开后缀(修复抖音 92 后缀截断漏封 snssdk.com 等)
	appCatMaxDomains      = 1024 // 单个类别最多展开后缀(video/game/social 达 469~850 个)
	appBlockMaxExtraNames = 32   // 反查表里归到该应用、但规则后缀没覆盖的名字
	appBlockMaxIPs        = 64   // ip_app_map(IP 规则命中)里归到该应用的 IP

	connBlockSrcAppTime  = "app_time"
	connBlockSrcCategory = "category"
)

// 模拟设备: 永不下发 iptables
func dpiCtlSkipMAC(mac string) bool {
	return strings.HasPrefix(strings.ToLower(mac), "02:5e:00:")
}

// ─── 1. 使用时长记账 ───────────────────────────────────────────────────

type appUnknownAgg struct {
	B  uint64   `json:"b"`
	M  []string `json:"m,omitempty"`
	S  string   `json:"s,omitempty"`  // 示例主机名(第一次看到的完整名字)
	IP bool     `json:"ip,omitempty"` // true = 没有反查名, key 是 IP
}

var appTimeLastTick time.Time // 受 appUsage.mu 保护

// appTimeTickSec 本轮代表多少秒(调用方持 appUsage.mu)
func appTimeTickSec(now time.Time) int {
	last := appTimeLastTick
	if !last.IsZero() && now.Unix() <= last.Unix() {
		return 0
	}
	appTimeLastTick = now
	if last.IsZero() {
		return int(appUsageEvery / time.Second)
	}
	// 与 appTimeStep 的整秒区间共用端点，逐轮四舍五入会重复或漏掉边界秒。
	return int(min(now.Unix()-last.Unix(), int64(appTimeTickCap())))
}

// appTimeActive 本轮字节是否算「在用」(阈值按间隔折算)
func appTimeActive(bytes uint64, tickSec int) bool {
	if tickSec <= 0 {
		return false
	}
	per := uint64(appUsageEvery / time.Second)
	return bytes*per >= uint64(appActiveMinBytes)*uint64(tickSec)
}

// appTimeStep 按整轮字节和有效秒数判活跃，再把 [now-tickSec, now) 分给
// 各本地小时。调用方持 appUsage.mu，旧日表在本轮归类和计时全部完成后提交。
func appTimeStep(d *appUsageDay, tick map[string]uint64, cats map[string]string, now time.Time, tickSec int) {
	if tickSec <= 0 || len(tick) == 0 {
		return
	}
	end := now.Truncate(time.Second)
	for at := end.Add(-time.Duration(tickSec) * time.Second); at.Before(end); {
		h, minute, second := at.Clock()
		next := at.Add(time.Duration(3600-minute*60-second) * time.Second)
		// 夏令时不一定在整点切换，重复的本地小时共用同一个桶。
		if _, bound := at.ZoneBounds(); bound.After(at) && bound.Before(next) {
			next = bound
		}
		if next.After(end) {
			next = end
		}
		date := at.Format("20060102")
		day := d
		if date != d.Date {
			if d != appUsage.day || !appUsage.pending.belongsTo(d.dir) || appUsage.pending.Date != date {
				at = next
				continue
			}
			day = appUsage.pending
		}
		sec := uint32(next.Sub(at) / time.Second)
		hour := appHourKey(day.Active, h)
		ts := next.Unix()
		if next.Format("20060102") != date {
			ts-- // 不能把前日的最后活跃时刻记到下一天
		}
		for mk, b := range tick {
			_, id, ok := strings.Cut(mk, "|")
			if !ok || id == appUnknownID || id == appLocalID || id == tunnelAppID || isOrgAppID(id) || appTier(cats[id]) != tierApp || !appTimeActive(b, tickSec) {
				continue
			}
			if day.Active == nil {
				day.Active = map[string]map[string]uint32{}
			}
			if day.Active[hour] == nil {
				day.Active[hour] = map[string]uint32{}
			}
			day.Active[hour][mk] += sec
			if day.Seen == nil {
				day.Seen = map[string][2]int64{}
			}
			v := day.Seen[mk]
			if v[0] == 0 || ts < v[0] {
				v[0] = ts
			}
			v[1] = max(v[1], ts)
			day.Seen[mk] = v
			if day != d {
				if meta, ok := d.Apps[id]; ok {
					day.Apps[id] = meta
				}
				appUsage.pendingDirty = true
			}
		}
		at = next
	}
}

// baseDomain 粗略的「可注册域名」: 末两段; 形如 xx.com.cn / xx.co.uk 取末三段
func baseDomain(name string) string {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	parts := strings.Split(n, ".")
	if len(parts) <= 2 {
		return n
	}
	k := 2
	if len(parts[len(parts)-1]) == 2 {
		switch parts[len(parts)-2] {
		case "com", "net", "org", "gov", "edu", "co", "ac":
			k = 3
		}
	}
	return strings.Join(parts[len(parts)-k:], ".")
}

// appUnknownAdd 未识别流量聚合(调用方持锁)
func appUnknownAdd(d *appUsageDay, dst, name, mac string, bytes uint64) {
	if bytes == 0 || dst == "" {
		return
	}
	key, sample, isIP := dst, "", true
	if name != "" {
		key, sample, isIP = baseDomain(name), strings.ToLower(name), false
	}
	if d.Unknown == nil {
		d.Unknown = map[string]*appUnknownAgg{}
	}
	a := d.Unknown[key]
	if a == nil {
		if len(d.Unknown) >= appUnknownMax {
			appUnknownPrune(d.Unknown, appUnknownPruneTo)
		}
		a = &appUnknownAgg{S: sample, IP: isIP}
		d.Unknown[key] = a
	}
	a.B += bytes
	if mac != "" && len(a.M) < appUnknownMaxMACs {
		found := false
		for _, m := range a.M {
			if m == mac {
				found = true
				break
			}
		}
		if !found {
			a.M = append(a.M, mac)
		}
	}
}

func appUnknownPrune(m map[string]*appUnknownAgg, keep int) {
	type kv struct {
		k string
		b uint64
	}
	all := make([]kv, 0, len(m))
	for k, v := range m {
		all = append(all, kv{k, v.B})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].b != all[j].b {
			return all[i].b > all[j].b
		}
		return all[i].k < all[j].k
	})
	for _, e := range all[min(keep, len(all)):] {
		delete(m, e.k)
	}
}

// 显式空表是合法拆分。确认有过别名之后，文件丢失不能解释为用户主动拆分。
func appUsageAliases(dir string) (map[string]string, bool, error) {
	al, present, err := cachedMACAliases(dir)
	if err != nil {
		return nil, false, err
	}
	appUsage.mu.Lock()
	defer appUsage.mu.Unlock()
	if len(al) > 0 {
		appUsage.aliasDir = dir
	} else if appUsage.aliasDir == dir {
		if !present {
			return nil, false, os.ErrNotExist
		}
		appUsage.aliasDir = ""
	}
	return al, present, nil
}

func aliasUsedKeys(dir string, used map[string]int) map[string]int {
	al, _, err := appUsageAliases(dir)
	if err != nil {
		return nil
	}
	return mergeTimeKeys(al, used)
}

func mergeTimeKeys(al map[string]string, used map[string]int) map[string]int {
	if len(al) == 0 {
		return used
	}
	out := make(map[string]int, len(used))
	for k, v := range used {
		if sep := strings.IndexByte(k, '|'); sep > 0 {
			k = resolveMACAlias(al, k[:sep]) + k[sep:]
		}
		out[k] += v
	}
	return out
}

// 日表中断影响整天，计时歧义只影响原设备及其合并后的归属。
// seconds 为 nil 时连下界也不可用；其余情况都保留可核实的秒数。
type appTimeReading struct {
	seconds  map[string]int
	writeGap bool
	timeGaps map[string]bool
}

func (r appTimeReading) complete(mac string) bool {
	return dpiCtlSkipMAC(mac) || r.seconds != nil && !r.writeGap && !r.timeGaps["*"] && !r.timeGaps[mac]
}

// 冷启动和连接表不可读时，后台采样尚未载入日表，仍应使用已保存的当天时长。
func appTimeUsedToday(dir string, now time.Time) (appTimeReading, bool, error) {
	date := now.Format("20060102")
	var d *appUsageDay
	var reading appTimeReading
	appUsage.mu.Lock()
	d = currentAppDayLocked(dir, date)
	rolled := appUsage.day.belongsTo(dir) && appUsage.day.Date > date
	if d != nil {
		defer appUsage.mu.Unlock()
		// 本进程尚可重试写入，内存仍保有完整增量。只继承加载时已存在的缺口。
		reading.writeGap = d.WriteGapAfter != nil
	} else {
		appUsage.mu.Unlock()
		var err error
		d, err = readAppUsageDay(dir, date)
		if err != nil {
			return appTimeReading{}, false, err
		}
		// 采样已切日，而调用者在午夜前取得的日期没有日表。用 nil 和 true 区分
		// 这个已确认的换日与同日读回的有效空表，后者仍可能落后于达限回执。
		if d == nil && rolled {
			return appTimeReading{}, true, nil
		}
		reading.writeGap = appWriteGap(dir, date, d) != nil
	}
	reading.seconds = map[string]int{}
	if !sumAppActive(d, reading.seconds) {
		return appTimeReading{}, false, errAppDay
	}
	if d != nil {
		for _, gap := range d.EventLoss {
			if gap.TimeMAC == "" {
				continue
			}
			if reading.timeGaps == nil {
				reading.timeGaps = map[string]bool{}
			}
			reading.timeGaps[gap.TimeMAC] = true
		}
	}
	return reading, d != nil, nil
}

// 日表缺失，或可读的旧表落后于同日已确认的达限记录，均不能当成新的可用额度。
// 新日首次记账和用户主动改限、拆分仍可正常从当前值开始。
func (s *server) appHistoryGap(now time.Time, d *appUsageDay) string {
	prev := lastFilterSync(s.hncDir, connSyncFile)
	if !prev.HadApps || len(prev.ActiveApps) == 0 {
		return ""
	}
	x, err := s.readConnSources(prev)
	if err != nil {
		return ""
	}
	used := map[string]int{}
	if !sumAppActive(d, used) {
		return "invalid_day"
	}
	// 加载新日表的调用者可能已经持有 appUsage.mu，只读别名缓存。
	al, present, err := cachedMACAliases(s.hncDir)
	if err != nil && d != nil {
		return "" // 按设备查询由 resolver 另报归属错误，未识别目的不依赖别名
	}
	gap := missingAppSource(x, prev, now, mergeTimeKeys(al, used), d != nil, al, present)
	// 首次提交失败时无旧表可等。保留写入缺口和同日达限回执，继续记录新样本。
	date := now.Format("20060102")
	switch gap {
	case "read_failed":
		if _, first := readAppWriteMarker(s.hncDir, date); first {
			return ""
		}
	case "invalid_day":
		if appWriteGap(s.hncDir, date, d) != nil {
			return ""
		}
	}
	return gap
}

func missingAppSource(x connSources, prev filterSync, now time.Time, used map[string]int, found bool, aliases map[string]string, present bool) string {
	gap := ""
	for _, l := range x.apps.TimeLimits {
		if used[l.MAC+"|"+l.AppID] >= l.Minutes*60 || !confirmedAppTime(prev, l, now, aliases, present) {
			continue
		}
		if !found {
			return "read_failed"
		}
		// 从未合并过的设备没有别名文件。同日回执能证明独立归属时，
		// 其他设备使用同一应用不能使它们的已确认用量失效。
		if !present && prev.TimeBindings[appTimeRuleKey(l, now.Format("20060102"))] != appTimeOwnerKey(l.MAC, nil) {
			for k := range used {
				if strings.HasSuffix(k, "|"+l.AppID) && k != l.MAC+"|"+l.AppID {
					return "aliases_unavailable"
				}
			}
		}
		if prev.TimeBindings != nil || !present && prev.Source == x.digest() {
			gap = "invalid_day"
		}
	}
	return gap
}

func (s *server) controlTimeUsage(x connSources, prev filterSync, now time.Time) appTimeReading {
	if len(x.apps.TimeLimits) == 0 {
		return appTimeReading{seconds: map[string]int{}}
	}
	reading, found, err := appTimeUsedToday(s.hncDir, now)
	if err != nil {
		return appTimeReading{}
	}
	if found && reading.seconds == nil {
		return appTimeReading{seconds: map[string]int{}} // 已切日，不再以旧日回执重新激活
	}
	al, present, err := appUsageAliases(s.hncDir)
	if err != nil {
		return appTimeReading{}
	}
	reading.seconds = mergeTimeKeys(al, reading.seconds)
	if len(al) > 0 && len(reading.timeGaps) > 0 {
		owners := map[string]bool{}
		for mac := range reading.timeGaps {
			owners[resolveMACAlias(al, mac)] = true
		}
		reading.timeGaps = owners
	}
	// 旧日表少于同日达限回执时，若有写入中断的证据，已保存的秒数仍是下界。
	gap := missingAppSource(x, prev, now, reading.seconds, found, al, present)
	if gap != "" && !(reading.writeGap && gap == "invalid_day") {
		return appTimeReading{}
	}
	return reading
}

func nextLocalMidnight(now time.Time) time.Time {
	return tzlocal.DayStart(now, 1)
}

// ─── 规则库(应用 → 域名后缀 / 类别)────────────────────────────────────

type catalogApp struct {
	ID, Name, Category     string
	Suffixes, ExactDomains []string
}

type appCatalog struct {
	domains appDomainOwners
	preview *output.RulePreview
	apps    map[string]*catalogApp
	byCat   map[string][]string // category → 排好序的 app id
}

var appCatalogCache struct {
	mu  sync.Mutex
	key string
	cat *appCatalog
}

// 运行目录已存在但为空时采集器只加载内置规则。开机尚未同步时仍允许从
// 模块副本读取。交换中断、目录或已启用分包损坏时保留同一实例的上次有效目录。
func catalogPreview(hncDir string, prev *output.RulePreview) (*output.RulePreview, error) {
	dir := rpRulesDir(hncDir)
	release, err := output.ReadRuleDirectory(dir)
	if err != nil {
		return nil, err
	}
	defer release()
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		if files := dpiRuleFiles(hncDir); len(files) > 0 {
			dir = filepath.Dir(files[0])
		}
	}
	if err := backupDirCheck(dir, false); err != nil {
		return nil, err
	}
	return prev.Refresh(dir)
}

// 与分类器共用分包解析、优先级、挂靠、容量和内置规则补全。
// 说明性条目不产生匹配器，不能列为可选应用。
func loadAppCatalog(hncDir string) *appCatalog {
	appCatalogCache.mu.Lock()
	defer appCatalogCache.mu.Unlock()
	var prev *output.RulePreview
	if appCatalogCache.key == hncDir && appCatalogCache.cat != nil {
		prev = appCatalogCache.cat.preview
	}
	plan, err := catalogPreview(hncDir, prev)
	if prev != nil && (err != nil || plan == prev) {
		return appCatalogCache.cat
	}
	if err != nil {
		plan = output.BuiltinRulePreview()
	}
	c := &appCatalog{preview: plan, apps: map[string]*catalogApp{}, byCat: map[string][]string{}}
	for _, r := range plan.Active {
		if !r.AppSignal() {
			continue
		}
		c.apps[r.ID] = &catalogApp{ID: r.ID, Name: r.Name, Category: r.Category, Suffixes: r.Suffixes, ExactDomains: r.ExactDomains}
		c.byCat[r.Category] = append(c.byCat[r.Category], r.ID)
	}
	for k := range c.byCat {
		sort.Strings(c.byCat[k])
	}
	c.domains = compileDomainOwners(c)
	appCatalogCache.key, appCatalogCache.cat = hncDir, c
	return c
}

// ─── 配置文件 ──────────────────────────────────────────────────────────

type appTimeLimit struct {
	MAC     string `json:"mac"`
	AppID   string `json:"app_id"`
	Minutes int    `json:"minutes"`
	Ts      int64  `json:"ts"`
}

type categoryBlock struct {
	MAC      string `json:"mac"`
	Category string `json:"category"`
	Ts       int64  `json:"ts"`
}

type appControlsFile struct {
	TimeLimits     []appTimeLimit  `json:"time_limits"`
	CategoryBlocks []categoryBlock `json:"category_blocks"`
}

var appCtlMu sync.Mutex

func appControlsPath(hncDir string) string { return filepath.Join(hncDir, "data", "app_controls.json") }

func loadAppControls(hncDir string) appControlsFile {
	b, err := filterConfigBytes(hncDir, appControlsPath(hncDir), false)
	if err != nil {
		return appControlsFile{}
	}
	f, _ := decodeAppControls(b)
	return f
}

func saveAppControls(hncDir string, f appControlsFile) error {
	if f.TimeLimits == nil {
		f.TimeLimits = []appTimeLimit{}
	}
	if f.CategoryBlocks == nil {
		f.CategoryBlocks = []categoryBlock{}
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	return discoverWriteAtomic(appControlsPath(hncDir), b)
}

// ─── 派生封锁项 ────────────────────────────────────────────────────────

// appBlockItems 把一组应用展开成 conn_blocks 项:
//   - 规则后缀 → domain 项(IP 层按反查表展开, DNS 层按后缀丢查询)
//   - 反查表里归到这些应用、但后缀没覆盖的名字 → domain 项
//   - ip_app_map(IP 规则命中)里归到这些应用的公网 IP → ip 项
//
// 结果确定(排序后截断), 否则每 10 秒展开结果都不同会反复重跑脚本。
func appBlockItems(mac, source, ref, label string, until int64, apps []*catalogApp,
	match func(appID, category string) bool, names map[string]ipName, ipApps map[string]ipApp, maxDomains int) []connBlock {
	owners := appDomainOwners{suffix: map[string]string{}, exact: map[string]string{}}
	for _, a := range apps {
		if a == nil {
			continue
		}
		for _, s := range a.Suffixes {
			owners.suffix[s] = a.ID
		}
		for _, s := range a.ExactDomains {
			owners.exact[s] = a.ID
		}
	}
	return appBlockItemsForDir("", mac, source, ref, label, until, apps, match, names, ipApps, maxDomains, orderedDomains(owners.suffix, owners.exact))
}

func appBlockDomainAllowed(hncDir, host, ownerAppID string, match func(appID, category string) bool) bool {
	if isAppCtlSharedOrMultiTenantDomain(hncDir, host) {
		return false
	}
	if payOwner := appCtlForeignPaymentOwner(host); payOwner != "" {
		if ownerAppID != "" && ownerAppID != payOwner {
			return false
		}
		if match != nil && !match(payOwner, "finance") {
			return false
		}
	}
	return true
}

func appBlockItemsForDir(hncDir, mac, source, ref, label string, until int64, apps []*catalogApp,
	match func(appID, category string) bool, names map[string]ipName, ipApps map[string]ipApp, maxDomains int, owners appDomainOwners) []connBlock {
	domains := owners.targets(hncDir, apps, match, maxDomains)
	covered := func(h string) bool {
		if owner, ok := owners.owner(h); ok && !match(owner, "") {
			return true
		}
		for _, it := range domains {
			if it.matchesDomain(h, it.Value) {
				return true
			}
		}
		return false
	}
	extraSet := map[string]bool{}
	for _, n := range names {
		if !dpiOwnerMatches(n.Client, mac, "") || n.App == "" || !match(n.App, strings.ToLower(n.Category)) {
			continue
		}
		h := strings.TrimSuffix(strings.ToLower(n.Name), ".")
		if h == "" || covered(h) || !domainRe.MatchString(h) || len(h) > 253 {
			continue
		}
		if !appBlockDomainAllowed(hncDir, h, n.App, match) {
			continue
		}
		extraSet[h] = true
	}
	extra := make([]string, 0, len(extraSet))
	for h := range extraSet {
		extra = append(extra, h)
	}
	sort.Strings(extra)
	if len(extra) > appBlockMaxExtraNames {
		extra = extra[:appBlockMaxExtraNames]
	}
	var ips []string
	for ip := range ipApps {
		a := dpiClientApps(mac, "", ip, ipApps)[ip]
		if a.ID == "" || !match(a.ID, strings.ToLower(a.Category)) || isPrivateIP(ip) || isNonExpandableBlockIP(ip) || net.ParseIP(ip) == nil {
			continue
		}
		if nm, ok := names[ip]; ok {
			if nm.Name != "" {
				h := strings.TrimSuffix(strings.ToLower(nm.Name), ".")
				if !appBlockDomainAllowed(hncDir, h, a.ID, match) {
					continue
				}
				if id, known := owners.owner(h); known && !match(id, "") {
					continue
				}
			}
			if nm.App != "" && !match(nm.App, strings.ToLower(nm.Category)) {
				continue
			}
		}
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	if len(ips) > appBlockMaxIPs {
		ips = ips[:appBlockMaxIPs]
	}
	out := make([]connBlock, 0, len(domains)+len(extra)+len(ips))
	mk := func(kind, v string) connBlock {
		return connBlock{MAC: mac, Kind: kind, Value: v, Label: label, Source: source, Ref: ref, Until: until}
	}
	for _, d := range domains {
		item := mk("domain", d.Value)
		item.exact, item.exceptions = d.exact, d.exceptions
		out = append(out, item)
	}
	for _, h := range extra {
		item := mk("domain", h)
		item.exact = true
		out = append(out, item)
	}
	for _, ip := range ips {
		out = append(out, mk("ip", net.ParseIP(ip).String()))
	}
	return out
}

// appTimeExhausted 今天已用完的 (mac, app) → 已用秒数
func appTimeExhausted(ctl appControlsFile, used map[string]int) map[string]int {
	out := map[string]int{}
	for _, l := range ctl.TimeLimits {
		if l.Minutes <= 0 {
			continue
		}
		if u := used[l.MAC+"|"+l.AppID]; u >= l.Minutes*60 {
			out[l.MAC+"|"+l.AppID] = u
		}
	}
	return out
}

// connBlockDerived 当前生效的派生封锁项(时长用完 + 类别封锁)
func (s *server) connBlockDerived(now time.Time) []connBlock {
	x, err := s.readConnSources(lastFilterSync(s.hncDir, connSyncFile))
	if err != nil {
		return nil
	}
	items, _ := s.connBlockDerivedFrom(x, now)
	return items
}

// loadAppCatalogWithUserRules 在不修改 loadAppCatalog 全局缓存副本的前提下(Copy-on-Write),
// 将 data/dpi_user_rules.json 中未过期的用户纠正规则合并进应用目录(支持 user:xxx 自定义应用与已有应用新增域名后缀)。
func loadAppCatalogWithUserRules(hncDir string, now time.Time) *appCatalog {
	return catalogWithUserRules(loadAppCatalog(hncDir), readDPIUserRules(hncDir), now)
}

func catalogWithUserRules(base *appCatalog, userRules []dpiUserRule, now time.Time) *appCatalog {
	if len(userRules) == 0 {
		return base
	}
	nowUnix := now.Unix()
	apps := make(map[string]*catalogApp, len(base.apps)+8)
	cloned := map[string]bool{}
	for k, v := range base.apps {
		apps[k] = v
	}
	byCat := make(map[string][]string, len(base.byCat)+4)
	for c, ids := range base.byCat {
		cp := make([]string, len(ids))
		copy(cp, ids)
		byCat[c] = cp
	}
	addToCat := func(catName, id string) {
		if catName == "" {
			return
		}
		for _, ex := range byCat[catName] {
			if ex == id {
				return
			}
		}
		byCat[catName] = append(byCat[catName], id)
		sort.Strings(byCat[catName])
	}
	changed := false
	for _, r := range userRules {
		if !r.live(nowUnix) || r.AppID == "" || r.Value == "" {
			continue
		}
		catName := strings.ToLower(strings.TrimSpace(r.Category))
		a := apps[r.AppID]
		if a == nil {
			if catName == "" {
				catName = "other"
			}
			nm := strings.TrimSpace(r.AppName)
			if nm == "" {
				nm = r.AppID
			}
			a = &catalogApp{ID: r.AppID, Name: nm, Category: catName}
			apps[r.AppID] = a
			cloned[r.AppID] = true
			addToCat(catName, r.AppID)
			changed = true
		} else if !cloned[r.AppID] {
			cp := *a
			cp.Suffixes = append([]string(nil), a.Suffixes...)
			if cp.Category == "" && catName != "" {
				cp.Category = catName
				addToCat(catName, r.AppID)
			}
			a = &cp
			apps[r.AppID] = a
			cloned[r.AppID] = true
			changed = true
		}
		if r.Kind == "domain" {
			sfx := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(r.Value)), "*."), "."), ".")
			if sfx != "" && domainRe.MatchString(sfx) && len(sfx) <= 253 && strings.Contains(sfx, ".") {
				dup := false
				for _, ex := range a.Suffixes {
					if ex == sfx {
						dup = true
						break
					}
				}
				if !dup {
					a.Suffixes = append(a.Suffixes, sfx)
					changed = true
				}
			}
		}
	}
	if !changed {
		return base
	}
	return &appCatalog{preview: base.preview, domains: base.domains, apps: apps, byCat: byCat}
}

// mergeUserRulesIntoBlockMaps 将 data/dpi_user_rules.json 中未过期的 domain / ip 纠正规则合并入派生封锁所需的反查表与 IP 归属表副本。
func mergeUserRulesIntoBlockMaps(hncDir string, names map[string]ipName, ipApps map[string]ipApp, now time.Time) (map[string]ipName, map[string]ipApp) {
	return mergeBlockObservations(readDPIUserRules(hncDir), names, ipApps, now)
}

func mergeBlockObservations(userRules []dpiUserRule, names map[string]ipName, ipApps map[string]ipApp, now time.Time) (map[string]ipName, map[string]ipApp) {
	if len(userRules) == 0 {
		return names, ipApps
	}
	nowUnix := now.Unix()
	domainRules := map[string]dpiUserRule{}
	var ipRules []dpiUserRule
	for _, r := range userRules {
		if !r.live(nowUnix) || r.AppID == "" || r.Value == "" {
			continue
		}
		switch r.Kind {
		case "domain":
			d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Value)), ".")
			if d != "" {
				domainRules[d] = r
			}
		case "ip":
			if r.Port == 0 {
				ipRules = append(ipRules, r)
			} // 用户仅纠正某一端口时，禁止扩大为全地址阻断
		}
	}
	if len(domainRules) == 0 && len(ipRules) == 0 {
		return names, ipApps
	}
	outNames := make(map[string]ipName, len(names))
	for k, v := range names {
		outNames[k] = v
	}
	outIPApps := make(map[string]ipApp, len(ipApps)+len(ipRules))
	for k, v := range ipApps {
		outIPApps[k] = v
	}
	if len(domainRules) > 0 {
		for ip, nm := range outNames {
			h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(nm.Name)), ".")
			for cur := h; cur != ""; {
				if r, ok := domainRules[cur]; ok {
					ua := r.app()
					nm.App = ua.ID
					nm.AppName = ua.Name
					if ua.Category != "" {
						nm.Category = ua.Category
					}
					outNames[ip] = nm
					break
				}
				i := strings.IndexByte(cur, '.')
				if i < 0 {
					break
				}
				cur = cur[i+1:]
			}
		}
	}
	for _, r := range ipRules {
		parsed := net.ParseIP(strings.TrimSpace(r.Value))
		if parsed == nil {
			continue
		}
		ipCanon := parsed.String()
		if isPrivateIP(ipCanon) || isNonExpandableBlockIP(ipCanon) {
			continue
		}
		ua := r.app()
		outIPApps[ipCanon] = ua
		if nm, ok := outNames[ipCanon]; ok && nm.App != "" && nm.App != ua.ID {
			nm.App = ua.ID
			nm.AppName = ua.Name
			if ua.Category != "" {
				nm.Category = ua.Category
			}
			outNames[ipCanon] = nm
		}
	}
	return outNames, outIPApps
}

// 读数不可用时可保留同日已确认的限时规则，不能把它当成新的计量结果。
func (s *server) appLimitState(x connSources, prev filterSync, now time.Time) (appTimeReading, map[string]int) {
	reading := s.controlTimeUsage(x, prev, now)
	exh := appTimeExhausted(x.apps, reading.seconds)
	if reading.seconds == nil || reading.writeGap || len(reading.timeGaps) > 0 {
		al, present, _ := cachedMACAliases(s.hncDir)
		for _, l := range x.apps.TimeLimits {
			key := l.MAC + "|" + l.AppID
			if !reading.complete(l.MAC) && exh[key] == 0 && confirmedAppTime(prev, l, now, al, present) {
				exh[key] = 0
			}
		}
	}
	return reading, exh
}

func (s *server) connBlockDerivedFrom(x connSources, now time.Time) ([]connBlock, error) {
	ctl := x.apps
	_, exh := s.appLimitState(x, lastFilterSync(s.hncDir, connSyncFile), now)
	if len(exh) == 0 && len(ctl.CategoryBlocks) == 0 {
		return nil, nil
	}
	// 目录与反查使用同一份纠正，避免两次读文件之间发生更新。
	userRules, err := loadDPIUserRules(s.hncDir)
	if err != nil {
		return nil, err
	}
	cat := catalogWithUserRules(loadAppCatalog(s.hncDir), userRules, now)
	return s.expandAppControls(ctl, exh, cat, userRules, now), nil
}

func (s *server) expandAppControls(ctl appControlsFile, exh map[string]int, cat *appCatalog, userRules []dpiUserRule, now time.Time) []connBlock {
	owners := catalogDomainOwners(cat, userRules, now)
	names, ipApps := s.currentAppEvidence()
	names, ipApps = mergeBlockObservations(userRules, names, ipApps, now)
	var out []connBlock
	until := nextLocalMidnight(now).Unix()
	for _, l := range ctl.TimeLimits {
		if _, ok := exh[l.MAC+"|"+l.AppID]; !ok {
			continue
		}
		var apps []*catalogApp
		label := l.AppID
		if a := cat.apps[l.AppID]; a != nil {
			apps, label = []*catalogApp{a}, a.Name
		}
		id := l.AppID
		out = append(out, appBlockItemsForDir(s.hncDir, l.MAC, connBlockSrcAppTime, id, label, until, apps,
			func(appID, _ string) bool { return appID == id }, names, ipApps, appBlockMaxDomains, owners)...)
	}
	for _, cb := range ctl.CategoryBlocks {
		var apps []*catalogApp
		for _, id := range cat.byCat[cb.Category] {
			apps = append(apps, cat.apps[id])
		}
		c := cb.Category
		out = append(out, appBlockItemsForDir(s.hncDir, cb.MAC, connBlockSrcCategory, c, "类别:"+c, 0, apps,
			func(appID, category string) bool {
				if a := cat.apps[appID]; a != nil {
					return a.Category == c
				}
				return category == c
			}, names, ipApps, appCatMaxDomains, owners)...)
	}
	return out
}

// connBlocksEffective 用户封锁项 + 派生项, 去掉模拟设备(永不下发 iptables)
func (s *server) connBlocksEffective(now time.Time) connBlockFile {
	f := readConnBlocks(s.hncDir)
	f.Items = append(f.Items, s.connBlockDerived(now)...)
	kept := f.Items[:0]
	for _, it := range f.Items {
		if !dpiCtlSkipMAC(it.MAC) {
			kept = append(kept, it)
		}
	}
	f.Items = kept
	return f
}

// connBlocksForWithDerived 某台设备的全部封锁项(显示用, 派生项带 source)
func (s *server) connBlocksForWithDerived(mac string, now time.Time) []connBlock {
	mac = strings.ToLower(strings.TrimSpace(mac))
	out := connBlocksFor(s.hncDir, mac)
	for _, it := range s.connBlockDerived(now) {
		if strings.ToLower(strings.TrimSpace(it.MAC)) == mac {
			out = append(out, it)
		}
	}
	return out
}

// ─── 告警 ──────────────────────────────────────────────────────────────

type appTimeAlertState struct {
	Date string           `json:"date"`
	Sent map[string]int64 `json:"sent"`
}

var appTimeAlerts struct {
	mu            sync.Mutex
	loaded, dirty bool
	dir           string
	appTimeAlertState
}

func appTimeEventID(l appTimeLimit, kind, date string) string {
	return kind + "_" + strings.ReplaceAll(l.MAC, ":", "") + "_" + l.AppID + "_" + date
}

// 只记已写入的事件或用户明确关闭的提醒。用尽后不再追发当日预警。
func markAppTimeAlert(l appTimeLimit, kind string, ts int64) {
	mark := func(k string) {
		key := l.MAC + "|" + l.AppID + "|" + k
		if _, ok := appTimeAlerts.Sent[key]; !ok {
			appTimeAlerts.Sent[key] = ts
			appTimeAlerts.dirty = true
		}
	}
	mark(kind)
	if kind == "app_time_exhausted" {
		mark("app_time_warn")
	}
}

// 日志和去重表分两步写入。进程可能在中间退出，重载时用已落盘的
// 完整事件编号补表。已读标记独立保存，不能用于判定是否已经发过。
func loadAppTimeAlerts(cfg alert.Config, date string, limits []appTimeLimit) error {
	if appTimeAlerts.loaded && appTimeAlerts.dir == cfg.HNCDir && appTimeAlerts.Date == date {
		return nil
	}
	var st appTimeAlertState
	if b, err := runfs.ReadRegular(appTimeAlertStatePath(cfg.HNCDir), 1<<20); err == nil {
		if err := json.Unmarshal(b, &st); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if st.Date != date || st.Sent == nil {
		st = appTimeAlertState{Date: date, Sent: map[string]int64{}}
	}
	ids, err := alert.AppTimeAlertIDs(cfg, date)
	if err != nil {
		return err
	}
	appTimeAlerts.appTimeAlertState = st
	appTimeAlerts.dir, appTimeAlerts.loaded, appTimeAlerts.dirty = cfg.HNCDir, true, false
	for _, l := range limits {
		for _, kind := range []string{"app_time_warn", "app_time_exhausted"} {
			if ts, ok := ids[appTimeEventID(l, kind, date)]; ok {
				markAppTimeAlert(l, kind, ts)
			}
		}
	}
	return nil
}

// 保存失败保留内存标记和待写状态，无需等下一条新提醒才重试。
func saveAppTimeAlerts(path string) {
	if !appTimeAlerts.dirty {
		return
	}
	if st, err := os.Lstat(path); !os.IsNotExist(err) && (err != nil || !runfs.ValidRegular(st)) {
		log.Printf("应用时长告警去重文件不可写，将重试")
		return
	}
	b, err := json.Marshal(appTimeAlerts.appTimeAlertState)
	if err == nil {
		err = writeFileAtomicWithPerm(path, b, 0600)
	}
	if err != nil {
		log.Printf("应用时长告警去重状态保存失败，将重试：%v", err)
		return
	}
	appTimeAlerts.dirty = false
}

func appTimeAlertStatePath(hncDir string) string {
	return filepath.Join(hncDir, "run", "app_time_alerts.json")
}

// appTimeEnforce 检查时长上限, 发预警/用完告警(每 (设备, 应用, 天, 种类) 一次)。
// 封锁本身不在这里做: connBlockRefresh 展开时现算派生项。
func (s *server) appTimeEnforce(now time.Time) {
	prev := lastFilterSync(s.hncDir, connSyncFile)
	x, err := s.readConnSources(prev)
	ctl := x.apps
	if err != nil || len(ctl.TimeLimits) == 0 {
		return
	}
	// v5.20: 时钟不可信时不判定/不写 app_time_alerts.json(日期会错成 1970 等,
	// 把当天已发告警的去重表冲掉)
	if !clockSane(s.hncDir, now) {
		return
	}
	reading := s.controlTimeUsage(x, prev, now)
	if reading.seconds == nil {
		return
	}
	date := now.Format("20060102")
	cat := loadAppCatalogWithUserRules(s.hncDir, now)
	appTimeAlerts.mu.Lock()
	defer appTimeAlerts.mu.Unlock()
	path := appTimeAlertStatePath(s.hncDir)
	if backupDirCheck(filepath.Dir(path), false) != nil {
		return
	}
	cfg := alert.NewConfig(s.hncDir)
	if err := loadAppTimeAlerts(cfg, date, ctl.TimeLimits); err != nil {
		log.Printf("应用时长告警去重状态不可读，将重试：%v", err)
		return
	}
	defer saveAppTimeAlerts(path)
	uc, _, err := alert.ReadConfig(cfg.AlertsConfigPath)
	if err != nil {
		log.Printf("告警配置不可读，暂缓应用时长提醒：%v", err)
		return
	}
	for _, l := range ctl.TimeLimits {
		if l.Minutes <= 0 {
			continue
		}
		u := reading.seconds[l.MAC+"|"+l.AppID]
		lim := l.Minutes * 60
		kind := ""
		switch {
		case u >= lim:
			kind = "app_time_exhausted"
		case lim > appTimeWarnSec && u >= lim-appTimeWarnSec:
			kind = "app_time_warn"
		default:
			continue
		}
		sk := l.MAC + "|" + l.AppID + "|" + kind
		if _, sent := appTimeAlerts.Sent[sk]; sent {
			continue
		}
		if !uc.Enabled {
			markAppTimeAlert(l, kind, now.Unix())
			continue
		}
		name := l.AppID
		if a := cat.apps[l.AppID]; a != nil {
			name = a.Name
		}
		prefix, left := "今天已用 ", "还剩约 "
		if !reading.complete(l.MAC) {
			prefix, left = "今天至少已用 ", "最多还剩 "
		}
		usedText := "「" + name + "」" + prefix + strconv.Itoa(u/60) + " 分钟, "
		detail := usedText + "达到上限 " + strconv.Itoa(l.Minutes) + " 分钟，封锁目标到今日 24:00，执行结果见设备页"
		if kind == "app_time_warn" {
			detail = usedText + left + strconv.Itoa((lim-u+59)/60) + " 分钟达到上限"
		}
		a := alert.Alert{
			ID:     appTimeEventID(l, kind, date),
			Ts:     now.Unix(),
			Kind:   kind,
			MAC:    l.MAC,
			Detail: detail,
			Extra: map[string]interface{}{"app_id": l.AppID, "app_name": name, "minutes": l.Minutes,
				"used_sec": u, "until": nextLocalMidnight(now).Unix()},
		}
		if err := alert.Append(cfg.AlertsJSONLPath, a); err != nil {
			log.Printf("应用时长告警写入失败，将重试：%v", err)
			continue
		}
		markAppTimeAlert(l, kind, now.Unix())
	}
}

// 原 JSONL 追加副本 v5.26 T7 删除: 统一走 alert.Append(带 flock)。

// ─── 动作 ──────────────────────────────────────────────────────────────

func validCtlID(s string) bool {
	return validAppID(s)
}

// appKnownUserApp app_id 是否是「真应用」: 规则库 / 用户纠正规则里有, 或今天的用量里见过(类别属于应用档)
func (s *server) appKnownUserApp(appID string) (string, bool) {
	if a := loadAppCatalogWithUserRules(s.hncDir, time.Now()).apps[appID]; a != nil {
		return a.Name, appTier(a.Category) == tierApp
	}
	appUsage.mu.Lock()
	defer appUsage.mu.Unlock()
	if appUsage.day.belongsTo(s.hncDir) {
		if m, ok := appUsage.day.Apps[appID]; ok && appID != appUnknownID && appID != appLocalID && appID != tunnelAppID {
			return m.Name, appTier(m.Category) == tierApp
		}
	}
	return "", false
}

// 模拟设备只保存配置，真实设备重算派生项；上一次在落盘后失败时，同值也可重试。
func (s *server) editAppControls(mac, key string, edit func(*appControlsFile) actionResp) actionResp {
	connBlockMu.Lock()
	defer connBlockMu.Unlock()
	appCtlMu.Lock()
	dir := s.hncDir
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		appCtlMu.Unlock()
		return filterRejected("write failed", err.Error())
	}
	prev := lastFilterSync(dir, connSyncFile)
	x, err := s.readConnSources(prev)
	if err != nil {
		unlock()
		appCtlMu.Unlock()
		return filterRejected("read failed", err.Error())
	}
	result := edit(&x.apps)
	if !x.acceptFilterEdit(prev, key, result) {
		unlock()
		appCtlMu.Unlock()
		return result
	}
	if result.OK && result.Detail != "no change" {
		if x.apps.TimeLimits == nil {
			x.apps.TimeLimits = []appTimeLimit{}
		}
		if x.apps.CategoryBlocks == nil {
			x.apps.CategoryBlocks = []categoryBlock{}
		}
		var b []byte
		b, err = json.MarshalIndent(x.apps, "", "  ")
		if err == nil {
			err = commitFilterConfig(dir, appControlsPath(dir), x.appData, b)
		}
		x.appData = b
		if err == nil {
			s.filterSeen.Or(seenAppControls)
		}
	}
	unlock()
	appCtlMu.Unlock()
	if err != nil {
		return filterRejected("write failed", err.Error())
	}
	if dpiCtlSkipMAC(mac) {
		return actionResp{OK: true, Status: actionStatusApplied, Detail: "模拟设备: 已保存(只显示, 不下发)"}.withStep("config", actionStepVerified).withStep("firewall", actionStepSkipped)
	}
	r := s.syncConnFilters(x, prev, prev.State != "" && prev.State != actionStepVerified)
	if r.stepState("config") == actionStepVerified {
		s.refreshDNSTKBlocklist(time.Now())
	}
	if r.OK && r.Detail == "" {
		r.Detail = result.Detail
	}
	return r
}

func actionAppTimeLimitSet(s *server, p map[string]string) actionResp {
	mac := canonMAC(p["mac"])
	if mac == "" || !validMAC(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	appID := strings.TrimSpace(p["app_id"])
	if !validCtlID(appID) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid app_id"}
	}
	minutes, err := strconv.Atoi(strings.TrimSpace(p["minutes"]))
	if err != nil || minutes < 0 || minutes > appTimeMaxMinutes {
		return actionResp{OK: false, Error: "bad params", Detail: "minutes must be 0..1440"}
	}
	if minutes == 0 {
		return actionAppTimeLimitDel(s, p)
	}
	if _, ok := s.appKnownUserApp(appID); !ok && !(dpiCtlSkipMAC(mac) && s.simKnownApp(appID)) {
		return actionResp{OK: false, Error: "bad params", Detail: "unknown app_id (或属于系统/SDK 类, 不计时长)"}
	}
	return s.editAppControls(mac, "", func(f *appControlsFile) actionResp {
		found := false
		for i := range f.TimeLimits {
			if f.TimeLimits[i].MAC == mac && f.TimeLimits[i].AppID == appID {
				if f.TimeLimits[i].Minutes == minutes {
					return actionResp{OK: true, Detail: "no change"}
				}
				f.TimeLimits[i].Minutes, f.TimeLimits[i].Ts = minutes, time.Now().Unix()
				found = true
			}
		}
		if !found {
			if len(f.TimeLimits) >= appCtlMaxLimits {

				return actionResp{OK: false, Error: "too many", Detail: "时长上限条目已达上限 200"}
			}
			f.TimeLimits = append(f.TimeLimits, appTimeLimit{MAC: mac, AppID: appID, Minutes: minutes, Ts: time.Now().Unix()})
		}
		return actionResp{OK: true}
	})
}

func actionAppTimeLimitDel(s *server, p map[string]string) actionResp {
	mac := canonMAC(p["mac"])
	appID := strings.TrimSpace(p["app_id"])
	if mac == "" || !validMAC(mac) || !validCtlID(appID) {
		return actionResp{OK: false, Error: "bad params", Detail: "mac/app_id required"}
	}
	key := filterDigest([]byte(mac), []byte("app_time"), []byte(appID))
	return s.editAppControls(mac, key, func(f *appControlsFile) actionResp {
		kept := f.TimeLimits[:0]
		found := false
		for _, l := range f.TimeLimits {
			if l.MAC == mac && l.AppID == appID {
				found = true
				continue
			}
			kept = append(kept, l)
		}
		if !found {

			return actionResp{OK: false, Error: "not found"}
		}
		f.TimeLimits = kept
		return actionResp{OK: true}
	})
}

func parseBoolParam(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes":
		return true, true
	case "0", "false", "off", "no":
		return false, true
	}
	return false, false
}

// appBlockableCategories 可封锁的类别(规则库里「真应用」档的类别)→ app id
func appBlockableCategories(cat *appCatalog) map[string][]string {
	out := map[string][]string{}
	for c, ids := range cat.byCat {
		if c != "" && appTier(c) == tierApp {
			out[c] = ids
		}
	}
	return out
}

func actionCategoryBlockSet(s *server, p map[string]string) actionResp {
	mac := canonMAC(p["mac"])
	if mac == "" || !validMAC(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	c := strings.ToLower(strings.TrimSpace(p["category"]))
	if !validCtlID(c) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid category"}
	}
	en, ok := parseBoolParam(p["enabled"])
	if !ok {
		return actionResp{OK: false, Error: "bad params", Detail: "enabled must be true|false"}
	}
	if en {
		if _, ok := appBlockableCategories(loadAppCatalogWithUserRules(s.hncDir, time.Now()))[c]; !ok && !(dpiCtlSkipMAC(mac) && s.simKnownCategory(c)) {
			return actionResp{OK: false, Error: "bad params", Detail: "unknown category (或属于系统/SDK 类, 不可封锁)"}
		}
	}
	return s.editAppControls(mac, "", func(f *appControlsFile) actionResp {
		idx := -1
		for i, cb := range f.CategoryBlocks {
			if cb.MAC == mac && cb.Category == c {
				idx = i
			}
		}
		switch {
		case en && idx >= 0, !en && idx < 0:

			return actionResp{OK: true, Detail: "no change"}
		case en:
			if len(f.CategoryBlocks) >= appCtlMaxCatBlocks {

				return actionResp{OK: false, Error: "too many", Detail: "类别封锁条目已达上限 100"}
			}
			f.CategoryBlocks = append(f.CategoryBlocks, categoryBlock{MAC: mac, Category: c, Ts: time.Now().Unix()})
		default:
			f.CategoryBlocks = append(f.CategoryBlocks[:idx], f.CategoryBlocks[idx+1:]...)
		}
		return actionResp{OK: true}
	})
}

// ─── 设备 API 附加字段 ─────────────────────────────────────────────────

// appControlsByMAC mac → {"app_time_limits":[...], "category_blocks":[...]}(只含有配置的设备)
func (s *server) appControlsByMAC(now time.Time) map[string]map[string]interface{} {
	items, _, _ := s.appControlsView(now)
	return items
}

// 设备与时长页面共用一次来源快照和上次同步回执。达到时长上限、
// 匹配应用目录、实际展开出规则、下发成功是四个不同的状态。
func (s *server) appControlsView(now time.Time) (map[string]map[string]interface{}, bool, bool) {
	prev := lastFilterSync(s.hncDir, connSyncFile)
	x, err := s.readConnSources(prev)
	if err != nil {
		return nil, false, true
	}
	ctl := x.apps
	current := prev.matchesSource(s.hncDir, x)
	pending := prev.HadApps && !current
	if len(ctl.TimeLimits) == 0 && len(ctl.CategoryBlocks) == 0 {
		return nil, true, pending
	}
	enforced := func(mac, source, ref string, should bool) bool {
		if dpiCtlSkipMAC(mac) {
			return false
		}
		matched := prev.ActiveApps[appEvidenceKey(mac, source, ref)]
		if matched != should || should && !current {
			pending = true
		}
		return should && current && matched
	}
	userRules, err := loadDPIUserRules(s.hncDir)
	if err != nil {
		current, pending = false, true
	}
	cat := catalogWithUserRules(loadAppCatalog(s.hncDir), userRules, now)
	reading, exh := s.appLimitState(x, prev, now)
	// 纠正记录和地址归属可在策略不变时改变。按本次视图的同一份读数和目录
	// 展开真实目标，避免把上一次的回执用于刚新增或撤销的封锁项。
	if current && len(prev.ActiveApps) > 0 {
		derived := s.expandAppControls(ctl, exh, cat, userRules, now)
		if !s.matchesConnTargets(prev, x.withDerived(derived)) {
			current, pending = false, true
		}
	}
	used := reading.seconds
	if used == nil {
		used = map[string]int{}
	}
	s.simAddAppTimeUsed(used, now) // 模拟设备的已用量(只显示; 关闭时空操作)
	until := nextLocalMidnight(now).Unix()
	out := map[string]map[string]interface{}{}
	get := func(mac string) map[string]interface{} {
		if out[mac] == nil {
			out[mac] = map[string]interface{}{"app_time_limits": []map[string]interface{}{}, "category_blocks": []map[string]interface{}{}}
		}
		return out[mac]
	}
	for _, l := range ctl.TimeLimits {
		m := get(l.MAC)
		u := used[l.MAC+"|"+l.AppID]
		name, category := l.AppID, ""
		if a := cat.apps[l.AppID]; a != nil {
			name, category = a.Name, a.Category
		} else if dpiCtlSkipMAC(l.MAC) {
			if a, ok := simFindApp(s.hncDir, l.AppID); ok {
				name, category = a.Name, a.Cat
			}
		}
		exhausted := l.Minutes > 0 && u >= l.Minutes*60
		usageOK := reading.complete(l.MAC)
		it := map[string]interface{}{"app_id": l.AppID, "name": name, "category": category,
			"minutes": l.Minutes, "usage_available": usageOK, "used_sec": u, "used_min": u / 60, "exhausted": exhausted,
			"enforced": enforced(l.MAC, connBlockSrcAppTime, l.AppID, exhausted)}
		if dpiCtlSkipMAC(l.MAC) {
			it["sim"] = true
		} else if !usageOK {
			if reading.seconds == nil || reading.writeGap {
				pending = true
			}
			if u > 0 {
				it["usage_lower_bound"] = true
			}
		}
		if exhausted {
			it["until"] = until
		}
		m["app_time_limits"] = append(m["app_time_limits"].([]map[string]interface{}), it)
	}
	for _, cb := range ctl.CategoryBlocks {
		m := get(cb.MAC)
		m["category_blocks"] = append(m["category_blocks"].([]map[string]interface{}), map[string]interface{}{
			"category": cb.Category, "app_count": len(cat.byCat[cb.Category]), "ts": cb.Ts,
			"enforced": enforced(cb.MAC, connBlockSrcCategory, cb.Category, true)})
	}
	for _, row := range out {
		row["app_controls_available"] = true
		row["app_controls_sync_pending"] = pending
	}
	return out, true, pending
}

// ─── 查询 API ──────────────────────────────────────────────────────────

func parseDaysParam(r *http.Request) int {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 {
		days = 1
	}
	if days > 31 {
		days = 31
	}
	return days
}

// GET /api/app_time?mac=&days=
func (s *server) apiAppTime(w http.ResponseWriter, r *http.Request) {
	days := parseDaysParam(r)
	mac := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mac")))
	if mac != "" && !validMAC(mac) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mac"})
		return
	}
	hist := appHistoryStatus{byMAC: mac != "", samples: make([]appDaySample, 0, days)}
	resolve := hist.resolver(s.hncDir)
	hist.timeMAC = resolve
	if mac != "" {
		mac = resolve(mac)
		hist.selected = mac
	}
	now, pending := clockReportAt(s.hncDir, time.Now())
	type acc struct {
		sec         uint64
		first, last int64
		hours       [24]uint64
	}
	byApp := map[string]*acc{}
	meta := map[string]appUsageMeta{}
	var byHour [24]uint64
	var total uint64
	since := ""
	simSec := map[string]uint64{} // 模拟设备贡献的秒数(sim_merge.go)
	for i := days - 1; i >= 0; i-- {
		date := tzlocal.CivilDate(now, -i).Format("20060102")
		d, sample := hist.day(s, date, now)
		if d == nil {
			continue
		}
		if since == "" {
			since = date
		}
		for h, cells := range d.Active {
			hi, err := strconv.Atoi(h)
			if err != nil || hi < 0 || hi > 23 {
				continue
			}
			for mk, sec := range cells {
				sep := strings.IndexByte(mk, '|')
				if sep < 0 || (mac != "" && resolve(mk[:sep]) != mac) {
					continue
				}
				id := mk[sep+1:]
				d.useLabel(meta, id, isSimMAC(mk[:sep]))
				a := byApp[id]
				if a == nil {
					a = &acc{}
					byApp[id] = a
				}
				sample.add(sec != 0)
				a.sec += uint64(sec)
				if isSimMAC(mk[:sep]) {
					simSec[id] += uint64(sec)
				}
				a.hours[hi] += uint64(sec)
				byHour[hi] += uint64(sec)
				total += uint64(sec)
			}
		}
		for mk, v := range d.Seen {
			sep := strings.IndexByte(mk, '|')
			if sep < 0 || (mac != "" && resolve(mk[:sep]) != mac) {
				continue
			}
			a := byApp[mk[sep+1:]]
			if a == nil {
				continue
			}
			if v[0] > 0 && (a.first == 0 || v[0] < a.first) {
				a.first = v[0]
			}
			if v[1] > a.last {
				a.last = v[1]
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
		it := map[string]interface{}{"id": id, "name": name, "category": m.Category,
			"active_sec": a.sec, "first_seen": a.first, "last_seen": a.last, "by_hour": a.hours[:]}
		if n := simSec[id]; n > 0 { // 含模拟设备的时长: sim_active_sec; 全部来自模拟设备再加 sim:true
			it["sim_active_sec"] = n
			if n == a.sec {
				it["sim"] = true
			}
		}
		apps = append(apps, it)
	}
	sort.Slice(apps, func(i, j int) bool {
		si, sj := apps[i]["active_sec"].(uint64), apps[j]["active_sec"].(uint64)
		if si != sj {
			return si > sj
		}
		return apps[i]["id"].(string) < apps[j]["id"].(string)
	})
	hours := make([]map[string]interface{}, 24)
	for h := 0; h < 24; h++ {
		hours[h] = map[string]interface{}{"h": h, "active_sec": byHour[h]}
	}
	cat := loadAppCatalog(s.hncDir)
	cats := []map[string]interface{}{}
	bc := appBlockableCategories(cat)
	ck := make([]string, 0, len(bc))
	for c := range bc {
		ck = append(ck, c)
	}
	sort.Strings(ck)
	for _, c := range ck {
		list := make([]map[string]string, 0, len(bc[c]))
		for _, id := range bc[c] {
			list = append(list, map[string]string{"id": id, "name": cat.apps[id].Name})
		}
		cats = append(cats, map[string]interface{}{"id": c, "apps": list})
	}
	resp := map[string]interface{}{
		"ok": true, "days": days, "mac": mac, "since": since,
		"total_active_sec": total, "apps": apps, "by_hour": hours,
		"informational_rule_ids": cat.preview.InformationalIDs,
		"categories":             cats,
		"threshold_bytes":        appActiveMinBytes, "tick_sec": int(appUsageEvery / time.Second),
	}
	if len(simSec) > 0 {
		resp["sim_included"] = true
	}
	if mac != "" {
		controls, available, pending := s.appControlsView(now)
		resp["app_controls_available"], resp["app_controls_sync_pending"] = available, pending
		c := controls[mac]
		if c == nil {
			c = map[string]interface{}{"app_time_limits": []map[string]interface{}{}, "category_blocks": []map[string]interface{}{}}
		}
		resp["app_time_limits"], resp["category_blocks"] = c["app_time_limits"], c["category_blocks"]
	}
	hist.report(resp)
	if pending {
		resp["clock_pending"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/dpi_unknown?days=1
func (s *server) apiDPIUnknown(w http.ResponseWriter, r *http.Request) {
	days := parseDaysParam(r)
	now, pending := clockReportAt(s.hncDir, time.Now())
	var hist appHistoryStatus
	agg := map[string]*appUnknownAgg{}
	var total, tunnelTotal, inferredTotal, orgTotal uint64
	var simIncluded, unknownGap bool
	for i := days - 1; i >= 0; i-- {
		date := tzlocal.CivilDate(now, -i).Format("20060102")
		d, _ := hist.day(s, date, now)
		if d == nil {
			continue
		}
		unknownGap = unknownGap || d.unknownGap
		for _, cells := range d.Hours { // 总量按字节账算(聚合表有条数上限, 尾部被裁掉的也算进来)
			for mk, v := range cells {
				if strings.HasSuffix(mk, "|"+appUnknownID) {
					total += v[0] + v[1]
					// 合计包含榜外和混合去向的字节，不能靠前 100 条纯模拟去向判定。
					mac, _, _ := strings.Cut(mk, "|")
					simIncluded = simIncluded || (v[0] != 0 || v[1] != 0) && isSimMAC(mac)
				} else if strings.HasSuffix(mk, "|"+tunnelAppID) {
					tunnelTotal += v[0] + v[1]
				} else if sep := strings.IndexByte(mk, '|'); sep >= 0 && isOrgAppID(mk[sep+1:]) {
					orgTotal += v[0] + v[1] // DPI v2: 按 IP 归属库归到「XX系(未细分)」的字节
				}
			}
		}
		for _, v := range d.Inferred { // v5.21: 共现推断归到应用的字节(原本会是未识别)
			inferredTotal += v[0] + v[1]
		}
		for k, v := range d.Unknown {
			if v == nil {
				continue
			}
			a := agg[k]
			if a == nil {
				a = &appUnknownAgg{S: v.S, IP: v.IP}
				agg[k] = a
			}
			a.B += v.B
			for _, m := range v.M {
				dup := false
				for _, x := range a.M {
					if x == m {
						dup = true
						break
					}
				}
				if !dup && len(a.M) < appUnknownMaxMACs {
					a.M = append(a.M, m)
				}
			}
		}
	}
	keys := make([]string, 0, len(agg))
	for k := range agg {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if agg[keys[i]].B != agg[keys[j]].B {
			return agg[keys[i]].B > agg[keys[j]].B
		}
		return keys[i] < keys[j]
	})
	if len(keys) > 100 {
		keys = keys[:100]
	}
	items := make([]map[string]interface{}, 0, len(keys))
	for _, k := range keys {
		a := agg[k]
		kind := "domain"
		if a.IP {
			kind = "ip"
		}
		macs := a.M
		if macs == nil {
			macs = []string{}
		}
		it := map[string]interface{}{"name_or_ip": k, "kind": kind, "sample": a.S,
			"bytes": a.B, "devices": len(macs), "macs": macs}
		if a.IP { // DPI v2: 无名 IP 的归属组织标签(云/CDN/运营商等, ip_owner.go)
			if o, ok := ipOwnerLookup(k); ok {
				it["owner"] = o.JSON()
			}
		}
		if len(macs) > 0 && countSimMACs(macs) == len(macs) { // 只来自模拟设备的目的(sim_merge.go 造的)
			it["sim"] = true
		}
		items = append(items, it)
	}
	resp := map[string]interface{}{"ok": true, "days": days, "items": items,
		"total_unknown_bytes": total, "cap_per_day": appUnknownMax,
		// v5.21: 已从「未识别」里分出去的两块: 走 VPN/代理隧道的字节、按共现推断归到应用的字节
		"tunnel_bytes": tunnelTotal, "inferred_bytes": inferredTotal,
		// DPI v2: 按 IP 归属库归到「XX系(未细分)」生态伪应用的字节(原本会是未识别)
		"org_bytes": orgTotal}
	if simIncluded {
		resp["sim_included"] = true
	}
	if unknownGap && hist.reason == "" && len(hist.losses) == 0 {
		hist.reason = "unknown_destinations_incomplete"
	}
	hist.report(resp)
	if pending {
		resp["clock_pending"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

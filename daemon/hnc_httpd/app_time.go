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
	"hnc.io/dpid/runfs"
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
	appTimeLastTick = now
	def := int(appUsageEvery / time.Second)
	if last.IsZero() || !now.After(last) {
		return def
	}
	sec := int((now.Sub(last) + time.Second/2) / time.Second)
	if sec < 1 {
		sec = 1
	}
	if c := appTimeTickCap(); sec > c { // v5.22: 后台 30s 档时上限随之放宽(power_sched.go)
		sec = c
	}
	return sec
}

// appTimeActive 本轮字节是否算「在用」(阈值按间隔折算)
func appTimeActive(bytes uint64, tickSec int) bool {
	if tickSec <= 0 {
		return false
	}
	per := uint64(appUsageEvery / time.Second)
	return bytes*per >= uint64(appActiveMinBytes)*uint64(tickSec)
}

// appTimeStep tick: "mac|app" → 本轮字节; cats: app → 类别。调用方持锁。
func appTimeStep(d *appUsageDay, tick map[string]uint64, cats map[string]string, now time.Time, tickSec int) {
	hour := strconv.Itoa(now.Hour())
	ts := now.Unix()
	for mk, b := range tick {
		sep := strings.IndexByte(mk, '|')
		if sep < 0 {
			continue
		}
		id := mk[sep+1:]
		if id == appUnknownID || id == appLocalID || id == tunnelAppID || isOrgAppID(id) || appTier(cats[id]) != tierApp { // v5.21: VPN/代理隧道不算应用时长; DPI v2: 「XX系(未细分)」也不算
			continue
		}
		if !appTimeActive(b, tickSec) {
			continue
		}
		if d.Active == nil {
			d.Active = map[string]map[string]uint32{}
		}
		if d.Active[hour] == nil {
			d.Active[hour] = map[string]uint32{}
		}
		d.Active[hour][mk] += uint32(tickSec)
		if d.Seen == nil {
			d.Seen = map[string][2]int64{}
		}
		v, ok := d.Seen[mk]
		if !ok || v[0] == 0 {
			v[0] = ts
		}
		v[1] = ts
		d.Seen[mk] = v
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

// 查询者可能叠加模拟数据，禁止向外暴露可变内存表。
func copyAppUsageDay(dir, date string) (*appUsageDay, error) {
	appUsage.mu.Lock()
	d := currentAppDayLocked(dir, date)
	if d == nil {
		appUsage.mu.Unlock()
		return readAppUsageDay(dir, date)
	}
	b, err := json.Marshal(d)
	appUsage.mu.Unlock()
	var snapshot appUsageDay
	if err != nil || json.Unmarshal(b, &snapshot) != nil {
		return nil, errAppDay
	}
	return &snapshot, nil
}

func appUsageDayCopy(dir, date string) *appUsageDay {
	d, _ := copyAppUsageDay(dir, date)
	return d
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

// 冷启动和连接表不可读时，后台采样尚未载入日表，仍应使用已保存的当天时长。
func appTimeUsedToday(dir string, now time.Time) (map[string]int, bool, error) {
	date := now.Format("20060102")
	var d *appUsageDay
	appUsage.mu.Lock()
	d = currentAppDayLocked(dir, date)
	rolled := appUsage.day.belongsTo(dir) && appUsage.day.Date > date
	if d != nil {
		defer appUsage.mu.Unlock()
	} else {
		appUsage.mu.Unlock()
		var err error
		d, err = readAppUsageDay(dir, date)
		if err != nil {
			return nil, false, err
		}
	}
	return appActiveSeconds(d), d != nil || rolled, nil
}

func appActiveSeconds(d *appUsageDay) map[string]int {
	out := map[string]int{}
	if d != nil {
		for _, cells := range d.Active {
			for key, sec := range cells {
				out[key] += int(sec)
			}
		}
	}
	return out
}

// 同一天的回执只用来保护本设备本应用已展开的目标。部分支持的设备
// 也可能有有效的 IPv4 规则，仍保留其目标，并继续向界面报告待核实。
func confirmedAppTime(prev filterSync, l appTimeLimit, now time.Time) bool {
	return (prev.State == actionStepVerified || prev.State == actionStepPartial) && prev.HadApps && prev.At >= l.Ts &&
		prev.At >= dayStart(now).Unix() && prev.At < nextLocalMidnight(now).Unix() &&
		prev.ActiveApps[appEvidenceKey(l.MAC, connBlockSrcAppTime, l.AppID)]
}

// 当前日表或设备映射文件缺失时，额外检查同日回执。首次运行、
// 正常跨日及明确保存的空别名表均允许从零开始。
func (s *server) appHistoryGap(now time.Time, d *appUsageDay) string {
	prev := lastFilterSync(s.hncDir, connSyncFile)
	if !prev.HadApps || len(prev.ActiveApps) == 0 {
		return ""
	}
	x, err := s.readConnSources(prev)
	if err != nil {
		return ""
	}
	return missingAppSource(x, prev, now, appActiveSeconds(d), d != nil)
}

func missingAppSource(x connSources, prev filterSync, now time.Time, used map[string]int, found bool) string {
	for _, l := range x.apps.TimeLimits {
		if !confirmedAppTime(prev, l, now) || used[l.MAC+"|"+l.AppID] >= l.Minutes*60 {
			continue
		}
		if !found {
			return "read_failed"
		}
		// 热重启后若同一应用的记录仅在其它 MAC 下，缺少合并表不足以证明主动拆分。
		for k := range used {
			if strings.HasSuffix(k, "|"+l.AppID) && k != l.MAC+"|"+l.AppID {
				return "aliases_unavailable"
			}
		}
	}
	return ""
}

func (s *server) controlTimeUsage(x connSources, prev filterSync, now time.Time) (map[string]int, bool) {
	if len(x.apps.TimeLimits) == 0 {
		return map[string]int{}, true
	}
	used, found, err := appTimeUsedToday(s.hncDir, now)
	if err != nil {
		return nil, false
	}
	al, present, err := appUsageAliases(s.hncDir)
	if err != nil {
		return nil, false
	}
	if (!found || !present) && missingAppSource(x, prev, now, used, found) != "" {
		return nil, false
	}
	return mergeTimeKeys(al, used), true
}

func nextLocalMidnight(now time.Time) time.Time {
	y, m, d := now.Date()
	return time.Date(y, m, d+1, 0, 0, 0, 0, now.Location())
}

// ─── 规则库(应用 → 域名后缀 / 类别)────────────────────────────────────

type catalogApp struct {
	ID, Name, Category string
	Suffixes           []string
}

type appCatalog struct {
	apps  map[string]*catalogApp
	byCat map[string][]string // category → 排好序的 app id
}

var appCatalogCache struct {
	mu  sync.Mutex
	key string
	cat *appCatalog
}

type catalogRawRule struct {
	ID        string   `json:"id"`
	App       string   `json:"app"`
	Category  string   `json:"category"`
	Suffixes  []string `json:"suffixes"`
	NoAttr    bool     `json:"do_not_attribute_to_app"`
	NoAttrUsr bool     `json:"do_not_attribute_to_user_app"`
	Parent    string   `json:"_parent_rule_id"` // v5.27 T1 挂靠, 语义同 dpid rule.go
}

func loadAppCatalog(hncDir string) *appCatalog {
	files := dpiRuleFiles(hncDir) // 与 dpid 同源(hnc_paths.go)
	var kb strings.Builder
	for _, f := range files {
		if st, err := statusFileInfo(f, 2<<20); err == nil && runfs.ValidRegular(st) {
			kb.WriteString(f + ":" + strconv.FormatInt(st.ModTime().UnixNano(), 10) + ":" + strconv.FormatInt(st.Size(), 10) + ";")
		}
	}
	key := kb.String()
	appCatalogCache.mu.Lock()
	defer appCatalogCache.mu.Unlock()
	if appCatalogCache.cat != nil && appCatalogCache.key == key {
		return appCatalogCache.cat
	}
	c := &appCatalog{apps: map[string]*catalogApp{}, byCat: map[string][]string{}}
	parentOf := map[string]string{}
	for _, f := range files {
		if err := backupDirCheck(filepath.Dir(f), false); err != nil {
			continue
		}
		b, err := runfs.ReadRegular(f, 2<<20)
		if err != nil {
			continue
		}
		var rules []catalogRawRule
		var wrap struct {
			Rules []catalogRawRule `json:"rules"`
		}
		if json.Unmarshal(b, &wrap) == nil && len(wrap.Rules) > 0 {
			rules = wrap.Rules
		} else {
			_ = json.Unmarshal(b, &rules)
		}
		for _, r := range rules {
			id := strings.TrimSpace(r.ID)
			if id == "" {
				continue
			}
			if r.NoAttr || r.NoAttrUsr {
				delete(c.apps, id) // 后写覆盖: 用户规则把它改成不归属时也要去掉
				continue
			}
			a := &catalogApp{ID: id, Name: strings.TrimSpace(r.App), Category: strings.ToLower(strings.TrimSpace(r.Category))}
			if a.Name == "" {
				a.Name = id
			}
			seen := map[string]bool{}
			for _, sfx := range r.Suffixes {
				sfx = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(sfx)), "*."), "."), ".")
				if sfx == "" || seen[sfx] || !domainRe.MatchString(sfx) || len(sfx) > 253 || !strings.Contains(sfx, ".") {
					continue
				}
				seen[sfx] = true
				a.Suffixes = append(a.Suffixes, sfx)
			}
			c.apps[id] = a
			if p := strings.TrimSpace(r.Parent); p != "" && p != id {
				parentOf[id] = p
			} else {
				delete(parentOf, id) // 后写覆盖: 新的同 id 规则不再挂靠
			}
		}
	}
	attachCatalogChildren(c.apps, parentOf)
	for id, a := range c.apps {
		c.byCat[a.Category] = append(c.byCat[a.Category], id)
	}
	for k := range c.byCat {
		sort.Strings(c.byCat[k])
	}
	appCatalogCache.key, appCatalogCache.cat = key, c
	return c
}

// attachCatalogChildren 与 dpid 的规则挂靠(src/dpid/output/rule.go attachChildRules)
// 保持一致: 带 _parent_rule_id 且父应用存在的规则, 后缀并进(链式挂靠的)根应用,
// 自身不再作为独立应用出现; 父不存在 / 成环 → 保持独立。
func attachCatalogChildren(apps map[string]*catalogApp, parentOf map[string]string) {
	if len(parentOf) == 0 {
		return
	}
	rootOf := func(id string) string {
		cur := id
		for depth := 0; depth < 8; depth++ {
			p, ok := parentOf[cur]
			if !ok {
				break
			}
			if _, exists := apps[p]; !exists {
				break
			}
			if p == id {
				return "" // 成环
			}
			cur = p
		}
		if _, still := parentOf[cur]; still {
			if _, exists := apps[parentOf[cur]]; exists {
				return "" // 过深(环不经过自己)
			}
		}
		if cur == id {
			return ""
		}
		return cur
	}
	ids := make([]string, 0, len(parentOf))
	for id := range parentOf {
		if _, ok := apps[id]; ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	roots := make(map[string]string, len(ids))
	for _, id := range ids {
		if r := rootOf(id); r != "" {
			roots[id] = r
		}
	}
	for _, id := range ids {
		r, ok := roots[id]
		if !ok {
			continue
		}
		dst := apps[r]
		seen := make(map[string]bool, len(dst.Suffixes))
		for _, s := range dst.Suffixes {
			seen[s] = true
		}
		for _, s := range apps[id].Suffixes {
			if !seen[s] {
				seen[s] = true
				dst.Suffixes = append(dst.Suffixes, s)
			}
		}
	}
	for id := range roots {
		delete(apps, id)
	}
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
	return appBlockItemsForDir("", mac, source, ref, label, until, apps, match, names, ipApps, maxDomains)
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
	match func(appID, category string) bool, names map[string]ipName, ipApps map[string]ipApp, maxDomains int) []connBlock {
	var sfx []string
	seen := map[string]bool{}
	for _, a := range apps {
		if a == nil {
			continue
		}
		for _, s := range a.Suffixes {
			if !appBlockDomainAllowed(hncDir, s, a.ID, match) {
				continue
			}
			if !seen[s] {
				seen[s] = true
				sfx = append(sfx, s)
			}
		}
	}
	// 先按根域归并剔除已被父域覆盖的冗余子域，再稳定排序截断
	sort.Slice(sfx, func(i, j int) bool {
		di, dj := strings.Count(sfx[i], "."), strings.Count(sfx[j], ".")
		if di != dj {
			return di < dj
		}
		return sfx[i] < sfx[j]
	})
	pruned := sfx[:0]
	for _, s := range sfx {
		sub := false
		for _, r := range pruned {
			if s == r || strings.HasSuffix(s, "."+r) {
				sub = true
				break
			}
		}
		if !sub {
			pruned = append(pruned, s)
		}
	}
	sfx = pruned
	sort.Strings(sfx)
	if len(sfx) > maxDomains {
		sfx = sfx[:maxDomains]
	}
	covered := func(h string) bool {
		for _, s := range sfx {
			if h == s || strings.HasSuffix(h, "."+s) {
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
	for ip, a := range ipApps {
		if !dpiOwnerMatches(a.Client, mac, "") || a.ID == "" || !match(a.ID, strings.ToLower(a.Category)) || isPrivateIP(ip) || isNonExpandableBlockIP(ip) || net.ParseIP(ip) == nil {
			continue
		}
		if nm, ok := names[ip]; ok {
			if nm.Name != "" && !appBlockDomainAllowed(hncDir, nm.Name, a.ID, match) {
				continue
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
	out := make([]connBlock, 0, len(sfx)+len(extra)+len(ips))
	mk := func(kind, v string) connBlock {
		return connBlock{MAC: mac, Kind: kind, Value: v, Label: label, Source: source, Ref: ref, Until: until}
	}
	for _, s := range sfx {
		out = append(out, mk("domain", s))
	}
	for _, h := range extra {
		out = append(out, mk("domain", h))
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
	return s.connBlockDerivedFrom(x, now)
}

// loadAppCatalogWithUserRules 在不修改 loadAppCatalog 全局缓存副本的前提下(Copy-on-Write),
// 将 data/dpi_user_rules.json 中未过期的用户纠正规则合并进应用目录(支持 user:xxx 自定义应用与已有应用新增域名后缀)。
func loadAppCatalogWithUserRules(hncDir string, now time.Time) *appCatalog {
	base := loadAppCatalog(hncDir)
	userRules := readDPIUserRules(hncDir)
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
	return &appCatalog{apps: apps, byCat: byCat}
}

// mergeUserRulesIntoBlockMaps 将 data/dpi_user_rules.json 中未过期的 domain / ip 纠正规则合并入派生封锁所需的反查表与 IP 归属表副本。
func mergeUserRulesIntoBlockMaps(hncDir string, names map[string]ipName, ipApps map[string]ipApp, now time.Time) (map[string]ipName, map[string]ipApp) {
	userRules := readDPIUserRules(hncDir)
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

func (s *server) connBlockDerivedFrom(x connSources, now time.Time) []connBlock {
	ctl := x.apps
	prev := lastFilterSync(s.hncDir, connSyncFile)
	used, available := s.controlTimeUsage(x, prev, now)
	exh := appTimeExhausted(ctl, used)
	if !available {
		for _, l := range ctl.TimeLimits {
			if confirmedAppTime(prev, l, now) {
				exh[l.MAC+"|"+l.AppID] = 0
			}
		}
	}
	if len(exh) == 0 && len(ctl.CategoryBlocks) == 0 {
		return nil
	}
	cat := loadAppCatalogWithUserRules(s.hncDir, now)
	names, ipApps := mergeUserRulesIntoBlockMaps(s.hncDir, s.loadIPNames(), s.loadIPApps(), now)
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
			func(appID, _ string) bool { return appID == id }, names, ipApps, appBlockMaxDomains)...)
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
			}, names, ipApps, appCatMaxDomains)...)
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

var appTimeAlerts struct {
	mu     sync.Mutex
	loaded bool
	dir    string
	Date   string           `json:"date"`
	Sent   map[string]int64 `json:"sent"`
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
	used, available := s.controlTimeUsage(x, prev, now)
	if !available {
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
	if !appTimeAlerts.loaded || appTimeAlerts.dir != s.hncDir {
		appTimeAlerts.loaded = false
		appTimeAlerts.Date, appTimeAlerts.Sent = "", nil
		if b, err := runfs.ReadRegular(path, 1<<20); err == nil {
			var st struct {
				Date string           `json:"date"`
				Sent map[string]int64 `json:"sent"`
			}
			if json.Unmarshal(b, &st) != nil {
				return
			}
			appTimeAlerts.Date, appTimeAlerts.Sent = st.Date, st.Sent
		} else if !os.IsNotExist(err) {
			return
		}
		appTimeAlerts.dir, appTimeAlerts.loaded = s.hncDir, true
	}
	if appTimeAlerts.Date != date || appTimeAlerts.Sent == nil {
		appTimeAlerts.Date, appTimeAlerts.Sent = date, map[string]int64{}
	}
	changed := false
	cfg := alert.NewConfig(s.hncDir)
	enabled := alert.LoadConfig(cfg.AlertsConfigPath).Enabled
	for _, l := range ctl.TimeLimits {
		if l.Minutes <= 0 {
			continue
		}
		u := used[l.MAC+"|"+l.AppID]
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
		markSent := func() {
			if kind == "app_time_exhausted" {
				appTimeAlerts.Sent[l.MAC+"|"+l.AppID+"|app_time_warn"] = now.Unix()
			}
			appTimeAlerts.Sent[sk] = now.Unix()
			changed = true
		}
		if !enabled {
			markSent()
			continue
		}
		name := l.AppID
		if a := cat.apps[l.AppID]; a != nil {
			name = a.Name
		}
		detail := "「" + name + "」今天已用 " + strconv.Itoa(u/60) + " 分钟, 达到上限 " + strconv.Itoa(l.Minutes) + " 分钟，封锁目标到今日 24:00，执行结果见设备页"
		if kind == "app_time_warn" {
			detail = "「" + name + "」今天已用 " + strconv.Itoa(u/60) + " 分钟, 还剩约 " + strconv.Itoa((lim-u+59)/60) + " 分钟达到上限"
		}
		a := alert.Alert{
			ID:     kind + "_" + strings.ReplaceAll(l.MAC, ":", "") + "_" + l.AppID + "_" + date,
			Ts:     now.Unix(),
			Kind:   kind,
			MAC:    l.MAC,
			Detail: detail,
			Extra: map[string]interface{}{"app_id": l.AppID, "app_name": name, "minutes": l.Minutes,
				"used_sec": u, "until": nextLocalMidnight(now).Unix()},
		}
		if alert.Append(cfg.AlertsJSONLPath, a) == nil {
			markSent()
		}
	}
	if changed {
		b, _ := json.Marshal(map[string]interface{}{"date": appTimeAlerts.Date, "sent": appTimeAlerts.Sent})
		if st, err := os.Lstat(path); os.IsNotExist(err) || err == nil && runfs.ValidRegular(st) {
			_ = writeFileAtomicWithPerm(path, b, 0600)
		}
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
	cat := loadAppCatalogWithUserRules(s.hncDir, now)
	used, usageOK := s.controlTimeUsage(x, prev, now)
	if !usageOK {
		pending = true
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
		it := map[string]interface{}{"app_id": l.AppID, "name": name, "category": category,
			"minutes": l.Minutes, "usage_available": usageOK || dpiCtlSkipMAC(l.MAC), "used_sec": u, "used_min": u / 60, "exhausted": exhausted,
			"enforced": enforced(l.MAC, connBlockSrcAppTime, l.AppID, exhausted)}
		if dpiCtlSkipMAC(l.MAC) {
			it["sim"] = true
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
	hist := appHistoryStatus{byMAC: mac != ""}
	resolve := hist.resolver(s.hncDir)
	if mac != "" {
		mac = resolve(mac)
	}
	now := time.Now()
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
		date := now.AddDate(0, 0, -i).Format("20060102")
		d := hist.day(s, date, now)
		if d == nil {
			continue
		}
		if since == "" {
			since = date
		}
		for id, m := range d.Apps {
			meta[id] = m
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
				a := byApp[id]
				if a == nil {
					a = &acc{}
					byApp[id] = a
				}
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
		"categories":      cats,
		"threshold_bytes": appActiveMinBytes, "tick_sec": int(appUsageEvery / time.Second),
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
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/dpi_unknown?days=1
func (s *server) apiDPIUnknown(w http.ResponseWriter, r *http.Request) {
	days := parseDaysParam(r)
	now := time.Now()
	var hist appHistoryStatus
	agg := map[string]*appUnknownAgg{}
	var total, tunnelTotal, inferredTotal, orgTotal uint64
	for i := days - 1; i >= 0; i-- {
		date := now.AddDate(0, 0, -i).Format("20060102")
		d := hist.day(s, date, now)
		if d == nil {
			continue
		}
		for _, cells := range d.Hours { // 总量按字节账算(聚合表有条数上限, 尾部被裁掉的也算进来)
			for mk, v := range cells {
				if strings.HasSuffix(mk, "|"+appUnknownID) {
					total += v[0] + v[1]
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
	simIncluded := false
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
		if simOnlyMACs(macs) { // 只来自模拟设备的目的(sim_merge.go 造的)
			it["sim"] = true
			simIncluded = true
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
	hist.report(resp)
	writeJSON(w, http.StatusOK, resp)
}

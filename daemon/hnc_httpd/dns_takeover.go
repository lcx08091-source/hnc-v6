// dns_takeover.go — DPI v2 · 「HNC DNS 接管」(可选, 默认关闭)
//
// 配置 data/dns_takeover.json:
//   {"enabled":false,"block_mode":"nxdomain"|"zero","log_queries":false,"log_redact":false,
//    "upstream":"" (空 = 自动), "force_takeover":false, "ts":N}
//
// 打开后(热点在线时):
//   1. httpd 内的转发器(dns_forwarder.go)监听 <热点口 IPv4>:15353(UDP+TCP),
//      以及热点口的每个全局 IPv6 地址:15353;
//   2. bin/dns_takeover.sh apply 在 nat/PREROUTING 挂 HNC_DNSTK:
//      -i <热点口> -d <热点口自身地址> --dport 53 → DNAT 到转发器(只接管「发给网关」的
//      DNS, 设备写死的 8.8.8.8 等不改, 仍由 dpid 被动嗅探); filter/INPUT 挂
//      HNC_DNSTK_IN 放行 15353。IPv6 仅在 ip6tables nat 可用时接管, 否则不动(状态里报告)。
//   3. 上游选择(按序探测, 拒绝 SERVFAIL 和 REFUSED):
//        custom  —— 配置里写死的 upstream
//        tether  —— 热点口各 IPv4 地址的 :53(= 热点设备原本在问的那个系统解析器:
//                   dnsmasq / netd DNS 代理), 答案与接管前完全一致, 首选
//        system  —— dumpsys connectivity 里默认网络的 DNS
//                   (仅当网关 :53 不回本机查询时兜底; 状态里 upstream_kind 标明)
//      防环: 转发器发往上游的包是本机发出的, 只走 OUTPUT, 不经过 PREROUTING; DNAT
//      规则又只匹配 -i <热点口> 的入包 —— 本机自身流量永远不会被 DNAT。
//   4. 每 10 秒健康检查: 自检查询(经转发器 → 上游)失败(重试一次)、客户端上游交换
//      连续失败 10 次或满 20 次错误率 ≥50%、或 DNAT 计数在涨而转发器一条客户端查询都没收到 →
//      立即删除 DNAT 规则(fail-open, 设备回到系统 DNS), 发 dns_takeover_failopen 告警,
//      退避 1 分钟起翻倍(上限 30 分钟)后再试。规则被别人清掉会自动补回。
//      httpd 收到 SIGTERM 时同步删规则; httpd 被杀 / 崩溃时 watchdog 发现 pid 死掉
//      即调 dns_takeover.sh remove; cleanup.sh 也会删。
//
// 带来的能力:
//   · 精确的逐设备查询日志(时间/MAC/IP/域名/类型/应答/rcode/耗时), 内存环 2000 条 +
//     logs/dns/queries-YYYYMMDD.jsonl(保留 3 天, 单日 32MB 封顶), log_redact 时只记
//     主域名、不记应答;
//   · 解析结果直接写进 IP→域名表(loadIPNames 合并, src = "dns", 解析器给出的答案
//     即权威; 未过期的 sni/http 连接名仍优先);
//   · 解析器层按设备封锁: conn_blocks(含应用时长 / 类别封锁派生项)的域名封锁项、
//     加密 DNS strict 档的 DoH 解析器主机名 —— DNAT 后 iptables 的 xt_string DNS 层
//     (目标端口 53)不再匹配, 由这里接管, 回 NXDOMAIN 或 0.0.0.0/::。
//
// 动作 dns_takeover_set {enabled?, block_mode?, log_queries?, log_redact?, upstream?, force_takeover?}
//   至少带一个; 写配置后立即同步一次, detail 为当前状态摘要。
//
// GET /api/dns →
//   {ok, enabled, active, healthy, state, iface, listen:[..], port, upstream, upstream_kind,
//    v6:{status, reason}, block_mode, log_queries, log_redact,
//    stats:{queries, cached, blocked, errors, ratelimited, dropped, upstream, upstream_errs,
//           upstream_tcp, upstream_success_rate, selftests, selftest_errs, selftest_success_rate,
//           servfail, stale, stale_flushes, p50_ms, p95_ms, cache_entries},
//    top_domains_today:[{name,count}], recent:[...](仅 log_queries 时), blocklist:{devices, global},
//    failopen:{count, last_ts, reason, retry_at}, last_error, last_check, selftest_ms, ip_names}
// GET /api/dns/log?mac=&limit= → {ok, log_queries, entries:[...] (新→旧)}

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"hnc.io/dpid/alert"
	"hnc.io/dpid/neigh"
)

const (
	dnsHealthMinSamples  = 20
	dnsHealthMaxFailures = 10
	dnsTKTick            = 10 * time.Second
	dnsTKProbeTimeout    = 1500 * time.Millisecond
	dnsTKBackoffMin      = time.Minute
	dnsTKBackoffMax      = 30 * time.Minute
	dnsTKYieldRecheck    = 60 * time.Second
	dnsTKRingSize        = 2000
	dnsTKRecentN         = 50
	dnsTKTopMax          = 5000
	dnsTKTopN            = 20
	dnsTKLogRetainDays   = 3
	dnsTKLogMaxBytes     = 32 << 20
	dnsTKNamesMax        = 4096
	dnsTKNameMinKeep     = 600
	dnsTKNameMaxKeep     = 6 * 3600
	dnsTKAlertKind       = "dns_takeover_failopen"
)

type dnsTKConf struct {
	Enabled       bool   `json:"enabled"`
	BlockMode     string `json:"block_mode"`
	LogQueries    bool   `json:"log_queries"`
	LogRedact     bool   `json:"log_redact"`
	Upstream      string `json:"upstream,omitempty"`
	ForceTakeover bool   `json:"force_takeover"`
	Ts            int64  `json:"ts,omitempty"`
}

func dnsTKPath(hncDir string) string { return filepath.Join(hncDir, "data", "dns_takeover.json") }

var dnsTKFields = []string{"enabled", "block_mode", "log_queries", "log_redact", "upstream", "force_takeover", "ts"}

func isPolicyField(key string, fields []string) bool {
	for _, field := range fields {
		if strings.EqualFold(key, field) {
			return true
		}
	}
	return false
}

// 写入规范字段前去掉旧拼法，保留扩展字段。
func replacePolicyFields(raw map[string]json.RawMessage, fields []string, policy any) error {
	known, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	for key := range raw {
		if isPolicyField(key, fields) {
			delete(raw, key)
		}
	}
	return json.Unmarshal(known, &raw)
}

func defaultDNSTKConf() dnsTKConf { return dnsTKConf{BlockMode: "nxdomain"} }

func loadDNSTKConf(hncDir string) dnsTKConf {
	cfg, _, _ := readDNSTKConf(hncDir)
	return cfg
}

// 配置不存在时保留首次安装默认值。损坏、异常路径或类型错误时停用并保留原件，
// 禁止一次只改日志开关的请求把已有的上游和接管策略覆盖成默认值。
func readDNSTKConf(hncDir string) (dnsTKConf, map[string]json.RawMessage, error) {
	fallback := defaultDNSTKConf()
	path := dnsTKPath(hncDir)
	if err := backupDirCheck(filepath.Dir(path), false); err != nil && !os.IsNotExist(err) {
		return fallback, nil, err
	}
	b, _, err := readBackupRegular(path, 1<<20)
	if os.IsNotExist(err) {
		return fallback, map[string]json.RawMessage{}, nil
	}
	if err != nil {
		return fallback, nil, err
	}
	return decodeDNSTKConf(b)
}

func decodeDNSTKConf(b []byte) (dnsTKConf, map[string]json.RawMessage, error) {
	var raw map[string]json.RawMessage
	fallback := defaultDNSTKConf()
	cfg := fallback
	if json.Unmarshal(b, &raw) != nil || raw == nil || json.Unmarshal(b, &cfg) != nil {
		return fallback, nil, errors.New("DNS config invalid")
	}
	for field, value := range raw {
		if string(value) == "null" && isPolicyField(field, dnsTKFields) {
			return fallback, nil, errors.New("DNS config invalid: " + field)
		}
	}
	if cfg.BlockMode == "" {
		cfg.BlockMode = fallback.BlockMode
	}
	if cfg.BlockMode != "nxdomain" && cfg.BlockMode != "zero" {
		return fallback, nil, errors.New("DNS block_mode invalid")
	}
	if strings.EqualFold(cfg.Upstream, "auto") {
		cfg.Upstream = ""
	}
	if cfg.Upstream != "" && !validDNSUpstream(cfg.Upstream) {
		return fallback, nil, errors.New("DNS upstream invalid")
	}
	return cfg, raw, nil
}

// validDNSUpstream "ip" 或 "ip:port" / "[v6]:port"
func validDNSUpstream(s string) bool {
	return dnsNormUpstream(s) != ""
}

func dnsNormUpstream(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 64 {
		return ""
	}
	if ip := net.ParseIP(s); ip != nil {
		if ip.IsUnspecified() || ip.IsMulticast() {
			return ""
		}
		return net.JoinHostPort(ip.String(), "53")
	}
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(h)
	n, err := strconv.Atoi(p)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || err != nil || n < 1 || n > 65535 {
		return ""
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(n))
}

// ─── 健康判定(纯函数, 单测)────────────────────────────────────────────

type dnsHealthIn struct {
	SelfOK      bool
	DUp         int64 // 窗口内发往上游的查询
	DUpErr      int64 // 窗口内上游错误
	Consecutive int64 // 客户端上游交换连续失败次数
	DPkts       int64 // 窗口内 DNAT 规则命中包数(-1 = 读不到)
	DClient     int64 // 窗口内转发器收到的客户端查询
}

func dnsHealthEval(in dnsHealthIn) (bool, string) {
	if !in.SelfOK {
		return false, "selftest"
	}
	if in.Consecutive >= dnsHealthMaxFailures || (in.DUp >= dnsHealthMinSamples && in.DUpErr*2 >= in.DUp) {
		return false, "upstream_errors"
	}
	if in.DPkts >= 10 && in.DClient == 0 {
		return false, "dnat_path"
	}
	return true, ""
}

func dnsTKReasonText(r string) string {
	switch r {
	case "selftest":
		return "转发器自检查询无应答"
	case "upstream_errors":
		return "上游解析器错误率过高"
	case "dnat_path":
		return "DNAT 规则在命中但转发器收不到查询(防火墙 / 内核路径异常)"
	case "no_upstream":
		return "找不到可用的上游解析器"
	case "fakeip_blackhole":
		return "上游返回未共享进热点路由的 VPN Fake-IP(198.18.0.0/15), 防黑洞自动回退"
	}
	return r
}

// ─── 封锁表 ─────────────────────────────────────────────────────────────

type dnsBlockSet struct {
	// 精确匹配优先于最长后缀。false 表示此处起不再沿用较短后缀。
	perMAC     map[string]map[string]bool
	perExact   map[string]map[string]bool
	strict     map[string]map[string]bool // 加密 DNS 单独计算，不受类别例外影响
	connGlobal map[string]bool
	global     map[string]bool
	exempt     map[string]bool
}

func (b *dnsBlockSet) match(mac, qname string) bool {
	if b == nil {
		return false
	}
	n := strings.TrimSuffix(strings.ToLower(qname), ".")
	if hit, ok := b.perExact[mac][n]; ok {
		if hit {
			return true
		}
	} else if hit, _ := closestDomain(b.perMAC[mac], n); hit {
		return true
	}
	for h := n; h != ""; h = parentDomain(h) {
		if b.connGlobal[h] || b.global[h] && !b.exempt[mac] || b.strict[mac][h] {
			return true
		}
	}
	return false
}

func (b *dnsBlockSet) counts() (int, int) {
	if b == nil {
		return 0, 0
	}
	n := 0
	for _, groups := range []map[string]map[string]bool{b.perMAC, b.perExact, b.strict} {
		for _, rules := range groups {
			for _, hit := range rules {
				if hit {
					n++
				}
			}
		}
	}
	return n, len(b.global) + len(b.connGlobal)
}

// dnsResolverHosts 加密 DNS 解析器主机名名单(与 encdns_sync.sh 同一份文件与查找顺序)
func dnsResolverHosts(hncDir string) []string {
	for _, f := range dataCandidates(hncDir, "encdns_resolvers.txt") {
		b, err := os.ReadFile(f)
		if err != nil || len(b) == 0 {
			continue
		}
		var out []string
		for _, ln := range strings.Split(string(b), "\n") {
			if i := strings.IndexByte(ln, '#'); i >= 0 {
				ln = ln[:i]
			}
			fs := strings.Fields(ln)
			if len(fs) == 0 {
				continue
			}
			h := strings.ToLower(fs[0])
			if net.ParseIP(h) != nil || strings.Contains(h, "/") || !domainRe.MatchString(h) {
				continue
			}
			out = append(out, h)
		}
		return out
	}
	return []string{"dns.google", "cloudflare-dns.com", "dns.alidns.com", "doh.pub", "dns.quad9.net"}
}

// buildDNSBlockSet conn_blocks(含派生项)域名 + 加密 DNS strict 的 DoH 主机名
func buildDNSBlockSet(connDNS []string, enc encdnsConf, resolverHosts []string) *dnsBlockSet {
	b := &dnsBlockSet{
		perMAC: map[string]map[string]bool{}, perExact: map[string]map[string]bool{}, strict: map[string]map[string]bool{},
		connGlobal: map[string]bool{}, global: map[string]bool{}, exempt: map[string]bool{},
	}
	add := func(group map[string]map[string]bool, mac, h string, hit bool) {
		if dpiCtlSkipMAC(mac) {
			return
		}
		if group[mac] == nil {
			group[mac] = map[string]bool{}
		}
		group[mac][h] = hit
	}
	for _, ln := range connDNS {
		fields := strings.Fields(ln)
		mode := ""
		if len(fields) == 3 {
			mode, fields = fields[0], fields[1:]
		}
		if len(fields) != 2 || !validMAC(fields[0]) {
			continue
		}
		mac, h := strings.ToLower(fields[0]), strings.ToLower(fields[1])
		if mac == allHotspotMAC {
			if mode == "" {
				b.connGlobal[h] = true
			}
			continue
		}
		switch mode {
		case "", "except":
			add(b.perMAC, mac, h, mode == "")
		case "exact", "except-exact":
			add(b.perExact, mac, h, mode == "exact")
		}
	}
	if enc.Policy == "strict" {
		for _, h := range resolverHosts {
			b.global[h] = true
		}
	}
	for mac, p := range enc.Devices {
		switch p {
		case "strict":
			b.exempt[mac] = true
			for _, h := range resolverHosts {
				add(b.strict, mac, h, true)
			}
		default: // off / dot: 按设备覆盖 = 不受全局 strict 影响
			b.exempt[mac] = true
		}
	}
	return b
}

// ─── IP → 域名(解析器权威答案)──────────────────────────────────────────

type dnsIPName struct {
	name, cname, mac string
	ts, expire       int64
	ambiguousUntil   int64
}

type dnsIPNames struct {
	mu sync.Mutex
	m  map[string]*dnsIPName
}

func newDNSIPNames() *dnsIPNames { return &dnsIPNames{m: map[string]*dnsIPName{}} }

func (t *dnsIPNames) record(ev dnsAnswerEvent) {
	if t == nil || isCaptivePortalProbeDomain(ev.QName) {
		return
	}
	nonLocal := !isLocalDomainName(ev.QName)
	now := ev.Ts.Unix()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range ev.IPs {
		ip := net.ParseIP(r.Value)
		if ip == nil || isFakeIPAddr(ip) {
			continue
		}
		if nonLocal && isCaptiveHijackIP(r.Value) {
			continue
		}
		keep := int64(r.TTL)
		if keep < dnsTKNameMinKeep {
			keep = dnsTKNameMinKeep
		}
		if keep > dnsTKNameMaxKeep {
			keep = dnsTKNameMaxKeep
		}
		k := ip.String()
		if e, ok := t.m[k]; ok {
			// 解析结果是某一客户端的证据。共享地址出现重叠归属时，
			// 旧租约到期之前不把其中任一答案发布为唯一归属。
			same := e.mac == ev.MAC && strings.EqualFold(e.name, ev.QName)
			if now < e.ts {
				if !same {
					e.ambiguousUntil = max(e.ambiguousUntil, now+keep)
				}
				continue
			}
			if same {
				e.expire = max(e.expire, now+keep)
			} else {
				e.ambiguousUntil = max(e.ambiguousUntil, e.expire)
				e.expire = now + keep
			}
			e.name, e.cname, e.mac, e.ts = ev.QName, ev.CNAME, ev.MAC, now
			continue
		}
		if len(t.m) >= dnsTKNamesMax {
			t.evictLocked(now)
		}
		t.m[k] = &dnsIPName{name: ev.QName, cname: ev.CNAME, mac: ev.MAC, ts: now, expire: now + keep}
	}
}

func (t *dnsIPNames) clear() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.m = map[string]*dnsIPName{}
	t.mu.Unlock()
}

// evictLocked 先删过期, 仍满则删最旧的 1/8
func (t *dnsIPNames) evictLocked(now int64) {
	for k, e := range t.m {
		if max(e.expire, e.ambiguousUntil) <= now {
			delete(t.m, k)
		}
	}
	if len(t.m) < dnsTKNamesMax {
		return
	}
	type kv struct {
		k  string
		ts int64
	}
	all := make([]kv, 0, len(t.m))
	for k, e := range t.m {
		all = append(all, kv{k, e.ts})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ts < all[j].ts })
	for _, x := range all[:len(all)/8+1] {
		delete(t.m, x.k)
	}
}

func (e *dnsIPName) visible(now int64) bool {
	return e.expire > now && e.ambiguousUntil <= now && e.ts <= now+5
}

func (t *dnsIPNames) visibleCount(now int64) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, e := range t.m {
		if e.visible(now) {
			n++
		}
	}
	return n
}

func (t *dnsIPNames) snapshot(now int64) map[string]dnsIPName {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]dnsIPName, len(t.m))
	for k, e := range t.m {
		if max(e.expire, e.ambiguousUntil) <= now {
			delete(t.m, k)
			continue
		}
		if e.visible(now) {
			out[k] = *e
		}
	}
	return out
}

func (t *dnsIPNames) size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}

// mergeIPNames 把解析器答案并进 loadIPNames 的结果: 未过期的连接名(sni/http)优先;
// 同名时保留 dpid 的应用归类; 名字不同(dpid 嗅探的是旧答案)以解析器为准。
func dnsMergeIPNames(out map[string]ipName, snap map[string]dnsIPName) {
	for ip, e := range snap {
		cur, ok := out[ip]
		if ok && (cur.Src == "sni" || cur.Src == "http") {
			continue
		}
		if ok && strings.EqualFold(cur.Name, e.name) && strings.EqualFold(cur.Client, e.mac) {
			cur.Src = "dns"
			if e.ts > cur.Ts {
				cur.Ts = e.ts
			}
			out[ip] = cur
			continue
		}
		out[ip] = ipName{Client: e.mac, Name: e.name, Src: "dns", Ts: e.ts}
	}
}

// ─── 查询日志: 内存环 + 今日热门 + 按日文件 ──────────────────────────────

type dnsLogRing struct {
	mu  sync.Mutex
	buf []dnsLogEntry
	pos int
	n   int
}

func newDNSLogRing(n int) *dnsLogRing { return &dnsLogRing{buf: make([]dnsLogEntry, n)} }

func (r *dnsLogRing) add(e dnsLogEntry) {
	r.mu.Lock()
	r.buf[r.pos] = e
	r.pos = (r.pos + 1) % len(r.buf)
	if r.n < len(r.buf) {
		r.n++
	}
	r.mu.Unlock()
}

func (r *dnsLogRing) clear() {
	r.mu.Lock()
	r.pos, r.n = 0, 0
	for i := range r.buf {
		r.buf[i] = dnsLogEntry{}
	}
	r.mu.Unlock()
}

// latest 新→旧, mac 非空时只要该设备
func (r *dnsLogRing) latest(mac string, limit int) []dnsLogEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []dnsLogEntry{}
	for i := 0; i < r.n && len(out) < limit; i++ {
		e := r.buf[(r.pos-1-i+len(r.buf))%len(r.buf)]
		if mac == "" || e.MAC == mac {
			out = append(out, e)
		}
	}
	return out
}

type dnsTopDomains struct {
	mu  sync.Mutex
	day string
	m   map[string]int64
}

func (t *dnsTopDomains) add(day, name string) {
	if name == "" {
		return
	}
	t.mu.Lock()
	if t.day != day || t.m == nil {
		t.day, t.m = day, map[string]int64{}
	}
	if _, ok := t.m[name]; ok || len(t.m) < dnsTKTopMax {
		t.m[name]++
	}
	t.mu.Unlock()
}

func (t *dnsTopDomains) top(day string, n int) []map[string]interface{} {
	t.mu.Lock()
	type kv struct {
		k string
		v int64
	}
	var all []kv
	if t.day == day {
		for k, v := range t.m {
			all = append(all, kv{k, v})
		}
	}
	t.mu.Unlock()
	sort.Slice(all, func(i, j int) bool {
		if all[i].v != all[j].v {
			return all[i].v > all[j].v
		}
		return all[i].k < all[j].k
	})
	out := []map[string]interface{}{}
	for i := 0; i < len(all) && i < n; i++ {
		out = append(out, map[string]interface{}{"name": all[i].k, "count": all[i].v})
	}
	return out
}

// dnsRedactName 只留主域名(最后两段; 常见二级后缀如 com.cn 留三段)
func dnsRedactName(n string) string {
	parts := strings.Split(n, ".")
	if len(parts) <= 2 {
		return n
	}
	k := 2
	switch parts[len(parts)-2] {
	case "com", "net", "org", "gov", "edu", "co", "ac":
		if len(parts[len(parts)-1]) == 2 {
			k = 3
		}
	}
	if k > len(parts) {
		k = len(parts)
	}
	return strings.Join(parts[len(parts)-k:], ".")
}

// dnsLogWriter 按日文件 logs/dns/queries-YYYYMMDD.jsonl, 后台 goroutine 写, 满了丢
type dnsLogWriter struct {
	dir  string
	ch   chan dnsLogEntry
	stop chan struct{}
	done chan struct{}
}

func newDNSLogWriter(dir string) *dnsLogWriter {
	w := &dnsLogWriter{dir: dir, ch: make(chan dnsLogEntry, 4096), stop: make(chan struct{}), done: make(chan struct{})}
	go w.loop()
	return w
}

func (w *dnsLogWriter) push(e dnsLogEntry) {
	select {
	case w.ch <- e:
	default:
	}
}

func (w *dnsLogWriter) close() {
	close(w.stop)
	select {
	case <-w.done:
	case <-time.After(3 * time.Second):
	}
}

func dnsLogFileName(t time.Time) string { return "queries-" + t.Format("20060102") + ".jsonl" }

// dnsLogPrune 删 retainDays 天之前的日志文件(按文件名日期)
func dnsLogPrune(dir string, now time.Time, retainDays int) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cut := now.AddDate(0, 0, -(retainDays - 1)).Format("20060102")
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, "queries-") || !strings.HasSuffix(n, ".jsonl") {
			continue
		}
		d := strings.TrimSuffix(strings.TrimPrefix(n, "queries-"), ".jsonl")
		if _, err := time.Parse("20060102", d); err == nil && d < cut && e.Type().IsRegular() {
			_ = os.Remove(filepath.Join(dir, n))
		}
	}
}

func (w *dnsLogWriter) loop() {
	defer close(w.done)
	var f *os.File
	var bw *bufio.Writer
	var day string
	var size int64
	tk := time.NewTicker(2 * time.Second)
	defer tk.Stop()
	closeF := func() {
		if bw != nil {
			_ = bw.Flush()
		}
		if f != nil {
			_ = f.Close()
		}
		f, bw = nil, nil
	}
	defer closeF()
	for {
		select {
		case <-w.stop:
			for {
				select {
				case e := <-w.ch:
					w.write(&f, &bw, &day, &size, e)
				default:
					return
				}
			}
		case <-tk.C:
			if bw != nil {
				_ = bw.Flush()
			}
		case e := <-w.ch:
			w.write(&f, &bw, &day, &size, e)
		}
	}
}

func (w *dnsLogWriter) write(f **os.File, bw **bufio.Writer, day *string, size *int64, e dnsLogEntry) {
	t := time.UnixMilli(e.Ts)
	d := t.Format("20060102")
	if *day != d || *f == nil {
		if *bw != nil {
			_ = (*bw).Flush()
		}
		if *f != nil {
			_ = (*f).Close()
		}
		*f, *bw = nil, nil
		*day = d
		if err := os.MkdirAll(filepath.Dir(w.dir), 0700); err != nil || backupDirCheck(filepath.Dir(w.dir), false) != nil {
			return
		}
		if err := os.Mkdir(w.dir, 0700); err != nil && !os.IsExist(err) {
			return
		}
		if backupDirCheck(w.dir, false) != nil {
			return
		}
		dnsLogPrune(w.dir, t, dnsTKLogRetainDays)
		nf, err := openHTTPLog(filepath.Join(w.dir, dnsLogFileName(t)))
		if err != nil {
			return
		}
		st, err := nf.Stat()
		if err != nil {
			nf.Close()
			return
		}
		if x, ok := st.Sys().(*syscall.Stat_t); !ok || x.Nlink != 1 || nf.Chmod(0600) != nil {
			nf.Close()
			return
		}
		*size = st.Size()
		*f, *bw = nf, bufio.NewWriterSize(nf, 32<<10)
	}
	if *size >= dnsTKLogMaxBytes {
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')
	if int64(len(b)) > dnsTKLogMaxBytes-*size {
		return
	}
	n, _ := (*bw).Write(b)
	*size += int64(n)
}

// ─── 控制器 ─────────────────────────────────────────────────────────────

type dnsTakeover struct {
	neighEpoch atomic.Uint64 // ARM32 同时满足实际布局和原始字段顺序门禁

	s      *server
	hncDir string

	ctx      context.Context
	cancel   context.CancelFunc
	stopping atomic.Bool
	tickMu   sync.Mutex // 串行化 tick / 动作 / 停机
	// 退出时先取消自检与安装，独立的清理上下文只在 tickMu 内使用。
	shutdownCtx context.Context
	mu          sync.Mutex // 保护下面的状态字段(API 读)

	fwd               *dnsForwarder
	listen            []string // 监听 IP
	port              int
	iface             string
	dst4, dst6        []string
	ruleSig           string
	upstream          string
	upstreamKind      string
	upCheckedAt       time.Time
	active            bool
	healthy           bool
	rulesVerified     bool
	cleanupPending    bool
	cleanupAfter      time.Time
	cleanupBackoff    time.Duration
	pendingFailReason string
	state             string
	lastErr           string
	yieldTProxy       bool
	yieldNote         string
	yieldUntil        time.Time
	v6Status          string
	v6Reason          string
	foCount           int
	foLast            int64
	foReason          string
	retryAt           time.Time
	backoff           time.Duration
	healthySince      time.Time
	lastCheck         int64
	selftestMS        float64
	prevStats         dnsFwdStats
	prevPkts          int64
	havePrev          bool
	cfg               dnsTKConf
	booted            bool

	blkMu sync.RWMutex
	blk   *dnsBlockSet

	names *dnsIPNames
	ring  *dnsLogRing
	top   *dnsTopDomains
	logw  *dnsLogWriter

	arp, ndp  dnsNeighborCache
	v6RetryAt time.Time // 仅 tickMu 内访问
	v6Backoff time.Duration

	wakeCh       chan struct{}
	tickerActive atomic.Bool

	badFakeIPUntil map[string]time.Time

	// 可替换(测试)
	runScript            func(args ...string) (int, string)
	probe                func(addr string, timeout time.Duration) (time.Duration, int, error)
	ifaceAddrs           func(iface string) (v4, v6 []string)
	hotspotIface         func() string
	systemDNS            func() []string
	upstreamSig          func(hotspotIface string) string
	hotspotSharedTUNHook func(hotspotIface string) bool
	blockSources         func(now time.Time) *dnsBlockSet
	emitAlert            func(a alert.Alert)
	now                  func() time.Time
	activityHook         func() (<-chan struct{}, Activity)
	tickInterval         time.Duration
}

var dnsTKReg = struct {
	sync.Mutex
	m map[*server]*dnsTakeover
}{m: map[*server]*dnsTakeover{}}

// dnsTK 每个 server 一个控制器(不改 server 结构体)
func (s *server) dnsTK() *dnsTakeover {
	dnsTKReg.Lock()
	defer dnsTKReg.Unlock()
	if t, ok := dnsTKReg.m[s]; ok {
		return t
	}
	t := newDNSTakeover(s)
	dnsTKReg.m[s] = t
	return t
}

// refreshDNSTKBlocklist 供 conn_blocks / LeakGuard 封禁与撤销后秒级同步内存 DNS 拦截表。
func (s *server) refreshDNSTKBlocklist(now time.Time) {
	if s == nil || s.hncDir == "" {
		return
	}
	if tk := s.dnsTK(); tk != nil {
		tk.refreshBlocklist(now)
	}
}

func newDNSTakeover(s *server) *dnsTakeover {
	t := &dnsTakeover{s: s, hncDir: s.hncDir, port: dnsFwdDefaultPort, state: "off",
		names: newDNSIPNames(), ring: newDNSLogRing(dnsTKRingSize), top: &dnsTopDomains{},
		backoff: dnsTKBackoffMin, now: time.Now, v6Status: "untouched",
		wakeCh: make(chan struct{}, 1)}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	t.runScript = t.runDNSScript
	t.probe = func(addr string, timeout time.Duration) (time.Duration, int, error) {
		return dnsProbeCtx(t.ctx, addr, timeout)
	}
	t.ifaceAddrs = dnsIfaceAddrs
	t.hotspotIface = func() string { return readHotspotIfaceName(s.hncDir) }
	t.systemDNS = func() []string { return dnsSystemServers(t.ctx) }
	t.upstreamSig = func(iface string) string { return defaultUpstreamSig(iface) }
	t.blockSources = func(now time.Time) *dnsBlockSet {
		// 默认配置只适用于没有载入过策略的首装。恢复中、损坏或临时断档保留当前规则。
		src, err := s.readConnSources(lastFilterSync(s.hncDir, connSyncFile))
		if err != nil {
			return nil
		}
		enc, _, err := s.readEncdns(lastFilterSync(s.hncDir, encSyncFile))
		if err != nil {
			return nil
		}
		blocks, err := s.effectiveBlocks(src, now)
		if err != nil {
			return nil
		}
		return buildDNSBlockSet(expandConnBlockDomains(blocks), enc, dnsResolverHosts(s.hncDir))
	}
	t.emitAlert = func(a alert.Alert) {
		cfg := alert.NewConfig(s.hncDir)
		if err := alert.Append(cfg.AlertsJSONLPath, a); err != nil {
			log.Printf("dns_takeover: append alert failed: %v", err)
		}
	}
	return t
}

func (t *dnsTakeover) runDNSScript(args ...string) (int, string) {
	ctx := t.ctx
	if t.shutdownCtx != nil {
		ctx = t.shutdownCtx
	}
	if len(args) == 1 && args[0] == "counters" {
		// 单独调用脚本仍可只读全局状态，HTTPD 对账必须核对期望地址与端口。
		t.mu.Lock()
		if len(t.dst4) > 0 {
			args = append(args, t.iface, strconv.Itoa(t.port), t.dst4[0], strings.Join(t.dst4, ","), strings.Join(t.dst6, ","))
		}
		t.mu.Unlock()
	}
	return runBinContext(ctx, t.hncDir, "dns_takeover.sh", args...)
}

func (t *dnsTakeover) wake() {
	if t == nil || t.wakeCh == nil {
		return
	}
	select {
	case t.wakeCh <- struct{}{}:
	default:
	}
}

func (t *dnsTakeover) IsTickerActive() bool {
	if t == nil {
		return false
	}
	return t.tickerActive.Load()
}

func isHotspotOnlyIface(name string) bool {
	return strings.HasPrefix(name, "ap") || strings.HasPrefix(name, "softap") || strings.HasPrefix(name, "swlan")
}

func isIgnoredUpstreamIface(name string, skip map[string]bool) bool {
	if name == "" || name == "lo" || strings.HasPrefix(name, "ifb") || strings.HasPrefix(name, "dummy") {
		return true
	}
	return skip[name] || (len(skip) == 0 && isHotspotOnlyIface(name))
}

type linuxIfconf struct {
	len int32
	buf *byte
}

// fastFlagUpIfaces 通过 SIOCGIFCONF + SIOCGIFFLAGS 并补读 /sys/class/net 兼容纯 IPv6 单栈接口(如无 IPv4 的蜂窝 rmnet_data/ccmni),
// 避免 Android 下 net.Interfaces() 触发全量 NetlinkRIB / SELinux 回退导致 ~500us 开销。
func fastFlagUpIfaces(skip map[string]bool) ([]string, bool) {
	return fastFlagUpIfacesFrom("/sys/class/net", skip)
}

func fastFlagUpIfacesFrom(sysNetDir string, skip map[string]bool) ([]string, bool) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	defer syscall.Close(fd)
	return fastFlagUpIfacesOnSocket(sysNetDir, skip, fd)
}

func fastFlagUpIfacesOnSocket(sysNetDir string, skip map[string]bool, fd int) ([]string, bool) {
	checkFlags := func(name string) (bool, bool) {
		if len(name) > 0 && len(name) < 16 {
			var req [40]byte
			copy(req[:16], name)
			_, _, e2 := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&req[0])))
			if e2 == 0 {
				flags := binary.NativeEndian.Uint16(req[16:18])
				return flags&syscall.IFF_UP != 0 && flags&syscall.IFF_LOOPBACK == 0, true
			}
		}
		if sysNetDir != "" {
			var flags [32]byte
			if b := readSmallProcBytes(filepath.Join(sysNetDir, name, "flags"), flags[:]); len(b) > 0 && len(b) < len(flags) {
				if v, perr := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 32); perr == nil {
					return v&uint64(syscall.IFF_UP) != 0 && v&uint64(syscall.IFF_LOOPBACK) == 0, true
				}
			}
		}
		return false, false
	}

	seen := map[string]bool{}
	var out []string
	anyProbeOK := false

	var raw [4096]byte
	ifc := linuxIfconf{len: int32(len(raw)), buf: &raw[0]}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFCONF, uintptr(unsafe.Pointer(&ifc)))
	runtime.KeepAlive(&raw)
	if errno == 0 && ifc.len >= 0 && int(ifc.len) <= len(raw) {
		anyProbeOK = true
		stride := 32
		if unsafe.Sizeof(uintptr(0)) == 8 {
			stride = 40
		}
		for off := 0; off+stride <= int(ifc.len); off += stride {
			nb := raw[off : off+16]
			z := 0
			for z < len(nb) && nb[z] != 0 {
				z++
			}
			if z == 0 {
				continue
			}
			name := string(nb[:z])
			if seen[name] || isIgnoredUpstreamIface(name, skip) {
				continue
			}
			seen[name] = true
			if up, _ := checkFlags(name); up {
				out = append(out, name)
			}
		}
	}

	// SIOCGIFCONF 漏掉纯 IPv6 口。接口名已经复制，目录读取可复用本次临时缓冲区。
	if sysNetDir != "" && dnsVisitNetNames(sysNetDir, raw[:], func(name string) {
		if seen[name] || isIgnoredUpstreamIface(name, skip) {
			return
		}
		seen[name] = true
		if up, _ := checkFlags(name); up {
			out = append(out, name)
		}
	}) {
		anyProbeOK = true
	}

	sort.Strings(out)
	return out, len(out) > 0 || anyProbeOK
}

var procNetRoutePath = "/proc/net/route"

// 这些内核快照每次重新打开，不持久保留描述符或上一次查询的结果。
// 一次性读取无需注册 netpoll；非阻塞打开也避免异常管道卡住 DNS 请求。
func dnsSnapshotFD(path string, extra int) (int, error) {
	for {
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK|extra, 0)
		if err != syscall.EINTR {
			return fd, err
		}
	}
}

func dnsVisitNetNames(dir string, buf []byte, visit func(string)) bool {
	fd, err := dnsSnapshotFD(dir, syscall.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	var small [16]string
	names := small[:0]
	for {
		n, err := syscall.ReadDirent(fd, buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return false
		}
		if n == 0 {
			break
		}
		_, _, names = syscall.ParseDirent(buf[:n], -1, names)
	}
	// 不把中途读取失败的目录当成完整接口列表。
	for _, name := range names {
		visit(name)
	}
	return true
}

func readSmallProcBytes(path string, buf []byte) []byte {
	if path == "" || len(buf) == 0 {
		return nil
	}
	fd, err := dnsSnapshotFD(path, 0)
	if err != nil {
		return nil
	}
	defer syscall.Close(fd)
	for {
		n, err := syscall.Read(fd, buf)
		if err == syscall.EINTR {
			continue
		}
		if n <= 0 {
			return nil
		}
		return buf[:n]
	}
}

func nextProcField(line []byte, pos int) ([]byte, int) {
	for pos < len(line) && (line[pos] == ' ' || line[pos] == '\t' || line[pos] == '\r') {
		pos++
	}
	start := pos
	for pos < len(line) && line[pos] != ' ' && line[pos] != '\t' && line[pos] != '\r' {
		pos++
	}
	return line[start:pos], pos
}

func parseHexU32Fast(b []byte) (uint32, bool) {
	if len(b) == 0 || len(b) > 8 {
		return 0, false
	}
	var v uint32
	for _, c := range b {
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		default:
			return 0, false
		}
		v = (v << 4) | d
	}
	return v, true
}

func parseDecIntFast(b []byte) (int, bool) {
	if len(b) == 0 {
		return 0, false
	}
	v := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n := int(c - '0')
		if v > (int(^uint(0)>>1)-n)/10 {
			return 0, false
		}
		v = v*10 + n
	}
	return v, true
}

// 先确定最优默认路由。移动网络直连时无须读取邻居表；同网段 Wi-Fi 切换
// 则必须在每次查询时重新读取对应接口的网关 MAC。
func defaultRouteFromProc(routeRaw []byte, skip map[string]bool) (gwIP, gwIface string) {
	bestMetric := int(^uint(0) >> 1)
	hasBest, bestHasGW := false, false
	var gwBytes [4]byte
	_, routeRaw, _ = bytes.Cut(routeRaw, []byte{'\n'})
	for len(routeRaw) > 0 {
		var line []byte
		line, routeRaw, _ = bytes.Cut(routeRaw, []byte{'\n'})
		p := 0
		fIface, p := nextProcField(line, p)
		fDst, p := nextProcField(line, p)
		if dst, ok := parseHexU32Fast(fDst); !ok || dst != 0 {
			continue
		}
		fGW, p := nextProcField(line, p)
		fFlags, p := nextProcField(line, p)
		_, p = nextProcField(line, p) // RefCnt
		_, p = nextProcField(line, p) // Use
		fMetric, p := nextProcField(line, p)
		fMask, _ := nextProcField(line, p)
		if len(fIface) == 0 || len(fMask) == 0 {
			continue
		}
		maskVal, okMask := parseHexU32Fast(fMask)
		flagsVal, okFlags := parseHexU32Fast(fFlags)
		if !okMask || !okFlags || maskVal != 0 || flagsVal&0x1 == 0 {
			continue
		}
		ifcName := string(fIface)
		if isIgnoredUpstreamIface(ifcName, skip) {
			continue
		}
		gwVal, okGW := parseHexU32Fast(fGW)
		if !okGW {
			continue
		}
		metric, okM := parseDecIntFast(fMetric)
		if !okM || flagsVal&0x200 != 0 { // RTF_REJECT
			continue
		}
		hasGW := gwVal != 0 && flagsVal&0x2 != 0
		if !hasBest || metric < bestMetric {
			hasBest = true
			bestHasGW = hasGW
			bestMetric = metric
			gwIface = ifcName
			binary.NativeEndian.PutUint32(gwBytes[:], gwVal)
		}
	}

	if !hasBest || !bestHasGW {
		return "", ""
	}
	return netip.AddrFrom4(gwBytes).String(), gwIface
}

func gatewayMACFromProc(arpRaw []byte, gwIP, gwIface string) string {
	if gwIP == "" {
		return ""
	}
	var matchMAC string
	_, arpRaw, _ = bytes.Cut(arpRaw, []byte{'\n'})
	for len(arpRaw) > 0 {
		var line []byte
		line, arpRaw, _ = bytes.Cut(arpRaw, []byte{'\n'})
		fIP, p := nextProcField(line, 0)
		if string(fIP) != gwIP {
			continue
		}
		_, p = nextProcField(line, p) // HW type
		fFlags, p := nextProcField(line, p)
		fMAC, p := nextProcField(line, p)
		_, p = nextProcField(line, p) // Mask
		fDev, _ := nextProcField(line, p)
		if string(fDev) != gwIface || len(fMAC) != 17 {
			continue
		}
		if len(fFlags) > 2 && fFlags[0] == '0' && (fFlags[1] == 'x' || fFlags[1] == 'X') {
			fFlags = fFlags[2:]
		}
		if flags, ok := parseHexU32Fast(fFlags); !ok || flags&0x2 == 0 { // ATF_COM
			continue
		}
		macLow := strings.ToLower(string(fMAC))
		if macLow == "00:00:00:00:00:00" || !macRE.MatchString(macLow) {
			continue
		}
		if matchMAC != "" && macLow != matchMAC {
			return ""
		}
		matchMAC = macLow
	}
	return matchMAC
}

func parseDefaultGatewayFromProc(routeRaw, arpRaw []byte, skip map[string]bool) (string, string) {
	ip, iface := defaultRouteFromProc(routeRaw, skip)
	return ip, gatewayMACFromProc(arpRaw, ip, iface)
}

func defaultGatewaySigFromProc(routePath, arpPath string, skip map[string]bool) (gwIP, gwMAC string) {
	var buf [4096]byte
	ip, iface := defaultRouteFromProc(readSmallProcBytes(routePath, buf[:]), skip)
	if ip == "" {
		return "", ""
	}
	return ip, gatewayMACFromProc(readSmallProcBytes(arpPath, buf[:]), ip, iface)
}

// 只让内核为 UDP 目的地址选择本地源地址，不发包、不启动读写协程。
// 同一次观察的 IPv4 描述符也用于读取接口标志，结果不跨查询缓存。
func dnsRouteSource(fd int, dst syscall.Sockaddr) net.IP {
	if fd < 0 || syscall.Connect(fd, dst) != nil {
		return nil
	}
	addr, err := syscall.Getsockname(fd)
	if err != nil {
		return nil
	}
	switch a := addr.(type) {
	case *syscall.SockaddrInet4:
		return net.IP(a.Addr[:])
	case *syscall.SockaddrInet6:
		return net.IP(a.Addr[:])
	}
	return nil
}

// 出口源 IP + 默认网关和同接口的完整邻居 + 非热点接口。
// 完全断网时返回空，调用方保留 Serve-Stale 保活缓存。
func defaultUpstreamSig(hotspotIfaces ...string) string {
	var v4Src, v6Pfx string
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err == nil {
		defer syscall.Close(fd)
		ip := dnsRouteSource(fd, &syscall.SockaddrInet4{Port: 53, Addr: [4]byte{223, 5, 5, 5}})
		if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsUnspecified() {
			v4Src = ip4.String()
		}
	}
	if v4Src == "" {
		if fd6, e := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0); e == nil {
			ip := dnsRouteSource(fd6, &syscall.SockaddrInet6{Port: 53, Addr: [16]byte{0x24, 0x00, 0x32, 0x00, 15: 1}})
			_ = syscall.Close(fd6)
			if ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() {
				v6Pfx = ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
			}
		}
	}
	if v4Src == "" && v6Pfx == "" {
		return ""
	}
	skip := map[string]bool{}
	for _, h := range hotspotIfaces {
		if h != "" {
			skip[h] = true
		}
	}
	var ifs []string
	var ok bool
	if err == nil {
		ifs, ok = fastFlagUpIfacesOnSocket("/sys/class/net", skip, fd)
	} else {
		ifs, ok = fastFlagUpIfaces(skip)
	}
	if !ok && v4Src == "" {
		if list, err := net.Interfaces(); err == nil {
			for _, ifc := range list {
				if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
					continue
				}
				if isIgnoredUpstreamIface(ifc.Name, skip) {
					continue
				}
				ifs = append(ifs, ifc.Name)
			}
			sort.Strings(ifs)
		}
	}
	src := v4Src
	if src == "" {
		src = v6Pfx
	}
	if v4Src != "" {
		if gwIP, gwMAC := defaultGatewaySigFromProc(procNetRoutePath, neighArpPath, skip); gwIP != "" || gwMAC != "" {
			src = src + "@" + gwIP + "@" + gwMAC
		}
	}
	return src + "|" + strings.Join(ifs, ",")
}

func (t *dnsTakeover) currentUpstreamSig() string {
	if t.upstreamSig == nil {
		return ""
	}
	t.mu.Lock()
	ifc := t.iface
	t.mu.Unlock()
	if ifc == "" && t.hotspotIface != nil {
		ifc = t.hotspotIface()
	}
	return t.upstreamSig(ifc)
}

// dnsIfaceAddrs 热点口的 IPv4(非链路本地) / IPv6(全局单播, 含 ULA)地址
func dnsIfaceAddrs(iface string) (v4, v6 []string) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, nil
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, nil
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipn.IP
		if ip4 := ip.To4(); ip4 != nil {
			if !ip4.IsLinkLocalUnicast() && !ip4.IsLoopback() {
				v4 = append(v4, ip4.String())
			}
		} else if ip.IsGlobalUnicast() {
			v6 = append(v6, ip.String())
		}
	}
	return v4, v6
}

var (
	dumpsysDNSRe     = regexp.MustCompile(`DnsAddresses:\s*\[([^\]]*)\]`)
	dumpsysDefaultRe = regexp.MustCompile(`(?im)^[ \t]*Active default network:[ \t]*(?:network\{)?([0-9]*)`)
	dumpsysAgentIDRe = regexp.MustCompile(`(?i)(?:\bnetwork\s*\{\s*|\bnetId\s*[:=]\s*|^\s*\[[^\]\n]*-\s*)([0-9]+)\b`)
)

// 有默认网络标识时只接受该 NetworkAgentInfo 的地址。旧版未给出标识的
// 单独 LinkProperties 输出仍按原顺序解析。过滤和去重都在四地址上限之前。
func parseDumpsysDNS(out string) []string {
	records := []string{out}
	if active := dumpsysDefaultRe.FindStringSubmatch(out); active != nil {
		if active[1] == "" {
			return nil
		}
		records = nil
		for _, agent := range strings.Split(out, "NetworkAgentInfo")[1:] {
			header, _, ok := strings.Cut(agent, "DnsAddresses:")
			if !ok {
				continue
			}
			if id := dumpsysAgentIDRe.FindStringSubmatch(header); id != nil && id[1] == active[1] {
				// 只取该接口的第一组 DNS，跳过其后附带的其他接口和历史记录。
				if m := dumpsysDNSRe.FindString(agent); m != "" {
					records = append(records, m)
				}
			}
		}
	}
	var res []string
	seen := map[string]bool{}
	for _, record := range records {
		for _, m := range dumpsysDNSRe.FindAllStringSubmatch(record, -1) {
			for _, f := range strings.Split(m[1], ",") {
				f = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(f), "/"))
				if ip := net.ParseIP(f); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() {
					s := ip.String()
					if !seen[s] {
						seen[s] = true
						res = append(res, s)
					}
				}
			}
		}
	}
	return res
}

// dnsSystemServers 默认网络的 DNS: 直接从 dumpsys connectivity 解析(Android 8+ net.dns1..4 已废弃, 不再白跑 4 次 getprop)
func dnsSystemServers(parent context.Context) []string {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	b, err := hardenCmd(exec.CommandContext(ctx, "dumpsys", "connectivity")).Output()
	if err != nil {
		return nil
	}
	out := parseDumpsysDNS(string(b))
	return out[:min(len(out), 4)]
}

type dnsNeighborCache struct {
	mu     sync.Mutex
	epoch  uint64
	iface  string
	at     time.Time
	owners map[string]string
}

func dnsClientMAC(mac string) bool {
	return validMAC(mac) && mac != "00:00:00:00:00:00" && !isSimMAC(mac) && strings.ContainsRune("02468ace", rune(mac[1]))
}

func dnsAddNeighbor(owners map[string]string, ip net.IP, mac string) {
	mac = strings.ToLower(mac)
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || !dnsClientMAC(mac) {
		return
	}
	key := ip.String()
	if prev, ok := owners[key]; ok && prev != mac {
		owners[key] = ""
		return
	}
	owners[key] = mac
}

func dnsNeighbors(iface string, family int) map[string]string {
	owners := map[string]string{}
	if !isValidHotspotIfaceName(iface) {
		return owners
	}
	if family == syscall.AF_INET {
		if b, _, err := readBackupRegular(neighArpPath, 1<<20); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Fields(line)
				if len(f) != 6 || f[5] != iface {
					continue
				}
				flags, err := strconv.ParseUint(f[2], 0, 32)
				if err != nil || flags&2 == 0 || flags&4 != 0 {
					continue
				}
				dnsAddNeighbor(owners, net.ParseIP(f[0]).To4(), f[3])
			}
			return owners
		}
	}
	dev, err := net.InterfaceByName(iface)
	if err != nil || dev.Index <= 0 {
		return owners
	}
	if rows, err := neigh.Dump(family); err == nil {
		for _, e := range rows {
			if e.IfIndex == dev.Index && e.Family == family && e.Usable() {
				dnsAddNeighbor(owners, e.IP, e.MAC)
			}
		}
	} else if family == syscall.AF_INET6 {
		if v6, err := DumpNativeIPv6Neighbors(map[int]bool{dev.Index: true}); err == nil {
			for mac, ips := range v6 {
				for _, ip := range ips {
					dnsAddNeighbor(owners, ip, mac)
				}
			}
		}
	}
	return owners
}

func (t *dnsTakeover) macOf(ip net.IP) string {
	t.mu.Lock()
	iface, enabled := t.iface, t.cfg.Enabled && t.active
	t.mu.Unlock()
	if ip == nil || !enabled || t.stopped() {
		return ""
	}
	cache, family := &t.arp, syscall.AF_INET
	if ip.To4() == nil {
		cache, family = &t.ndp, syscall.AF_INET6
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	epoch := t.neighEpoch.Load()
	if cache.iface != iface || cache.epoch != epoch || time.Since(cache.at) > 2*time.Second {
		cache.epoch = epoch
		cache.owners = dnsNeighbors(iface, family)
		cache.iface, cache.at = iface, time.Now()
	}
	return cache.owners[ip.String()]
}

func (t *dnsTakeover) recordAnswer(ev dnsAnswerEvent) {
	ev.MAC = strings.ToLower(ev.MAC)
	if !dnsClientMAC(ev.MAC) {
		return
	}
	t.mu.Lock()
	enabled := t.cfg.Enabled && t.active
	t.mu.Unlock()
	if enabled && !t.stopped() {
		t.names.record(ev)
	}
}

func (t *dnsTakeover) activeBlock(mac, qname string) bool {
	t.mu.Lock()
	enabled := t.cfg.Enabled
	t.mu.Unlock()
	return enabled && !t.stopped() && t.blocked(mac, qname)
}

func (t *dnsTakeover) blocked(mac, qname string) bool {
	t.blkMu.RLock()
	b := t.blk
	t.blkMu.RUnlock()
	return b.match(mac, qname)
}

func (t *dnsTakeover) onLog(e dnsLogEntry) {
	// 不在开关切换后重新写入之前读到的明细。
	t.mu.Lock()
	defer t.mu.Unlock()
	cfg := t.cfg
	if !cfg.Enabled || t.stopped() {
		return
	}
	w := t.logw
	if cfg.LogRedact {
		e.QName = dnsRedactName(e.QName)
		e.Answers = nil
	}
	t.top.add(time.UnixMilli(e.Ts).Format("20060102"), e.QName)
	if !cfg.LogQueries {
		return
	}
	t.ring.add(e)
	if w != nil {
		w.push(e)
	}
}

// mergeInto loadIPNames 调用: 接管在跑(或刚停, 条目未过期)时合并解析器答案
func (t *dnsTakeover) mergeInto(out map[string]ipName) {
	if t == nil || t.names.size() == 0 {
		return
	}
	dnsMergeIPNames(out, t.names.snapshot(t.now().Unix()))
}

// dnsTKMergeIPNames loadIPNames 的钩子(没建过控制器时零开销)
func dnsTKMergeIPNames(s *server, out map[string]ipName) {
	dnsTKReg.Lock()
	t := dnsTKReg.m[s]
	dnsTKReg.Unlock()
	t.mergeInto(out)
}

// parseDNSTKYieldTProxy 解析 dns_takeover.sh 返回的透明代理礼让回显:
//
//	DNSTK=yield_tproxy [chain=BOX_EXTERNAL] [proxy=clash] ...
func parseDNSTKYieldTProxy(last string) (string, bool) {
	fields := strings.Fields(strings.TrimSpace(last))
	if len(fields) == 0 || fields[0] != "DNSTK=yield_tproxy" {
		return "", false
	}
	var hints []string
	for _, f := range fields[1:] {
		for _, pfx := range []string{"chain=", "proxy=", "by=", "target=", "rule=", "reason="} {
			if strings.HasPrefix(f, pfx) {
				if v := strings.TrimPrefix(f, pfx); v != "" {
					hints = append(hints, v)
				}
			}
		}
	}
	who := "Box4Magisk/Clash/Mihomo/Sing-box"
	if len(hints) > 0 {
		who = strings.Join(hints, "/")
	}
	return "检测到透明代理(" + who + ")已接管 53 端口，HNC DNS 接管已自动礼让共存，热点 DNS 交由透明代理处理", true
}

func (t *dnsTakeover) setState(st, errStr string) {
	t.mu.Lock()
	t.state, t.lastErr = st, errStr
	if st != "active" {
		t.healthy = false
	}
	if st != "yield_tproxy" {
		t.yieldTProxy, t.yieldNote, t.yieldUntil = false, "", time.Time{}
	}
	t.mu.Unlock()
}

// removeRulesLocked 删 DNAT(幂等)。tickMu 已持有。
func (t *dnsTakeover) removeRulesLocked() bool {
	rc, out := t.runScript("remove")
	last := lastLine(strings.TrimSpace(out))
	t.mu.Lock()
	defer t.mu.Unlock()
	t.active, t.healthy, t.ruleSig, t.havePrev = false, false, "", false
	t.rulesVerified = rc == 0 && last == "DNSTK=off"
	t.cleanupPending = !t.rulesVerified
	if t.cleanupPending {
		// 首次错误允许立即补撤一次。后续按 10s、20s … 5min 退避，
		// 限制活动广播风暴下的外部脚本频率；用户操作和停机仍可主动清理。
		if t.cleanupBackoff > 0 {
			t.cleanupAfter = t.now().Add(t.cleanupBackoff)
		}
		t.cleanupBackoff = min(5*time.Minute, max(dnsTKTick, 2*t.cleanupBackoff))
		t.state, t.lastErr = "error", "remove unverified rc="+strconv.Itoa(rc)+" "+last
		t.v6Status, t.v6Reason = "unknown", t.lastErr
		log.Printf("dns_takeover: %s", t.lastErr)
		return false
	}
	t.cleanupAfter, t.cleanupBackoff = time.Time{}, 0
	t.v6Status, t.v6Reason = "untouched", ""
	return true
}

func (t *dnsTakeover) stopLocked(state, errStr string) bool {
	t.mu.Lock()
	needCleanup := t.active || t.cleanupPending
	t.mu.Unlock()
	// 禁用时保留仍可能被 DNAT 命中的转发器，直到内核规则确认撤销。
	if needCleanup && !t.removeRulesLocked() {
		return false
	}
	t.closeForwarderLocked()
	t.setState(state, errStr)
	return true
}

func (t *dnsTakeover) closeForwarderLocked() {
	t.mu.Lock()
	fwd := t.fwd
	t.fwd, t.listen = nil, nil
	t.upstream, t.upstreamKind, t.upCheckedAt = "", "", time.Time{}
	t.mu.Unlock()
	if fwd != nil {
		fwd.Close()
		t.neighEpoch.Add(1)
	}
}

func (t *dnsTakeover) setLogging(cfg dnsTKConf) {
	t.mu.Lock()
	prev := t.cfg
	t.cfg = cfg
	var closeW *dnsLogWriter
	if cfg.LogQueries && cfg.Enabled && t.logw == nil {
		t.logw = newDNSLogWriter(filepath.Join(t.hncDir, "logs", "dns"))
	} else if (!cfg.LogQueries || !cfg.Enabled) && t.logw != nil {
		closeW, t.logw = t.logw, nil
	}
	if (prev.LogQueries && !cfg.LogQueries) || (prev.Enabled && !cfg.Enabled) || (!prev.LogRedact && cfg.LogRedact) {
		t.ring.clear()
	}
	if (prev.Enabled && !cfg.Enabled) || (!prev.LogRedact && cfg.LogRedact) {
		t.top.mu.Lock()
		t.top.m = nil
		t.top.mu.Unlock()
	}
	t.mu.Unlock()
	if closeW != nil {
		closeW.close()
	}
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func dnsProbeHealthyRcode(rc int) bool {
	return rc >= 0 && rc != dnsRcodeRefused && rc != dnsRcodeServFail
}

func (t *dnsTakeover) probeHealthy(addr string, timeout time.Duration) (time.Duration, error) {
	if t.stopped() {
		return 0, context.Canceled
	}
	rtt, rc, err := t.probe(addr, timeout)
	if err != nil {
		return 0, err
	}
	if !dnsProbeHealthyRcode(rc) {
		return rtt, errors.New("probe rcode " + dnsRcodeName(rc))
	}
	return rtt, nil
}

func isLikelyVPNTableOrDev(name string) bool {
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" {
		return false
	}
	for _, pfx := range []string{
		"tun", "utun", "wg", "ppp", "clash", "mihomo", "sing",
		"meta", "vpn", "box", "nekobox", "v2ray", "xray", "tailscale",
	} {
		if strings.HasPrefix(s, pfx) {
			return true
		}
	}
	return false
}

func isLikelySystemOrPhysTable(name string) bool {
	s := strings.ToLower(strings.TrimSpace(name))
	switch s {
	case "", "local", "main", "default", "local_network", "legacy_system", "legacy_network":
		return true
	}
	for _, pfx := range []string{
		"rmnet", "ccmni", "wlan", "ap", "softap", "swlan",
		"eth", "usb", "rndis", "ncm", "dummy", "bt-pan", "p2p",
	} {
		if strings.HasPrefix(s, pfx) {
			return true
		}
	}
	return false
}

func ipRouteTableRoutesViaTUN(tbl string) bool {
	ipBin := resolveDataplaneSystemBin("ip")
	if ipBin == "" || tbl == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, ipBin, "-4", "route", "show", "table", tbl))
	cmd.Env = subprocEnvWithFallbackPath()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}
	for _, ln := range strings.Split(string(out), "\n") {
		fs := strings.Fields(strings.TrimSpace(ln))
		for i := 0; i+1 < len(fs); i++ {
			if fs[i] == "dev" && isLikelyVPNTableOrDev(fs[i+1]) {
				return true
			}
		}
	}
	return false
}

// hotspotIfaceSharedIntoTUN 判断热点下游口流量(或 198.18.0.0/15 Fake-IP 段)是否已通过 ip rule 显式路由进 TUN/VPN 表。
// 若仅本机 uidrange 走 VPN 而热点口 iif <iface> 仍走 rmnet_data*/wlan* 物理路由表, 返回 false(此时下发 198.18.0.0/15 必致黑洞)。
func hotspotIfaceSharedIntoTUN(iface string) bool {
	iface = strings.ToLower(strings.TrimSpace(iface))
	if iface == "" || v6ReadLiveIPRulesFn == nil {
		return false
	}
	rules, _, ok := v6ReadLiveIPRulesFn()
	if !ok || len(rules) == 0 {
		return false
	}
	fakeProbeIP := net.IPv4(198, 18, 0, 1)
	for _, rawLn := range rules {
		fs := strings.Fields(strings.ToLower(strings.TrimSpace(rawLn)))
		if len(fs) == 0 {
			continue
		}
		hasUIDRange := false
		hasOIF := false
		hasNonZeroFwmark := false
		iifVal := ""
		toVal := ""
		tblVal := ""
		for i := 0; i < len(fs); i++ {
			switch fs[i] {
			case "uidrange":
				hasUIDRange = true
			case "oif":
				hasOIF = true
			case "iif":
				if i+1 < len(fs) {
					iifVal = fs[i+1]
					i++
				}
			case "to":
				if i+1 < len(fs) {
					toVal = fs[i+1]
					i++
				}
			case "fwmark":
				if i+1 < len(fs) {
					valPart, _, _ := strings.Cut(fs[i+1], "/")
					if v, pErr := strconv.ParseUint(valPart, 0, 32); pErr != nil || v != 0 {
						hasNonZeroFwmark = true
					}
					i++
				}
			case "lookup", "table":
				if i+1 < len(fs) {
					tblVal = fs[i+1]
					i++
				}
			}
		}
		if hasUIDRange || hasOIF || hasNonZeroFwmark || tblVal == "" || tblVal == "local" {
			continue
		}
		if iifVal != "" && iifVal != iface {
			continue
		}
		explicitFakeIPDst := false
		if toVal != "" && toVal != "all" {
			if _, ipn, err := net.ParseCIDR(toVal); err == nil && ipn != nil {
				if !ipn.Contains(fakeProbeIP) {
					continue
				}
				ones, _ := ipn.Mask.Size()
				if ones >= 15 {
					explicitFakeIPDst = true
				}
			} else if ip := net.ParseIP(toVal); ip == nil || !ip.Equal(fakeProbeIP) {
				continue
			} else {
				explicitFakeIPDst = true
			}
		}
		if explicitFakeIPDst || isLikelyVPNTableOrDev(tblVal) {
			return true
		}
		if iifVal == iface {
			if isLikelySystemOrPhysTable(tblVal) {
				return false
			}
			if ipRouteTableRoutesViaTUN(tblVal) {
				return true
			}
			return false
		}
	}
	return false
}

func (t *dnsTakeover) isHotspotSharedIntoTUN(iface string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	hook := t.hotspotSharedTUNHook
	t.mu.Unlock()
	if hook != nil {
		return hook(iface)
	}
	return hotspotIfaceSharedIntoTUN(iface)
}

func (t *dnsTakeover) isUpstreamFakeIPQuarantined(up string, now time.Time) bool {
	if t == nil || up == "" {
		return false
	}
	t.mu.Lock()
	until, bad := t.badFakeIPUntil[up]
	if bad && !now.Before(until) {
		delete(t.badFakeIPUntil, up)
		bad = false
	}
	t.mu.Unlock()
	return bad
}

func (t *dnsTakeover) hasActiveFakeIPQuarantine(now time.Time) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for up, until := range t.badFakeIPUntil {
		if now.Before(until) {
			return true
		}
		delete(t.badFakeIPUntil, up)
	}
	return false
}

func (t *dnsTakeover) shouldRejectUntetheredFakeIP() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	kind := t.upstreamKind
	yielding := t.yieldTProxy
	iface := t.iface
	t.mu.Unlock()
	if yielding || kind == "" || kind == "custom" {
		return false
	}
	if iface == "" && t.hotspotIface != nil {
		iface = t.hotspotIface()
	}
	return !t.isHotspotSharedIntoTUN(iface)
}

func (t *dnsTakeover) onFakeIPRejected() {
	if t == nil {
		return
	}
	now := t.now()
	t.mu.Lock()
	curUp := t.upstream
	if curUp != "" && t.upstreamKind != "custom" {
		if t.badFakeIPUntil == nil {
			t.badFakeIPUntil = make(map[string]time.Time, 4)
		}
		t.badFakeIPUntil[curUp] = now.Add(5 * time.Minute)
		t.upCheckedAt = time.Time{}
	}
	t.mu.Unlock()
	t.wake()
}

// chooseUpstream custom > tether(各 v4 地址 :53)> system。返回 ("", "") = 都不通
func (t *dnsTakeover) pointsAtListener(addr string) bool {
	t.mu.Lock()
	f := t.fwd
	t.mu.Unlock()
	if f != nil {
		for _, local := range f.ListenAddrs() {
			if local == addr {
				return true
			}
		}
	}
	return false
}

func (t *dnsTakeover) chooseUpstream(cfg dnsTKConf, v4 []string) (string, string) {
	now := t.now()
	ok := func(addr string) bool {
		_, err := t.probeHealthy(addr, dnsTKProbeTimeout)
		return err == nil
	}
	if cfg.Upstream != "" {
		if up := dnsNormUpstream(cfg.Upstream); up != "" && !t.pointsAtListener(up) && ok(up) {
			return up, "custom"
		}
		return "", ""
	}
	iface := ""
	if t.hotspotIface != nil {
		iface = t.hotspotIface()
	}
	sharedTUN := t.isHotspotSharedIntoTUN(iface)
	for _, a := range v4 {
		up := net.JoinHostPort(a, "53")
		if !sharedTUN && t.isUpstreamFakeIPQuarantined(up, now) {
			continue
		}
		if ok(up) {
			return up, "tether"
		}
	}
	local := map[string]bool{}
	for _, a := range v4 {
		local[a] = true
	}
	if t.stopped() {
		return "", ""
	}
	for _, s := range t.systemDNS() {
		if local[s] {
			continue
		}
		if !sharedTUN && isFakeIPAddr(net.ParseIP(s)) {
			continue
		}
		up := net.JoinHostPort(s, "53")
		if !sharedTUN && t.isUpstreamFakeIPQuarantined(up, now) {
			continue
		}
		if ok(up) {
			return up, "system"
		}
	}
	return "", ""
}

func (t *dnsTakeover) refreshBlocklist(now time.Time) {
	b := t.blockSources(now)
	if b == nil {
		return
	}
	t.blkMu.Lock()
	t.blk = b
	t.blkMu.Unlock()
}

// parseDNSTKCounters 解析 dns_takeover.sh counters 的 JSON
type dnsTKCounters struct {
	Present   *bool  `json:"present"`
	Pkts      *int64 `json:"pkts"`
	V6Present *bool  `json:"v6_present"`
	PktsV6    *int64 `json:"pkts_v6"`
	total     int64
}

func readDNSTKCounters(out string) (dnsTKCounters, bool) {
	var c dnsTKCounters
	if _, ok := decodeScriptJSON(out, &c); !ok ||
		c.Present == nil || c.Pkts == nil || *c.Pkts < 0 || (c.V6Present == nil) != (c.PktsV6 == nil) {
		return c, false
	}
	c.total = *c.Pkts
	if c.PktsV6 != nil {
		if *c.PktsV6 < 0 || c.total+*c.PktsV6 < 0 {
			return c, false
		}
		c.total += *c.PktsV6
	}
	return c, true
}

func parseDNSTKCounters(out string) (present bool, pkts int64, ok bool) {
	c, ok := readDNSTKCounters(out)
	if !ok {
		return false, -1, false
	}
	return *c.Present, c.total, true
}

func (t *dnsTakeover) stopped() bool {
	return t.stopping.Load() || (t.s != nil && t.s.draining.Load())
}

func (t *dnsTakeover) tick() {
	t.tickMu.Lock()
	defer t.tickMu.Unlock()
	t.tickLocked()
}

func (t *dnsTakeover) tickLocked() {
	if t.stopped() {
		return
	}
	now := t.now()
	cfg, _, configErr := readDNSTKConf(t.hncDir)
	t.setLogging(cfg)
	t.mu.Lock()
	// 初次对账也要为旧进程故障退出负责。成功 apply 会先清场，
	// 监听或健康检查失败则必须主动移除旧规则。
	retry, nextCleanup := t.cleanupPending, t.cleanupAfter
	if !t.booted {
		t.cleanupPending = true
	}
	t.booted = true
	t.lastCheck = now.Unix()
	t.mu.Unlock()
	if retry {
		if now.Before(nextCleanup) {
			return
		}
		if !t.removeRulesLocked() {
			return
		}
		if reason := t.pendingFailReason; reason != "" {
			t.pendingFailReason = ""
			t.recordFailOpen(reason)
		}
	}
	if configErr != nil {
		t.stopLocked("error", "DNS config unreadable; preserved")
		return
	}
	if !cfg.Enabled {
		t.stopLocked("off", "")
		return
	}
	iface := t.hotspotIface()
	var v4, v6 []string
	if iface != "" {
		v4, v6 = t.ifaceAddrs(iface)
	}
	if iface == "" || len(v4) == 0 {
		t.stopLocked("waiting_hotspot", "")
		return
	}

	// 透明代理礼让驻留期: 不反复每 10s 探测或强插 PREROUTING 1, 满 60s(或热点口/地址变化)再轻量复查
	t.mu.Lock()
	yielding := !cfg.ForceTakeover && t.state == "yield_tproxy" && now.Before(t.yieldUntil) && t.iface == iface && sameStrings(t.dst4, v4)
	t.mu.Unlock()
	if yielding {
		return
	}

	listen := append([]string{v4[0]}, v6...)

	// 1. 转发器: 监听地址变了就重开
	t.mu.Lock()
	fwd := t.fwd
	changed := t.iface != "" && (t.iface != iface || !sameStrings(t.dst4, v4))
	needRestart := fwd == nil || changed || !sameStrings(t.listen, listen)
	t.mu.Unlock()
	if needRestart {
		if fwd != nil && !t.stopLocked("waiting_hotspot", "") {
			return
		}
		if t.stopped() {
			return
		}
		if changed {
			t.names.clear()
		}
		t.v6Backoff, t.v6RetryAt = 0, time.Time{}
		nf, got, err := t.openForwarder(listen)
		if err != nil {
			t.failOpenLocked("listen: "+err.Error(), false)
			return
		}
		nf.AddLocal(v4)
		nf.AddLocal(v6)
		t.mu.Lock()
		t.iface, t.dst4 = iface, v4
		t.fwd, t.listen = nf, listen // listen 保持「期望值」, 地址不变就不反复重开
		t.mu.Unlock()
		fwd = nf
		if len(got) == 1 && len(v6) > 0 {
			t.scheduleV6Retry(now)
			v6 = nil
		}
	} else if len(v6) > 0 && len(fwd.ListenAddrs()) == 1 {
		if now.Before(t.v6RetryAt) {
			v6 = nil
		} else if err := fwd.Listen(v6, t.port); err != nil {
			t.scheduleV6Retry(now)
			v6 = nil
		}
	}
	fwd.SetBlockMode(cfg.BlockMode)
	t.refreshBlocklist(now)
	fwd.maybeCheckNetSig(now)

	// 2. fail-open 冷却中(前置判定: 避免冷却期内每轮重探上游令退避指数翻倍或瞬断误清缓存)
	t.mu.Lock()
	cooling := now.Before(t.retryAt)
	active := t.active
	t.mu.Unlock()
	if cooling && !active {
		t.setState("failopen", t.lastErrSnapshot())
		return
	}

	// 3. 上游: 没选过 / 切网或 Fake-IP 隔离触发重置 / 非 tether 每分钟重探(优先回到 tether)
	t.mu.Lock()
	up, kind, checked := t.upstream, t.upstreamKind, t.upCheckedAt
	t.mu.Unlock()
	wantUp := ""
	if cfg.Upstream != "" {
		wantUp = dnsNormUpstream(cfg.Upstream)
	}
	// 模式也是选择身份的一部分。新监听器没有继承上次实例的配置。
	modeChanged := (wantUp != "") != (kind == "custom")
	if needRestart || up == "" || checked.IsZero() || modeChanged || (wantUp != "" && (up != wantUp || t.pointsAtListener(wantUp))) ||
		(kind != "tether" && now.Sub(checked) > time.Minute) {
		nu, nk := t.chooseUpstream(cfg, v4)
		fwd.SetUpstream(nu)
		t.mu.Lock()
		t.upCheckedAt = now
		t.upstream, t.upstreamKind = nu, nk
		up = t.upstream
		t.mu.Unlock()
	}
	if up == "" {
		reason := "no_upstream"
		if cfg.Upstream == "" && t.hasActiveFakeIPQuarantine(now) {
			reason = "fakeip_blackhole"
		}
		t.failOpenLocked(reason, true)
		return
	}

	// 4. 自检(经转发器 → 上游, 拒绝 SERVFAIL/REFUSED), 失败重试一次
	self := net.JoinHostPort(listen[0], strconv.Itoa(t.port))
	rtt, perr := t.probeHealthy(self, dnsTKProbeTimeout)
	if perr != nil {
		rtt, perr = t.probeHealthy(self, dnsTKProbeTimeout)
	}
	t.mu.Lock()
	if perr == nil {
		t.selftestMS = float64(rtt.Microseconds()) / 1000
	} else {
		t.upCheckedAt = time.Time{}
	}
	t.mu.Unlock()

	sig := strings.Join([]string{iface, listen[0], strings.Join(v4, ","), strings.Join(v6, ","), strconv.Itoa(t.port)}, "|")
	if cfg.ForceTakeover {
		sig += "|force"
	}
	if !active {
		if perr != nil {
			t.mu.Lock()
			pending := t.cleanupPending
			t.mu.Unlock()
			if pending && !t.removeRulesLocked() {
				return
			}
			t.setState("error", "selftest: "+perr.Error())
			return
		}
		t.applyLocked(iface, listen[0], v4, v6, sig, now)
		return
	}

	// 5. 已接管: 规则签名变了 / 规则被清 → 重下; 否则做健康判定
	t.mu.Lock()
	curSig := t.ruleSig
	t.mu.Unlock()
	retry6 := len(v6) > 0 && !t.v6RetryAt.IsZero() && !now.Before(t.v6RetryAt)
	if curSig != sig || retry6 {
		if perr != nil {
			if !t.removeRulesLocked() {
				return
			}
			t.setState("error", "rebind selftest: "+perr.Error())
			return
		}
		t.applyLocked(iface, listen[0], v4, v6, sig, now)
		return
	}
	if t.stopped() {
		return
	}
	rc, out := t.runScript("counters")
	if t.stopped() {
		return
	}
	c, cok := readDNSTKCounters(out)
	t.mu.Lock()
	expect6 := t.v6Status == "active"
	t.mu.Unlock()
	cok = rc == 0 && cok && (!expect6 || c.V6Present != nil)
	pkts := int64(-1)
	if cok {
		pkts = c.total
	}
	if cok && (!*c.Present || (c.V6Present != nil && *c.V6Present != expect6)) {
		if perr != nil {
			t.failOpenLocked("selftest", true)
			return
		}
		log.Printf("dns_takeover: rules missing, re-applying")
		t.applyLocked(iface, listen[0], v4, v6, sig, now)
		return
	}
	st := fwd.Stats()
	// 即使还没读到第一组 DNAT 包计数，也要检查挂接后已完成的客户端交换。
	w := fwd.clientHealth()
	in := dnsHealthIn{SelfOK: perr == nil, DPkts: -1, DUp: w.total, DUpErr: w.failed, Consecutive: w.consecutive}
	t.mu.Lock()
	if !t.havePrev || st.Queries < t.prevStats.Queries || !cok || t.prevPkts < 0 || pkts < t.prevPkts {
		t.prevStats, t.prevPkts, t.havePrev = st, pkts, cok
	} else {
		in.DClient = st.Queries - t.prevStats.Queries
		in.DPkts = pkts - t.prevPkts
		if in.DClient > 0 || in.DPkts >= 10 {
			t.prevStats, t.prevPkts = st, pkts
		}
	}
	t.mu.Unlock()
	if ok, reason := dnsHealthEval(in); !ok {
		t.failOpenLocked(reason, true)
		return
	}
	if !cok {
		t.mu.Lock()
		t.rulesVerified = false
		t.mu.Unlock()
		t.setState("error", "counters unverified rc="+strconv.Itoa(rc))
		return
	}
	t.mu.Lock()
	t.healthy, t.state, t.lastErr = true, "active", ""
	t.rulesVerified = true
	t.yieldTProxy, t.yieldNote, t.yieldUntil = false, "", time.Time{}
	if !t.healthySince.IsZero() && now.Sub(t.healthySince) > 10*time.Minute {
		t.backoff = dnsTKBackoffMin
	}
	t.mu.Unlock()
}

// 同一网络内改用备用上游也会清缓存，但不能提前解除对原上游的隔离。
func (t *dnsTakeover) onNetChange() {
	t.mu.Lock()
	t.upCheckedAt = time.Time{}
	t.badFakeIPUntil = nil
	t.mu.Unlock()
	t.wake()
}

// openForwarder 开转发器; v6 地址绑不上(还在 DAD 等)时退回只监听 v4。
// 返回实际监听的 IP 列表。
func (t *dnsTakeover) openForwarder(listen []string) (*dnsForwarder, []string, error) {
	mk := func() *dnsForwarder {
		nf := newDNSForwarder()
		nf.macOf, nf.blocked, nf.onLog, nf.onAnswer = t.macOf, t.activeBlock, t.onLog, t.recordAnswer
		nf.onFlush = t.names.clear
		nf.onNetChange = t.onNetChange
		nf.netSig = t.currentUpstreamSig
		nf.rejectFakeIP = t.shouldRejectUntetheredFakeIP
		nf.onFakeIPReject = t.onFakeIPRejected
		return nf
	}
	nf := mk()
	if err := nf.Listen(listen[:1], t.port); err != nil {
		nf.Close()
		return nil, nil, err
	}
	if len(listen) > 1 {
		if err := nf.Listen(listen[1:], t.port); err != nil {
			return nf, listen[:1], nil
		}
	}
	return nf, listen, nil
}

// IPv6 地址还在 DAD，或内核暂时不能提供重定向时保留 IPv4，逐步退避重试。
func (t *dnsTakeover) scheduleV6Retry(now time.Time) {
	t.v6Backoff = min(dnsTKBackoffMax, max(dnsTKBackoffMin, 2*t.v6Backoff))
	t.v6RetryAt = now.Add(t.v6Backoff)
}

func (t *dnsTakeover) lastErrSnapshot() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastErr
}

func (t *dnsTakeover) applyLocked(iface, listen4 string, v4, v6 []string, sig string, now time.Time) {
	t.mu.Lock()
	force := t.cfg.ForceTakeover
	t.mu.Unlock()
	args := []string{"apply"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, iface, strconv.Itoa(t.port), listen4, strings.Join(v4, ","))
	if len(v6) > 0 {
		args = append(args, strings.Join(v6, ","))
	}
	if t.stopped() {
		return
	}
	t.mu.Lock()
	t.rulesVerified, t.cleanupPending = false, true
	t.mu.Unlock()
	rc, out := t.runScript(args...)
	if t.stopped() {
		return
	}
	last := lastLine(strings.TrimSpace(out))
	if note, isYield := parseDNSTKYieldTProxy(last); rc == 0 && isYield && !force {
		t.closeForwarderLocked()
		t.mu.Lock()
		t.active, t.healthy = false, false
		t.rulesVerified, t.cleanupPending = true, false
		t.state, t.lastErr = "yield_tproxy", ""
		t.yieldTProxy, t.yieldNote = true, note
		t.yieldUntil = now.Add(dnsTKYieldRecheck)
		t.ruleSig, t.iface, t.dst4, t.dst6 = "", iface, v4, v6
		t.v6Status, t.v6Reason = "untouched", note
		t.havePrev = false
		t.healthySince = time.Time{}
		t.mu.Unlock()
		log.Printf("dns_takeover: yield to transparent proxy iface=%s (%s)", iface, last)
		return
	}
	// 仅接受脚本核验后给出的完整回执，不接受旧接口、错误端口或残缺输出。
	want := "DNSTK=on iface=" + iface + " port=" + strconv.Itoa(t.port) + " rules=" + strconv.Itoa(2*len(v4)) + " v6="
	v6count := strings.TrimPrefix(last, want)
	if rc != 0 || !strings.HasPrefix(last, want) ||
		(v6count != strconv.Itoa(2*len(v6)) && !(len(v6) > 0 && v6count == "unsupported")) {
		if t.removeRulesLocked() {
			t.setState("error", "apply failed: "+last)
		}
		return
	}
	v6st, v6r := "untouched", "热点口没有全局 IPv6 地址，IPv6 DNS 未接管"
	switch v6count {
	case "0":
		if !t.v6RetryAt.IsZero() {
			v6r = "IPv6 地址暂未绑定，使用系统 DNS，稍后重试"
		}
	case "unsupported":
		t.scheduleV6Retry(now)
		v6r = "IPv6 重定向暂不可用，使用系统 DNS，稍后重试"
	default:
		t.v6Backoff, t.v6RetryAt = 0, time.Time{}
		v6st, v6r = "active", ""
	}
	t.mu.Lock()
	if !t.active {
		t.fwd.resetClientHealth()
	}
	t.active, t.healthy, t.state, t.lastErr = true, true, "active", ""
	t.rulesVerified, t.cleanupPending = true, false
	t.yieldTProxy, t.yieldNote, t.yieldUntil = false, "", time.Time{}
	t.ruleSig, t.iface, t.dst4, t.dst6 = sig, iface, v4, v6
	t.v6Status, t.v6Reason = v6st, v6r
	t.havePrev = false
	t.healthySince = now
	t.mu.Unlock()
	log.Printf("dns_takeover: active iface=%s listen=%s:%d upstream=%s(%s) %s", iface, listen4, t.port, t.upstream, t.upstreamKind, last)
}

// failOpenLocked 删 DNAT(设备回到系统 DNS), 告警, 退避
func (t *dnsTakeover) failOpenLocked(reason string, alertIt bool) {
	t.mu.Lock()
	wasActive := t.active
	needCleanup := wasActive || t.cleanupPending
	now := t.now()
	t.retryAt = now.Add(t.backoff)
	// 冷却期间不探测。到期后重新按配置选择，不能沿用失效的网关。
	t.upCheckedAt = time.Time{}
	retry := t.retryAt
	if t.backoff < dnsTKBackoffMax {
		t.backoff *= 2
		if t.backoff > dnsTKBackoffMax {
			t.backoff = dnsTKBackoffMax
		}
	}
	t.healthySince = time.Time{}
	t.mu.Unlock()
	if needCleanup && !t.removeRulesLocked() {
		if wasActive && alertIt {
			t.pendingFailReason = reason
		}
		return
	}
	t.setState("failopen", reason)
	log.Printf("dns_takeover: fail-open reason=%s was_active=%v retry_at=%s", reason, wasActive, retry.Format(time.RFC3339))
	if wasActive && alertIt {
		t.recordFailOpen(reason)
	}
}

// 如果撤销需要多次重试，只有得到确认时才记一次已恢复事件。
func (t *dnsTakeover) recordFailOpen(reason string) {
	now := t.now()
	t.mu.Lock()
	retry := t.retryAt
	t.foCount++
	t.foLast = now.Unix()
	t.foReason = reason
	t.mu.Unlock()
	t.setState("failopen", reason)
	if t.emitAlert != nil {
		t.emitAlert(alert.Alert{
			ID:     dnsTKAlertKind + "_" + strconv.FormatInt(now.Unix(), 10),
			Ts:     now.Unix(),
			Kind:   dnsTKAlertKind,
			Detail: "HNC DNS 接管已自动撤销(" + dnsTKReasonText(reason) + ")，已移除 HNC 的 DNS 重定向规则，" + retry.Format("15:04") + " 后自动重试",
			Extra:  map[string]interface{}{"reason": reason, "retry_at": retry.Unix()},
		})
	}
}

// Shutdown httpd 停机: 同步删规则、关转发器、落盘日志
func (t *dnsTakeover) Shutdown() {
	t.stopping.Store(true)
	if t.cancel != nil {
		t.cancel()
	}
	t.tickMu.Lock()
	defer t.tickMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	t.shutdownCtx = ctx
	defer func() { t.shutdownCtx = nil }()
	if !t.stopLocked("stopped", "") {
		// 临时锁冲突等情况在共享预算内补撤一次。永久失败保留待清理状态，
		// 供重复 Shutdown、watchdog 或下一次启动继续处理。
		if ctx.Err() != nil || !t.stopLocked("stopped", "") {
			t.closeForwarderLocked()
			log.Printf("dns_takeover: shutdown cleanup unverified")
		}
	}
	t.mu.Lock()
	w := t.logw
	t.logw = nil
	t.mu.Unlock()
	if w != nil {
		w.close()
	}
}

func (t *dnsTakeover) effectiveTickInterval() time.Duration {
	if t == nil {
		return dnsTKTick
	}
	if t.tickInterval > 0 {
		return t.tickInterval
	}
	t.mu.Lock()
	at := t.cleanupAfter
	idle := !t.cfg.Enabled && t.cleanupPending
	t.mu.Unlock()
	if idle && !at.IsZero() {
		return max(dnsTKTick, at.Sub(t.now()))
	}
	return dnsTKTick
}

func (t *dnsTakeover) currentActivity() (<-chan struct{}, Activity) {
	if t != nil && t.activityHook != nil {
		return t.activityHook()
	}
	return activityChanged(), activityNow()
}

func (t *dnsTakeover) shouldStandbySleep(act Activity) bool {
	lvl := act.Level
	if lvl == "" {
		lvl = act.computeLevel()
	}
	if lvl != lvlHotspotOff {
		return false
	}
	t.mu.Lock()
	canSleep := t.booted && t.state == "off" && !t.cfg.Enabled && !t.active && !t.cleanupPending && t.fwd == nil
	t.mu.Unlock()
	return canSleep
}

// DNSTakeoverLoop 每 10 秒对账; 当 dns_takeover 未启用且处于 lvlHotspotOff 时释放 Ticker 零唤醒挂起等待活动或设置变更。
func (s *server) DNSTakeoverLoop(stop <-chan struct{}) {
	select {
	case <-stop:
		return
	default:
	}
	t := s.dnsTK()
	if t.stopped() {
		return
	}
	t.tick()

	var (
		tk       *time.Ticker
		tkCh     <-chan time.Time
		curEvery time.Duration
	)
	stopTicker := func() {
		if tk != nil {
			tk.Stop()
			tk = nil
			tkCh = nil
			curEvery = 0
		}
		t.tickerActive.Store(false)
	}
	ensureTicker := func(d time.Duration) {
		if tk != nil && curEvery == d {
			t.tickerActive.Store(true)
			return
		}
		if tk == nil {
			tk = time.NewTicker(d)
			tkCh = tk.C
		} else {
			select {
			case <-tk.C:
			default:
			}
			tk.Reset(d)
		}
		curEvery = d
		t.tickerActive.Store(true)
	}
	defer stopTicker()

	for {
		actCh, act := t.currentActivity()
		if t.shouldStandbySleep(act) {
			stopTicker()
			select {
			case <-stop:
				return
			case <-t.ctx.Done():
				return
			case <-actCh:
				t.tick()
			case <-t.wakeCh:
				t.tick()
			}
			continue
		}

		ensureTicker(t.effectiveTickInterval())
		select {
		case <-stop:
			return
		case <-t.ctx.Done():
			return
		case <-actCh:
			t.tick()
		case <-t.wakeCh:
			t.tick()
		case <-tkCh:
			t.tick()
		}
	}
}

// dnsTakeoverShutdown main.go 停机路径调用
func (s *server) dnsTakeoverShutdown() {
	dnsTKReg.Lock()
	t := dnsTKReg.m[s]
	dnsTKReg.Unlock()
	if t != nil {
		t.Shutdown()
	}
}

// ─── 动作 ───────────────────────────────────────────────────────────────

// (parseBoolParam 复用 app_time.go 的)
func (t *dnsTakeover) saveDNSTKConfLocked(p map[string]string, written *dnsTKConf) actionResp {
	release, err := acquireCrossProcJSONLock(t.hncDir)
	if err != nil {
		return actionResp{Error: "config busy", Status: actionStatusFailed}
	}
	defer release()
	if err = checkConfigWriteTarget(t.hncDir); err != nil || t.stopped() {
		return actionResp{Error: "config busy", Status: actionStatusFailed}
	}
	c, raw, err := readDNSTKConf(t.hncDir)
	if err != nil {
		return actionResp{Error: "read failed", Detail: "DNS 配置异常，已保留原文件", Status: actionStatusFailed}
	}
	touched := false
	if v, ok := p["enabled"]; ok {
		b, valid := parseBoolParam(v)
		if !valid {
			return actionResp{OK: false, Error: "bad params", Detail: "enabled must be true|false"}
		}
		c.Enabled, touched = b, true
	}
	if v, ok := p["block_mode"]; ok {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "nxdomain" && v != "zero" {
			return actionResp{OK: false, Error: "bad params", Detail: "block_mode must be nxdomain|zero"}
		}
		c.BlockMode, touched = v, true
	}
	if v, ok := p["log_queries"]; ok {
		b, valid := parseBoolParam(v)
		if !valid {
			return actionResp{OK: false, Error: "bad params", Detail: "log_queries must be true|false"}
		}
		c.LogQueries, touched = b, true
	}
	if v, ok := p["log_redact"]; ok {
		b, valid := parseBoolParam(v)
		if !valid {
			return actionResp{OK: false, Error: "bad params", Detail: "log_redact must be true|false"}
		}
		c.LogRedact, touched = b, true
	}
	if v, ok := p["upstream"]; ok {
		v = strings.TrimSpace(v)
		switch {
		case v == "" || strings.EqualFold(v, "auto"):
			c.Upstream = ""
		case validDNSUpstream(v):
			c.Upstream = dnsNormUpstream(v)
			if t.pointsAtListener(c.Upstream) {
				return actionResp{Error: "bad params", Detail: "upstream matches DNS listener"}
			}
		default:
			return actionResp{OK: false, Error: "bad params", Detail: "upstream must be auto | ip | ip:port"}
		}
		touched = true
	}
	if v, ok := p["force_takeover"]; ok {
		b, valid := parseBoolParam(v)
		if !valid {
			return actionResp{OK: false, Error: "bad params", Detail: "force_takeover must be true|false"}
		}
		c.ForceTakeover, touched = b, true
	}
	if !touched {
		return actionResp{OK: false, Error: "bad params", Detail: "nothing to set (enabled|block_mode|log_queries|log_redact|upstream|force_takeover)"}
	}
	c.Ts = time.Now().Unix()
	if err := replacePolicyFields(raw, dnsTKFields, c); err != nil {
		return actionResp{Error: "encode failed", Status: actionStatusFailed}
	}
	b, err := json.Marshal(raw)
	if err != nil || len(b) > 1<<20 || t.stopped() {
		return actionResp{Error: "write rejected", Status: actionStatusFailed}
	}
	if err := writeFileAtomicWithPerm(dnsTKPath(t.hncDir), b, 0600); err != nil {
		return actionResp{Error: "write failed", Detail: err.Error(), Status: actionStatusFailed}
	}
	if saved, _, err := readDNSTKConf(t.hncDir); err != nil || saved != c {
		return actionResp{Error: "config unverified", Status: actionStatusPartial}.withStep("config", actionStepUnknown)
	}
	*written = c
	return actionResp{OK: true}
}

func actionDNSTakeoverSet(s *server, p map[string]string) actionResp {
	t := s.dnsTK()
	t.tickMu.Lock()
	defer t.tickMu.Unlock()
	if t.stopped() {
		return actionResp{OK: false, Error: "shutting down", Status: actionStatusFailed}
	}
	var c dnsTKConf
	if r := t.saveDNSTKConfLocked(p, &c); !r.OK {
		return r
	}
	// 用户主动操作: 清掉 fail-open 退避与礼让冷却, 立刻重试并唤醒休眠对账循环
	t.mu.Lock()
	t.retryAt, t.yieldUntil, t.backoff = time.Time{}, time.Time{}, dnsTKBackoffMin
	t.cleanupAfter, t.cleanupBackoff = time.Time{}, 0
	t.badFakeIPUntil = nil
	t.mu.Unlock()
	t.tickLocked()
	t.wake()
	t.mu.Lock()
	detail := "state=" + t.state
	if t.upstream != "" {
		detail += " upstream=" + t.upstream + "(" + t.upstreamKind + ")"
	}
	if t.yieldNote != "" {
		detail += " note=" + t.yieldNote
	}
	if t.lastErr != "" {
		detail += " error=" + t.lastErr
	}
	state, verified, pending := t.state, t.rulesVerified, t.cleanupPending
	t.mu.Unlock()
	r := actionResp{Detail: detail}.withStep("config", actionStepVerified)
	switch {
	case !t.stopped() && verified && !pending && ((c.Enabled && state == "active") || (!c.Enabled && state == "off")):
		r.OK, r.Status = true, actionStatusVerified
		return r.withStep("runtime", actionStepVerified)
	case !t.stopped() && verified && !pending && c.Enabled && (state == "waiting_hotspot" || state == "yield_tproxy"):
		r.OK, r.Status = true, actionStatusPendingSync
	default:
		r.Status, r.Error = actionStatusPartial, "DNS runtime unverified"
	}
	return r.withStep("runtime", actionStepPending)
}

// ─── API ───────────────────────────────────────────────────────────────

func (s *server) apiDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	t := s.dnsTK()
	cfg, _, configErr := readDNSTKConf(s.hncDir)
	t.mu.Lock()
	fwd := t.fwd
	listen := []string{}
	if fwd != nil {
		listen = append(listen, fwd.ListenAddrs()...)
	}
	resp := map[string]interface{}{
		"ok": true, "enabled": cfg.Enabled, "active": t.active && t.rulesVerified, "healthy": t.active && t.healthy && t.rulesVerified,
		"cleanup_pending": t.cleanupPending, "cleanup_retry_at": dnsUnixOrZero(t.cleanupAfter), "rules_verified": t.rulesVerified, "config_valid": configErr == nil,
		"state": t.state, "iface": t.iface, "listen": listen, "port": t.port,
		"upstream": t.upstream, "upstream_kind": t.upstreamKind,
		"v6":         map[string]interface{}{"status": t.v6Status, "reason": t.v6Reason},
		"block_mode": cfg.BlockMode, "log_queries": cfg.LogQueries, "log_redact": cfg.LogRedact,
		"upstream_config": cfg.Upstream, "force_takeover": cfg.ForceTakeover,
		"yield_tproxy": t.yieldTProxy, "yield_reason": t.yieldNote, "status_note": t.yieldNote,
		"failopen": map[string]interface{}{"count": t.foCount, "last_ts": t.foLast, "reason": t.foReason,
			"retry_at": dnsUnixOrZero(t.retryAt)},
		"last_error": t.lastErr, "last_check": t.lastCheck, "selftest_ms": t.selftestMS,
	}
	t.mu.Unlock()
	if configErr != nil {
		resp["state"], resp["healthy"] = "error", false
		if resp["last_error"] == "" {
			resp["last_error"] = "DNS config unreadable; preserved"
		}
	}
	var st dnsFwdStats
	var p50, p95 float64
	var entries int
	if fwd != nil {
		st = fwd.Stats()
		p50, p95 = fwd.Percentiles()
		entries = fwd.cache.Len()
	}
	successRate := func(total, failed int64) any {
		if total == 0 {
			return nil
		}
		return float64(total-failed) / float64(total)
	}
	resp["stats"] = map[string]interface{}{"queries": st.Queries, "cached": st.Cached, "blocked": st.Blocked,
		"errors": st.Errors, "ratelimited": st.RateLimited, "dropped": st.Dropped, "upstream": st.Upstream,
		"upstream_errs": st.UpstreamErrs, "upstream_tcp": st.UpstreamTCP, "servfail": st.ServFail,
		"upstream_success_rate": successRate(st.Upstream, st.UpstreamErrs),
		"selftests":             st.SelfTests, "selftest_errs": st.SelfTestErrs,
		"selftest_success_rate": successRate(st.SelfTests, st.SelfTestErrs),
		"stale":                 st.Stale, "stale_flushes": st.StaleFlushes,
		"p50_ms": p50, "p95_ms": p95, "cache_entries": entries}
	top := t.top.top(time.Now().Format("20060102"), dnsTKTopN)
	if !cfg.Enabled {
		top = []map[string]interface{}{}
	}
	if cfg.LogRedact {
		for _, row := range top {
			row["name"] = dnsRedactName(asString(row["name"]))
		}
	}
	resp["top_domains_today"] = top
	t.blkMu.RLock()
	nd, ng := t.blk.counts()
	t.blkMu.RUnlock()
	resp["blocklist"] = map[string]int{"devices": nd, "global": ng}
	resp["ip_names"] = t.names.visibleCount(t.now().Unix())
	if cfg.Enabled && cfg.LogQueries {
		resp["recent"] = t.recentLogs(cfg, "", dnsTKRecentN)
	}
	writeJSON(w, http.StatusOK, resp)
}

func dnsUnixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func (t *dnsTakeover) recentLogs(cfg dnsTKConf, mac string, limit int) []dnsLogEntry {
	if !cfg.Enabled || !cfg.LogQueries {
		return []dnsLogEntry{}
	}
	entries := t.ring.latest(mac, limit)
	if cfg.LogRedact {
		for i := range entries {
			entries[i].QName = dnsRedactName(entries[i].QName)
			entries[i].Answers = nil
		}
	}
	return entries
}

func (s *server) apiDNSLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	mac := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mac")))
	if mac != "" && !validMAC(mac) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid mac"})
		return
	}
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid limit"})
			return
		}
		if n > dnsTKRingSize {
			n = dnsTKRingSize
		}
		limit = n
	}
	cfg := loadDNSTKConf(s.hncDir)
	entries := s.dnsTK().recentLogs(cfg, mac, limit)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "log_queries": cfg.LogQueries,
		"log_redact": cfg.LogRedact, "mac": mac, "entries": entries})
}

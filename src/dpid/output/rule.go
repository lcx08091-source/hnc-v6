// Package output - rule.go: rc29 L3 rule library.
//
// rc20.1 only matched DNS/SNI suffixes. rc28.1.x added schema fields
// (ip_matchers/ipv6_matchers/priority/sub_categories/ground_truth) but the
// rc20.1->rc28.1.1 binary never read them. rc29 finally reads them so the
// rule library actually does what its schema promises.
//
// Rule sources:
//  1. /data/local/hnc/etc/dpi_rules.d/*.json   (glob + merge; service.sh syncs it
//     from the module's data/dpi_rules.d/ on every boot)
//  2. builtinRules                              (compiled-in fallback, dir missing/empty)
//
// v5.33: the legacy single file etc/dpi_rules.json (installed from the module's
// data/dpi_rules.json, a byte-identical derived copy of data/dpi_rules.d/) and
// its loader are gone — the directory is the only external source.
//
// rc30.12.31 (TASK-a Stage 2): added dpi_rules.d/ support. Loader globs
// *.json by filename order (subset prefix 00..99 controls precedence),
// merges all rules, dedups by id (last write wins, nginx conf.d style) so
// 99-user-custom.json can reliably override curated rules.
// 首次遇到的坏分包可以跳过。已生效分包更新失败时，整批保留上次快照。

package output

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// Glob etc/dpi_rules.d/*.json and merge in filename order.
	externalRulesDir = "/data/local/hnc/etc/dpi_rules.d"
	// 每个规则分包的读取上限。
	externalRulesSubsetMaxBytes = 1024 * 1024
)

// PriorityClass orders matches when several rules hit the same flow/host.
// "specific" rules win over "fallback" rules; rules without an explicit
// priority are treated as "specific" so legacy rule files keep working.
type PriorityClass int

const (
	PrioritySpecific PriorityClass = 0
	PriorityFallback PriorityClass = 1
)

func priorityFromString(s string) PriorityClass {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "fallback":
		return PriorityFallback
	default:
		return PrioritySpecific
	}
}

// l3Rule is the compiled in-memory form. We keep the external file format
// flexible (see externalRule below) but compile each rule once into this
// stricter shape so classify hot-path doesn't re-parse strings.
type l3Rule struct {
	origin        *matcherOrigin
	domainOrigins map[domainMatcherKey]*matcherOrigin // 挂靠后保留子规则各自的证据
	rulesSeq      uint64                              // 命中时固定，不能在写表时重新取代次
	ID            string
	Name          string
	Category      string
	Priority      PriorityClass
	Suffixes      []string
	ExactDomains  []string
	IPMatchers    []ipMatcher
	IPv6Matchers  []ipMatcher
	SubCategories []subCategory
	Verified      bool // ground_truth.verified
	noApp         bool // 可以统计类别，但不得作为应用归属和下发依据
	// parentID: v5.27 T1 「挂靠」—— 外部规则的 _parent_rule_id(规范化后)。
	// 只在 compileExternalRules 内部用于把子规则并进父规则, 挂靠完成后
	// 留在结果里的规则都是独立规则(父不存在 / 成环时保持原样)。
	parentID   string
	userCustom bool // 来自 99-user-custom.json 等 99-* 用户自定义规则文件
}

func (r l3Rule) appSignal() bool {
	return !r.noApp && r.ID != "" && !strings.HasPrefix(r.ID, "_") && AppTier(r.Category) == TierApp
}

// ipMatcher is a compiled CIDR + (proto, ports) tuple. Used for both IPv4
// and IPv6 — for IPv6 we just store the v6 *net.IPNet.
type ipMatcher struct {
	origin *matcherOrigin
	Net    *net.IPNet
	Proto  matchProto
	Ports  []uint16
	// PortsPattern is a coarse fallback when explicit ports aren't known
	// (e.g. "dynamic_high"). Empty if not used.
	PortsPattern string
	Purpose      string // free-form, for telemetry only
}

type matchProto uint8

const (
	protoAny  matchProto = 0
	protoTCP  matchProto = 1
	protoUDP  matchProto = 2
	protoBoth matchProto = 3 // "tcp+udp"
)

func protoFromString(s string) matchProto {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tcp":
		return protoTCP
	case "udp":
		return protoUDP
	case "tcp+udp", "udp+tcp", "both":
		return protoBoth
	default:
		return protoAny
	}
}

// matches returns true if the matcher fires on this flow.
// proto==protoAny in the matcher means "any L4 proto"; an empty Ports list
// means "any port within the CIDR" (still must match proto).
func (m *ipMatcher) matches(ip net.IP, proto matchProto, port uint16) bool {
	if m.Net == nil {
		return false
	}
	if !m.Net.Contains(ip) {
		return false
	}
	if m.Proto != protoAny && !protoCompatible(m.Proto, proto) {
		return false
	}
	// IANA Dynamic/Private Ports (49152–65535)。未知端口不得命中受限规则。
	if m.PortsPattern == "dynamic_high" && port < 49152 {
		return false
	}
	if len(m.Ports) == 0 {
		return true
	}
	for _, p := range m.Ports {
		if p == port {
			return true
		}
	}
	return false
}

func protoCompatible(want, got matchProto) bool {
	if want == got {
		return true
	}
	if want == protoBoth && (got == protoTCP || got == protoUDP) {
		return true
	}
	if got == protoBoth && (want == protoTCP || want == protoUDP) {
		return true
	}
	return false
}

// subCategory is a finer label that fires when a parent rule's flow exhibits
// a specific behavioural pattern (e.g. wechat -> voice_call when UDP
// 183.232.84.0/24:8000 sustains > 200 pps).
type subCategory struct {
	Key      string
	Name     string
	Category string
	// Behavioural detector. For rc29 we support a single rate-based detector.
	DetectIP     *net.IPNet
	DetectPort   uint16
	DetectProto  matchProto
	DetectPPSMin float64
}

// ─── external file shape ──────────────────────────────────────────────
// We accept rc28.1.x schema in full but also keep rc20.1 compatibility:
// rc20.1 used "suffixes" / "domains" / "matchers[type=domain_suffix]".

type externalRuleFile struct {
	SchemaVersion string         `json:"schema_version"`
	RulesVersion  string         `json:"rules_version"`
	Rules         []externalRule `json:"rules"`
}

type externalRule struct {
	Confidence    any                    `json:"confidence"` // 旧规则也有数值信心，不作为本机确认
	Ambiguous     bool                   `json:"requires_disambiguation"`
	ID            string                 `json:"id"`
	Name          string                 `json:"name"`
	App           string                 `json:"app"`
	Category      string                 `json:"category"`
	Priority      string                 `json:"priority"`
	Suffixes      []string               `json:"suffixes"`
	Domains       []string               `json:"domains"`
	Matchers      []externalMatcher      `json:"matchers"`
	IPMatchers    []externalIPMatcher    `json:"ip_matchers"`
	IPv6Matchers  []externalIPMatcher    `json:"ipv6_matchers"`
	SubCategories map[string]externalSub `json:"sub_categories"`
	GroundTruth   *externalGT            `json:"ground_truth"`
	NoApp         bool                   `json:"do_not_attribute_to_app"`
	NoUserApp     bool                   `json:"do_not_attribute_to_user_app"`
	// v5.27 T1: 挂靠到另一条规则(规则 id = 应用 id)。自动扩展的子域名
	// (_auto_expanded.json)、规则库扩充(<id>_v2fly)、导入的规则包(imp_*)
	// 都用它把后缀并进已有应用, 而不是变成「名字相同、id 不同」的另一个应用。
	ParentRuleID   string `json:"_parent_rule_id"`
	userCustom     bool
	localConfirmed bool
}

// RuleDomainMatcher 是规则文件与分享包共用的域名匹配器。
type RuleDomainMatcher struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type externalMatcher = RuleDomainMatcher

type externalIPMatcher struct {
	CIDR         string `json:"cidr"`
	Proto        string `json:"proto"`
	Ports        []int  `json:"ports"`
	PortsPattern string `json:"ports_pattern"`
	Purpose      string `json:"purpose"`
	Note         string `json:"note"`
	// Evidence fields are advisory and ignored by classifier:
	EvidencePackets int     `json:"evidence_packets"`
	RatePPSActive   float64 `json:"rate_pps_active"`
}

type externalSub struct {
	Name     string `json:"name"`
	Detect   string `json:"detect"`
	Category string `json:"category"`
}

type externalGT struct {
	Verified        bool   `json:"verified"`
	Date            string `json:"date"`
	PacketsObserved int    `json:"packets_observed"`
}

// ValidateRuleSubset 与常驻进程共用解析器和编译器。元说明、行为观察等
// 无匹配器的条目允许跟随正式规则，但不能拿空包替换现有规则。
func ValidateRuleSubset(raw []byte) error {
	return validateRuleSubset(raw, false)
}

func validateRuleSubset(raw []byte, allowEmpty bool) error {
	if len(raw) == 0 || len(raw) > externalRulesSubsetMaxBytes {
		return errors.New("规则文件必须非空且不超过 1 MiB")
	}
	var subset externalRuleFile
	if err := json.Unmarshal(raw, &subset); err != nil {
		return fmt.Errorf("规则格式无效: %w", err)
	}
	if allowEmpty && subset.Rules != nil && len(subset.Rules) == 0 {
		return nil
	}
	if len(subset.Rules) == 0 || len(compileExternalRules(subset.Rules)) == 0 {
		return errors.New("没有可识别应用的有效规则")
	}
	return nil
}

// CheckRuleFile 给离线导入命令使用，与运行期加载共用大小、文件类型和编译约束。
func CheckRuleFile(path string) error {
	raw, err := readRuleSubset(path)
	if err != nil {
		return err
	}
	return ValidateRuleSubset(raw)
}

// CheckRuleMergeBase 允许向已删空的本机规则库追加。新上传和合并结果仍须有有效匹配器。
func CheckRuleMergeBase(path string) error {
	raw, err := readRuleSubset(path)
	if err != nil {
		return err
	}
	return validateRuleSubset(raw, true)
}

func readRuleSubset(path string) ([]byte, error) {
	return readBoundedRule(path, externalRulesSubsetMaxBytes)
}

func readBoundedRule(path string, limit int64) ([]byte, error) {
	var data bytes.Buffer
	if err := copyBoundedRule(path, limit, &data, nil); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}

func copyBoundedRule(path string, limit int64, dst io.Writer, buf []byte) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return fmt.Errorf("需要不超过 %d 字节的普通规则文件", limit)
	}
	n, err := io.CopyBuffer(dst, io.LimitReader(f, limit+1), buf)
	if err != nil {
		return err
	}
	if n != info.Size() {
		return errors.New("读取期间规则文件大小发生变化")
	}
	return nil
}

// loadedRules is the compiled rule set + a version tag for telemetry.
type loadedRules struct {
	seq     uint64
	version string
	rules   []l3Rule
	index   *hostIndex
}

// 规则文件通过原子替换及已有的 reload 通道发布。轮询只兜底手工变更，
// 不在每个 DNS、TLS、HTTP 事件或流量包上重新列目录、排序和逐文件 stat。
const ruleRefreshEvery = 5 * time.Second

type ruleSnapshot struct {
	loadedRules
	generation uint64
	refreshAt  time.Time
	digests    map[string][sha256.Size]byte
	active     map[string]bool // 上次确实编译出匹配器的分包，元说明与无效新文件不在内
	loadError  string
}

type ruleSource struct {
	dir     string
	mu      sync.Mutex
	current atomic.Pointer[ruleSnapshot]
}

var ruleSeqGen atomic.Uint64
var systemRules = ruleSource{dir: externalRulesDir}
var fallbackRules = indexedRules("builtin-v6", builtinRules)

func indexedRules(version string, rules []l3Rule) loadedRules {
	seq := ruleSeqGen.Add(1)
	return loadedRules{seq: seq, version: version, rules: rules, index: buildHostIndex(rules, seq)}
}

func currentL3RuleVersion() string { return loadL3Rules().version }

func loadL3Rules() loadedRules { return systemRules.load(time.Now()) }

func (src *ruleSource) load(now time.Time) loadedRules {
	gen := currentRuleReloadGen()
	if r := src.current.Load(); r != nil && r.generation == gen && now.Before(r.refreshAt) {
		return r.loadedRules
	}
	// 仅一次冷加载。不可变快照整体发布，其余读者不会看见一半旧一半新。
	src.mu.Lock()
	defer src.mu.Unlock()
	gen = currentRuleReloadGen()
	prev := src.current.Load()
	if prev != nil && prev.generation == gen && now.Before(prev.refreshAt) {
		return prev.loadedRules
	}
	next := &ruleSnapshot{loadedRules: fallbackRules}
	if prev != nil {
		*next = *prev
	}
	// 失败也消费本次通知，按原有间隔重试。下一次通知仍可立即触发恢复。
	next.generation = gen
	next.refreshAt = now.Add(ruleRefreshEvery)
	if err := src.loadFromDir(next); err != nil {
		if next.loadError != err.Error() {
			log.Printf("WARN dpi_rules.d: 重载失败，保留当前规则并等待重试: %v", err)
		}
		next.loadError = err.Error()
	} else {
		next.loadError = ""
	}
	src.current.Store(next)
	return next.loadedRules
}

// os.ReadDir 已按文件名排序，同层保持原序，用户自定义规则最后覆盖。
func ruleFileOrder(name string) int {
	switch {
	case strings.HasPrefix(name, "99-"):
		return 4
	case name == "_auto_promoted.json" || name == "_auto_expanded.json":
		return 3
	case strings.HasPrefix(name, "_"):
		return 2
	default:
		return 1
	}
}

type ruleManifest struct {
	dir     os.FileInfo
	digests map[string][sha256.Size]byte
}

// 目录交换的间隙、枚举失败与真正的空目录要分开处理。按内容核对分包，
// 即使原地等长改写且保留了 mtime，也能在下一次刷新发现。逐个读取以限制内存。
func scanRuleDir(dir string, visit func(string, []byte, error) error) (ruleManifest, error) {
	var m ruleManifest
	if err := CheckRulepackReady(dir); err != nil {
		return m, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return m, err
	}
	if !info.IsDir() {
		return m, errors.New("规则目录类型无效")
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return m, err
	}
	m.dir = info
	m.digests = make(map[string][sha256.Size]byte, len(files))
	// 通常只需核对内容。全目录共用一块读缓冲，编译时才保留当前分包的原文。
	buf := make([]byte, 32<<10)
	sum := sha256.New()
	var raw bytes.Buffer
	var dst io.Writer = sum
	if visit != nil {
		dst = io.MultiWriter(sum, &raw)
		sort.SliceStable(files, func(i, j int) bool {
			return ruleFileOrder(files[i].Name()) < ruleFileOrder(files[j].Name())
		})
	}
	for _, file := range files {
		name := file.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		raw.Reset()
		sum.Reset()
		var readErr error
		if file.Type().IsRegular() {
			readErr = copyBoundedRule(filepath.Join(dir, name), externalRulesSubsetMaxBytes, dst, buf)
			if os.IsNotExist(readErr) {
				// 列出后才消失，不能当作用户主动删除。
				return m, readErr
			}
		} else {
			readErr = errors.New("不是普通规则文件")
		}
		if readErr != nil {
			// 不可读也保留文件名，避免把它误认成删除。
			m.digests[name] = [sha256.Size]byte{}
		} else {
			m.digests[name] = [sha256.Size]byte(sum.Sum(nil))
		}
		if visit != nil {
			if err := visit(name, raw.Bytes(), readErr); err != nil {
				return m, err
			}
		}
	}
	end, err := os.Lstat(dir)
	if err != nil {
		return m, err
	}
	if !os.SameFile(info, end) || !info.ModTime().Equal(end.ModTime()) {
		return m, errors.New("读取期间规则目录发生变化")
	}
	return m, CheckRulepackReady(dir)
}

func (src *ruleSource) loadFromDir(next *ruleSnapshot) error {
	before, err := scanRuleDir(src.dir, nil)
	if err != nil {
		return err
	}
	if next.digests != nil && maps.Equal(before.digests, next.digests) {
		return nil
	}
	return src.compileDir(before, next)
}

func (src *ruleSource) compileDir(before ruleManifest, next *ruleSnapshot) error {
	return src.compileWithPreview(before, next, nil, "", nil)
}

func (src *ruleSource) compileWithPreview(before ruleManifest, next *ruleSnapshot, preview *RulePreview, replaceName string, replacement []byte) error {
	active := make(map[string]bool, len(before.digests))
	var versions []string
	var compiled []l3Rule
	visit := func(name string, raw []byte, err error) error {
		var sub externalRuleFile
		if err == nil {
			// 早期自定义库允许顶层规则数组。只兼容已安装的本机文件，
			// 在线包和新增导入仍按原对象格式校验。
			if name == "99-user-custom.json" && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
				err = json.Unmarshal(raw, &sub.Rules)
			} else {
				err = json.Unmarshal(raw, &sub)
			}
		}
		if err != nil {
			if next.active[name] || replaceName != "" {
				return fmt.Errorf("%s: %w", name, err)
			}
			if preview != nil {
				preview.Invalid[name] = err.Error()
				return nil
			}
			log.Printf("WARN dpi_rules.d: 跳过未启用的分包 %s: %v", name, err)
			return nil
		}
		if strings.HasPrefix(name, "99-") {
			for i := range sub.Rules {
				r := &sub.Rules[i]
				r.userCustom = true
				confidence, _ := r.Confidence.(string)
				r.localConfirmed = name == "99-user-custom.json" && strings.EqualFold(strings.TrimSpace(confidence), "user")
			}
		}
		n := len(compiled)
		if preview == nil || preview.forCatalog {
			compiled = appendExternalRules(compiled, sub.Rules)
		} else {
			compiled = appendExternalRulesBounded(compiled, sub.Rules, maxRawExternalRules+1)
			if len(compiled) > maxRawExternalRules {
				return errors.New("规则总数超过编译原始条目上限")
			}
		}
		if preview != nil {
			preview.noteMetadata(sub.Rules)
			for _, rule := range compiled[n:] {
				preview.SourceByID[rule.ID] = name
			}
		}
		if len(compiled) > n {
			active[name] = true
		} else if next.active[name] {
			// 删除最后一条用户规则或撤销最后一条晋级规则时，写入端都会明确保存空数组。
			canClear := name == "99-user-custom.json" || name == autoPromotedOutFile
			if !canClear || sub.Rules == nil || len(sub.Rules) != 0 {
				return fmt.Errorf("%s: 更新后没有可用规则", name)
			}
		}
		if v := strings.TrimSpace(sub.RulesVersion); v != "" {
			versions = append(versions, v)
		}
		return nil
	}
	// 候选分包必须出现在正式文件名对应的位置，尤其不能排在用户覆盖项之后。
	pending := replaceName != ""
	after, err := scanRuleDir(src.dir, func(name string, raw []byte, err error) error {
		if pending && (ruleFileOrder(name) > ruleFileOrder(replaceName) ||
			ruleFileOrder(name) == ruleFileOrder(replaceName) && name >= replaceName) {
			if e := visit(replaceName, replacement, nil); e != nil {
				return e
			}
			pending = false
		}
		if name == replaceName {
			return nil
		}
		return visit(name, raw, err)
	})
	if err != nil {
		return err
	}
	if pending {
		if err := visit(replaceName, replacement, nil); err != nil {
			return err
		}
	}
	if !os.SameFile(before.dir, after.dir) || !maps.Equal(before.digests, after.digests) {
		return errors.New("重载期间规则分包发生变化")
	}

	// 只在两次清单一致后替换整套规则、版本、索引及其来源。
	next.digests, next.active = after.digests, active
	compiled = mergeExternalRules(compiled, preview)
	if len(compiled) == 0 {
		next.loadedRules = fallbackRules
		return nil
	}

	compiledIDs := make(map[string]struct{}, len(compiled))
	for _, r := range compiled {
		compiledIDs[r.ID] = struct{}{}
	}
	merged := make([]l3Rule, 0, len(compiled)+len(builtinRules))
	// External rules first so they win on equal-length suffix matches;
	// skip builtin rules whose ID is already defined by external rules.
	merged = append(merged, compiled...)
	for _, br := range builtinRules {
		if _, exists := compiledIDs[br.ID]; exists {
			continue
		}
		merged = append(merged, br)
	}

	if preview != nil {
		next.rules = merged
	} else {
		next.loadedRules = indexedRules("external-d:"+strings.Join(versions, ","), merged)
	}
	return nil
}

// compileExternalRules turns the loose external schema into compiled l3Rule.
// Invalid rules are silently dropped so a typo doesn't kill the whole load.
func compileExternalRules(in []externalRule) []l3Rule {
	return mergeExternalRules(appendExternalRules(nil, in), nil)
}

// 先逐包编译以识别失效的旧分包，再跨包去重、挂靠和限制总数。
func appendExternalRules(out []l3Rule, in []externalRule) []l3Rule {
	return appendExternalRulesBounded(out, in, maxRawExternalRules)
}

func appendExternalRulesBounded(out []l3Rule, in []externalRule, limit int) []l3Rule {
	for _, r := range in {
		if len(out) >= limit {
			break
		}
		id := normalizeRuleID(r.ID)
		name := strings.TrimSpace(r.Name)
		if name == "" {
			name = strings.TrimSpace(r.App)
		}
		cat := normalizeCategory(r.Category)
		// 早期用户导入和在线包支持仅指定 id、app、domains。
		// 缺失类别时归入 other，已显式提供的非法类别仍然拒绝。
		if r.Category == "" && cat == "" {
			cat = "other"
		}
		if id == "" || cat == "" {
			continue
		}
		if name == "" {
			name = id
		}

		suffixes, exact := NormalizeRuleDomains(r.Suffixes, r.Domains, r.Matchers)
		ipms := compileIPMatchers(r.IPMatchers, false)
		ipv6ms := compileIPMatchers(r.IPv6Matchers, true)
		subs := compileSubCategories(r.SubCategories)

		if len(suffixes) == 0 && len(exact) == 0 && len(ipms) == 0 && len(ipv6ms) == 0 {
			continue
		}

		verified := r.GroundTruth != nil && r.GroundTruth.Verified
		origin := &matcherOrigin{id: id, verified: verified, ambiguous: r.Ambiguous, confirmed: r.localConfirmed}
		for i := range ipms {
			ipms[i].origin = origin
		}
		for i := range ipv6ms {
			ipv6ms[i].origin = origin
		}
		rule := l3Rule{
			origin:        origin,
			ID:            id,
			Name:          name,
			Category:      cat,
			Priority:      priorityFromString(r.Priority),
			Suffixes:      suffixes,
			ExactDomains:  exact,
			IPMatchers:    ipms,
			IPv6Matchers:  ipv6ms,
			SubCategories: subs,
			Verified:      verified,
			noApp:         r.NoApp || r.NoUserApp,
			parentID:      normalizeRuleID(r.ParentRuleID),
			userCustom:    r.userCustom,
		}
		out = append(out, rule)
	}
	return out
}

func mergeExternalRules(out []l3Rule, preview *RulePreview) []l3Rule {
	// rc30.12.31 (TASK-a Stage 2): dedup by id, last-write-wins.
	// Required by dpi_rules.d/ semantics so 99-user-custom.json can reliably
	// override curated rules (nginx conf.d style). For the legacy single-file
	// path this is a no-op because dpi_rules.json never has same-id duplicates.
	if len(out) > 1 {
		seen := make(map[string]int, len(out))
		dedup := out[:0]
		for _, r := range out {
			if idx, ok := seen[r.ID]; ok {
				dedup[idx] = r // overwrite the earlier entry in place
				continue
			}
			seen[r.ID] = len(dedup)
			dedup = append(dedup, r)
		}
		out = dedup
	}
	// v5.27 T1: 挂靠必须在所有文件合并、按 id 去重之后做 —— 父规则可能被
	// 后面的文件(99-user-custom 等)整条覆盖, 子规则要并进覆盖后的那条。
	out = attachChildRules(out, preview)
	if len(out) > maxCompiledRules {
		all := out
		out = capCompiledRules(out, maxCompiledRules)
		if preview != nil {
			kept := make(map[string]bool, len(out))
			for _, r := range out {
				kept[r.ID] = true
			}
			for _, r := range all {
				if !kept[r.ID] {
					preview.Excluded = append(preview.Excluded, r.ID)
				}
			}
		}
	}
	return out
}

// capCompiledRules caps compiled rules at limit while always preserving
// 99-user-custom.json rules ahead of lower-precedence entries.
func capCompiledRules(out []l3Rule, limit int) []l3Rule {
	if len(out) <= limit {
		return out
	}
	customCount := 0
	for i := range out {
		if out[i].userCustom {
			customCount++
		}
	}
	if customCount == 0 {
		return out[:limit]
	}
	if customCount >= limit {
		kept := make([]l3Rule, 0, limit)
		skip := customCount - limit
		for _, r := range out {
			if !r.userCustom {
				continue
			}
			if skip > 0 {
				skip--
				continue
			}
			kept = append(kept, r)
		}
		return kept
	}
	rem := limit - customCount
	kept := make([]l3Rule, 0, limit)
	for _, r := range out {
		if r.userCustom {
			kept = append(kept, r)
		} else if rem > 0 {
			kept = append(kept, r)
			rem--
		}
	}
	return kept
}

const (
	// maxCompiledRules: 挂靠之后保留的独立规则上限(与 v5.27 之前的 1024 相同)。
	maxCompiledRules = 1024
	// maxRawExternalRules: 编译阶段的防失控上限(含将被挂靠的子规则)。
	maxRawExternalRules = 65536
	// maxAttachDepth: 子→父→祖父… 最多跟几层(防成环)。
	maxAttachDepth = 8
)

// attachChildRules 把带 parentID 且父规则存在的规则并进父规则(链式挂靠到根),
// 自身从列表移除:
//   - 后缀 / IPv4 / IPv6 匹配器追加到父规则(后缀去重), 名字、类别、优先级以父为准;
//   - 父规则不存在、或挂靠链成环 / 过深 → 保持独立规则(与 v5.27 之前一样);
//   - 不修改入参切片里父规则的 Suffixes 底层数组(复制后追加)。
func attachChildRules(in []l3Rule, preview *RulePreview) []l3Rule {
	hasChild := false
	for i := range in {
		if in[i].parentID != "" && in[i].parentID != in[i].ID {
			hasChild = true
			break
		}
	}
	if !hasChild {
		return in
	}
	idx := make(map[string]int, len(in))
	for i := range in {
		idx[in[i].ID] = i
	}
	// root 返回 i 最终挂靠到的规则下标; -1 = 保持独立。
	root := func(i int) int {
		cur := i
		for depth := 0; depth < maxAttachDepth; depth++ {
			p := in[cur].parentID
			if p == "" || p == in[cur].ID {
				if cur == i {
					return -1
				}
				return cur
			}
			j, ok := idx[p]
			if !ok {
				// 父规则不存在: 挂到链上最后一个存在的祖先(自己没有父 → 独立)。
				if cur == i {
					return -1
				}
				return cur
			}
			if in[cur].noApp && !in[j].noApp {
				return -1 // 挂靠不得将明确禁止归属的 SDK 升级为父应用。
			}
			if j == i {
				return -1 // 成环
			}
			cur = j
		}
		return -1 // 过深, 当成环处理
	}
	target := make([]int, len(in))
	for i := range in {
		target[i] = root(i)
	}
	// 成环的链上每个节点都会返回 -1(环里任一节点出发都回到自己), 链尾挂到环上
	// 的节点在跟到环时也会因过深返回 -1 —— 都保持独立。
	origins := map[int]map[domainMatcherKey]*matcherOrigin{}
	extraSuf := map[int][]string{}
	extraExact := map[int][]string{}
	extraIP := map[int][]ipMatcher{}
	extraIP6 := map[int][]ipMatcher{}
	for i, t := range target {
		if t < 0 || target[t] >= 0 {
			// 目标自身也要挂靠(理论上 root 已跟到底, 防御性跳过)
			if t >= 0 {
				target[i] = -1
			}
			continue
		}
		if preview != nil {
			preview.Attached[in[i].ID] = in[t].ID
		}
		if origins[t] == nil {
			origins[t] = map[domainMatcherKey]*matcherOrigin{}
			rememberDomainOrigins(origins[t], in[t])
		}
		rememberDomainOrigins(origins[t], in[i])
		extraSuf[t] = append(extraSuf[t], in[i].Suffixes...)
		extraExact[t] = append(extraExact[t], in[i].ExactDomains...)
		extraIP[t] = append(extraIP[t], in[i].IPMatchers...)
		extraIP6[t] = append(extraIP6[t], in[i].IPv6Matchers...)
	}
	out := make([]l3Rule, 0, len(in))
	for i := range in {
		if target[i] >= 0 {
			continue
		}
		r := in[i]
		if add, ok := extraSuf[i]; ok {
			r.domainOrigins = origins[i]
			r.Suffixes = uniqueStrings(append(append(make([]string, 0, len(r.Suffixes)+len(add)), r.Suffixes...), add...))
			if extra := extraExact[i]; len(extra) > 0 {
				r.ExactDomains = uniqueStrings(append(append([]string(nil), r.ExactDomains...), extra...))
			}
			if ips := extraIP[i]; len(ips) > 0 {
				r.IPMatchers = append(append(make([]ipMatcher, 0, len(r.IPMatchers)+len(ips)), r.IPMatchers...), ips...)
			}
			if ips := extraIP6[i]; len(ips) > 0 {
				r.IPv6Matchers = append(append(make([]ipMatcher, 0, len(r.IPv6Matchers)+len(ips)), r.IPv6Matchers...), ips...)
			}
		}
		out = append(out, r)
	}
	return out
}

func compileIPMatchers(in []externalIPMatcher, wantV6 bool) []ipMatcher {
	out := make([]ipMatcher, 0, len(in))
	for _, m := range in {
		cidr := strings.TrimSpace(m.CIDR)
		if cidr == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil || ipnet == nil {
			continue
		}
		// Verify family matches what we expect.
		is4 := ipnet.IP.To4() != nil
		if wantV6 && is4 {
			continue
		}
		if !wantV6 && !is4 {
			continue
		}
		// 未知协议、端口模式、全部非法的非空端口列表都不能退化为通配。
		protoText := strings.ToLower(strings.TrimSpace(m.Proto))
		proto := protoFromString(protoText)
		if proto == protoAny && protoText != "" && protoText != "any" {
			continue
		}
		pattern := strings.ToLower(strings.TrimSpace(m.PortsPattern))
		if pattern != "" && pattern != "dynamic_high" {
			continue
		}
		ports := make([]uint16, 0, len(m.Ports))
		for _, p := range m.Ports {
			if p > 0 && p <= 0xffff {
				ports = append(ports, uint16(p))
			}
		}
		if len(ports) == 0 && len(m.Ports) != 0 {
			continue
		}
		out = append(out, ipMatcher{
			Net:          ipnet,
			Proto:        proto,
			Ports:        ports,
			PortsPattern: pattern,
			Purpose:      strings.TrimSpace(m.Purpose),
		})
		if len(out) >= 32 {
			break
		}
	}
	return out
}

// compileSubCategories parses the schema:
//
//	"sub_categories": {
//	  "voice_call": {
//	    "name":     "微信电话",
//	    "detect":   "UDP 183.232.84.0/24:8000 rate > 200 pps",
//	    "category": "social_voip"
//	  }
//	}
//
// The "detect" string is human-readable, so we parse it best-effort.
// Unparseable detectors are kept (with name + category) but won't fire.
func compileSubCategories(in map[string]externalSub) []subCategory {
	if len(in) == 0 {
		return nil
	}
	out := make([]subCategory, 0, len(in))
	for key, v := range in {
		key = strings.TrimSpace(strings.ToLower(key))
		if key == "" {
			continue
		}
		sc := subCategory{
			Key:      key,
			Name:     strings.TrimSpace(v.Name),
			Category: normalizeCategory(v.Category),
		}
		if sc.Name == "" {
			sc.Name = key
		}
		parseDetectExpr(v.Detect, &sc)
		out = append(out, sc)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

// parseDetectExpr extracts (proto, cidr, port, ppsMin) from a string like:
//
//	"UDP 183.232.84.0/24:8000 rate > 200 pps"
//
// Robust to extra whitespace and case. Anything we can't parse just stays
// empty on the sub-category and that detector simply never fires.
func parseDetectExpr(s string, sc *subCategory) {
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	tokens := strings.Fields(s)
	if len(tokens) == 0 {
		return
	}
	// Token 0: proto (optional).
	idx := 0
	switch strings.ToLower(tokens[0]) {
	case "tcp":
		sc.DetectProto = protoTCP
		idx++
	case "udp":
		sc.DetectProto = protoUDP
		idx++
	case "tcp+udp", "any":
		sc.DetectProto = protoAny
		idx++
	}
	if idx >= len(tokens) {
		return
	}
	// Token N: CIDR:port (may also be just CIDR or just port).
	cidrPort := tokens[idx]
	idx++
	colon := strings.LastIndex(cidrPort, ":")
	var cidrStr, portStr string
	if colon > 0 && !strings.Contains(cidrPort[colon+1:], "/") {
		cidrStr = cidrPort[:colon]
		portStr = cidrPort[colon+1:]
	} else {
		cidrStr = cidrPort
	}
	if cidrStr != "" {
		if _, ipnet, err := net.ParseCIDR(cidrStr); err == nil {
			sc.DetectIP = ipnet
		}
	}
	if portStr != "" {
		var p int
		for _, c := range portStr {
			if c < '0' || c > '9' {
				p = 0
				break
			}
			p = p*10 + int(c-'0')
			if p > 0xffff {
				p = 0
				break
			}
		}
		if p > 0 {
			sc.DetectPort = uint16(p)
		}
	}
	// Remaining tokens: look for "rate > N pps" or "> N pps" or "N pps".
	for i := idx; i < len(tokens); i++ {
		t := strings.ToLower(tokens[i])
		if t == "pps" && i > 0 {
			// previous token should be a number
			var f float64
			n := 0
			for _, c := range tokens[i-1] {
				if c == '.' && n != 0 {
					continue
				}
				if c < '0' || c > '9' {
					n = -1
					break
				}
				n++
			}
			if n > 0 {
				// best-effort: use strconv-equivalent inline
				f = parseFloatSafe(tokens[i-1])
				if f > 0 {
					sc.DetectPPSMin = f
				}
			}
		}
	}
}

// parseFloatSafe is a tiny strconv.ParseFloat replacement that avoids the
// dependency cycle / import bloat (we already pulled strconv in via stdlib).
func parseFloatSafe(s string) float64 {
	var whole, frac float64
	var seenDot bool
	var div float64 = 1
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			if seenDot {
				frac = frac*10 + float64(c-'0')
				div *= 10
			} else {
				whole = whole*10 + float64(c-'0')
			}
		case c == '.':
			if seenDot {
				return 0
			}
			seenDot = true
		default:
			return 0
		}
	}
	return whole + frac/div
}

// ─── normalization helpers ─────────────────────────────────────────────

func normalizeRuleID(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || len(s) > 64 {
		return ""
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return ""
	}
	return s
}

func normalizeCategory(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.ReplaceAll(s, "-", "_")
	if s == "" || len(s) > 40 {
		return ""
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			continue
		}
		return ""
	}
	return s
}

// NormalizeRuleDomains 汇总新旧域名写法。精确域不能在跨机迁移时扩大为后缀。
func NormalizeRuleDomains(suffixes, domains []string, matchers []RuleDomainMatcher) ([]string, []string) {
	out := append(normalizeSuffixList(legacyRuleSuffixes(suffixes)), normalizeSuffixList(domains)...)
	var exact []string
	for _, m := range matchers {
		switch strings.ToLower(strings.TrimSpace(m.Type)) {
		case "exact_domain":
			exact = append(exact, normalizeSuffixList([]string{m.Value})...)
		case "domain_suffix", "sni_suffix", "suffix", "domain":
			out = append(out, normalizeSuffixList([]string{m.Value})...)
		}
	}
	return uniqueStrings(out), uniqueStrings(exact)
}

func normalizeSuffixList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = normalizeName(strings.TrimPrefix(strings.TrimSpace(s), "."))
		if s == "" || strings.Contains(s, "/") || strings.Contains(s, "*") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// builtinRules is a tiny fallback set used only when etc/dpi_rules.d/ is
// missing or unusable. The real curated rule library ships as data/dpi_rules.d/.
var builtinRules = []l3Rule{
	{ID: "youtube", Name: "YouTube", Category: "video", Suffixes: []string{"youtube.com", "googlevideo.com", "ytimg.com"}},
	{ID: "bilibili", Name: "哔哩哔哩", Category: "video", Suffixes: []string{"bilibili.com", "bilivideo.com", "biliapi.net", "biliapi.com"}},
	{ID: "mihoyo", Name: "米哈游 / HoYoverse", Category: "game", Suffixes: []string{"mihoyo.com", "mhystatic.com", "hoyoverse.com", "hoyolab.com", "genshinimpact.com", "honkaiimpact3.com", "bhsr.com"}},
	{ID: "netease_game", Name: "网易游戏", Category: "game", Suffixes: []string{"netease.com", "163.com", "126.net", "easebar.com", "gameyw.netease.com"}},
	{ID: "tencent_game", Name: "腾讯游戏", Category: "game", Suffixes: []string{"tencentgames.com", "iegcom.com", "myapp.com"}},
	{ID: "huawei", Name: "华为系统服务", Category: "system", Suffixes: []string{"huawei.com", "hicloud.com", "dbankcloud.cn", "dbankcdn.com", "dbankcdn.cn"}},
	{ID: "douyin", Name: "抖音", Category: "video", Priority: PrioritySpecific, Suffixes: []string{"douyin.com", "douyinpic.com", "amemv.com"}},
	{ID: "bytedance_group", Name: "字节系服务", Category: "social", Priority: PriorityFallback, Suffixes: []string{"bytedance.com", "byteimg.com"}},
	{ID: "wechat", Name: "微信/腾讯", Category: "social", Suffixes: []string{"weixin.qq.com", "wechat.com", "qpic.cn", "gtimg.cn", "qq.com"}},
	{ID: "apple", Name: "Apple 服务", Category: "system", Suffixes: []string{"apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com"}},
	{ID: "google", Name: "Google 服务", Category: "system", Suffixes: []string{"google.com", "gstatic.com", "googleapis.com", "googleusercontent.com"}},
}

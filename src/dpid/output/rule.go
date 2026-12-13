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
// 99-user-custom.json can reliably override curated rules. A single bad
// subset file is skipped with a WARN log instead of killing the whole load.

package output

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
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
	// rc30.12.31 (TASK-a Stage 2): per-subset file size cap. A bad subset
	// gets skipped with WARN; cap protects against runaway file growth.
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
	Net   *net.IPNet
	Proto matchProto
	Ports []uint16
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
	ParentRuleID string `json:"_parent_rule_id"`
	userCustom   bool
}

type externalMatcher struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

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
	if len(raw) == 0 || len(raw) > externalRulesSubsetMaxBytes {
		return errors.New("规则文件必须非空且不超过 1 MiB")
	}
	var subset externalRuleFile
	if err := json.Unmarshal(raw, &subset); err != nil {
		return fmt.Errorf("规则格式无效: %w", err)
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

func readRuleSubset(path string) ([]byte, error) {
	return readBoundedRule(path, externalRulesSubsetMaxBytes)
}

func readBoundedRule(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("需要不超过 %d 字节的普通规则文件", limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("规则文件超过 %d 字节", limit)
	}
	return data, err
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
	digest     uint64
	refreshAt  time.Time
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
	next := &ruleSnapshot{generation: gen, refreshAt: now.Add(ruleRefreshEvery)}
	if !src.loadFromDir(prev, next) {
		next.loadedRules = fallbackRules
	}
	src.current.Store(next)
	return next.loadedRules
}

func (src *ruleSource) loadFromDir(prev, next *ruleSnapshot) bool {
	st, err := os.Lstat(src.dir)
	if err != nil || !st.IsDir() {
		return false
	}
	files, err := filepath.Glob(filepath.Join(src.dir, "*.json"))
	if err != nil || len(files) == 0 {
		return false
	}
	// Filename prefix (00- .. 99-) controls merge precedence. sort.Strings
	// gives lexicographic order which matches the proposal's intent
	// (00-core-meta first, 99-user-custom last so user overrides win).
	// 显式分层排序: 00..98 内置规则 < _imported.json < _auto_expanded/_auto_promoted < 99-user-custom.json
	// 修复 '_' (ASCII 0x5F) 排在 '9' (0x39) 之后导致外部导入规则覆盖 99-user-custom 用户自定义规则的问题。
	ruleFileOrder := func(p string) (int, string) {
		b := filepath.Base(p)
		switch {
		case strings.HasPrefix(b, "99-"):
			return 4, b
		case b == "_auto_promoted.json" || b == "_auto_expanded.json":
			return 3, b
		case strings.HasPrefix(b, "_"):
			return 2, b
		default:
			return 1, b
		}
	}
	sort.Slice(files, func(i, j int) bool {
		ti, bi := ruleFileOrder(files[i])
		tj, bj := ruleFileOrder(files[j])
		if ti != tj {
			return ti < tj
		}
		return bi < bj
	})

	// Pass 1: stat + FNV-1a 结构摘要(含文件数、文件名、大小、纳秒 mtime, 彻底修复删空文件或 mtime 遮蔽漏检)。
	var (
		aggrDigest uint64 = 14695981039346656037
		readable          = make([]string, 0, len(files))
	)
	mixU64 := func(v uint64) {
		aggrDigest ^= v
		aggrDigest *= 1099511628211
	}
	for _, f := range files {
		fst, err := os.Lstat(f)
		if err != nil {
			log.Printf("WARN dpi_rules.d: stat %s err=%v (skipping subset)", f, err)
			continue
		}
		if !fst.Mode().IsRegular() {
			continue
		}
		mt := fst.ModTime().UnixNano()
		// 有些安装器保留 mtime。同尺寸的原子替换仍有新 inode。
		if st, ok := fst.Sys().(*syscall.Stat_t); ok {
			mixU64(uint64(st.Ino))
		}
		for _, ch := range []byte(filepath.Base(f)) {
			mixU64(uint64(ch))
		}
		mixU64(uint64(mt))
		mixU64(uint64(fst.Size()))
		if fst.Size() > externalRulesSubsetMaxBytes {
			log.Printf("WARN dpi_rules.d: skip oversized %s (%d bytes > cap %d)",
				f, fst.Size(), externalRulesSubsetMaxBytes)
			continue
		}
		readable = append(readable, f)
	}
	mixU64(uint64(len(readable)))

	next.digest = aggrDigest
	if prev != nil && prev.generation == next.generation && prev.digest == aggrDigest && prev.seq != fallbackRules.seq {
		next.loadedRules = prev.loadedRules
		return true
	}

	// Pass 2: read+parse, cache miss only.
	var (
		versionParts = make([]string, 0, len(readable))
		allRules     = make([]externalRule, 0, 256)
		usableFiles  int
	)
	for _, f := range readable {
		b, err := readRuleSubset(f)
		if err != nil || len(b) == 0 {
			next.digest = 0 // 权限或 I/O 暂时失败，下一次刷新继续尝试。
			log.Printf("WARN dpi_rules.d: read %s err=%v (skipping subset)", f, err)
			continue
		}
		var sub externalRuleFile
		if err := json.Unmarshal(b, &sub); err != nil {
			log.Printf("WARN dpi_rules.d: parse %s err=%v (skipping subset, other subsets still load)", f, err)
			continue
		}
		if v := strings.TrimSpace(sub.RulesVersion); v != "" {
			versionParts = append(versionParts, v)
		}
		if strings.HasPrefix(filepath.Base(f), "99-") {
			for i := range sub.Rules {
				sub.Rules[i].userCustom = true
			}
		}
		allRules = append(allRules, sub.Rules...)
		usableFiles++
	}

	// 暂时不可读或全空时使用内置规则，下次刷新仍可自动恢复。
	if usableFiles == 0 || len(allRules) == 0 {
		return false
	}

	compiled := compileExternalRules(allRules)
	if len(compiled) == 0 {
		return false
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

	version := "external-d:" + strings.Join(versionParts, ",")
	if len(versionParts) == 0 {
		version = "external-d:" // unnamed subsets
	}
	next.loadedRules = indexedRules(version, merged)
	return true
}

// compileExternalRules turns the loose external schema into compiled l3Rule.
// Invalid rules are silently dropped so a typo doesn't kill the whole load.
func compileExternalRules(in []externalRule) []l3Rule {
	out := make([]l3Rule, 0, len(in))
	for _, r := range in {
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

		// Suffixes: from .Suffixes, .Domains, and legacy .Matchers entries.
		suffixes := normalizeSuffixList(r.Suffixes)
		suffixes = append(suffixes, normalizeSuffixList(r.Domains)...)
		var exact []string
		for _, m := range r.Matchers {
			switch strings.ToLower(strings.TrimSpace(m.Type)) {
			case "exact_domain":
				exact = append(exact, normalizeSuffixList([]string{m.Value})...)
			case "domain_suffix", "sni_suffix", "suffix", "domain":
				suffixes = append(suffixes, normalizeSuffixList([]string{m.Value})...)
			}
		}
		suffixes = uniqueStrings(suffixes)

		ipms := compileIPMatchers(r.IPMatchers, false)
		ipv6ms := compileIPMatchers(r.IPv6Matchers, true)
		subs := compileSubCategories(r.SubCategories)

		if len(suffixes) == 0 && len(exact) == 0 && len(ipms) == 0 && len(ipv6ms) == 0 {
			continue
		}

		verified := r.GroundTruth != nil && r.GroundTruth.Verified
		rule := l3Rule{
			ID:            id,
			Name:          name,
			Category:      cat,
			Priority:      priorityFromString(r.Priority),
			Suffixes:      suffixes,
			ExactDomains:  uniqueStrings(exact),
			IPMatchers:    ipms,
			IPv6Matchers:  ipv6ms,
			SubCategories: subs,
			Verified:      verified,
			noApp:         r.NoApp || r.NoUserApp,
			parentID:      normalizeRuleID(r.ParentRuleID),
			userCustom:    r.userCustom,
		}
		out = append(out, rule)
		// v5.27: 原来在这里按「编译出的原始条数」截到 1024, 挂靠的子规则
		// (自动扩展每个子域名一条)会把排在后面的真正应用规则挤掉。改为
		// 先去重、挂靠, 再对剩下的独立规则截断(见函数末尾)。这里只留一个
		// 宽松的防失控上限。
		if len(out) >= maxRawExternalRules {
			break
		}
	}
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
	out = attachChildRules(out)
	if len(out) > maxCompiledRules {
		out = capCompiledRules(out, maxCompiledRules)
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
func attachChildRules(in []l3Rule) []l3Rule {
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

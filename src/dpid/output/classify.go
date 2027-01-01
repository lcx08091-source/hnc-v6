// Package output - classify.go: rule lookup hot-path.
//
// Three classifiers, all returning (matched l3Rule, ok).
// Priority semantics:
//   - PrioritySpecific rules always win over PriorityFallback.
//   - Within the same priority bucket, suffix matching uses longest-suffix-wins;
//     IP matching uses first-hit-wins.
//
// rc20.1 only had classifyHost(suffix); rc29 adds classifyFlowIP and
// classifyFlowIPv6 driven by ip_matchers/ipv6_matchers.

package output

import (
	"net"
	"strings"
	"sync/atomic"
)

// classifyHost looks up a DNS qname or TLS SNI string against rule suffixes.
// Returns the longest-matching suffix in the highest priority bucket.
//
// v5.13: 由"每次线性扫全部规则的全部后缀"改为后缀索引查找(见 hostIndex)。
// 语义与旧实现(classifyHostLinear, 仅测试保留)逐条等价:
//   - PrioritySpecific 优先于 PriorityFallback;
//   - 同优先级最长后缀胜出;
//   - 同一后缀被多条规则声明时, 规则列表中靠前的胜出(旧实现 len > bestLen
//     严格大于, 先到先得)。
func classifyHost(host string) (l3Rule, bool) {
	return loadL3Rules().classifyHost(host)
}

func (lr loadedRules) classifyHost(host string) (l3Rule, bool) {
	host = normalizeName(host)
	if host == "" {
		return l3Rule{}, false
	}
	idx := hostIndexFor(lr)
	if i, key, ok := idx.matchDomain(host, true); ok {
		r := lr.rules[i]
		return r.forMatcher(r.domainOrigins[key], lr.seq), true
	}
	return l3Rule{}, false
}

// hostIndex 是规则后缀的倒排索引: 规范化后缀 → 各优先级下声明该后缀的
// 第一条规则下标。查找时对 host 自身及每个 "." 之后的尾串(从长到短)查
// map, 第一个命中的即最长后缀 —— 与 host == suf || HasSuffix(host, "."+suf)
// 完全同构(后者成立当且仅当 suf 等于 host 在某个 '.' 之后的尾串)。
type hostIndex struct {
	rulesSeq uint64
	rulesLen int
	byExact  map[string][2]int32
	ipv4     []int
	ipv6     []int
	bySuffix map[string][2]int32 // [PrioritySpecific, PriorityFallback] → 规则下标, -1 = 无
}

var hostIndexCache atomic.Pointer[hostIndex]

// hostIndexFor 使用单调递增序号 lr.seq 判断规则是否重载（根治切片底层数组复用的 ABA 漏重建漏洞）。
func hostIndexFor(lr loadedRules) *hostIndex {
	if lr.index != nil {
		return lr.index
	}
	if cur := hostIndexCache.Load(); cur != nil && cur.rulesSeq != 0 && cur.rulesSeq == lr.seq && cur.rulesLen == len(lr.rules) {
		return cur
	}
	idx := buildHostIndex(lr.rules, lr.seq)
	hostIndexCache.Store(idx)
	return idx
}

func buildHostIndex(rules []l3Rule, seq uint64) *hostIndex {
	idx := &hostIndex{rulesSeq: seq, rulesLen: len(rules), bySuffix: make(map[string][2]int32, 1024)}
	add := func(table map[string][2]int32, names []string, i int) {
		pri := rules[i].Priority
		for _, v := range names {
			suf := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "."))
			if suf == "" {
				continue
			}
			slot, ok := table[suf]
			if !ok {
				slot = [2]int32{-1, -1}
			}
			if slot[pri] < 0 || (rules[i].userCustom && !rules[slot[pri]].userCustom) {
				slot[pri] = int32(i)
			}
			table[suf] = slot
		}
	}
	// 域名和 IP 使用同一优先级。仅扫描含对应地址族匹配器的规则，
	// 避免让数百条纯域名规则参与每次流量归属。
	for _, pri := range []PriorityClass{PrioritySpecific, PriorityFallback} {
		for _, custom := range []bool{true, false} {
			for i := range rules {
				r := &rules[i]
				if r.Priority != pri || r.userCustom != custom {
					continue
				}
				if len(r.IPMatchers) > 0 {
					idx.ipv4 = append(idx.ipv4, i)
				}
				if len(r.IPv6Matchers) > 0 {
					idx.ipv6 = append(idx.ipv6, i)
				}
				add(idx.bySuffix, r.Suffixes, i)
				if len(r.ExactDomains) > 0 {
					if idx.byExact == nil {
						idx.byExact = make(map[string][2]int32)
					}
					add(idx.byExact, r.ExactDomains, i)
				}
			}
		}
	}
	// 等长同优先级时精确域名优先；用户后缀仍可覆盖非用户的同名精确规则。
	for name, exact := range idx.byExact {
		suf, ok := idx.bySuffix[name]
		if !ok {
			continue
		}
		for pri, i := range exact {
			if i >= 0 && suf[pri] >= 0 && rules[suf[pri]].userCustom && !rules[i].userCustom {
				exact[pri] = -1 // 继续走同名用户后缀，保留它的实际来源
			}
		}
		idx.byExact[name] = exact
	}
	return idx
}

// lookup 返回命中规则下标。先在 Specific 桶里找最长后缀, 找不到再找 Fallback。
func (idx *hostIndex) lookup(host string) (int, bool) {
	i, _, ok := idx.matchDomain(host, true)
	return i, ok
}

// 构造子域的归属时忽略同名精确项，其余优先级与实时分类完全一致。
func (idx *hostIndex) matchDomain(host string, allowExact bool) (int, domainMatcherKey, bool) {
	for pri := 0; pri < 2; pri++ {
		if allowExact {
			if slot, ok := idx.byExact[host]; ok && slot[pri] >= 0 {
				return int(slot[pri]), domainMatcherKey{domain: host, exact: true}, true
			}
		}
		for tail := host; tail != ""; {
			if slot, ok := idx.bySuffix[tail]; ok && slot[pri] >= 0 {
				return int(slot[pri]), domainMatcherKey{domain: tail}, true
			}
			_, tail, _ = strings.Cut(tail, ".")
		}
	}
	return -1, domainMatcherKey{}, false
}

// classifyFlowIP looks up an IPv4 endpoint against rule ip_matchers.
// remoteIP is the non-client side of the flow (server). proto/port describe
// the L4 tuple; pass protoAny / 0 if unknown.
func classifyFlowIP(remoteIP net.IP, proto matchProto, port uint16) (l3Rule, bool) {
	if remoteIP == nil {
		return l3Rule{}, false
	}
	v4 := remoteIP.To4()
	if v4 == nil {
		return l3Rule{}, false
	}
	return loadL3Rules().classifyIP(v4, proto, port, false)
}

// classifyFlowIPv6 looks up an IPv6 endpoint against rule ipv6_matchers.
func classifyFlowIPv6(remoteIP net.IP, proto matchProto, port uint16) (l3Rule, bool) {
	if remoteIP == nil {
		return l3Rule{}, false
	}
	if remoteIP.To4() != nil {
		return l3Rule{}, false // it's actually v4
	}
	return loadL3Rules().classifyIP(remoteIP, proto, port, true)
}

func (lr loadedRules) classifyIP(addr net.IP, proto matchProto, port uint16, v6 bool) (l3Rule, bool) {
	index := hostIndexFor(lr)
	ids := index.ipv4
	if v6 {
		ids = index.ipv6
	}
	for _, i := range ids {
		r := &lr.rules[i]
		matchers := r.IPMatchers
		if v6 {
			matchers = r.IPv6Matchers
		}
		for j := range matchers {
			if matchers[j].matches(addr, proto, port) {
				return r.forMatcher(matchers[j].origin, lr.seq), true
			}
		}
	}
	return l3Rule{}, false
}

// classifySubCategory checks if a parent rule has a sub-category that fires
// on the given flow telemetry. Returns the sub-category key (e.g. "voice_call")
// and true if a behavioural detector matched.
//
// pps is the observed packets-per-second on this flow (caller measures it).
// proto/port describe the flow; remoteIP is the server side.
func classifySubCategory(r l3Rule, remoteIP net.IP, proto matchProto, port uint16, pps float64) (string, string, bool) {
	if len(r.SubCategories) == 0 {
		return "", "", false
	}
	for _, sc := range r.SubCategories {
		if sc.DetectIP == nil || sc.DetectPort == 0 || sc.DetectPPSMin <= 0 {
			continue
		}
		if !sc.DetectIP.Contains(remoteIP) {
			continue
		}
		if sc.DetectPort != port {
			continue
		}
		if sc.DetectProto != protoAny && !protoCompatible(sc.DetectProto, proto) {
			continue
		}
		if pps < sc.DetectPPSMin {
			continue
		}
		cat := sc.Category
		if cat == "" {
			cat = r.Category
		}
		return sc.Key, cat, true
	}
	return "", "", false
}

// LookupHostClass v5.29 T4: dpid_replay 的分类导出(与在机 bumpLabel /
// self_attrib 用的同一 classifyHost, 不复制逻辑)。hit=false = 没规则文件
// (开发机)或不匹配。
func LookupHostClass(host string) (class string, hit bool) {
	r, ok := classifyHost(host)
	if !ok {
		return "", false
	}
	return r.Category, true
}

package main

import (
	"os"
	"strings"
)

// dataplane_firewall_result.go — HNC-01 / HNC-02 共用的防火墙结果与规则解析层。
//
// 背景(交接清单 HNC-01): 整包失败时 pipeRestoreTablesIsolated 分别返回 mangleOK / filterOK / anyOK,
// 设备写入路径只看 anyOK —— 打标表成功而过滤表失败时, 拉黑仍会返回 blacklisted。
// 这里把「每个协议栈 × 每张表」的结论做成结构化结果, 并按操作判定必需步骤:
//   - 拉黑 / 解封看 filter; 依赖打标的限速看 mangle;
//   - 区分「确认未启用的协议栈」「状态未知」「已启用但执行失败」;
//   - 双栈部分成功时保留成功侧的保护, 报告未完成的方向, 由调用方安排有界补偿。
//
// 本文件不带构建标签: Linux / Android 真实现与 !linux 编译桩共用同一套判定。

const (
	fwChainCtrl = "HNC_CTRL"

	// fwStackEnabled / fwStackDisabled / fwStackUnknown: IPv6 协议栈状态。
	fwStackEnabled  = "enabled"
	fwStackDisabled = "disabled" // 确认未启用(内核关闭或根本没有 IPv6)
	fwStackUnknown  = "unknown"  // 读不到, 不能当正常也不能当已启用
)

// fwTableState 单个表在单个协议栈上的结论。
type fwTableState struct {
	State  string // actionStep* 常量
	Detail string
}

func fwState(state, detail string) fwTableState { return fwTableState{State: state, Detail: detail} }

// fwCommitResult 一次双栈防火墙提交的结构化结果。
type fwCommitResult struct {
	V4Mangle fwTableState
	V4Filter fwTableState
	V6Mangle fwTableState
	V6Filter fwTableState
	// V6Stack: 该协议栈是否需要保护(确认未启用 → 不需要)。
	V6Stack string
	// V6Skip: 非空表示确认 v6 侧不适用(原因), 例如热点接口没有 IPv6 地址。
	V6Skip string
	// Attempts: 实际提交次数(含 REJECT→DROP 降级与分表重试)。
	Attempts int
}

func (r fwCommitResult) steps() map[string]string {
	return map[string]string{
		"v4_mangle": r.V4Mangle.State,
		"v4_filter": r.V4Filter.State,
		"v6_mangle": r.V6Mangle.State,
		"v6_filter": r.V6Filter.State,
	}
}

// v6Required 只有 IPv6 协议栈确认已启用(或状态未知)时, v6 侧才算必需步骤。
func (r fwCommitResult) v6Required() bool { return r.V6Stack != fwStackDisabled && r.V6Skip == "" }

// fwStateSatisfied: applied / not_applicable 视为满足; failed / unsupported / unknown 不满足。
func fwStateSatisfied(state string) bool {
	return state == actionStepApplied || state == actionStepNotApplicable
}

// missingRequired 返回本次操作必需但未生效的步骤(HNC-01: 拉黑看 filter, 打标限速看 mangle)。
func (r fwCommitResult) missingRequired(needMark, needBlock bool) []string {
	var out []string
	if needMark {
		if !fwStateSatisfied(r.V4Mangle.State) {
			out = append(out, "v4_mangle")
		}
		if r.v6Required() && !fwStateSatisfied(r.V6Mangle.State) {
			out = append(out, "v6_mangle")
		}
	}
	if needBlock {
		if !fwStateSatisfied(r.V4Filter.State) {
			out = append(out, "v4_filter")
		}
		if r.v6Required() && !fwStateSatisfied(r.V6Filter.State) {
			out = append(out, "v6_filter")
		}
	}
	return out
}

// requiredOK 本次操作所需步骤是否全部生效(不是 anyOK, 也不是两个布尔相与)。
func (r fwCommitResult) requiredOK(needMark, needBlock bool) bool {
	return len(r.missingRequired(needMark, needBlock)) == 0
}

// anyRequiredApplied 至少一个必需步骤真的已经生效(双栈部分成功时保留成功侧的保护)。
func (r fwCommitResult) anyRequiredApplied(needMark, needBlock bool) bool {
	if needMark && r.V4Mangle.State == actionStepApplied {
		return true
	}
	if needBlock && r.V4Filter.State == actionStepApplied {
		return true
	}
	if needMark && r.v6Required() && r.V6Mangle.State == actionStepApplied {
		return true
	}
	if needBlock && r.v6Required() && r.V6Filter.State == actionStepApplied {
		return true
	}
	return false
}

// errFor 兼容旧签名: 必需步骤未生效时返回错误(调用方据此回滚 / 回退 Shell)。
func (r fwCommitResult) errFor(needMark, needBlock bool) error {
	missing := r.missingRequired(needMark, needBlock)
	if len(missing) == 0 {
		return nil
	}
	detail := make([]string, 0, len(missing))
	for _, k := range missing {
		switch k {
		case "v4_mangle":
			detail = append(detail, "v4_mangle="+r.V4Mangle.State+fwtDetail(r.V4Mangle.Detail))
		case "v4_filter":
			detail = append(detail, "v4_filter="+r.V4Filter.State+fwtDetail(r.V4Filter.Detail))
		case "v6_mangle":
			detail = append(detail, "v6_mangle="+r.V6Mangle.State+fwtDetail(r.V6Mangle.Detail))
		case "v6_filter":
			detail = append(detail, "v6_filter="+r.V6Filter.State+fwtDetail(r.V6Filter.Detail))
		}
	}
	return &fwCommitError{Missing: missing, Detail: strings.Join(detail, "; ")}
}

func fwtDetail(d string) string {
	if d == "" {
		return ""
	}
	return "(" + d + ")"
}

// fwCommitError 必需步骤未生效(区别于「整包一次都没提交成功」)。
type fwCommitError struct {
	Missing []string
	Detail  string
}

func (e *fwCommitError) Error() string {
	return "firewall required steps not applied: " + e.Detail
}

// blNativeResult 黑名单原生写入的结构化结果(HNC-01)。
type blNativeResult struct {
	OK         bool // 本次操作所需步骤全部生效
	Commit     fwCommitResult
	Missing    []string // 未生效的必需步骤
	Partial    bool     // 部分生效(保留成功侧, 由调用方回报 + 补偿)
	RolledBack bool     // 必需步骤一个都没生效 → 持久化状态已回滚
}

// ── IPv6 协议栈状态 ───────────────────────────────────────────────────────

var ipv6StackStateFn = detectIPv6StackState

// detectIPv6StackState 区分「确认未启用 / 状态未知 / 已启用」。
func detectIPv6StackState() string {
	if b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6"); err == nil {
		if strings.TrimSpace(string(b)) == "1" {
			return fwStackDisabled
		}
		return fwStackEnabled
	}
	if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
		return fwStackEnabled
	}
	if _, err := os.Stat("/proc/sys/net/ipv6"); err == nil {
		return fwStackEnabled
	}
	if _, err := os.Stat("/proc"); err == nil {
		// /proc 可读但既没有 ipv6 sysctl 也没有 if_inet6: 内核没有 IPv6 支持
		return fwStackDisabled
	}
	return fwStackUnknown
}

// ── iptables -S 规则行解析(HNC-01 读回核验 / HNC-02 核验共用) ──────────────

// fwRule 一条解析后的规则行。
type fwRule struct {
	chain  string
	target string
	mac    string
	fields []string // 去掉注释内容后的匹配字段(注释里的 MAC / -p 不能当匹配条件)
}

// splitFWFields 按空白切分, 但双引号内的内容(例如 --comment "...")保持成一个字段,
// 这样注释里出现的 MAC / -j 不会被误当成真实匹配条件。
func splitFWFields(line string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case (c == ' ' || c == '\t') && !inQuote:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// parseFWRuleLine 解析 `-A CHAIN ... -j TARGET` 形式的规则行。
func parseFWRuleLine(line string) (fwRule, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return fwRule{}, false
	}
	fields := splitFWFields(line)
	if len(fields) < 2 {
		return fwRule{}, false
	}
	switch fields[0] {
	case "-A", "-I", "-N":
	default:
		return fwRule{}, false
	}
	r := fwRule{chain: fields[1]}
	match := make([]string, 0, len(fields))
	for i := 2; i < len(fields); i++ {
		f := fields[i]
		// --comment 之后的字段是注释内容, 不能当成匹配条件(注释里出现的 MAC / -p 都不算)
		if f == "--comment" || (f == "-m" && i+1 < len(fields) && fields[i+1] == "comment") {
			i++
			continue
		}
		match = append(match, f)
		// `! --mac-source X` 是「排除该 MAC」, 不能当成匹配该 MAC
		negated := i > 2 && fields[i-1] == "!"
		switch {
		case f == "-j" || f == "--jump":
			if i+1 < len(fields) {
				r.target = strings.ToUpper(fields[i+1])
				i++
				match = append(match, fields[i])
			}
		case f == "--mac-source":
			if i+1 < len(fields) {
				if !negated {
					r.mac = strings.ToLower(fields[i+1])
				}
				i++
				match = append(match, fields[i])
			}
		case strings.HasPrefix(f, "--mac-source="):
			if !negated {
				r.mac = strings.ToLower(strings.TrimPrefix(f, "--mac-source="))
			}
		}
	}
	r.fields = match
	return r, true
}

// fwRuleRestricted 规则是否被协议 / 地址 / 端口限定(不是全量阻断)。
// fields 必须是 parseFWRuleLine 去掉注释内容后的匹配字段。
func fwRuleRestricted(fields []string) bool {
	for _, f := range fields {
		switch f {
		case "-p", "--protocol", "-s", "--source", "-d", "--destination",
			"--dport", "--sport", "--dports", "--sports", "!", "--ctstate", "--state", "--mark", "--match-set", "--limit", "--tcp-flags", "--icmp-type", "--icmpv6-type":
			return true
		}
	}
	return false
}

// fwBlockVerdict 单个协议栈上「某 MAC 是否被有效全量阻断」的核验结论。
type fwBlockVerdict struct {
	ChainPresent bool   // HNC_CTRL 链存在
	ChainHooked  bool   // 存在从 FORWARD 可达的挂接路径(热点转发流量才会经过 HNC_CTRL)
	HookChain    string // 实际挂接它的父链
	// HookOnlyNonForward: 有 -j HNC_CTRL, 但挂接点不在转发路径上(INPUT/OUTPUT 或未挂接的子链)。
	HookOnlyNonForward bool
	FullBlock          bool // 存在未限定协议/地址/端口的 DROP/REJECT
	PartialBlock       bool // 只有受限的阻断(如只封 tcp / 只封 443)
	AcceptOnly         bool // 该 MAC 在 HNC_CTRL 里只有 ACCEPT
	OtherChain         bool // 该 MAC 只出现在其他链
}

// Effective 只有「链存在 + 已挂接 + 有全量阻断规则」才算真正生效。
func (v fwBlockVerdict) Effective() bool {
	return v.ChainPresent && v.ChainHooked && v.FullBlock
}

func (v fwBlockVerdict) State() string {
	switch {
	case v.Effective():
		return actionStepVerified
	case v.PartialBlock && v.ChainPresent:
		return actionStepPartial
	default:
		return actionStepFailed
	}
}

// fwBlockWhy 把「未形成有效全量阻断」的原因说清楚(核验 UI / 修复建议用)。
func fwBlockWhy(v fwBlockVerdict) string {
	switch {
	case !v.ChainPresent:
		return "filter 表里没有 HNC_CTRL 链（只有默认链）"
	case !v.ChainHooked && v.HookOnlyNonForward:
		return "HNC_CTRL 只被挂接在非转发路径上（INPUT/OUTPUT 或未挂接的子链），热点转发流量不会经过"
	case !v.ChainHooked:
		return "HNC_CTRL 链存在但没有任何挂接路径（缺 -j HNC_CTRL），规则不会生效"
	case v.PartialBlock:
		return "HNC_CTRL 里该 MAC 只有限定协议/地址/端口的阻断，不是全量阻断"
	case v.AcceptOnly:
		return "HNC_CTRL 里该 MAC 只有 ACCEPT 规则，没有阻断规则"
	case v.OtherChain:
		return "该 MAC 只出现在其他链，没有进入 HNC_CTRL 阻断"
	default:
		return "HNC_CTRL 链缺少该 MAC 的全量阻断规则"
	}
}

// parseFWBlockVerdict 解析 `iptables -t filter -S` 全文。
// mac 大小写不敏感; 注释里的 MAC、其他链里的 MAC、只有 ACCEPT 的规则都不算阻断;
// 挂接必须落在转发路径上(FORWARD 可达), 只挂在 INPUT/OUTPUT 的链不会拦到热点转发流量。
func parseFWBlockVerdict(dump, mac string) fwBlockVerdict {
	mac = strings.ToLower(strings.TrimSpace(mac))
	var v fwBlockVerdict
	edges := make(map[string][]string)
	fullEdges := make(map[string][]string)
	hookedAnywhere := false
	for _, line := range strings.Split(dump, "\n") {
		r, ok := parseFWRuleLine(line)
		if !ok {
			continue
		}
		parent := strings.ToUpper(r.chain)
		if r.target != "" && parent != r.target {
			edges[parent] = append(edges[parent], r.target)
			if !fwRuleRestricted(r.fields) && (r.mac == "" || r.mac == mac) {
				fullEdges[parent] = append(fullEdges[parent], r.target)
			}
		}
		if strings.EqualFold(r.chain, fwChainCtrl) {
			v.ChainPresent = true
			if r.mac != "" && r.mac == mac {
				switch r.target {
				case "DROP", "REJECT":
					if fwRuleRestricted(r.fields) {
						v.PartialBlock = true
					} else {
						v.FullBlock = true
					}
				case "ACCEPT":
					v.AcceptOnly = true
				}
			}
			continue
		}
		if r.target == strings.ToUpper(fwChainCtrl) {
			hookedAnywhere = true
			if v.HookChain == "" {
				v.HookChain = r.chain
			}
		}
		if r.mac != "" && r.mac == mac {
			v.OtherChain = true
		}
	}
	v.ChainHooked, v.HookChain = fwForwardHook(edges, fwChainCtrl, v.HookChain)
	v.HookOnlyNonForward = hookedAnywhere && !v.ChainHooked
	if v.ChainHooked && v.FullBlock {
		if full, _ := fwForwardHook(fullEdges, fwChainCtrl, ""); !full {
			v.FullBlock, v.PartialBlock = false, true
		}
	}
	return v
}

// fwForwardHook 判断 target 能否从 FORWARD 沿 -j 跳转到达(热点设备流量走转发路径)。
// 返回是否可达, 以及直接挂接它的父链名; 不可达时保留 fallbackHook 供诊断展示。
func fwForwardHook(edges map[string][]string, target, fallbackHook string) (bool, string) {
	want := strings.ToUpper(target)
	seen := map[string]bool{"FORWARD": true}
	queue := []string{"FORWARD"}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range edges[cur] {
			if nxt == want {
				return true, cur
			}
			if !seen[nxt] {
				seen[nxt] = true
				queue = append(queue, nxt)
			}
		}
	}
	return false, fallbackHook
}

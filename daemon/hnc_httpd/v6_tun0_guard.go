package main

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
)

const v6Tun0LocalChainName = "HNC_TUN_LOCAL"

var tun0Hooks = []struct{ parent, name string }{{"FORWARD", v6Tun0GuardChainName}, {"PREROUTING", v6Tun0LocalChainName}}

type tun0Chain struct {
	exists, linked, legacyPre bool
	rules                     []string
}
type tun0Table map[string]*tun0Chain

func tun0ChainName(name string) bool {
	return name == v6Tun0GuardChainName || name == v6Tun0LocalChainName
}

// iptables -S 可能插入 -m tcp、重排 -i/-d、调整 TCP flags 的顺序。
// 除这些等价表示外，额外条件、其他目标与 mark 一概不采信。
func canonicalTun0Rule(line string) (string, error) {
	invalid := errors.New("tun0: unexpected rule, preserving mangle table")
	if strings.ContainsAny(line, "\r\n\x00") {
		return "", invalid
	}
	line = strings.Replace(line, "-p tcp -m tcp ", "-p tcp ", 1)
	line = strings.Replace(line, "--tcp-flags RST,SYN SYN", "--tcp-flags SYN,RST SYN", 1)
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "-A" || !tun0ChainName(f[1]) {
		return "", invalid
	}
	if len(f) == 14 && f[1] == v6Tun0GuardChainName && f[2] == "-i" && f[4] == "-o" &&
		isValidHotspotIfaceName(f[3]) && isValidHotspotIfaceName(f[5]) && isVPNIface(f[3]) != isVPNIface(f[5]) &&
		strings.Join(f[6:], " ") == "-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" {
		return strings.Join(f, " "), nil
	}
	if len(f) == 8 && f[6] == "-j" && f[7] == "ACCEPT" {
		if f[2] == "-d" && f[4] == "-i" {
			f[2], f[3], f[4], f[5] = "-i", f[5], "-d", f[3]
		}
		addr := strings.TrimSuffix(f[5], "/32")
		if f[2] == "-i" && f[4] == "-d" && isValidHotspotIfaceName(f[3]) && !isVPNIface(f[3]) && v6IsPrivateIPv4(net.ParseIP(addr)) && validStrictIPv4(addr) {
			f[5] = addr + "/32"
			return strings.Join(f, " "), nil
		}
	}
	return "", invalid
}

func parseTun0Table(out string) (tun0Table, error) {
	view := tun0Table{v6Tun0GuardChainName: {}, v6Tun0LocalChainName: {}}
	policies := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 2 {
			return nil, errors.New("tun0: malformed mangle snapshot")
		}
		switch f[0] {
		case "-P":
			if len(f) == 3 && (f[2] == "ACCEPT" || f[2] == "DROP") {
				policies[f[1]] = true
			}
		case "-N":
			if c := view[f[1]]; c != nil {
				if len(f) != 2 || c.exists {
					return nil, errors.New("tun0: ambiguous chain declaration")
				}
				c.exists = true
			}
		case "-A":
			if c := view[f[1]]; c != nil {
				normalized, e := canonicalTun0Rule(line)
				if e != nil {
					return nil, e
				}
				c.rules = append(c.rules, normalized)
				continue
			}
			for i := 2; i+1 < len(f); i++ {
				c := view[f[i+1]]
				if (f[i] != "-j" && f[i] != "-g") || c == nil {
					continue
				}
				if len(f) != 4 || f[i] != "-j" {
					return nil, errors.New("tun0: conditional or external hook")
				}
				if f[1] == "PREROUTING" && f[3] == v6Tun0GuardChainName && !c.legacyPre {
					c.legacyPre = true
					continue
				}
				if c.linked || !(f[1] == "FORWARD" && f[3] == v6Tun0GuardChainName || f[1] == "PREROUTING" && f[3] == v6Tun0LocalChainName) {
					return nil, errors.New("tun0: duplicate or unknown mangle hook")
				}
				c.linked = true
			}
		default:
			return nil, errors.New("tun0: malformed iptables -S output")
		}
	}
	if !policies["FORWARD"] || !policies["PREROUTING"] {
		return nil, errors.New("tun0: incomplete mangle snapshot")
	}
	for _, c := range view {
		if !c.exists && (c.linked || c.legacyPre || len(c.rules) > 0) {
			return nil, errors.New("tun0: missing chain declaration")
		}
	}
	return view, nil
}

func tun0Ipt(args ...string) error {
	if v6ExecTun0IptCmdFn == nil {
		return errors.New("tun0: iptables unavailable")
	}
	out, e := v6ExecTun0IptCmdFn(append([]string{"-t", "mangle"}, args...)...)
	if e != nil {
		return fmt.Errorf("tun0: iptables %s: %w (%s)", args[0], e, out)
	}
	return nil
}
func readTun0Table() (tun0Table, error) {
	if v6ExecTun0IptCmdFn == nil {
		return nil, errors.New("tun0: iptables unavailable")
	}
	raw, e := v6ExecTun0IptCmdFn("-t", "mangle", "-S")
	if e != nil {
		return nil, fmt.Errorf("tun0: inspect mangle: %w", e)
	}
	return parseTun0Table(raw)
}

// 6.1.x 没有归属台账。只在当前完整拓扑、所有下游实际持有的 HTB 根、完整旧规则
// 和唯一 FORWARD 入口同时吻合时迁移。旧 ip rule 没有对应证据，永不认领。
func (s *tun0Claims) migrateLegacy(dir string, snap V6MultiIfaceSnapshot, v tun0Table, legacy []string) error {
	g := v[v6Tun0GuardChainName]
	if _, known := s.Chains[v6Tun0GuardChainName]; known || !g.exists {
		return nil
	}
	unknown := errors.New("tun0: legacy HNC_TUN_GUARD ownership unproven; preserved")
	if !g.linked || len(legacy) < 3 || !slices.Equal(g.rules, legacy) || v[v6Tun0LocalChainName].exists {
		return unknown
	}
	count := 0
	for _, d := range snap.ManagedDownstreams {
		if !d.ShapeEnabled {
			continue
		}
		if d.Ifindex <= 0 || !ownedHTBRoot(dir, d.Name, d.Ifindex) {
			return unknown
		}
		count++
	}
	if count == 0 {
		return unknown
	}
	if g.legacyPre {
		if e := tun0Ipt("-D", "PREROUTING", "-j", v6Tun0GuardChainName); e != nil {
			return e
		}
		now, e := readTun0Table()
		if e != nil {
			return e
		}
		c := now[v6Tun0GuardChainName]
		if !c.linked || c.legacyPre || !slices.Equal(c.rules, legacy) || now[v6Tun0LocalChainName].exists {
			return unknown
		}
		g.legacyPre = false
	}
	s.Chains[v6Tun0GuardChainName] = tun0ChainClaim{Digest: tun0Digest(g.rules), Linked: true}
	return s.save()
}

// 在原子替换前登记精确的新旧摘要，进程中断后只接受这两种状态。
// 发现同名链被外部更改时停止，不依靠旧缓存判定“已装好”。
func (s *tun0Claims) inspectGuards(v tun0Table) error {
	changed := false
	var result error
	for _, h := range tun0Hooks {
		c := v[h.name]
		claim, owned := s.Chains[h.name]
		if !c.exists {
			if owned {
				delete(s.Chains, h.name)
				changed = true
			}
			continue
		}
		got := tun0Digest(c.rules)
		if !owned || c.legacyPre || c.linked && !claim.Linked || (got != claim.Digest && got != claim.Next) {
			result = errors.Join(result, fmt.Errorf("tun0: unverified %s or hook; preserved", h.name))
			continue
		}
		if claim.Digest != got || claim.Next != "" || claim.Linked != c.linked {
			s.Chains[h.name] = tun0ChainClaim{Digest: got, Linked: c.linked}
			changed = true
		}
	}
	// 另一条链出现冲突时，也必须及时注销已确认消失的链，防止误认之后的同名空链。
	if changed {
		result = errors.Join(result, s.save())
	}
	return result
}

func (s *tun0Claims) dropGuard(name, parent string, c *tun0Chain) error {
	if c.linked {
		if err := tun0Ipt("-D", parent, "-j", name); err != nil {
			return err
		}
		after, e := readTun0Table()
		if e != nil {
			return e
		}
		if e = s.inspectGuards(after); e != nil {
			return e
		}
		if after[name].linked {
			return fmt.Errorf("tun0: %s remains attached", name)
		}
		c = after[name]
	}
	if !c.exists {
		return nil
	}
	if len(c.rules) > 0 {
		claim := s.Chains[name]
		claim.Next = tun0Digest(nil)
		s.Chains[name] = claim
		if e := s.save(); e != nil {
			return e
		}
		if e := tun0Ipt("-F", name); e != nil {
			return e
		}
		after, e := readTun0Table()
		if e != nil {
			return e
		}
		if e = s.inspectGuards(after); e != nil {
			return e
		}
		if len(after[name].rules) != 0 || after[name].linked {
			return fmt.Errorf("tun0: %s did not clear", name)
		}
		if !after[name].exists {
			return nil
		}
	}
	if e := tun0Ipt("-X", name); e != nil {
		return e
	}
	after, e := readTun0Table()
	if e != nil {
		return e
	}
	if after[name].exists {
		return fmt.Errorf("tun0: %s still exists", name)
	}
	// 刚删除第一条链时，另一条链可能已被外部模块接管。
	return s.inspectGuards(after)
}

func tun0Desired(plan V6Tun0GuardPlan) (map[string][]string, []string, error) {
	desired := map[string][]string{}
	var legacy []string
	for _, r := range plan.MangleGuardRules {
		line, e := canonicalTun0Rule(r)
		if e != nil {
			return nil, nil, e
		}
		name := strings.Fields(line)[1]
		if strings.HasSuffix(line, "-j ACCEPT") && name != v6Tun0LocalChainName {
			return nil, nil, errors.New("tun0: gateway requires PREROUTING chain")
		}
		desired[name] = append(desired[name], line)
		legacy = append(legacy, strings.Replace(line, v6Tun0LocalChainName, v6Tun0GuardChainName, 1))
	}
	return desired, legacy, nil
}

// 查询仅观察，不修复、不写入台账。即使直连已存在，也要核对双向 MSS 与网关入口。
func verifyTun0Snapshot(dir string, p *V6Tun0GuardPlan, lines []string) {
	if tun0Pending(dir) || (!p.VPNActive || len(p.ProtectedSubnets) == 0) && tun0Record(dir, tun0OwnershipName) {
		p.LoopRiskDetected = true
		p.LoopRiskReasons = append(p.LoopRiskReasons, "VPN 规则清理尚未完成")
		return
	}
	if !p.VPNActive || p.LoopRiskDetected || len(p.MangleGuardRules) == 0 {
		return
	}
	s, err := loadTun0Claims(dir)
	if err != nil || !s.routesCurrent(lines, p.ProtectedSubnets) {
		p.LoopRiskDetected = true
		p.LoopRiskReasons = append(p.LoopRiskReasons, "VPN 直连路由的归属或优先级存在冲突")
		return
	}
	desired, _, e := tun0Desired(*p)
	if e != nil || s.verifyGuards(desired) != nil {
		p.LoopRiskDetected = true
		p.LoopRiskReasons = append(p.LoopRiskReasons, "VPN 的 TCPMSS 或网关规则未能核验")
	}
}

func (s *tun0Claims) verifyGuards(desired map[string][]string) error {
	v, e := readTun0Table()
	if e != nil {
		return e
	}
	for _, h := range tun0Hooks {
		c := v[h.name]
		rows := desired[h.name]
		claim, ok := s.Chains[h.name]
		if len(rows) == 0 {
			if c.exists || ok {
				return fmt.Errorf("tun0: unexpected %s", h.name)
			}
			continue
		}
		if !ok || !c.exists || !c.linked || c.legacyPre || !claim.Linked || claim.Digest != tun0Digest(rows) || !slices.Equal(c.rules, rows) {
			return fmt.Errorf("tun0: %s hook or rules not confirmed", h.name)
		}
	}
	return nil
}

// 创建或接入后若台账未能落盘，仅在刚创建的精确状态仍在时撤销这一条变更。
func rollbackTun0Create(name, parent, digest string) error {
	table, e := readTun0Table()
	if e != nil {
		return e
	}
	c := table[name]
	if !c.exists {
		return nil
	}
	if c.legacyPre || tun0Digest(c.rules) != digest {
		return errors.New("tun0: rollback blocked by changed chain")
	}
	if parent != "" {
		if !c.linked {
			return nil
		}
		e = tun0Ipt("-D", parent, "-j", name)
	} else {
		if c.linked || len(c.rules) != 0 {
			return errors.New("tun0: rollback blocked by populated chain")
		}
		e = tun0Ipt("-X", name)
	}
	if e != nil {
		return e
	}
	after, err := readTun0Table()
	if err != nil {
		return err
	}
	if c := after[name]; c.exists && (parent == "" || c.linked || c.legacyPre || tun0Digest(c.rules) != digest) {
		return errors.New("tun0: rollback unverified")
	}
	return nil
}

func (s *tun0Claims) syncGuards(dir string, snap V6MultiIfaceSnapshot) error {
	plan := snap.Tun0Guard
	desired, legacy, e := tun0Desired(plan)
	if e != nil {
		return e
	}
	before, e := readTun0Table()
	if e != nil {
		return e
	}
	if e = s.migrateLegacy(dir, snap, before, legacy); e != nil {
		return e
	}
	if e = s.inspectGuards(before); e != nil {
		return e
	}
	for _, h := range tun0Hooks {
		c := before[h.name]
		if len(desired[h.name]) == 0 && c.exists {
			if e := s.dropGuard(h.name, h.parent, c); e != nil {
				return e
			}
		}
	}
	if len(desired) == 0 {
		return nil
	}
	if !s.saved {
		if e := s.save(); e != nil {
			return e
		}
	}
	update := false
	for _, h := range tun0Hooks {
		rows := desired[h.name]
		if len(rows) == 0 {
			continue
		}
		if _, ok := s.Chains[h.name]; !ok {
			if e = tun0Ipt("-N", h.name); e != nil {
				return e
			}
			s.Chains[h.name] = tun0ChainClaim{Digest: tun0Digest(nil)}
			if e = s.save(); e != nil {
				return errors.Join(e, rollbackTun0Create(h.name, "", tun0Digest(nil)))
			}
		}
		claim := s.Chains[h.name]
		if digest := tun0Digest(rows); claim.Digest != digest {
			claim.Next = digest
			s.Chains[h.name] = claim
			update = true
		}
	}
	if update {
		if v6ExecTun0IptRestoreFn == nil {
			return errors.New("tun0: iptables-restore unavailable")
		}
		// -N 是排他创建，必须确认两条链未被换代，才允许原子替换。
		current, e := readTun0Table()
		if e != nil {
			return e
		}
		for name := range desired {
			c, claim := current[name], s.Chains[name]
			if !c.exists || c.linked != claim.Linked || c.legacyPre || tun0Digest(c.rules) != claim.Digest {
				return fmt.Errorf("tun0: %s changed before restore", name)
			}
		}
		if e = s.save(); e != nil {
			return e
		}
		if e = v6ExecTun0IptRestoreFn(BuildTun0GuardRestoreSnippet(plan)); e != nil {
			return fmt.Errorf("tun0: restore: %w", e)
		}
		after, e := readTun0Table()
		if e != nil {
			return e
		}
		if e = s.inspectGuards(after); e != nil {
			return e
		}
		for name, rows := range desired {
			if s.Chains[name].Digest != tun0Digest(rows) {
				return fmt.Errorf("tun0: %s rules not confirmed", name)
			}
		}
	}
	attached := false
	for _, h := range tun0Hooks {
		claim, ok := s.Chains[h.name]
		if !ok || claim.Linked {
			continue
		}
		if e = tun0Ipt("-I", h.parent, "1", "-j", h.name); e != nil {
			return e
		}
		claim.Linked = true
		s.Chains[h.name] = claim
		if e = s.save(); e != nil {
			return errors.Join(e, rollbackTun0Create(h.name, h.parent, claim.Digest))
		}
		attached = true
	}
	if attached {
		return s.verifyGuards(desired)
	}
	return nil
}

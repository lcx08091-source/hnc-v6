package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// 只有本次启动实际创建的精确规则才允许回收。系统和 VPN 也会使用相同优先级，
// 既有规则可以提供直连，但不得因正好满足需求而写入台账。
type tun0Claims struct {
	Version int
	Boot    string
	Rules   map[string]int
	Chains  map[string]tun0ChainClaim
	path    string
	saved   bool
	changed bool
}
type tun0ChainClaim struct {
	Digest string
	Next   string
	Linked bool
}

const (
	tun0OwnershipName = "tun0_owned.json"
	tun0CleanupName   = "tun0_cleanup.pending"
)

func tun0Digest(rules []string) string {
	sum := sha256.Sum256([]byte(strings.Join(rules, "\n")))
	return hex.EncodeToString(sum[:])
}

func loadTun0Claims(dir string) (*tun0Claims, error) {
	run := filepath.Join(dir, "run")
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, errors.New("tun0: invalid HNC directory")
	}
	if e := backupDirCheck(run, false); e != nil {
		return nil, e
	}
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	boot := strings.TrimSpace(string(b))
	if err != nil || len(boot) != 36 {
		return nil, errors.New("tun0: cannot confirm current boot")
	}
	path := filepath.Join(run, tun0OwnershipName)
	s := &tun0Claims{Version: 1, Boot: boot, Rules: map[string]int{}, Chains: map[string]tun0ChainClaim{}, path: path}
	raw, mode, e := readBackupRegular(path, 16<<10)
	if os.IsNotExist(e) {
		return s, nil
	}
	if e != nil {
		return nil, e
	}
	var old tun0Claims
	if mode.Perm() != 0600 || json.Unmarshal(raw, &old) != nil || old.Version != 1 || old.Rules == nil || old.Chains == nil || len(old.Boot) != 36 {
		return nil, errors.New("tun0: invalid ownership record; preserving system rules")
	}
	// 台账仅由本程序以固定结构原子写入，重复键、未知字段或其他非规范表示一律拒绝。
	canonical, err := json.Marshal(old)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, errors.New("tun0: ambiguous ownership record; preserving system rules")
	}
	if old.Boot != boot {
		log.Print("tun0: obsolete ownership record from a previous boot; no system object adopted")
		s.saved = true
		return s, nil
	}
	seen := map[int]bool{}
	for sub, pref := range old.Rules {
		normalized, _, _, ok := v6NormalizeSubnetV4(sub)
		if !ok || normalized != sub || pref < v6Tun0BypassRulePrefBase || pref > v6Tun0BypassRulePrefMax || seen[pref] {
			return nil, errors.New("tun0: invalid rule record")
		}
		seen[pref] = true
	}
	for name, c := range old.Chains {
		if name != v6Tun0GuardChainName && name != v6Tun0LocalChainName {
			return nil, errors.New("tun0: invalid chain name")
		}
		for _, h := range []string{c.Digest, c.Next} {
			if h == "" && c.Digest != "" {
				continue
			}
			if _, e := hex.DecodeString(h); e != nil || len(h) != 64 {
				return nil, errors.New("tun0: invalid chain digest")
			}
		}
	}
	s.Rules, s.Chains, s.saved = old.Rules, old.Chains, true
	return s, nil
}

func (s *tun0Claims) save() error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if e = writeFileAtomicWithPerm(s.path, b, 0600); e != nil {
		return fmt.Errorf("tun0: persist ownership: %w", e)
	}
	s.saved = true
	s.changed = true
	return nil
}

func (s *tun0Claims) forgetIfEmpty() error {
	if len(s.Rules)+len(s.Chains) == 0 && s.saved {
		if e := os.Remove(s.path); e != nil && !os.IsNotExist(e) {
			return e
		}
		s.saved = false
	}
	return nil
}

type tun0Routes struct {
	count  map[int]int
	main   map[int]string
	direct map[string]tun0Direct
}
type tun0Direct struct {
	pref  int
	table string
}

// 仅完整的 from all + to CIDR + lookup/table 才能证明整段直连。Android 的
// fwmark、uidrange、iif/oif 和 suppress_prefixlength 等条件均不提供此保证。
func parseTun0Routes(lines []string) (tun0Routes, error) {
	r := tun0Routes{map[int]int{}, map[int]string{}, map[string]tun0Direct{}}
	if len(lines) == 0 {
		return r, errors.New("tun0: empty ip rule snapshot")
	}
	for _, line := range lines {
		raw, rest, ok := strings.Cut(line, ":")
		p, e := strconv.Atoi(strings.TrimSpace(raw))
		fields := strings.Fields(rest)
		if !ok || e != nil || p < 0 || len(fields) < 2 {
			return r, errors.New("tun0: malformed ip rule snapshot")
		}
		r.count[p]++
		if p > v6Tun0BypassRulePrefMax || len(fields) != 6 || fields[0] != "from" || fields[1] != "all" || fields[2] != "to" || (fields[4] != "lookup" && fields[4] != "table") {
			continue
		}
		sub, _, _, valid := v6NormalizeSubnetV4(fields[3])
		if !valid || sub != fields[3] {
			continue
		}
		table := fields[5]
		switch table {
		case "main", "254":
			r.main[p] = sub
			table = "main"
		case "local_network":
		default:
			continue
		}
		if prev, found := r.direct[sub]; !found || p < prev.pref {
			r.direct[sub] = tun0Direct{pref: p, table: table}
		}
	}
	return r, nil
}

func (s *tun0Claims) routesCurrent(lines, targets []string) bool {
	r, err := parseTun0Routes(lines)
	if err != nil {
		return false
	}
	for sub, p := range s.Rules {
		if r.count[p] != 1 || r.main[p] != sub || !slices.Contains(targets, sub) {
			return false
		}
	}
	return true
}

func readTun0Routes() (tun0Routes, error) {
	if v6ReadLiveIPRulesFn == nil {
		return tun0Routes{}, errors.New("tun0: missing ip rule reader")
	}
	lines, why, ok := v6ReadLiveIPRulesFn()
	if !ok {
		return tun0Routes{}, fmt.Errorf("tun0: cannot read ip rules (%s)", why)
	}
	return parseTun0Routes(lines)
}

func tun0RuleCommand(op string, p int, sub string) error {
	if v6ExecTun0IPCmdFn == nil {
		return errors.New("tun0: ip unavailable")
	}
	if _, e := v6ExecTun0IPCmdFn("-4", "rule", op, "pref", strconv.Itoa(p), "to", sub, "lookup", "main"); e != nil {
		return fmt.Errorf("tun0: ip rule %s %d %s: %w", op, p, sub, e)
	}
	return nil
}

// 在改动第一条 mangle 规则前检查容量和冲突。只重用已确认本轮会清理的槽位。
// 展示的优先级来自真实直连规则或当前最小空闲槽，不虚构“8960 起顺次可用”。
func (r tun0Routes) specs(targets []string, owned map[string]int) ([]string, error) {
	want := map[string]bool{}
	for _, sub := range targets {
		n, _, _, ok := v6NormalizeSubnetV4(sub)
		if !ok || n != sub || want[sub] {
			return nil, errors.New("tun0: invalid or duplicate private subnet")
		}
		want[sub] = true
	}
	if len(want) > v6Tun0BypassRulePrefMax-v6Tun0BypassRulePrefBase+1 {
		return nil, errors.New("tun0: too many downstream networks")
	}
	free := map[int]bool{}
	for sub, p := range owned {
		if r.count[p] > 1 {
			return nil, fmt.Errorf("tun0: ambiguous priority %d, preserved", p)
		}
		if !want[sub] && r.main[p] == sub {
			free[p] = true
		}
	}
	p := v6Tun0BypassRulePrefBase
	var out []string
	for _, sub := range targets {
		d, ok := r.direct[sub]
		if !ok {
			for p <= v6Tun0BypassRulePrefMax && r.count[p] != 0 && !free[p] {
				p++
			}
			if p > v6Tun0BypassRulePrefMax {
				return nil, errors.New("tun0: no free routing priority")
			}
			d = tun0Direct{pref: p, table: "main"}
			p++
		}
		out = append(out, fmt.Sprintf("ip -4 rule add pref %d to %s lookup %s", d.pref, sub, d.table))
	}
	return out, nil
}

func (s *tun0Claims) syncRoutes(r *tun0Routes, targets []string) error {
	want := map[string]bool{}
	for _, sub := range targets {
		want[sub] = true
	}
	// mangle 安装期间 netd/VPN 可能改写 RPDB。变更前重新取快照，常态零写不额外轮询。
	refresh := s.changed
	for sub, p := range s.Rules {
		refresh = refresh || !want[sub] || r.main[p] != sub
	}
	for sub := range want {
		_, found := r.direct[sub]
		refresh = refresh || !found
	}
	if refresh {
		fresh, e := readTun0Routes()
		if e != nil {
			return e
		}
		if _, e = fresh.specs(targets, s.Rules); e != nil {
			return e
		}
		*r = fresh
	}
	owned := make([]string, 0, len(s.Rules))
	for sub := range s.Rules {
		owned = append(owned, sub)
	}
	sort.Strings(owned)
	for _, sub := range owned {
		p := s.Rules[sub]
		if r.count[p] > 1 {
			return fmt.Errorf("tun0: ambiguous priority %d, preserved", p)
		}
		if r.main[p] == sub {
			if want[sub] {
				continue
			}
			if e := tun0RuleCommand("del", p, sub); e != nil {
				return e
			}
			fresh, e := readTun0Routes()
			if e != nil {
				return e
			}
			if fresh.count[p] > 1 || fresh.main[p] == sub {
				return fmt.Errorf("tun0: deletion not confirmed for priority %d", p)
			}
			*r = fresh
		}
		delete(s.Rules, sub)
		if e := s.save(); e != nil {
			return e
		}
	}
	for _, sub := range targets {
		if _, ok := r.direct[sub]; ok {
			continue
		}
		p := v6Tun0BypassRulePrefBase
		for p <= v6Tun0BypassRulePrefMax && r.count[p] != 0 {
			p++
		}
		if p > v6Tun0BypassRulePrefMax {
			return errors.New("tun0: no free routing priority")
		}
		if !s.saved {
			if e := s.save(); e != nil {
				return e
			}
		}
		if e := tun0RuleCommand("add", p, sub); e != nil {
			return e
		}
		// 成功 ACK 且操作前该槽为空，先保留恢复线索；真实生效仍需全量读回。
		s.Rules[sub] = p
		if e := s.save(); e != nil {
			fresh, readErr := readTun0Routes()
			if readErr != nil || fresh.count[p] != 1 || fresh.main[p] != sub {
				return errors.Join(e, readErr)
			}
			if rollback := tun0RuleCommand("del", p, sub); rollback != nil {
				return errors.Join(e, rollback)
			}
			after, verifyErr := readTun0Routes()
			if verifyErr != nil || after.count[p] > 1 || after.main[p] == sub {
				return errors.Join(e, verifyErr, errors.New("tun0: rollback unverified"))
			}
			return e
		}
		fresh, e := readTun0Routes()
		if e != nil {
			return e
		}
		if fresh.count[p] != 1 || fresh.main[p] != sub {
			delete(s.Rules, sub)
			return errors.Join(fmt.Errorf("tun0: addition not confirmed for priority %d", p), s.save())
		}
		*r = fresh
	}
	for sub := range want {
		if _, ok := r.direct[sub]; !ok {
			return fmt.Errorf("tun0: missing direct route for %s", sub)
		}
	}
	return nil
}

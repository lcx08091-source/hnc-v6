package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	"hnc.io/dpid/output"
)

// 目录和纠正记录的 ID 字符集不同。保留目录可接受的 ID，其他合法纠正 ID 只在导出时换名。
func rpExportableApp(id string) bool {
	return rulepackIDRE.MatchString(id) || dpiAppIDRE.MatchString(id) && !strings.HasPrefix(id, "_")
}

func (p *rulepack) indexIDs(aliases map[string]string) {
	for _, d := range p.DomainRules {
		aliases[d.ID], aliases[d.AttachTo] = d.ID, d.AttachTo
	}
	for _, f := range p.Fingerprints {
		aliases[f.AppID] = f.AppID
	}
	for _, s := range p.Startup {
		aliases[s.AppID] = s.AppID
	}
}

func rpExportID(seed string, n int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", seed, n)))
	return fmt.Sprintf("user_%x", sum[:20])
}

func rpExportAlias(seed string, used map[string]string) string {
	for n := 0; ; n++ {
		alias := rpExportID(seed, n)
		if _, taken := used[alias]; !taken {
			used[alias] = alias
			return alias
		}
	}
}

// 保留导入项的原始 ID，以便再次导入和循环转发。仅给本机同 ID 的独立应用分配别名。
func (p *rulepack) restoreRelayIDs(src rpSources) {
	aliases := src.impOrigins
	if len(src.relayConflicts) != 0 {
		aliases = maps.Clone(aliases)
		used := map[string]string{}
		p.indexIDs(used)
		incoming := rulepack{DomainRules: src.impDomain, Fingerprints: src.impFP, Startup: src.impStartup}
		incoming.indexIDs(used)
		for _, id := range slices.Sorted(maps.Keys(src.relayConflicts)) {
			seed := id + "\x00" + src.relayConflicts[id]
			// 循环回传的域名或特征已经挂回此应用，应复用上次发出的别名。
			if prior := rpExportID(seed, 0); src.impTargets[prior] == id {
				aliases[id] = prior
			} else {
				aliases[id] = rpExportAlias(seed, used)
			}
		}
	}
	p.remapIDs(aliases)
}

func rpMapExportIDs(p *rulepack) {
	aliases := map[string]string{}
	p.indexIDs(aliases)
	var remap []string
	for id := range aliases {
		if id != "" && !rulepackIDRE.MatchString(id) {
			remap = append(remap, id)
		}
	}
	if len(remap) == 0 {
		return
	}
	sort.Strings(remap)
	for _, id := range remap {
		aliases[id] = rpExportAlias(id, aliases)
	}
	p.remapIDs(aliases)
}

func (p *rulepack) remapIDs(aliases map[string]string) {
	remap := func(id string) string {
		if a, ok := aliases[id]; ok {
			return a
		}
		return id
	}
	for i, d := range p.DomainRules {
		p.DomainRules[i].ID, p.DomainRules[i].AttachTo = remap(d.ID), remap(d.AttachTo)
	}
	for i, f := range p.Fingerprints {
		p.Fingerprints[i].AppID = remap(f.AppID)
	}
	for i, s := range p.Startup {
		p.Startup[i].AppID = remap(s.AppID)
	}
}

// 新指纹按全部目标解析。旧指纹仅能改挂到本包接受且不与本机应用重名的目标。
type rpImportApps struct {
	local      *rpLocal
	targets    map[string]string
	relinkable map[string]bool
}

// 仅可改挂的旧项跟随新目标。此时空目标表示禁止归属，需从已导入的特征中移除。
func (apps rpImportApps) relink(id, origin string) (target string, change bool) {
	return apps.targets[id], origin == "" && apps.relinkable[id]
}

func (l *rpLocal) importTarget(id, parent string) string {
	if _, ok := l.byID[parent]; ok {
		return l.root(parent)
	}
	return id
}

// 归属使用实际导入 ID 或挂靠的本机根应用，导出时根据来源 ID 还原，防止转发后再加一层 imp_。
func (l *rpLocal) importedTargets(rules []impRule) map[string]string {
	targets := make(map[string]string, len(rules))
	for _, r := range rules {
		id := rpOriginalID(r.ID, r.OriginID)
		target := l.importTarget(r.ID, r.Parent)
		local := l.byID[target]
		if r.NoApp || r.NoUserApp || local.NoApp || local.NoUserApp {
			target = ""
		}
		targets[id] = target
	}
	return targets
}

func (apps rpImportApps) resolve(id string) (target, origin string) {
	l := apps.local
	target, ok := apps.targets[id]
	if !ok {
		target = l.root(id)
		if local := l.byID[target]; local.NoApp || local.NoUserApp {
			return "", ""
		}
	}
	if target != id {
		origin = id
	}
	return target, origin
}

// 转发后纠正与普通域名已在同一行，不能只查 source。旧声明与新包中最具体的匹配项核对，
// 只报告会继续命中其他应用的旧后缀或精确域，保留原件。
func (l *rpLocal) priorDomainOwners(rows []rulepackDomain, old []impRule) map[string][]string {
	if len(old) == 0 {
		return nil
	}
	claims := appDomainOwners{suffix: map[string]string{}, exact: map[string]string{}}
	for _, d := range rows {
		if l.normalizeDomain(&d) != "" {
			continue
		}
		suffixes, exact := output.NormalizeRuleDomains(d.Suffixes, nil, d.Matchers)
		for _, h := range suffixes {
			claims.suffix[h] = h
		}
		for _, h := range exact {
			claims.exact[h] = "=" + h
		}
	}
	owners := map[string][]string{}
	direct := map[string][]string{}
	for _, r := range old {
		target := l.importTarget(r.ID, r.Parent)
		suffixes, exact := output.NormalizeRuleDomains(r.Suffixes, nil, r.Matchers)
		for _, h := range suffixes {
			if claim, ok := closestDomain(claims.suffix, h); ok {
				if claim == h {
					direct[claim] = append(direct[claim], target)
				} else {
					owners[claim] = append(owners[claim], target)
				}
			}
		}
		for _, h := range exact {
			if claim, ok := claims.owner(h); ok {
				owners[claim] = append(owners[claim], target)
			}
		}
	}
	// 重传已有的同一后缀不会改变更具体的子域。
	maps.Copy(owners, direct)
	return owners
}

// 冲突判定和计数都按匹配器逐项处理。精确域既不覆盖子域，也不能改写为后缀。
func (l *rpLocal) importedDomains(d rulepackDomain, target string, prior map[string][]string, rep *rulepackReport) (suffixes []string, exact []output.RuleDomainMatcher) {
	seen := map[output.RuleDomainMatcher]bool{}
	keep := func(raw string, isExact bool) {
		h := rpNormHost(raw)
		m := output.RuleDomainMatcher{Type: "domain_suffix", Value: h}
		if isExact {
			m.Type = "exact_domain"
		}
		switch {
		case !rpValidHost(h) || isExact && strings.Contains(raw, "*"):
			rep.skip("bad_suffix", 1)
			return
		case rpPublicSuffix(h):
			rep.skip("public_suffix", 1)
			return
		case l.blocked[h]:
			rep.skip("shared_apex", 1)
			return
		case seen[m]:
			return
		}
		if o, ok := l.longestOwner(h); ok {
			if o == target {
				rep.skip("already_local", 1)
			} else {
				rep.skip("conflict", 1)
				if len(rep.Conflicts) < 20 {
					rep.Conflicts = append(rep.Conflicts, h+" → 已归 "+o)
				}
			}
			return
		}
		key := h
		if isExact {
			key = "=" + h
		}
		if old := rpOtherOwner(prior[key], target); old != "" {
			rep.skip("conflict", 1)
			if len(rep.Conflicts) < 20 {
				rep.Conflicts = append(rep.Conflicts, h+" → 已导入的同域或子域归 "+old)
			}
			return
		}
		if !isExact {
			if covered := rpOtherOwner(l.childOwner[h], target); covered != "" {
				rep.skip("conflict", 1)
				if len(rep.Conflicts) < 20 {
					rep.Conflicts = append(rep.Conflicts, h+" → 会盖住 "+covered+" 的子域名")
				}
				return
			}
			suffixes = append(suffixes, h)
		} else {
			exact = append(exact, m)
		}
		seen[m] = true
	}
	for _, h := range d.Suffixes {
		keep(h, false)
	}
	for _, m := range d.Matchers {
		switch m.Type {
		case "domain_suffix", "exact_domain":
			keep(m.Value, m.Type == "exact_domain")
		default:
			rep.skip("bad_matcher", 1)
		}
	}
	return suffixes, exact
}

// 空库容量检查和实际导入使用同一落盘格式。调用方先确定是否挂靠、是否需要别名。
func (d rulepackDomain) importedRule(id, source string) impRule {
	r := impRule{
		ID: id, App: rpAppName(d.App, d.ID), Category: d.Category, Parent: d.AttachTo, Source: source,
		Suffixes: d.Suffixes, Matchers: d.Matchers, NoApp: d.NoApp, NoUserApp: d.NoUserApp,
	}
	if id != rulepackIDPrefix+d.ID {
		r.OriginID = d.ID
	}
	return r
}

// 同包多行可能反复追加到同一应用。只在第一次合并时索引旧项，最后只排序有变化的后缀。
// 旧件的 matchers 保留原写法，不把其中的 domain_suffix 当成 suffixes 数组成员。
type rpDomainMerge struct {
	suffixes map[string]bool
	matchers map[output.RuleDomainMatcher]bool
	changed  bool
}

func rpAppendUnique[T comparable](dst *[]T, seen *map[T]bool, values []T) int {
	if len(values) == 0 {
		return 0
	}
	index := *seen
	if index == nil {
		index = make(map[T]bool, len(*dst))
		for _, v := range *dst {
			index[v] = true
		}
		*seen = index
	}
	n := len(*dst)
	for _, v := range values {
		if !index[v] {
			*dst = append(*dst, v)
			index[v] = true
		}
	}
	return len(*dst) - n
}

func (l *rpLocal) normalizeDomain(d *rulepackDomain) string {
	d.ID = strings.TrimSpace(d.ID)
	d.Category = rpCategory(d.Category)
	d.AttachTo = strings.TrimSpace(d.AttachTo)
	switch {
	case !rulepackIDRE.MatchString(d.ID):
		return "bad_id"
	case !l.cats[d.Category]:
		return "bad_category"
	case d.AttachTo != "" && !rulepackIDRE.MatchString(d.AttachTo):
		return "bad_attach"
	case d.NoApp || d.NoUserApp:
		d.AttachTo = ""
	case strings.HasPrefix(d.AttachTo, rulepackIDPrefix):
		// 本机没有该应用时，保留挂靠会误连到本次或以后分配的导入 ID。
		if _, local := l.byID[d.AttachTo]; !local {
			d.AttachTo = ""
		}
	}
	return ""
}

func rpDiscoveryIDMatches(id, host string) bool {
	base := discoveryRuleID(host, nil)
	if id == base {
		return true
	}
	suffix, ok := strings.CutPrefix(id, base+"_")
	n, err := strconv.Atoi(suffix)
	return ok && err == nil && n >= 2 && strconv.Itoa(n) == suffix
}

// 回到原机时，只有首域和生成的 ID 同时吻合才挂回本机应用。纠正行可能先于首域行。
func (l *rpLocal) returningApps(rows []rulepackDomain) map[string]string {
	parents := map[string]string{}
	for _, d := range rows {
		if l.normalizeDomain(&d) != "" || d.NoApp || d.NoUserApp || d.AttachTo != "" && d.AttachTo != d.ID {
			continue
		}
		for _, raw := range d.Suffixes {
			host := rpNormHost(raw)
			id := l.owner[host]
			r, ok := l.byID[id]
			if !ok || r.NoApp || r.NoUserApp || len(r.Suffixes) == 0 ||
				rpNormHost(r.Suffixes[0]) != host || !rpDiscoveryIDMatches(id, host) {
				continue
			}
			_, occupied := l.byID[d.ID]
			if d.ID == id || !occupied && d.ID == rpExportID(id+"\x00"+host, 0) {
				parents[d.ID] = id
			}
		}
	}
	return parents
}

// 接收端可能先拿到本机单独分享的旧包，后来才收到含同 ID 来源的完整转发。
// 只有旧件、完整首域、新别名三者都能对应，才更新来源标记。本机已经引用的存储 ID 不动。
func (p *rpImportFiles) splitRelayOrigins(rows []rulepackDomain, byOrigin map[string]string) map[string]string {
	if len(byOrigin) == 0 {
		return nil
	}
	type claim struct{ id, host string }
	ids := map[string]bool{}
	aliases := map[claim]bool{}
	for _, d := range rows {
		ids[d.ID] = true
		if d.NoApp || d.NoUserApp || byOrigin[d.ID] != "" || !strings.HasPrefix(d.ID, "user_") {
			continue
		}
		for _, raw := range d.Suffixes {
			aliases[claim{d.ID, rpNormHost(raw)}] = true
		}
	}
	if len(aliases) == 0 {
		return nil
	}
	moved := map[string]string{}
	for i, old := range p.domains.Rules {
		base := rpOriginalID(old.ID, old.OriginID)
		if !ids[base] || old.Parent != "" || old.NoApp || old.NoUserApp {
			continue
		}
		for _, host := range old.Suffixes {
			if !rpDiscoveryIDMatches(base, host) {
				continue
			}
			alias := rpExportID(base+"\x00"+host, 0)
			if !aliases[claim{alias, host}] {
				continue
			}
			delete(byOrigin, base)
			byOrigin[alias] = old.ID
			p.domains.Rules[i].OriginID = alias
			moved[old.ID] = base
			break
		}
	}
	return moved
}

func (p *rpImportFiles) mergeDomains(rows []rulepackDomain, l *rpLocal, rep *rulepackReport) (rpImportApps, error) {
	// 外部原始 ID 与本机实际 ID 分开索引，避免长 ID 被截成同一个应用。
	existing := p.domains.Rules
	exIdx := map[string]int{}
	originToID := map[string]string{}
	for i, r := range existing {
		original := rpOriginalID(r.ID, r.OriginID)
		if _, dup := exIdx[r.ID]; dup || originToID[original] != "" {
			return rpImportApps{}, errors.New("已有分包中含重复应用 ID，已保留原件")
		}
		exIdx[r.ID] = i
		originToID[original] = r.ID
	}
	moved := p.splitRelayOrigins(rows, originToID)
	returning := l.returningApps(rows)
	prior := l.priorDomainOwners(rows, existing)
	merges := make(map[int]*rpDomainMerge)
	accepted := make(map[string]bool, len(rows))
	for _, d := range rows {
		if reason := l.normalizeDomain(&d); reason != "" {
			rep.skip(reason, d.count())
			continue
		}
		impID := originToID[d.ID]
		if impID == "" {
			for attempt := 0; ; attempt++ {
				impID = rpImportAlias(d.ID, attempt)
				_, occupied := exIdx[impID]
				_, local := l.byID[impID]
				if !occupied && !local {
					break
				}
			}
		} else if _, shadowed := l.byID[impID]; shadowed {
			rep.skip("id_conflict", d.count())
			continue
		}
		// 合并只追加域名，原挂靠不变。冲突检查也要沿用实际保存的挂靠目标。
		i, merging := exIdx[impID]
		if merging {
			d.AttachTo = existing[i].Parent
		} else if parent := returning[d.ID]; parent != "" && !d.NoApp && !d.NoUserApp && (d.AttachTo == "" || d.AttachTo == d.ID) {
			d.AttachTo = parent
		}
		target := l.importTarget(impID, d.AttachTo)
		d.Suffixes, d.Matchers = l.importedDomains(d, target, prior, rep)
		n := d.count()
		if n == 0 {
			continue
		}
		rule := d.importedRule(impID, rep.Source)
		if merging {
			old := &existing[i]
			// 老版本只有截断后的 ID，无法证明 60 字节原名与同前缀长名相同。
			if (old.NoApp || old.NoUserApp) != (d.NoApp || d.NoUserApp) ||
				old.OriginID == "" && len(impID) == 64 && (old.App != rule.App || old.Category != rule.Category) {
				rep.skip("id_conflict", n)
				continue
			}
			m := merges[i]
			if m == nil {
				m = &rpDomainMerge{}
				merges[i] = m
			}
			added := rpAppendUnique(&old.Suffixes, &m.suffixes, d.Suffixes)
			added += rpAppendUnique(&old.Matchers, &m.matchers, d.Matchers)
			if added > 0 {
				m.changed = true
				old.Source = rep.Source
				rep.Merged.DomainRules++
				rep.Merged.Suffixes += added
			} else {
				rep.Unchanged.DomainRules++
			}
			rep.Unchanged.Suffixes += n - added
		} else {
			sort.Strings(rule.Suffixes)
			originToID[d.ID] = impID
			exIdx[impID] = len(existing)
			existing = append(existing, rule)
			rep.Added.DomainRules++
			rep.Added.Suffixes += n
		}
		accepted[d.ID] = true
	}
	for i, m := range merges {
		if m.changed {
			sort.Strings(existing[i].Suffixes)
		}
	}
	p.domains.Rules = existing
	for stored, original := range moved {
		alias := existing[exIdx[stored]].OriginID
		if !accepted[original] || !accepted[alias] {
			return rpImportApps{}, errors.New("转发应用的归属无法核对，已保留原件")
		}
	}
	if len(moved) > 0 {
		for i, f := range p.fp.Entries {
			if moved[f.AppID] != "" {
				p.fp.Entries[i].OriginID = existing[exIdx[f.AppID]].OriginID
				p.fpChanged = true
			}
		}
		for i, s := range p.startup.Startup {
			if moved[s.AppID] != "" {
				p.startup.Startup[i].OriginID = existing[exIdx[s.AppID]].OriginID
				p.startupChanged = true
			}
		}
	}

	targets := l.importedTargets(existing)
	for original, local := range returning {
		if _, ok := targets[original]; !ok {
			targets[original] = local
		}
	}
	// 分批导入时，先到的指纹可能还使用来源 ID。仅改本次已接受且不与本机或已导入应用重名的旧项。
	for id := range accepted {
		_, local := l.byID[id]
		_, imported := exIdx[id]
		accepted[id] = !local && !imported && targets[id] != id
	}
	return rpImportApps{local: l, targets: targets, relinkable: accepted}, nil
}

package main

import (
	"maps"
	"sort"
	"strings"
	"time"
)

// 反查得到的是一个具体名字，不是后缀。两种匹配各自保留胜出的应用，
// 包括禁止归属项，避免上一层应用通过较短的后缀再次命中。
type appDomainOwners struct {
	ordered       []string
	suffix, exact map[string]string
}

func parentDomain(host string) string {
	_, parent, _ := strings.Cut(host, ".")
	return parent
}

func closestDomain[V any](m map[string]V, host string) (V, bool) {
	for h := host; h != ""; h = parentDomain(h) {
		if v, ok := m[h]; ok {
			return v, true
		}
	}
	var zero V
	return zero, false
}

func (o appDomainOwners) owner(host string) (string, bool) {
	if id, ok := o.exact[host]; ok {
		return id, true
	}
	return closestDomain(o.suffix, host)
}

func compileDomainOwners(cat *appCatalog) appDomainOwners {
	suffix, exact := cat.preview.DomainOwners()
	// 同一支付根域可能也写在电商应用的分包里。只有支付方本身也声明
	// 该域时才按其独立归属保留，不能将异源支付域塞进电商控制。
	for _, app := range cat.apps {
		for _, h := range app.Suffixes {
			if appCtlForeignPaymentOwner(h) == app.ID {
				suffix[h] = app.ID
			}
		}
		for _, h := range app.ExactDomains {
			if appCtlForeignPaymentOwner(h) == app.ID {
				exact[h] = app.ID
			}
		}
	}
	for _, table := range []map[string]string{suffix, exact} {
		for h := range table {
			if len(h) > 253 || !domainRe.MatchString(h) {
				delete(table, h)
			}
		}
	}
	return orderedDomains(suffix, exact)
}

func orderedDomains(suffix, exact map[string]string) appDomainOwners {
	hosts := make([]string, 0, len(suffix))
	for h := range suffix {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool {
		if len(hosts[i]) != len(hosts[j]) {
			return len(hosts[i]) < len(hosts[j])
		}
		return hosts[i] < hosts[j]
	})
	return appDomainOwners{suffix: suffix, exact: exact, ordered: hosts}
}

func catalogDomainOwners(cat *appCatalog, rules []dpiUserRule, now time.Time) appDomainOwners {
	user := make(map[string]string)
	for _, r := range rules {
		if r.Kind != "domain" || r.AppID == "" || !r.live(now.Unix()) {
			continue
		}
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Value)), ".")
		if !domainRe.MatchString(d) || len(d) > 253 || !strings.Contains(d, ".") {
			continue
		}
		user[d] = r.AppID
	}
	// 用户纠正优先于出厂规则。同一层内仍按最长后缀决定，不能由文件顺序决定。
	if len(user) == 0 {
		return cat.domains
	}
	suffix, exact := maps.Clone(cat.domains.suffix), maps.Clone(cat.domains.exact)
	maps.Copy(suffix, user)
	for _, m := range []map[string]string{suffix, exact} {
		for h := range m {
			if id, ok := closestDomain(user, h); ok {
				m[h] = id
			}
		}
	}
	return orderedDomains(suffix, exact)
}

type domainExceptions struct {
	suffix, exact map[string]bool
}

func (e *domainExceptions) excludes(h string) bool {
	if e == nil {
		return false
	}
	if e.exact[h] {
		return true
	}
	_, ok := closestDomain(e.suffix, h)
	return ok
}

func (it connBlock) matchesDomain(h, d string) bool {
	return (h == d || !it.exact && strings.HasSuffix(h, "."+d)) && !it.exceptions.excludes(h)
}

// 父域先于子域，子域只有在允许状态改变时才增加一个封锁项或一个例外。
// 对同一应用再次命中的孙域单列新项。先附完整例外，再按原有上限截断正项。
func (o appDomainOwners) targets(dir string, apps []*catalogApp, match func(string, string) bool, maxDomains int) []connBlock {
	wanted := make(map[string]bool, len(apps))
	for _, app := range apps {
		if app != nil {
			wanted[app.ID] = true
		}
	}
	allowed := func(h, id string) bool {
		return wanted[id] && appBlockDomainAllowed(dir, h, id, match)
	}
	roots := make(map[string]*connBlock)
	out := make([]*connBlock, 0)
	classify := func(h, id string, exact bool) {
		parent := h
		if !exact {
			parent = parentDomain(h)
		}
		root, _ := closestDomain(roots, parent)
		if allowed(h, id) {
			if root == nil {
				root = &connBlock{Kind: "domain", Value: h, exact: exact}
				out = append(out, root)
			}
			if !exact {
				roots[h] = root
			}
			return
		}
		if root != nil {
			if root.exceptions == nil {
				root.exceptions = &domainExceptions{suffix: map[string]bool{}, exact: map[string]bool{}}
			}
			if exact {
				root.exceptions.exact[h] = true
			} else {
				root.exceptions.suffix[h] = true
				roots[h] = nil
			}
		}
	}
	for _, h := range o.ordered {
		classify(h, o.suffix[h], false)
	}
	for h, id := range o.exact {
		classify(h, id, true)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	selected := make([]connBlock, min(maxDomains, len(out)))
	for i := range selected {
		selected[i] = *out[i]
	}
	return selected
}

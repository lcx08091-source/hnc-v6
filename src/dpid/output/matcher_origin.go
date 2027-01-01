package output

// 名字和类别按应用合并，验证结论属于原始匹配器。发现页的本机确认
// 可以用于地址控制，但不伪装成独立采集验证，也不作为指纹的验证命中。
type matcherOrigin struct {
	id                             string
	verified, confirmed, ambiguous bool
}

type domainMatcherKey struct {
	domain string
	exact  bool
}

func rememberDomainOrigins(dst map[domainMatcherKey]*matcherOrigin, r l3Rule) {
	remember := func(names []string, exact bool) {
		for _, h := range names {
			key := domainMatcherKey{h, exact}
			cur, next := dst[key], r.origin
			// 重复的匹配器保留既有独立证据，明确的共享标记优先。
			if next == nil || cur != nil && cur.ambiguous {
				continue
			}
			if cur == nil || next.ambiguous || !cur.verified && (next.verified || next.confirmed && !cur.confirmed) {
				dst[key] = next
			}
		}
	}
	remember(r.Suffixes, false)
	remember(r.ExactDomains, true)
}

func (r l3Rule) forMatcher(origin *matcherOrigin, seq uint64) l3Rule {
	r.rulesSeq = seq
	if origin != nil {
		r.origin = origin
		r.Verified = origin.verified
	}
	return r
}

func (r l3Rule) addressEligible() bool {
	if !r.appSignal() || r.origin != nil && r.origin.ambiguous {
		return false
	}
	return r.Verified || r.origin != nil && r.origin.confirmed
}

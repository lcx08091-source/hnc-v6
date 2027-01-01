package output

import (
	"encoding/json"
	"errors"
	"net"
	"time"
)

// 重载只重放最初的域名或地址匹配条件，不依赖另一设备后来观测到的同址名字。
// 不把完整域名与端口复制进第二份磁盘表。
type addressMatch struct {
	host, cname string
	proto       matchProto
	port        uint16
}

func (r loadedRules) classifyName(name, cname string) (l3Rule, bool) {
	hit, ok := r.classifyHost(name)
	if !ok && cname != "" {
		return r.classifyHost(cname)
	}
	return hit, ok
}

func (e *IPAppObs) setOrigin(r l3Rule) {
	e.RuleID, e.RuleSeq = r.ID, r.rulesSeq
	if r.origin != nil {
		e.RuleID = r.origin.id
	}
}

func (e *IPAppObs) currentRule() bool {
	cur := systemRules.current.Load()
	return e.RuleSeq == 0 || cur != nil && cur.seq == e.RuleSeq
}

func (e *IPAppObs) refreshRule(rules loadedRules) bool {
	if e.RuleSeq == 0 || e.RuleSeq == rules.seq {
		return true
	}
	var r l3Rule
	var ok bool
	switch e.Src {
	case "tls", "ipname":
		r, ok = rules.classifyName(e.input.host, e.input.cname)
	case "flow":
		ip := net.ParseIP(e.IP)
		if ip != nil {
			r, ok = rules.classifyIP(ip, e.input.proto, e.input.port, ip.To4() == nil)
		}
	}
	if !ok || !r.addressEligible() {
		return false
	}
	e.AppID, e.Name, e.Category, e.Inferred = r.ID, r.Name, r.Category, false
	e.setOrigin(r)
	return true
}

// 与会话提交保持相同锁序。正常定时刷新只写到期的一张表；任何一个定时器
// 先看到成功重载，都须在本次调用内用同一代规则发布两张表。
func (m *IPAppMap) flushLinked(names *IPNameTable, now time.Time, apps bool) error {
	names.flushMu.Lock()
	defer names.flushMu.Unlock()
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	rules := loadL3Rules()
	changed := names.rulesSeq != 0 && names.rulesSeq != rules.seq || m.rulesSeq != 0 && m.rulesSeq != rules.seq
	if !changed {
		if apps {
			return m.flushForRules(now, rules)
		}
		return names.flushWithRules(now, rules)
	}
	// 旧版消费者只读三列 flat，不认识代次。先撤掉旧地址，再发布新反查与归属，
	// 避免更新窗口中将旧地址解释成新规则的候选。写失败时只撤销可证明归属的旧快照。
	retire := func(s *sessionSnapshot, path string, data []byte) error {
		if !s.hotspot || s.path != path {
			return nil
		}
		s.rotating = true
		if err := s.publish(path, data, false); err != nil {
			return errors.Join(err, s.revoke(path))
		}
		return nil
	}
	empty, err := json.Marshal(ipAppMapFile{GeneratedTs: now.Unix(), RulesSeq: rules.seq, Entries: []IPAppObs{}})
	if err != nil {
		return err
	}
	oldErr := errors.Join(retire(&m.flat, appFlatPath(m.path), nil), retire(&m.published, m.path, empty))
	if names.rulesSeq != rules.seq {
		names.published.rotating = true
		// 仅有地址匹配器时可能还没有名字，仍应发布同代空表。
		names.mu.Lock()
		names.dirty = true
		names.mu.Unlock()
	}
	if err := names.flushWithRules(now, rules); err != nil {
		return errors.Join(oldErr, err, names.published.revoke(names.path))
	}
	if oldErr != nil {
		return oldErr
	}
	return m.flushForRules(now, rules)
}

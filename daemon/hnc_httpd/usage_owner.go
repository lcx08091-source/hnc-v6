package main

import (
	"strings"
	"time"
)

func usageSource(key string) string {
	_, rest, _ := strings.Cut(key, "|")
	src, _, _ := strings.Cut(rest, "|")
	return src
}

// 饱和差分的上界表示已见连接，但没有可安全使用的起始读数。
func missingUsageBaseline() [2]uint64 {
	const upper = ^uint64(0)
	return [2]uint64{upper, upper}
}

// 身份未定的记录可能来自手机本机。仅在内存中暂存，不展现客户端地址。
// 旧连接暂失归属由 retainUsageBaselines 保留原基线，这里只补首次出现的新连接。
type unboundUsage struct {
	at     time.Time
	seen   int64
	up, dn uint64
}

type usageOwnerWindow struct {
	observed time.Time
	count    int
	pending  map[string]unboundUsage
	leases   map[string]ipv4Lease
}

func (w *usageOwnerWindow) observe(now time.Time, sn *ctSnapshot, book deviceAddressBook, prev map[string][2]uint64, starts map[string]time.Time) {
	// A → B → A 后，本轮可能只有 DESTROY 或缺计数的连接。
	// 按旧基线找出跨代元组，不能只看当前快照中带计数的行。
	var changed map[string]bool
	for ip, active := range book.leases {
		if old, ok := w.leases[ip]; ok && old.mac == active.mac && old != active {
			if changed == nil {
				changed = make(map[string]bool)
			}
			changed[ip] = true
		}
	}
	if len(changed) != 0 {
		for key := range prev {
			if changed[usageSource(key)] {
				prev[key] = missingUsageBaseline()
			}
		}
	}
	var next map[string]unboundUsage
	w.observed, w.count = sn.at, 0
	for i := range sn.entries {
		e := &sn.entries[i]
		c, ok := book.claims[e.Src]
		valid := ok && !c.ambiguous
		// 名册暂缺时，保留仍有旧基线的租约。DNS 和共享帧没有租约代次。
		if lease, ok := w.leases[e.Src]; ok && (!valid || c.rank != addressConfirmed && c.mac == lease.mac) {
			if _, seen := prev[e.key()]; seen {
				book.leases[e.Src] = lease
			}
		}
		if !e.Acct || valid && len(w.pending) == 0 {
			continue
		}
		k := e.key()
		old, held := w.pending[k]
		_, seen := prev[k]
		if valid {
			// 必须有覆盖首次观测的邻居确认。只有后来的 MAC 或 DNS 不能证明
			// 先前的流量是谁的，仍遵守恢复首帧只建基线的约定。
			if held && !changed[e.Src] && c.rank == addressConfirmed && c.seen <= old.seen && seen &&
				starts[k].IsZero() && now.Sub(old.at) >= 0 && now.Sub(old.at) <= usageTailTTL &&
				old.at.Hour() == now.Hour() && e.UpB >= old.up && e.DnB >= old.dn {
				prev[k] = [2]uint64{}
			}
			continue
		}
		if e.UpB == 0 && e.DnB == 0 {
			continue
		}
		w.count++
		if prev == nil || len(next) >= identMaxPending || seen && !held {
			continue
		}
		if held && (now.Sub(old.at) > usageTailTTL || now.Before(old.at) || old.at.Hour() != now.Hour() || e.UpB < old.up || e.DnB < old.dn || !starts[k].IsZero()) {
			continue
		}
		if next == nil {
			next = make(map[string]unboundUsage)
		}
		if !held {
			old = unboundUsage{at: now, seen: sn.at.Unix(), up: e.UpB, dn: e.DnB}
		}
		next[k] = old
	}
	w.pending, w.leases = next, book.leases
}

// 只为当前汇总报告最近一次完整快照的未确认来源，不把它分摊到具体 MAC。
func (s *server) pendingUsageOwners(now time.Time) int {
	appUsage.mu.Lock()
	defer appUsage.mu.Unlock()
	w := &appUsage.unbound
	if appUsage.sessionDir == s.hncDir && !now.Before(w.observed) && now.Sub(w.observed) <= usageTailTTL {
		return w.count
	}
	return 0
}

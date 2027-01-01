package main

import (
	"sort"
	"strings"
	"time"
)

// 连接表和事件订阅由两个线程读取。完整快照先看到连接消失时，
// 只撤下活动基线，给已在接收或解码中的 DESTROY 保留最后一次读数。
// 每次会话换代清空，最多保留一张满连接表，覆盖多个 30 秒低功耗采样周期。
const usageTailTTL = 2 * time.Minute

type usageTail struct {
	counts  [2]uint64
	owner   string
	expires time.Time
	origin  *usageOrigin // 首次确认连接消失的那轮，和即时流量共用活跃阈值
	// 前一条连接的最后快照、同一元组下一条连接首次出现的时刻。
	observed, reused time.Time
	deferred         *usageOrigin   // 先记差分。若终值证明更早即已复用，补回本次读数所在轮
	balance          *appUsageDelta // 读数回落，待换代得到印证后补足新首帧
	older            *usageTail     // 同一元组在上一条终值到达之前再次复用
	overlap          *appUsageDelta // 读表时已复用，暂缓可能同时出现在两轮的字节
}

type usageTailWindow struct {
	last              time.Time // 最近一次完整快照
	previous, through time.Time // 最近两轮已消费的通知时间上界
	origin            *usageOrigin
	missing           map[string]usageTail
	count             int                  // 含同元组的所有未结尾段
	starts            map[string]time.Time // 上一轮的 NEW，用来区别迟到的短流与现有连接
	awaitNew          map[string]int       // 活动元组已结算的短流及首帧还缺几条 NEW
	settled           map[usageReceipt]struct{}
	overflow          map[string]time.Time // 未能保留尾段的来源地址，最多影响原有的等待窗口
}

// 同批通知共享接收时刻，同一元组又可快速复用，须同时核对最终计数。
type usageReceipt struct {
	key    string
	at     int64
	up, dn uint64
}

// 同一元组的多条 NEW 可一起到达，也可分多轮迟到。
// 先与已计费的连接配对，剩余通知交给终值和快照核验。
func (w *usageTailWindow) matchNew(key string, starts map[string]time.Time, extra map[string]ctNewExtra) bool {
	waiting := w.awaitNew[key]
	if waiting <= 0 || starts[key].IsZero() {
		return false
	}
	e := extra[key]
	if e.count >= waiting {
		// 首条是迟到通知，最后一条才有可能对应本轮的复用。
		e.count -= waiting
		extra[key], starts[key] = e, e.last
		w.awaitNew[key] = 0
		return false
	}
	w.awaitNew[key] = waiting - 1 - e.count
	delete(starts, key)
	delete(extra, key)
	return true
}

// 计量前后共用这一轮的输入，避免交错使用更新前后的归属和读数。
// 此处只引用已有的表。baseline、starts、extra 会随事件配对而消耗。
type usageBatch struct {
	snapshot                 *ctSnapshot
	baseline                 map[string][2]uint64
	priorOwner, currentOwner map[string]string
	starts                   map[string]time.Time
	extra                    map[string]ctNewExtra
}

// 先分出旧通知，不能让它删除已复用元组的新基线。两个订阅各自计时，
// NEW 先被读到，不能证明后收到的 DESTROY 属于新连接。
func (w *usageTailWindow) take(now time.Time, events []ctDestroy, b *usageBatch) ([]ctDestroy, []appUsageDelta, uint64) {
	late, invalid := w.refreshTails(now, b)
	w.matchStarts(now, b)
	snap := b.snapshot.at
	distinct, ends, through, seen := w.distinctEnds(events, snap)
	current := events[:0]
	for _, ev := range distinct {
		tail, found, ambiguous := w.pop(ev, b.snapshot, b.baseline, ends[ev.Key] > 1)
		if ambiguous {
			invalid++
		}
		if !found {
			counts, live := b.baseline[ev.Key]
			old, mac := b.priorOwner[ev.Src], b.currentOwner[ev.Src]
			started := b.starts[ev.Key]
			row, present := b.snapshot.counters[ev.Key]
			waiting, paid := w.awaitNew[ev.Key]
			// 已在上轮快照前收到终值，或上轮多收到一条 NEW，都能证明
			// 存在上一代。即使其终值更大，也不能冲掉仍在增长的基线。
			earlier := ev.At.Before(w.last) || waiting < 0
			if paid && live && present && row.up >= counts[0] && row.dn >= counts[1] &&
				ev.HasCnt && (earlier || !ev.covers(counts)) && ev.At.After(w.previous) && old != "" && old == mac {
				tail.owner, tail.origin = mac, w.origin
				if started.IsZero() || started.After(w.last) {
					w.awaitNew[ev.Key] = min(waiting+1, ctEventMaxBuffered+1)
				}
			} else if ev.At.Before(w.last) {
				if w.origin == nil || w.previous.IsZero() || !ev.At.After(w.previous) {
					continue
				}
				// 上轮已有更晚的 NEW 时，先前的短连接与当前基线无关。
				started = w.starts[ev.Key]
				if live && !ev.At.Before(started) {
					continue
				}
				tail.owner, tail.origin = old, w.origin
			} else if live && present && ev.At.After(snap) && ev.covers(counts) &&
				(row.up < counts[0] || row.dn < counts[1] || row.up > ev.UpB || row.dn > ev.DnB) {
				// 旧行的两个计数都应在旧基线和终值之间。任一方向越界，
				// 新行就已入表，不受两个订阅完成读取的次序影响。
				if old != "" && old != mac {
					invalid++
					continue
				}
				tail.owner, tail.counts = mac, counts
				delete(b.baseline, ev.Key)
			} else if live && started.After(snap) && !ev.At.Before(started) && !ev.covers(counts) {
				if old != "" && old != mac || counts == missingUsageBaseline() {
					invalid++
					continue
				}
				tail.owner = mac
			} else {
				if !live && w.uncertain(ev, started) {
					invalid++
					continue
				}
				if old != "" && old != mac || mac != "" && (!ev.HasCnt || counts == missingUsageBaseline()) {
					invalid++
				}
				current = append(current, ev)
				continue
			}
			if w.uncertain(ev, started) || tail.origin != nil && now.Sub(tail.origin.at) >= usageTailTTL {
				tail.counts = missingUsageBaseline()
			}
		}

		var lost bool
		late, lost = tail.settle(ev, late)
		if lost {
			invalid++
		}
	}
	w.starts = b.starts
	w.previous, w.through, w.settled = w.through, through, seen
	return current, late, invalid
}

// 过期尾段先结清或标记缺口，再核对暂扣的首帧与新快照。
func (w *usageTailWindow) refreshTails(now time.Time, b *usageBatch) ([]appUsageDelta, uint64) {
	var late []appUsageDelta
	var invalid uint64
	for src, until := range w.overflow {
		if !now.Before(until) {
			delete(w.overflow, src)
		}
	}
	for key, tail := range w.missing {
		var newer *usageTail
		for t := &tail; t != nil; t = t.older {
			if now.Before(t.expires) {
				newer = t
				continue
			}
			for old := t; old != nil; old = old.older {
				if old.deferred != nil || old.balance != nil {
					invalid++
				}
				if o := old.overlap; o != nil && o.origin != nil {
					late = append(late, *o)
					invalid++
				}
				w.count--
			}
			if newer == nil {
				delete(w.missing, key)
			} else {
				newer.older = nil
				w.missing[key] = tail
			}
			break
		}
		if newer == nil {
			continue
		}
		if tail.balance != nil && w.awaitNew[key] > 0 && !b.starts[key].IsZero() {
			// 首帧已经回落，NEW 是对上轮换代的确认。旧终值仍须扣除旧基线。
			w.matchNew(key, b.starts, b.extra)
			late = append(late, *tail.balance)
			tail.balance = nil
			w.missing[key] = tail
		}
		if o := tail.overlap; o != nil && o.origin == nil {
			row, ok := b.snapshot.counters[key]
			if ok && row.up >= tail.counts[0] && row.dn >= tail.counts[1] &&
				!b.starts[key].After(w.last) && b.currentOwner[usageSource(key)] == tail.owner {
				// 两轮读数可能属于同一新流。先计差分，等旧流的终值裁决首段。
				b.baseline[key] = tail.counts
			} else {
				tail.overlap = nil
				w.missing[key] = tail
			}
		}
		if at := b.starts[key]; at.After(tail.observed) && (tail.reused.IsZero() || at.Before(tail.reused)) {
			tail.reused = at
			w.missing[key] = tail
		}
	}
	return late, invalid
}

func (w *usageTailWindow) matchStarts(now time.Time, b *usageBatch) {
	snap := b.snapshot.at
	// 只有部分行没有计数时才需要从原表确认这些连接仍在。
	if len(b.starts) > 0 && len(w.awaitNew) > 0 && len(b.snapshot.counters) < len(b.snapshot.entries) {
		for i := range b.snapshot.entries {
			if e := &b.snapshot.entries[i]; !e.Acct {
				w.matchNew(e.key(), b.starts, b.extra)
			}
		}
	}
	// NEW 与旧连接的消失可能在同一次取队发生。先把旧读数转到尾段窗口，
	// 否则刚出现又已销毁的同元组短连接会被误扣掉上一条的累计量。
	for key := range b.starts {
		counts, active := b.baseline[key]
		if !active || w.last.IsZero() {
			continue
		}
		row, present := b.snapshot.counters[key]
		continuous := present && row.up >= counts[0] && row.dn >= counts[1]
		if continuous && w.matchNew(key, b.starts, b.extra) {
			continue
		}
		// 开始读表后也可能发生复用。计数已经下降，说明读到的是新流。
		started := b.starts[key]
		if !started.After(w.last) || started.After(snap) && (!present || counts == missingUsageBaseline() || continuous) {
			continue
		}
		w.retire(key, counts, b.priorOwner, b.currentOwner, now, started)
		// 之前的短流也可能尚未送达终值。若已从零计费，先保留差分，
		// 等终值到达再补足两代总量。
		if _, paid := w.awaitNew[key]; paid && continuous {
			t, ok := w.missing[key]
			if ok && t.reused == started && t.counts == counts {
				t.deferred = w.origin
				w.missing[key] = t
				continue
			}
		}
		delete(b.baseline, key)
	}
}

func (w *usageTailWindow) distinctEnds(events []ctDestroy, snap time.Time) ([]ctDestroy, map[string]int, time.Time, map[usageReceipt]struct{}) {
	if len(events) == 0 {
		return events, nil, snap, nil
	}
	// 短连接的通知可能在上轮取队后才解码完成。保留最近一轮的回执，
	// 更早的通知须有尚未结算的尾段，绝不能删除已复用元组的基线。
	if len(events) > 1 {
		sort.SliceStable(events, func(i, j int) bool { return events[i].At.Before(events[j].At) })
	}
	// 读表与取队之间也可能收到通知。记录实际覆盖的最晚时刻，
	// 这样仅保留一批回执就能识别跨轮重放，数量不超过 ctEventMaxBuffered。
	through := snap
	if n := len(events); events[n-1].At.After(through) {
		through = events[n-1].At
	}
	distinct := events[:0]
	seen := make(map[usageReceipt]struct{}, len(events))
	var ends map[string]int
	for _, ev := range events {
		id := usageReceipt{ev.Key, ev.At.UnixNano(), ev.UpB, ev.DnB}
		if _, dup := w.settled[id]; dup {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		distinct = append(distinct, ev)
		// 只有同一元组两条独立终值才能同时结清新旧流，重放不算。
		if len(events) > 1 {
			if t, ok := w.missing[ev.Key]; ok && (!t.reused.IsZero() || t.older != nil) {
				if ends == nil {
					ends = make(map[string]int)
				}
				ends[ev.Key]++
			}
		}
	}
	return distinct, ends, through, seen
}

// 已配对的终值只结算尚未计入的部分。返回值标记无法核实的尾段。
func (tail *usageTail) settle(ev ctDestroy, late []appUsageDelta) ([]appUsageDelta, bool) {
	if tail.owner == "" {
		return late, false
	}
	if tail.balance != nil {
		late = append(late, *tail.balance)
	}
	if !ev.HasCnt || tail.counts == missingUsageBaseline() {
		if tail.overlap != nil {
			late = append(late, *tail.overlap)
		}
		return late, true
	}
	if o := tail.overlap; o != nil {
		if ev.covers(tail.counts) {
			// 原行归旧流。新流的首段补到下一轮。
			o.Up, o.Dn = tail.counts[0], tail.counts[1]
			late = append(late, *o)
		} else {
			// 原行超过旧终值，只可能是新流。首轮已计「新读数减旧基线」，
			// 再加旧终值，恰好是「新读数加旧流尾段」。
			tail.counts = [2]uint64{}
		}
	}
	dl := ev.delta(tail.counts)
	dl.heldOwner, dl.origin = tail.owner, tail.origin
	late = append(late, dl)
	return late, false
}

// 缓存满后，缺少旧基线不能证明一条流从未被记账。独立的 NEW 仍可用。
func (w *usageTailWindow) uncertain(ev ctDestroy, started time.Time) bool {
	_, dropped := w.overflow[ev.Src]
	return dropped && (started.IsZero() || started.After(ev.At))
}

func (ev ctDestroy) covers(counts [2]uint64) bool {
	return ev.HasCnt && ev.UpB >= counts[0] && ev.DnB >= counts[1]
}

// 同一销毁通道按接收顺序结算。跨过 NEW 时，两个方向都达到旧基线的终值
// 仍可能来自原连接。多次复用先配最早尚未结算的一代，保留小于基线的新短流。
func (w *usageTailWindow) pop(ev ctDestroy, sn *ctSnapshot, prev map[string][2]uint64, both bool) (out usageTail, found, ambiguous bool) {
	key := ev.Key
	head, ok := w.missing[key]
	if !ok {
		return usageTail{}, false, false
	}
	row, present := sn.counters[key]
	counts, live := prev[key]
	// 读表后才收到终值时，本轮仍在表中的也可能是刚结束的连接。
	later := present && (!ev.At.After(sn.at) || row.up > ev.UpB || row.dn > ev.DnB)
	resolved := both || later || live && ev.At.Before(w.last)
	var t, newer, prior *usageTail
	var base [2]uint64
	for c := &head; c != nil; prior, c = c, c.older {
		if c.deferred != nil && ev.HasCnt {
			// 旧终值和独立短流都应全计：已付首帧加本轮差分，恰为当前读数。
			// 只剩一条兼容终值时，保留常规差分并提示缺口。
			if !resolved && !ev.At.Before(c.observed) {
				// 终值还须能覆盖最新已付读数，才可能属于刚离表的连接。
				if t != nil && ev.covers(base) {
					continue
				}
				if live && ev.covers(counts) {
					ambiguous = true
					base = c.counts
				}
			}
			t, newer = c, prior
			continue
		}
		if ev.At.Before(c.observed) {
			continue
		}
		b := c.counts
		if o := c.overlap; o != nil {
			b = [2]uint64{o.Up, o.Dn}
		}
		// 两个订阅的读取顺序不能推翻计数证据。小于任一方向基线的
		// 终值不属于该代，即使 DESTROY 比 NEW 先被读到。
		if !c.reused.IsZero() {
			if b != missingUsageBaseline() && !ev.covers(b) {
				// 两条终值同时到达，较早一条不能覆盖刚离表的已付行。
				// 它必须早于该行，后一条仍需抵扣本代的读数。
				if _, paid := w.awaitNew[key]; paid && both && !live && c.origin == nil && c.older == nil {
					return usageTail{owner: c.owner, origin: w.origin}, true, false
				}
				continue
			}
			if !resolved && c.owner != "" && b != missingUsageBaseline() {
				ambiguous = true
			}
		}
		// 只剩一条终值且两代都已消失时，选择能被终值覆盖的较大基线。
		if t == nil || resolved || !ev.covers(base) || b[0] >= base[0] && b[1] >= base[1] {
			t, newer, base = c, prior, b
		} else if ev.covers(b) {
			base = [2]uint64{max(base[0], b[0]), max(base[1], b[1])}
		}
	}
	if t == nil {
		return usageTail{}, false, false
	}
	if ambiguous && t.deferred == nil && live && ev.covers(counts) {
		if counts[0] >= base[0] && counts[1] >= base[1] {
			// 新连接才是较大基线，按常规路径结算并继续等旧尾段。
			return usageTail{}, false, true
		}
		base = [2]uint64{max(base[0], counts[0]), max(base[1], counts[1])}
	}
	w.count--
	if newer != nil {
		newer.older = t.older
		w.missing[key] = head
	} else if t.older != nil {
		w.missing[key] = *t.older
	} else {
		delete(w.missing, key)
	}
	out = *t
	if out.deferred != nil {
		if ambiguous && live && ev.covers(counts) {
			return usageTail{}, false, true
		}
		if out.origin == nil && ev.covers(out.counts) && !ev.At.Before(out.observed) {
			// 本轮已拿到可核验的旧终值，沿用常规旧尾段加完整新行。
			delete(prev, key)
		} else {
			// 终值不能覆盖 NEW 之前的读数，换代至迟发生在该次读表时。
			if ev.At.Before(out.observed) || !ev.covers(out.counts) {
				out.origin = out.deferred
			}
			out.counts = [2]uint64{}
		}
	}
	if ambiguous && out.overlap == nil {
		// 两个方向的较大读数可能分属不同代。仅用于计算各方向可确认的
		// 最小增量，不把组合值写回任何连接的实际基线。
		out.counts = base
	}
	return out, true, ambiguous
}

func (w *usageTailWindow) retire(key string, counts [2]uint64, previous, currentOwner map[string]string, now, reused time.Time) {
	if w.missing == nil {
		w.missing = make(map[string]usageTail)
	}
	src := usageSource(key)
	mac := previous[src]
	if w.count >= ctMaxLines {
		if mac != "" {
			if w.overflow == nil {
				w.overflow = make(map[string]time.Time)
			}
			w.overflow[src] = now.Add(usageTailTTL)
		}
		return
	}
	if currentOwner[src] != mac {
		counts = missingUsageBaseline()
	}
	tail := usageTail{counts: counts, owner: mac, observed: w.last, expires: now.Add(usageTailTTL), reused: reused}
	if old, ok := w.missing[key]; ok {
		prior := old
		tail.older = &prior
	}
	w.missing[key] = tail
	w.count++
}

func (t usageTail) hold(key string, up, down uint64) *appUsageDelta {
	proto, src, _, dst, port, _ := splitCtKey(key)
	return &appUsageDelta{heldOwner: t.owner, Key: key, Proto: proto, Src: src, Dst: dst, Dport: port,
		Up: up, Dn: down, IsIPv6: strings.Contains(dst, ":")}
}

// prev 里已通过常规 DESTROY 结清的键已被删除。只有未经结清且消失的才暂存。
func (w *usageTailWindow) advance(origin *usageOrigin, b *usageBatch, next map[string][2]uint64) {
	snap := b.snapshot.at
	for key, started := range w.starts {
		if !started.After(w.last) {
			continue
		}
		sampled, live := next[key]
		if !started.After(snap) {
			// NEW 证明连接始于本轮。即使首帧缺计数，也能从零开始差分。
			if sampled == missingUsageBaseline() {
				src := usageSource(key)
				if mac := b.currentOwner[src]; mac != "" && (b.priorOwner[src] == "" || b.priorOwner[src] == mac) {
					next[key] = [2]uint64{}
				}
			}
			continue
		}
		if counts, known := b.baseline[key]; known {
			if !live {
				sampled = counts
			}
			w.retire(key, sampled, b.priorOwner, b.currentOwner, origin.at, started)
			if t := w.missing[key]; t.reused == started && t.owner != "" && t.counts != missingUsageBaseline() &&
				sampled != counts && sampled[0] >= counts[0] && sampled[1] >= counts[1] {
				t.overlap = t.hold(key, counts[0], counts[1])
				w.missing[key] = t
			}
			delete(next, key)
			delete(b.baseline, key)
		}
	}
	for key, counts := range b.baseline {
		sampled, live := next[key]
		if !live {
			w.retire(key, counts, b.priorOwner, b.currentOwner, origin.at, time.Time{})
			continue
		}
		if counts == missingUsageBaseline() || sampled[0] >= counts[0] && sampled[1] >= counts[1] {
			continue
		}
		// 计数回落而通知尚未到达。差分已经计了 max(新−旧, 0)，
		// 只需暂存 min(新, 旧)。换代确认后两个方向各自恰好计入新首帧。
		w.retire(key, counts, b.priorOwner, b.currentOwner, origin.at, snap)
		if t := w.missing[key]; t.reused == snap && t.owner != "" && t.counts == counts {
			t.balance = t.hold(key, min(counts[0], sampled[0]), min(counts[1], sampled[1]))
			t.balance.origin = origin
			w.missing[key] = t
			delete(b.baseline, key)
		}
	}
	for key, tail := range w.missing {
		if tail.overlap != nil && tail.origin == w.origin && w.origin != nil {
			tail.overlap.origin = origin
		}
		if tail.origin == nil {
			tail.origin = origin
			w.missing[key] = tail
		}
		if _, live := next[key]; live && tail.reused.IsZero() {
			tail.reused = snap
			w.missing[key] = tail
		}
	}
	// 等待集合只保留当前表内已计量的连接。会话初始快照只建基线。
	for key := range w.awaitNew {
		if _, live := next[key]; !live {
			delete(w.awaitNew, key)
		}
	}
	if !w.last.IsZero() {
		for key, counts := range next {
			if counts == missingUsageBaseline() {
				continue
			}
			waiting := 0
			if prior, seen := b.baseline[key]; seen {
				// 初始只建基线的行，首次实际收取增量后也有已付读数。
				// 历史基线已在差分里扣过，不能再按一条完整新流收费。
				if _, paid := w.awaitNew[key]; paid || prior == counts || prior == missingUsageBaseline() {
					continue
				}
				if src := usageSource(key); b.priorOwner[src] == "" || b.priorOwner[src] != b.currentOwner[src] {
					continue
				}
			} else {
				// 一条在表首帧，加上独立短流，减去本轮所有建连通知。
				waiting = 1 - b.extra[key].count
				if !w.starts[key].IsZero() {
					waiting--
				}
			}
			if w.awaitNew == nil {
				w.awaitNew = make(map[string]int)
			}
			w.awaitNew[key] = waiting
		}
	}
	w.last, w.origin = snap, origin
}

// 跨零点的窗口可能还要补前日的活跃秒数。只在仍有引用时保留旧日表。
func (w *usageTailWindow) needsDay(day *appUsageDay, now time.Time) bool {
	if day == nil {
		return false
	}
	midnight := localDayStart(now).Unix()
	uses := func(o *usageOrigin) bool {
		return o != nil && (o.day == day || o.at.Unix()-int64(o.seconds) < midnight)
	}
	if uses(w.origin) {
		return true
	}
	for _, tail := range w.missing {
		for t := &tail; t != nil; t = t.older {
			if uses(t.origin) || uses(t.deferred) || t.overlap != nil && uses(t.overlap.origin) {
				return true
			}
		}
	}
	return false
}

func (ev ctDestroy) delta(prev [2]uint64) appUsageDelta {
	proto, dport := ctKeyProtoDport(ev.Key)
	return appUsageDelta{Src: ev.Src, Dst: ev.Dst, Key: ev.Key, Proto: proto, Dport: dport, IsIPv6: strings.Contains(ev.Dst, ":"), Closing: true,
		Up: satSub(ev.UpB, prev[0]), Dn: satSub(ev.DnB, prev[1])}
}

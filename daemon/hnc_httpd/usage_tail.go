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
	pair    *usagePair
	counts  [2]uint64
	owner   string
	expires time.Time
	origin  *usageOrigin // 首次确认连接消失的那轮，和即时流量共用活跃阈值
	// 前一条连接的最后快照、同一元组下一条连接首次出现的时刻。
	observed, reused time.Time
	deferred         *usageOrigin // 先记差分。若终值证明更早即已复用，补回本次读数所在轮
	balance          *usageBalance
	sample           *usageOrigin   // 末次可见读数所属的窗口
	priorEnds        int            // 连续读数之间同批到达的多代 NEW，先结清更早的终值
	older            *usageTail     // 同一元组在上一条终值到达之前再次复用
	overlap          *appUsageDelta // 读表时已复用，暂缓可能同时出现在两轮的字节
}

// 同一已付读数可能同时连接两个窗口。计数回落后，NEW 可以确认下一代首帧。
// 旧终值暂扣的差额则要等另一条能覆盖读数的终值。
type usageBalance struct {
	first, terminal *appUsageDelta
}

type usageStarts struct {
	app       string // 本代最近一次已计费的应用，零增量的下一轮仍与该应用共用阈值
	waiting   int    // 已结算的短流及首帧还缺几条 NEW，负数表示多收到的通知
	continued bool   // 上次读数延续旧基线，两次采样间可能已复用
	surplus   uint32 // 多余的 NEW 至迟在哪一轮出现
}

type usageTailWindow struct {
	history           [usageTailTTL / appUsageEvery]usageRead
	sequence          uint32
	trimmed           bool
	rows              int
	last              time.Time // 最近一次完整快照
	previous, through time.Time // 最近两轮已消费的通知时间上界
	origin            *usageOrigin
	missing           map[string]usageTail
	count             int                  // 含同元组的所有未结尾段
	starts            map[string]time.Time // 上一轮的 NEW，用来区别迟到的短流与现有连接
	awaitNew          map[string]usageStarts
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
	state := w.awaitNew[key]
	waiting := state.waiting
	if waiting <= 0 || starts[key].IsZero() {
		return false
	}
	e := extra[key]
	if e.count >= waiting {
		// 首条是迟到通知，最后一条才有可能对应本轮的复用。
		e.count -= waiting
		extra[key], starts[key] = e, e.last
		state.waiting = 0
		w.awaitNew[key] = state
		return false
	}
	state.waiting = waiting - 1 - e.count
	w.awaitNew[key] = state
	delete(starts, key)
	delete(extra, key)
	return true
}

// 计量前后共用这一轮的输入，避免交错使用更新前后的归属和读数。
// 此处只引用已有的表。baseline、starts、extra 会随事件配对而消耗。
type usageBatch struct {
	possible                 map[string]usageTransition
	snapshot                 *ctSnapshot
	baseline                 map[string][2]uint64
	claimed                  map[string]bool
	priorOwner, currentOwner map[string]string
	starts                   map[string]time.Time
	extra                    map[string]ctNewExtra
}

// 常规差分到 appUsageAcctStep 才删除旧读数，匹配后续终值时已经不能再用。
func (b *usageBatch) availableBaseline(key string) ([2]uint64, bool) {
	counts, live := b.baseline[key]
	return counts, live && !b.claimed[key]
}

// 独立短流消耗一条 NEW，余下的才与当前行配对。
func (b *usageBatch) countShort(key string) {
	if _, visible := b.snapshot.counters[key]; !visible {
		return
	}
	if b.extra == nil {
		b.extra = make(map[string]ctNewExtra)
	}
	e := b.extra[key]
	e.count--
	b.extra[key] = e
}

// 终值暂不能确定属于哪一代。保留真实的已付读数，另一条终值覆盖它时
// 再把两代计数相交的部分补到原窗口。
func (w *usageTailWindow) reserve(now time.Time, b *usageBatch, credit *appUsageDelta) bool {
	key := credit.Key
	counts, live := b.availableBaseline(key)
	if !live || counts == missingUsageBaseline() || b.currentOwner[credit.Src] != credit.heldOwner ||
		b.priorOwner[credit.Src] != credit.heldOwner {
		return false
	}
	var reused time.Time
	if row, visible := b.snapshot.counters[key]; visible {
		if row.up >= counts[0] && row.dn >= counts[1] {
			return false
		}
		// advance 仍要用原读数算本轮差分，届时把待补首帧挂到同一代。
		reused = b.snapshot.at
	} else {
		delete(b.baseline, key)
	}
	if !w.retire(key, counts, b.priorOwner, b.currentOwner, now, reused) {
		return false
	}
	t := w.missing[key]
	t.balance = &usageBalance{terminal: credit}
	w.missing[key] = t
	return true
}

// 先分出旧通知，不能让它删除已复用元组的新基线。两个订阅各自计时，
// NEW 先被读到，不能证明后收到的 DESTROY 属于新连接。
func (w *usageTailWindow) take(now time.Time, events []ctDestroy, b *usageBatch) ([]ctDestroy, []appUsageDelta, uint64) {
	late := w.refreshTails(now, b)
	var invalid uint64
	w.matchStarts(now, b)
	snap := b.snapshot.at
	distinct, ends, through, seen := w.distinctEnds(events, snap)
	w.checkTiming(now, b, distinct)
	current := events[:0]
	for _, ev := range distinct {
		if pair, ok := w.pairedEnds(ev, now, b); ok {
			late = append(late, pair...)
			continue
		}
		tail, found, ambiguous := w.pop(ev, now, b, ends[ev.Key] > 1)
		if ambiguous {
			invalid++
		}
		if !found {
			counts, live := b.availableBaseline(ev.Key)
			old, mac := b.priorOwner[ev.Src], b.currentOwner[ev.Src]
			started := b.starts[ev.Key]
			row, present := b.snapshot.counters[ev.Key]
			state, paid := w.awaitNew[ev.Key]
			// 已在上轮快照前收到终值，或上轮多收到一条 NEW，都能证明
			// 存在上一代。即使其终值更大，也不能冲掉仍在增长的基线。
			continuing := present && row.up >= counts[0] && row.dn >= counts[1]
			if live && continuing && old != "" && old != mac && !ev.covers(counts) {
				invalid++
				continue
			}
			earlier := ev.At.Before(w.last) || state.waiting < 0 && continuing
			if paid && live && counts != missingUsageBaseline() && ev.HasCnt && (earlier || !ev.covers(counts)) &&
				ev.At.After(w.previous) && old != "" && old == mac {
				origin := w.origin
				if state.waiting < 0 && continuing {
					// 一轮内多条 NEW 证明其中的短流至迟已经结束。
					if age := w.sequence - state.surplus; age > 0 {
						if age > uint32(len(w.history)) {
							invalid++
							continue
						}
						r := &w.history[age-1]
						if r.origin == nil || now.Sub(r.origin.at) >= usageTailTTL || r.owners[ev.Src] != mac {
							invalid++
							continue
						}
						origin = r.origin
					}
				}
				tail.owner = mac
				tail.origin, _ = w.firstBeyond(ev, mac, counts, origin, now)
				if tail.origin == nil {
					invalid++
					continue
				}
				if !present && !earlier && !started.After(snap) {
					credit := ev.overlapWith(counts, mac, tail.origin)
					if !w.reserve(now, b, credit) {
						invalid++
						continue
					}
					tail.counts = counts
				}
				if started.IsZero() || started.After(w.last) {
					state.waiting = min(state.waiting+1, ctEventMaxBuffered+1)
					w.awaitNew[ev.Key] = state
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
			} else if !live && !b.claimed[ev.Key] && present && ev.HasCnt && ev.At.After(snap) &&
				(row.up > ev.UpB || row.dn > ev.DnB) && (old == "" || old == mac) {
				// 前一条终值已结清旧基线。这条属于未采样的短流，
				// 计数不及表内行，不能把新一代的首帧标成已结束。
				tail.owner = mac
				b.countShort(ev.Key)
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
				if live {
					b.claimed[ev.Key] = true
				} else {
					b.countShort(ev.Key)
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
func (w *usageTailWindow) refreshTails(now time.Time, b *usageBatch) []appUsageDelta {
	var late []appUsageDelta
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
				late = old.unsettled(late)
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
		if held := tail.balance; held != nil && held.first != nil && w.awaitNew[key].waiting > 0 && !b.starts[key].IsZero() {
			// 首帧已经回落，NEW 是对上轮换代的确认。旧终值仍须扣除旧基线。
			w.matchNew(key, b.starts, b.extra)
			late = append(late, *held.first)
			held.first = nil
			if held.terminal == nil {
				tail.balance = nil
				w.missing[key] = tail
			}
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
	return late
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
		// 交接当轮的 NEW 也可能属于已经看到的旧设备连接。
		// 在终值证明复用前，保留基线供原有换主过滤使用。
		if src := usageSource(key); continuous && b.priorOwner[src] != "" && b.priorOwner[src] != b.currentOwner[src] {
			continue
		}
		if (continuous || !present) && w.matchNew(key, b.starts, b.extra) {
			continue
		}
		// 开始读表后也可能发生复用。计数已经下降，说明读到的是新流。
		started := b.starts[key]
		if state, paid := w.awaitNew[key]; paid && state.continued && continuous && !started.After(w.last) {
			// 上轮读表前就收到的 NEW 在本轮才入队。没有欠收的 NEW 时，
			// 它证明上轮已换代；同批后续的 NEW 仍用于本轮交接。
			e := b.extra[key]
			if e.last.After(w.last) {
				started = e.last
				b.starts[key] = started
			} else {
				state.waiting = max(-ctEventMaxBuffered, state.waiting-1-e.count)
				state.surplus = w.sequence
				w.awaitNew[key] = state
				delete(b.starts, key)
				delete(b.extra, key)
				continue
			}
		}
		if !started.After(w.last) || started.After(snap) && (!present || counts == missingUsageBaseline() || continuous) {
			continue
		}
		w.retire(key, counts, b.priorOwner, b.currentOwner, now, started)
		// 之前的短流也可能尚未送达终值。若已从零计费，先保留差分，
		// 等终值到达再补足两代总量。
		if state, paid := w.awaitNew[key]; paid && continuous {
			t, ok := w.missing[key]
			if ok && t.reused == started && t.counts == counts {
				t.deferred = t.sample
				if extra := b.extra[key]; state.continued && !extra.last.After(snap) {
					t.priorEnds = extra.count
				}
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
	if held := tail.balance; held != nil {
		if held.first != nil {
			late = append(late, *held.first)
		}
		if held.terminal != nil && ev.covers(tail.counts) {
			late = append(late, *held.terminal)
		}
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

func (ev ctDestroy) overlapWith(counts [2]uint64, owner string, origin *usageOrigin) *appUsageDelta {
	dl := ev.delta([2]uint64{})
	dl.Up, dl.Dn = min(ev.UpB, counts[0]), min(ev.DnB, counts[1])
	dl.origin, dl.heldOwner = origin, owner
	return &dl
}

func (ev ctDestroy) covers(counts [2]uint64) bool {
	return ev.HasCnt && ev.UpB >= counts[0] && ev.DnB >= counts[1]
}

// 同一销毁通道按接收顺序结算。跨过 NEW 时，两个方向都达到旧基线的终值
// 仍可能来自原连接。多次复用先配最早尚未结算的一代，保留小于基线的新短流。
func (w *usageTailWindow) pop(ev ctDestroy, now time.Time, batch *usageBatch, both bool) (out usageTail, found, ambiguous bool) {
	sn := batch.snapshot
	key := ev.Key
	head, ok := w.missing[key]
	if !ok {
		return usageTail{}, false, false
	}
	row, present := sn.counters[key]
	counts, live := batch.availableBaseline(key)
	// 读表后才收到终值时，本轮仍在表中的也可能是刚结束的连接。
	later := present && (!ev.At.After(sn.at) || row.up > ev.UpB || row.dn > ev.DnB)
	resolved := both || later || live && ev.At.Before(w.last)
	var t, newer, prior *usageTail
	var base [2]uint64
	for c := &head; c != nil; prior, c = c, c.older {
		if c.pair != nil {
			continue
		}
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
		if b != missingUsageBaseline() && (ev.HasCnt || !c.reused.IsZero()) && !ev.covers(b) {
			if both && !present && !live && c.origin != nil && c.sample == c.origin {
				// 读表期间完成换代，旧终值补在新行首次出现的那轮，
				// 另一条终值只把该行之后的尾差补到离表时。
				out = usageTail{owner: c.owner, origin: c.sample}
				c.origin = nil
				w.missing[key] = head
				return out, true, false
			}
			// 两条独立终值同批到达时，不能覆盖已付读数的先按更早的一代结清。
			if _, paid := w.awaitNew[key]; paid && both && !live && c.origin == nil && c.older == nil {
				o, _ := w.firstBeyond(ev, c.owner, c.counts, w.origin, now)
				if o == nil {
					return usageTail{}, true, true
				}
				c.reused = time.Time{}
				w.missing[key] = head
				batch.countShort(key)
				return usageTail{owner: c.owner, origin: o}, true, false
			}
			continue
		}
		if !c.reused.IsZero() && !resolved && c.owner != "" && b != missingUsageBaseline() && (c.balance == nil || c.balance.terminal == nil) {
			ambiguous = true
		}
		// 按 FIFO 选最早的相容记录。只有一条终值且不能区分时，按方向暂扣较大值。
		if t != nil && !resolved && ev.covers(base) {
			base = [2]uint64{max(base[0], b[0]), max(base[1], b[1])}
		} else {
			base = b
		}
		t, newer = c, prior
	}
	if t == nil {
		if head.pair != nil {
			return usageTail{}, false, false
		}
		if !ev.At.Before(head.observed) && ev.HasCnt && head.counts != missingUsageBaseline() && !ev.covers(head.counts) {
			// 空表和 NEW 一起出现。只有终值仍能覆盖更早的实测读数时，
			// 才把它暂作前一代，避免暂扣刚建立就结束的独立短流。
			origin, matched := w.firstBeyond(ev, head.owner, head.counts, head.sample, now)
			if origin == nil {
				return usageTail{}, true, true
			}
			delayed := !live && !present && head.origin == nil && w.awaitNew[key].continued && matched
			if !head.reused.IsZero() && !delayed {
				return usageTail{}, false, false
			}
			out = usageTail{owner: head.owner, origin: origin}
			if head.balance == nil {
				out.counts = head.counts
				head.balance = &usageBalance{terminal: ev.overlapWith(head.counts, head.owner, out.origin)}
				w.missing[key] = head
			}
			return out, true, false
		}
		return usageTail{}, false, false
	}
	if t.priorEnds > 0 && (later || ev.At.Before(w.last)) {
		if t.origin == nil {
			batch.countShort(key)
		}
		t.priorEnds--
		w.missing[key] = head
		o, _ := w.firstBeyond(ev, t.owner, t.counts, t.deferred, now)
		if o == nil {
			return usageTail{}, true, true
		}
		return usageTail{owner: t.owner, origin: o}, true, false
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
			delete(batch.baseline, key)
		} else {
			// 终值不能覆盖 NEW 之前的读数，换代至迟发生在该次读表时。
			if ev.At.Before(out.observed) || !ev.covers(out.counts) {
				if out.origin == nil {
					batch.countShort(key)
				}
				out.origin, _ = w.firstBeyond(ev, out.owner, out.counts, out.deferred, now)
				if out.origin == nil {
					return usageTail{}, true, true
				}
			}
			out.counts = [2]uint64{}
		}
	}
	if ambiguous && out.overlap == nil {
		// 先按两个方向各自可确认的最小增量结算。另一代也取得终值时，
		// 再补回暂扣的部分，保持两代用于匹配的原始计数对不变。
		if out.counts != base && out.owner != "" && out.counts != missingUsageBaseline() {
			credit := out.hold(key, satSub(base[0], out.counts[0]), satSub(base[1], out.counts[1]))
			credit.origin, credit.Closing = out.origin, true
			if newer == nil {
				ambiguous = !w.reserve(now, batch, credit)
			} else if newer.owner == out.owner && newer.balance == nil && newer.counts != missingUsageBaseline() {
				newer.balance = &usageBalance{terminal: credit}
				w.missing[key] = head
				ambiguous = false
			}
		}
		out.counts = base
	}
	return out, true, ambiguous
}

func (w *usageTailWindow) retire(key string, counts [2]uint64, previous, currentOwner map[string]string, now, reused time.Time) bool {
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
		return false
	}
	if currentOwner[src] != mac {
		counts = missingUsageBaseline()
	}
	tail := usageTail{counts: counts, owner: mac, sample: w.origin, observed: w.last, expires: now.Add(usageTailTTL), reused: reused}
	if old, ok := w.missing[key]; ok {
		prior := old
		tail.older = &prior
	}
	w.missing[key] = tail
	w.count++
	return true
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
				t.sample = origin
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
		if t := w.missing[key]; t.reused != snap || t.balance == nil {
			w.retire(key, counts, b.priorOwner, b.currentOwner, origin.at, snap)
		}
		if t := w.missing[key]; t.reused == snap && t.owner != "" && t.counts == counts {
			if t.balance == nil {
				t.balance = &usageBalance{}
			}
			t.balance.first = t.hold(key, min(counts[0], sampled[0]), min(counts[1], sampled[1]))
			t.balance.first.origin = origin
			w.missing[key] = t
			delete(b.baseline, key)
		}
	}
	for key, tail := range w.missing {
		if tail.overlap != nil && tail.origin == w.origin && w.origin != nil {
			tail.overlap.origin = origin
		}
		if tail.origin == nil {
			if held := tail.balance; held != nil && held.terminal != nil && held.terminal.origin == nil {
				held.terminal.origin = origin
			}
			tail.origin = origin
			w.missing[key] = tail
		}
		if _, live := next[key]; live && tail.reused.IsZero() {
			tail.reused = snap
			w.missing[key] = tail
		}
	}
	w.remember(b, origin.at)
	w.sequence++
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
			state, paid := w.awaitNew[key]
			if prior, seen := b.baseline[key]; seen {
				// 初始只建基线的行，首次实际收取增量后也有已付读数。
				// 历史基线已在差分里扣过，不能再按一条完整新流收费。
				if state.continued || prior == missingUsageBaseline() || !paid && prior == counts {
					continue
				}
				if src := usageSource(key); b.priorOwner[src] == "" || b.priorOwner[src] != b.currentOwner[src] {
					continue
				}
				if extra := b.extra[key]; extra.count > 0 && !extra.last.After(snap) {
					if t := w.missing[key]; t.origin == origin && t.deferred != nil && t.priorEnds == 0 {
						state.waiting = max(-ctEventMaxBuffered, state.waiting-extra.count)
						state.surplus = w.sequence
					}
				}
				state.continued = true
			} else {
				// 新首帧、旧代未配对的 NEW 和独立短流一并结算。
				state.continued, state.app = false, ""
				state.waiting = min(ctEventMaxBuffered+1, 1+max(0, state.waiting)-b.extra[key].count)
				if !w.starts[key].IsZero() {
					state.waiting--
				}
				if state.waiting < 0 {
					state.surplus = w.sequence
				}
			}
			if w.awaitNew == nil {
				w.awaitNew = make(map[string]usageStarts)
			}
			w.awaitNew[key] = state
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
	for i := range w.history {
		if o := w.history[i].origin; o != nil && now.Sub(o.at) < usageTailTTL && uses(o) {
			return true
		}
	}
	for _, tail := range w.missing {
		for t := &tail; t != nil; t = t.older {
			if held := t.balance; held != nil && held.terminal != nil && uses(held.terminal.origin) {
				return true
			}
			if uses(t.origin) || uses(t.sample) || t.overlap != nil && uses(t.overlap.origin) || t.pair != nil && uses(t.pair.origin) {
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

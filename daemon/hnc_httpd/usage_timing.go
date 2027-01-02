package main

import "time"

// 只引用已经结算过差分的旧表。用于查明迟到终值至迟在哪次读表前结束，
// 不能用于再次收取字节。会话切换与普通尾段一起清空。
type usageRead struct {
	possible map[string]usageTransition
	origin   *usageOrigin
	counts   map[string][2]uint64
	owners   map[string]string
	rows     int
}

// 旧表按分配时的行数计入预算，避免删除已结束项后低估仍在引用的容量。
// 所有旧表合计最多一张满表。空表也保留边界，不能把前后两段同名连接串起来。
func (w *usageTailWindow) remember(b *usageBatch, now time.Time) {
	// 首张快照只建基线，不是旧流已付读数。
	if w.origin != nil && w.sequence > 1 {
		if w.history[len(w.history)-1].origin != nil {
			w.trimmed = true
		}
		copy(w.history[1:], w.history[:])
		f := usageRead{origin: w.origin, rows: len(w.origin.tick)}
		if len(b.baseline) != 0 || len(b.possible) != 0 {
			f.counts, f.owners, f.possible = b.baseline, b.priorOwner, b.possible
			f.rows = max(f.rows, w.rows, len(b.baseline), len(f.owners))
		}
		w.history[0] = f
		remaining := ctMaxLines
		for i, r := range w.history {
			if r.origin == nil {
				break
			}
			remaining -= r.rows
			if remaining < 0 || now.Sub(r.origin.at) >= usageTailTTL {
				w.trimmed = true
				clear(w.history[i:])
				break
			}
		}
	}
	w.rows = len(b.snapshot.entries)
}

// 旧终值达不到已付读数，说明换代至迟发生在这轮。若更早一轮也已超出，
// 补款要归到更早的窗口，不能让随后的心跳单独跨过活跃阈值。
func (w *usageTailWindow) firstBeyond(ev ctDestroy, mac string, counts [2]uint64, origin *usageOrigin, now time.Time) (*usageOrigin, bool) {
	if origin == nil || !ev.HasCnt || ev.covers(counts) || mac == "" {
		return origin, false
	}
	for i := range w.history {
		r := &w.history[i]
		if r.origin == nil && !w.trimmed {
			return origin, false
		}
		if r.origin == nil || now.Sub(r.origin.at) >= usageTailTTL {
			break
		}
		if !r.origin.at.Before(origin.at) {
			continue
		}
		prior, ok := r.counts[ev.Key]
		if !ok || prior[0] > counts[0] || prior[1] > counts[1] {
			return origin, false
		}
		if r.owners[ev.Src] != mac {
			return nil, false
		}
		if ev.covers(prior) {
			return origin, true
		}
		origin, counts = r.origin, prior
	}
	// 更早的读数已过期或超出容量，无法证明又活跃了一轮。保留能确认的
	// 终值字节，不让它改变任何已付窗口的活跃阈值。
	origin.noteTimeLoss(mac)
	return &usageOrigin{day: origin.day, at: origin.at, hour: origin.hour, tick: map[string]uint64{}}, false
}

// 单条终值覆盖已付的前一行时，仍按正常差分结算。只有第二条终值
// 也覆盖前一行却不属于新行，才有「上轮已换代」与「中间一代未采样」
// 两种解释。两代字节相同，不能把尚未证实的时长用于提前封锁。
type usageTransition struct {
	paid, next [2]uint64
}

func (r *usageRead) confirm(ev ctDestroy, mac string, now time.Time) bool {
	candidate, ok := r.possible[ev.Key]
	if !ok {
		return false
	}
	delete(r.possible, ev.Key)
	if r.owners[ev.Src] != mac || now.Sub(r.origin.at) >= usageTailTTL || !ev.covers(candidate.paid) || ev.covers(candidate.next) {
		return false
	}
	r.origin.noteTimeLoss(mac)
	return true
}

func (w *usageTailWindow) checkTiming(now time.Time, b *usageBatch, events []ctDestroy) {
	if w.origin == nil {
		return
	}
	current := usageRead{origin: w.origin, owners: b.priorOwner}
	for _, ev := range events {
		key, mac := ev.Key, b.currentOwner[ev.Src]
		if current.confirm(ev, mac, now) {
			continue
		}
		for i := range w.history {
			if w.history[i].origin == nil || w.history[i].confirm(ev, mac, now) {
				break
			}
		}
		// 已知上轮有新连接、终值早于上轮快照或计数回落时，已有明确的交接证据。
		state := w.awaitNew[key]
		if !state.continued || !w.starts[key].IsZero() || state.waiting < 0 || b.extra[key].count > 0 || !ev.At.After(w.last) || ev.At.After(b.snapshot.at) ||
			mac == "" || b.priorOwner[ev.Src] != mac {
			continue
		}
		prior, ok := w.history[0].counts[key]
		paid, live := b.baseline[key]
		row, present := b.snapshot.counters[key]
		if !ok || !live || !present || w.history[0].owners[ev.Src] != mac ||
			paid[0] < prior[0] || paid[1] < prior[1] || row.up < paid[0] || row.dn < paid[1] {
			continue
		}
		next := [2]uint64{row.up, row.dn}
		if !ev.covers(paid) || ev.covers(next) {
			continue
		}
		delta := paid[0] - prior[0] + paid[1] - prior[1]
		// 与 appTimeStep 同口径。其他连接已足以判定活跃，或与这笔
		// 待核实的字节合起来才可能活跃，都会改变这一轮是否存在缺口。
		if state.app != "" {
			delta = max(delta, w.origin.tick[mac+"|"+state.app])
		}
		if appTimeActive(delta, w.origin.seconds) || !appTimeActive(delta+ev.UpB+ev.DnB, w.origin.seconds) {
			continue
		}
		if current.possible == nil {
			current.possible = make(map[string]usageTransition)
		}
		current.possible[key] = usageTransition{paid: paid, next: next}
	}
	b.possible = current.possible
}

// 两代均已离表。首条终值同时覆盖两代时，等下一条终值核验。
// 若期间第三代复用同一端口，最多再暂留一条相容终值。
type usagePair struct {
	first    ctDestroy
	second   *usageCandidate
	before   [2]uint64
	origin   *usageOrigin
	deferred bool
	sameHour bool
}

type usageCandidate struct {
	end   ctDestroy
	floor appUsageDelta
}

type usageTimeRange struct{ low, high uint64 }

func (o *usageOrigin) sameBucket(other *usageOrigin, at time.Time) bool {
	if other != nil {
		at = other.at
	}
	return o.at.Format("2006010215") == at.Format("2006010215")
}

func (w *usageTailWindow) pairedEnds(ev ctDestroy, now time.Time, b *usageBatch) ([]appUsageDelta, bool) {
	key := ev.Key
	head, ok := w.missing[key]
	if !ok || !ev.HasCnt || head.owner == "" || head.owner != b.currentOwner[ev.Src] {
		return nil, false
	}
	if head.pair != nil || head.older != nil && head.older.pair != nil {
		return w.completePair(ev, now, b, head)
	}
	if _, present := b.snapshot.counters[key]; present || !b.starts[key].IsZero() {
		return nil, false
	}
	counts, live := b.availableBaseline(key)
	var older usageTail
	latest := head
	if live {
		if b.priorOwner[ev.Src] != head.owner {
			return nil, false
		}
		older = head
		latest = usageTail{owner: head.owner, counts: counts, sample: w.origin, observed: w.last, expires: now.Add(usageTailTTL)}
	} else {
		if head.older == nil || !head.reused.IsZero() || head.balance != nil || head.deferred != nil || head.overlap != nil {
			return nil, false
		}
		older = *head.older
		latest.older = nil
	}
	if older.older != nil || older.owner != latest.owner || older.origin == nil || older.reused.IsZero() || older.overlap != nil || older.balance != nil || older.priorEnds != 0 ||
		older.counts == missingUsageBaseline() || latest.counts == missingUsageBaseline() || ev.At.Before(latest.observed) || !ev.covers(latest.counts) {
		return nil, false
	}
	if live {
		delete(b.baseline, key)
	} else {
		w.count--
	}
	if !ev.covers(older.counts) {
		// 只覆盖较新的一代。保留尚未取得终值的前一代。
		older.reused = time.Time{}
		w.missing[key] = older
		dl := ev.delta(latest.counts)
		dl.origin, dl.heldOwner = latest.origin, latest.owner
		return []appUsageDelta{dl}, true
	}
	pair := &usagePair{first: ev, before: older.counts, origin: older.origin, deferred: older.deferred != nil,
		sameHour: older.origin.sameBucket(latest.origin, now)}
	latest.pair = pair
	w.missing[key] = latest
	if pair.sameHour {
		// 同一小时中已经确定的最小增量可以立即入账，暂不据此增加活跃秒数。
		dl := pair.minimum(latest)
		if dl.Up != 0 || dl.Dn != 0 {
			return []appUsageDelta{dl}, true
		}
	}
	return nil, true
}

// 两条终值之间允许出现新的独立连接。若终值只覆盖先前两代，结清
// 它们且保留新连接。三代都相容时，等待另一条终值排除错误配对。
func (w *usageTailWindow) completePair(ev ctDestroy, now time.Time, b *usageBatch, head usageTail) ([]appUsageDelta, bool) {
	key := ev.Key
	pending := head
	third, live := b.availableBaseline(key)
	observed := w.last
	var origin *usageOrigin
	if head.pair == nil {
		if head.older.owner != head.owner {
			return nil, false
		}
		pending = *head.older
		third, observed, origin = head.counts, head.observed, head.origin
	}
	p := pending.pair
	earlier := ev.covers(p.before) || ev.covers(pending.counts)
	_, present := b.snapshot.counters[key]
	later := (head.pair == nil || live) && !present && !ev.At.Before(observed) && ev.covers(third)
	if p.second == nil {
		if !earlier {
			return nil, false
		}
		if later {
			// 首条终值已经抵过前两代中较大的读数。只收过差分时没有
			// 余额，否则至多还要抵较小的一代，不能再扣两条连接。
			base := third
			if !p.deferred {
				for i := range base {
					base[i] = max(base[i], min(p.before[i], pending.counts[i]))
				}
			}
			dl := ev.delta(base)
			dl.heldOwner, dl.timing = head.owner, &usageTimeRange{}
			p.second = &usageCandidate{end: ev, floor: dl}
			if p.sameHour && p.origin.sameBucket(origin, now) {
				dl.origin = origin
				return []appUsageDelta{dl}, true
			}
			if origin == nil {
				origin = &usageOrigin{day: appUsage.day, at: now, hour: appHourKey(appUsage.day.Hours, now.Hour()), tick: map[string]uint64{}}
			}
			p.second.floor.origin = origin
			return nil, true
		}
		w.count--
		if head.pair == nil {
			head.older = nil
			w.missing[key] = head
		} else {
			delete(w.missing, key)
		}
		return p.settle(ev, pending), true
	}
	if !earlier && !later {
		return nil, false
	}
	old, last := p.second.end, ev
	if !later {
		old, last = last, old
	}
	closeThird := func(end ctDestroy) appUsageDelta {
		dl := end.delta(third)
		dl.origin, dl.heldOwner = origin, head.owner
		return dl
	}
	out := append(p.settle(old, pending), closeThird(last))
	if earlier && later {
		other := append(p.settle(last, pending), closeThird(old))
		for i := range out {
			a, b := out[i].timeBounds(), other[i].timeBounds()
			out[i].timing = &usageTimeRange{min(a.low, b.low), max(a.high, b.high)}
			out[i].bucketGap = out[i].bucketGap || other[i].bucketGap
		}
		if p.second.floor.origin != nil {
			for i := range out[:2] {
				a, b := &out[i], other[i]
				if a.origin.sameBucket(origin, now) || a.Up == b.Up && a.Dn == b.Dn {
					continue
				}
				out[2].Up += satSub(a.Up, b.Up)
				out[2].Dn += satSub(a.Dn, b.Dn)
				a.Up, a.Dn = min(a.Up, b.Up), min(a.Dn, b.Dn)
				a.bucketGap, out[2].bucketGap = true, true
			}
		}
	}
	if floor := p.second.floor; floor.origin == nil {
		deductUsageFloor(out, floor)
	}
	delete(w.missing, key)
	w.count--
	if head.pair == nil {
		w.count--
	} else {
		delete(b.baseline, key)
	}
	return out, true
}

// 已确认字节先前入过账，时长则在本轮核对完整终值后才可判定。
func deductUsageFloor(ds []appUsageDelta, floor appUsageDelta) {
	for i := range ds {
		if floor.Up == 0 && floor.Dn == 0 {
			return
		}
		dl := &ds[i]
		if dl.timing == nil {
			n := dl.Up + dl.Dn
			dl.timing = &usageTimeRange{n, n}
		}
		up, dn := min(dl.Up, floor.Up), min(dl.Dn, floor.Dn)
		dl.Up -= up
		dl.Dn -= dn
		floor.Up -= up
		floor.Dn -= dn
	}
}

func (dl appUsageDelta) timeBounds() usageTimeRange {
	if dl.timing != nil {
		return *dl.timing
	}
	return usageTimeRange{dl.Up + dl.Dn, dl.Up + dl.Dn}
}

func (p *usagePair) minimum(latest usageTail) appUsageDelta {
	dl := p.first.delta([2]uint64{max(latest.counts[0], p.before[0]), max(latest.counts[1], p.before[1])})
	dl.origin, dl.heldOwner, dl.timing = p.origin, latest.owner, &usageTimeRange{}
	return dl
}

func (p *usagePair) settle(ev ctDestroy, latest usageTail) []appUsageDelta {
	early, late := p.first, ev
	both := ev.covers(p.before) && ev.covers(latest.counts)
	if !ev.covers(latest.counts) {
		early, late = late, early
	}
	base := p.before
	if p.deferred {
		base = [2]uint64{}
	}
	a, b := early.delta(base), late.delta(latest.counts)
	a.origin, a.heldOwner = p.origin, latest.owner
	b.origin, b.heldOwner = latest.origin, latest.owner
	if both {
		// 可互换时总量确定。两个窗口只用各自下界计时，若同应用的
		// 其他连接也不能消除活跃歧义，在归类后仅标记受影响的时长。
		x, y := early.UpB+early.DnB, late.UpB+late.DnB
		lo, hi := min(x, y), max(x, y)
		a.timing = &usageTimeRange{lo - base[0] - base[1], hi - base[0] - base[1]}
		b.timing = &usageTimeRange{lo - latest.counts[0] - latest.counts[1], hi - latest.counts[0] - latest.counts[1]}
		if !p.sameHour && (early.UpB != late.UpB || early.DnB != late.DnB) {
			// 只把能确定的下界归到较早一小时，余量在较晚的读数结清。
			// 两个桶的分配都无法证实，合计流量不受影响。
			a.Up, b.Up = min(early.UpB, late.UpB)-base[0], max(early.UpB, late.UpB)-latest.counts[0]
			a.Dn, b.Dn = min(early.DnB, late.DnB)-base[1], max(early.DnB, late.DnB)-latest.counts[1]
			a.bucketGap, b.bucketGap = true, true
		}
	}
	out := []appUsageDelta{a, b}
	if p.sameHour {
		deductUsageFloor(out, p.minimum(latest))
	}
	return out
}

// 过期和退出都只补已知差分。重复刷新不重复收取或记录缺口。
func (t *usageTail) unsettled(dst []appUsageDelta) []appUsageDelta {
	if p := t.pair; p != nil {
		t.pair = nil
		p.origin.noteUnsettled()
		if !p.sameHour {
			t.origin.noteUnsettled()
			dl := p.minimum(*t)
			dl.origin = t.origin
			dst = append(dst, dl)
		}
		if secondary := p.second; secondary != nil && secondary.floor.origin != nil {
			secondary.floor.origin.noteUnsettled()
			dst = append(dst, secondary.floor)
		}
		return dst
	}
	if (t.deferred != nil || t.balance != nil) && t.origin != nil {
		t.origin.noteUnsettled()
		t.deferred, t.balance = nil, nil
	}
	if dl := t.overlap; dl != nil && dl.origin != nil {
		dl.origin.noteUnsettled()
		t.overlap = nil
		dst = append(dst, *dl)
	}
	return dst
}

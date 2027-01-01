package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"os"
	"slices"
	"sort"
	"time"
)

// 历史按日追加。分界记录同一已提交快照的实际长度和内容摘要。
// 文件尚不存在时可确认长度为零。读取失败时摘要留空，不能据此认领流量。
type historyPrefix struct {
	Size int64  `json:"size"`
	Hash string `json:"sha256,omitempty"`
}

func (part *usagePeriod) validPrefixes() bool {
	if len(part.History) == 0 {
		return true
	}
	// 回拨容差内 UTC 和本地日期各自最多涉及两个文件。
	if _, ok := part.History[time.Unix(part.Until, 0).UTC().Format("20060102")]; !ok || len(part.History) > 4 {
		return false
	}
	for day, p := range part.History {
		if _, err := time.Parse("20060102", day); err != nil || p.Size < 0 || p.Size > policyHistoryBudget {
			return false
		}
		if p.Hash == "" && p.Size == 0 {
			continue
		}
		if len(p.Hash) != sha256.Size*2 {
			return false
		}
		if _, err := hex.DecodeString(p.Hash); err != nil {
			return false
		}
	}
	return true
}

// 只在移交或归还时读取一次。两端的历史下限和分界来自同一批已提交的字节，
// 这样尚未轮询就发生文件轮转，重启仍可归还已确认的下限。
type mergeUsage struct {
	part            usagePeriod
	history         policyHistory
	sources         map[string]string
	rows            map[string]devObs
	day, month, now time.Time
}

func (c *limitCtl) captureHandoff(a *macMergeArchive, now time.Time, reverse bool) mergeUsage {
	var m mergeUsage
	if !reverse {
		m.part.Until = a.MergedAt
		if src := a.FromSnap.CtlState; src != nil {
			m.part.Usage = src.Usage
		}
	}
	c.mu.Lock()
	q := c.st.ownership(a.activeAliases, false)
	billingDay, source := c.st.BillingDay, c.st.BillingSource
	c.mu.Unlock()
	if reverse && q.handoffs[a.FromMAC].To != a.ToMAC {
		return m
	}
	if billingDay == 0 {
		billingDay = readBillingSnapshot(c.hncDir, nil, source).day
	}
	if billingDay == 0 {
		return m
	}
	if !reverse {
		// 校时可能退回上一个 UTC 文件。其余日期按日界与历史采样时间核对。
		m.part.History = make(map[string]historyPrefix)
		for _, dk := range dayFileKeys(now.Add(-clockBackTolerance), now) {
			m.part.History[dk] = historyPrefix{}
		}
		q.capture = m.part.History
	}
	m.now, m.day, m.month = now, dayStart(now), billingPeriodStart(now, billingDay)
	m.history = readOwnedHistory(context.Background(), c.hncDir, m.month, m.day, now.Add(time.Second), q)
	m.sources = historySources(q.legacy)
	m.rows, _ = c.readDevices(false, now)
	if !reverse {
		m.retainHistory(a.FromMAC, &m.part.Usage)
	}
	return m
}

func (m *mergeUsage) retainHistory(mac string, u *usageAcc) {
	day, month := m.day.Format(time.DateOnly), m.month.Format(time.DateOnly)
	if u.DayKey > day || u.MonthKey != "" && u.MonthKey != month {
		return
	}
	u.rollover(day, month, m.day, m.month.Unix())
	if u.HistSources == m.sources[mac] {
		u.mergePeriodHistory(m.history, mac, m.day, m.month.Unix())
	}
}

// 拆分前换过归属时，新计数只建基线。相同代次才可接续累计。
func (m *mergeUsage) settle(mac string, st *ctlDevState) *ctlDevState {
	if m.day.IsZero() {
		return st
	}
	o := m.rows[mac]
	sample := o.hasCnt && o.binding != "" && o.observed >= m.day.Unix() && o.observed <= m.now.Unix()+5
	if st == nil {
		if !sample && m.history.month[mac] == (rxTxPair{}) {
			return nil
		}
		st = &ctlDevState{}
		st.Usage.HistSources = m.sources[mac]
	}
	u := &st.Usage
	m.retainHistory(mac, u)
	if sample && u.DayKey == m.day.Format(time.DateOnly) && u.MonthKey == m.month.Format(time.DateOnly) && o.fileStamp >= u.PrevSampleNS {
		u.observeMergeCounter(o, m.day, m.month, m.now)
		st.LastSeen = max(st.LastSeen, o.observed)
	}
	return st
}

// 同一天有多次移交时，按长度递增校验各个分界，前缀只需顺序读取一遍。
// SectionReader 不移动主读取位置，后续仍只解析同一文件已提交的部分。
func (q quotaOwnership) checkPrefixes(f *os.File, key string, size, budget int64) map[int64]string {
	if len(q.handoffs) == 0 && q.capture == nil {
		return nil
	}
	hashes := make(map[int64]string)
	for _, r := range q.handoffs {
		for i := range r.Parts {
			if p, ok := r.Parts[i].History[key]; ok && p.Hash != "" && p.Size <= min(size, budget) {
				hashes[p.Size] = ""
			}
		}
	}
	_, capture := q.capture[key]
	if capture && size <= budget {
		hashes[size] = ""
	}
	if len(hashes) == 0 {
		return nil
	}
	sum := sha256.New()
	var start int64
	buf := make([]byte, min(size, 32<<10))
	for _, end := range slices.Sorted(maps.Keys(hashes)) {
		if end > start {
			n, err := io.CopyBuffer(sum, io.NewSectionReader(f, start, end-start), buf)
			if err != nil || n != end-start {
				break
			}
		}
		hashes[end] = hex.EncodeToString(sum.Sum(nil))
		start = end
	}
	if capture && hashes[size] != "" {
		q.capture[key] = historyPrefix{Size: size, Hash: hashes[size]}
	}
	return hashes
}

// 每份文件只核验一次各个分界。字节和旧版时间分别索引，命中时取最早的提交。
// 回拨后的较小分界已被较早的同类分界覆盖，不会单独命中。
type historyBoundary struct {
	end     int64
	part    int
	unknown bool
}

type handoffIndex struct {
	parts           []usagePeriod
	offsets, stamps []historyBoundary
}

func (q quotaOwnership) indexHandoffs(key string, hashes map[int64]string) map[string]handoffIndex {
	if len(q.handoffs) == 0 {
		return nil
	}
	index := make(map[string]handoffIndex, len(q.handoffs))
	for mac, r := range q.handoffs {
		m := handoffIndex{parts: r.Parts}
		for i := range r.Parts {
			p := &r.Parts[i]
			cut, saved := p.History[key]
			if saved && cut.Hash != "" && hashes[cut.Size] == cut.Hash {
				if n := len(m.offsets); cut.Size > 0 && (n == 0 || m.offsets[n-1].end < cut.Size) {
					m.offsets = append(m.offsets, historyBoundary{end: cut.Size, part: i})
				}
			} else if n := len(m.stamps); n == 0 || m.stamps[n-1].end < p.Until {
				m.stamps = append(m.stamps, historyBoundary{end: p.Until, part: i, unknown: saved})
			}
		}
		index[mac] = m
	}
	return index
}

func (m handoffIndex) historyPart(offset, ts int64) (int, bool) {
	part := len(m.parts)
	if i := sort.Search(len(m.offsets), func(i int) bool { return m.offsets[i].end > offset }); i < len(m.offsets) {
		part = m.offsets[i].part
	}
	if i := sort.Search(len(m.stamps), func(i int) bool { return m.stamps[i].end >= ts }); i < len(m.stamps) && m.stamps[i].part < part {
		// 旧账只有秒级时间，同秒无法区分。文件重建后也不能套用旧偏移。
		b := m.stamps[i]
		return b.part, !b.unknown && ts < b.end
	}
	return part, true
}

package main

import (
	"cmp"
	"context"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/tzlocal"
)

// Bucket 保留旧版图表的时间槽。没有可用区间与测得零增量用 sampled 区分。
type Bucket struct {
	Label   string `json:"label"`
	RX      int64  `json:"rx"`
	TX      int64  `json:"tx"`
	Sampled bool   `json:"sampled"`
	*StatsPreview
	counterUnverified bool
}

// 仅合并了模拟采样的桶携带这组字段。模拟速率为零时也保留两个方向。
type StatsPreview struct {
	SimIncluded bool  `json:"sim_included"`
	Sim         bool  `json:"sim,omitempty"`
	SimRX       int64 `json:"sim_rx"`
	SimTX       int64 `json:"sim_tx"`
}

func (b *Bucket) add(rx, tx int64) error {
	if rx < 0 || tx < 0 || rx > math.MaxInt64-b.RX || tx > math.MaxInt64-b.TX {
		return errStatsInput
	}
	b.RX += rx
	b.TX += tx
	b.Sampled = true
	return nil
}

type statsPoint struct {
	ts, rx, tx int64
	source     string
	parts      counterParts
}

// 多地址只剩一部分时，复位后的存量可能已入账。两端都有结转记录才加结转差额，
// 不能核实的列不参与本次汇总。没有分族列的旧记录按方向求差。
func (p statsPoint) delta(prev statsPoint) (int64, int64, bool, error) {
	if !p.parts.CarryKnown || !prev.parts.CarryKnown {
		p.parts.Carry, prev.parts.Carry = [4]int64{}, [4]int64{}
	}
	rx, tx, gap, overflow := p.parts.checkedDelta(prev.parts, p.rx-prev.rx, p.tx-prev.tx, false)
	if overflow {
		return 0, 0, false, errStatsInput
	}
	return rx, tx, gap, nil
}

// 原始表和写锁影响全部窗口，日表只影响按天统计。两份文件均在扫描前后核对代次。
type legacySourceState struct {
	raw, daily os.FileInfo
	dailyErr   error
}

func legacySources(dir string) (legacySourceState, error) {
	info := func(name string) (os.FileInfo, error) {
		st, err := output.HistoryFileInfo(filepath.Join(dir, "data", name))
		if os.IsNotExist(err) {
			return nil, nil
		}
		return st, err
	}
	var files legacySourceState
	var err error
	files.raw, err = info("stats_raw.jsonl")
	if err != nil {
		return files, err
	}
	files.daily, files.dailyErr = info("stats_daily.jsonl")
	if _, err := os.Lstat(filepath.Join(dir, "run", "stats_raw.lock.d")); !os.IsNotExist(err) {
		return files, errStatsInput
	}
	return files, nil
}

// 每个日期单独记录缺测与合计错误。例如 8 天前的缺测不能污染近 7 天。
type legacyStatsDay struct {
	Bucket
	partial bool
	err     error
}

// 向西换区可使已结算的日期重新成为今天。日表按原始 MAC 的封账点
// 续算，小时图仍按当前时区展示本地今日内的实际差分。
type reopenedStatsDay struct {
	legacyStatsDay
	ends map[string]int64
}

type legacyStatsSnapshot struct {
	now           time.Time
	hourly        []Bucket
	hourlyPartial bool
	days          map[string]*legacyStatsDay
	reopened      *reopenedStatsDay
	earliest      string
	dailyPartial  bool
	dailyErr      error
}

func readLegacyStats(ctx context.Context, dir, span, mac string, now time.Time) ([]Bucket, bool, error) {
	snap, err := readLegacySnapshot(ctx, dir, mac, now, span != "today")
	if err != nil {
		return nil, false, err
	}
	return snap.window(span)
}

// 今日单窗只需要各原始 MAC 的旧日封账时间。日表或本地日期改变时再重建。
type statsArchiveEnds struct {
	dir, today string
	file       os.FileInfo
	ends       map[string]int64
}

var lastStatsArchive atomic.Pointer[statsArchiveEnds]

func readLegacySnapshot(ctx context.Context, dir, mac string, now time.Time, withDaily bool) (*legacyStatsSnapshot, error) {
	before, err := legacySources(dir)
	if err != nil {
		return nil, err
	}
	// 别名只用于选取记录。同一设备更换地址后，两个计数器仍需分别求差。
	var aliases map[string]string
	if mac != "" {
		aliases, _, err = cachedMACAliases(dir)
		if err != nil {
			return nil, err
		}
		mac = resolveMACAlias(aliases, mac)
	}
	match := func(m string) bool { return mac == "" || resolveMACAlias(aliases, m) == mac }
	snap := &legacyStatsSnapshot{now: now, dailyErr: before.dailyErr}
	var archive *statsArchiveEnds
	var ends map[string]int64
	if snap.dailyErr == nil && (withDaily || before.daily != nil && before.raw != nil) {
		today := now.Format(time.DateOnly)
		if c := lastStatsArchive.Load(); !withDaily && c != nil && c.dir == dir && c.today == today && sameStatusFile(c.file, before.daily) {
			ends = c.ends
		} else {
			ends = make(map[string]int64)
			snap.dailyErr = snap.readDaily(ctx, filepath.Join(dir, "data", "stats_daily.jsonl"), match, ends)
			if snap.dailyErr != nil {
				ends = nil
			} else if before.daily != nil && now.Sub(before.daily.ModTime()) >= 2*time.Second {
				// 同一时间戳精度内可能连续等长改写。刚写过或日期异常的文件不缓存。
				archive = &statsArchiveEnds{dir, today, before.daily, ends}
			}
		}
	}
	snap.hourly, snap.hourlyPartial, err = readHourlyStats(ctx, filepath.Join(dir, "data", "stats_raw.jsonl"), match, now, ends, snap.reopened)
	if err != nil {
		return nil, err
	}
	if withDaily && snap.dailyErr == nil {
		snap.dailyErr = snap.addToday()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	after, err := legacySources(dir)
	if err != nil || !sameStatusFile(before.raw, after.raw) {
		return nil, errStatsInput
	}
	if after.dailyErr != nil || !sameStatusFile(before.daily, after.daily) {
		snap.dailyErr = errStatsInput
	} else if archive != nil {
		lastStatsArchive.Store(archive)
	}
	return snap, nil
}

func (s *legacyStatsSnapshot) readDaily(ctx context.Context, path string, match func(string) bool, ends map[string]int64) error {
	today := s.now.Format(time.DateOnly)
	s.earliest = today
	lower := tzlocal.CivilDate(s.now, -89).Format(time.DateOnly)
	s.days = make(map[string]*legacyStatsDay)
	day := func(date string) *legacyStatsDay {
		if s.days[date] == nil {
			s.days[date] = &legacyStatsDay{}
		}
		return s.days[date]
	}
	bad, err := scanStatsRows(ctx, path, maxDailyStatsBytes, 64<<10, func(line []byte) bool {
		var row legacyStatsRow
		if !row.decode(line) || row.Date == "" || row.Date > today {
			return false
		}
		// 按采集时 MAC 记录封账点，不能让某个别名的历史截断另一条计数链。
		covered := row.RawStart > 0 && row.RawStart <= row.RawEnd && row.RawPoints > 0
		if row.Date >= lower && row.Date < today && covered {
			ends[row.MAC] = max(ends[row.MAC], row.RawEnd)
		}
		if !match(row.MAC) {
			return true
		}
		s.earliest = min(s.earliest, max(lower, row.Date))
		if row.Date < lower {
			return true
		}
		d := day(row.Date)
		d.partial = d.partial || row.Partial
		d.counterUnverified = d.counterUnverified || row.CounterUnverified
		if d.err == nil && row.Sampled {
			d.err = d.add(row.RX, row.TX)
		}
		if row.Date == today && covered && row.RawEnd <= s.now.Unix()+5 {
			if s.reopened == nil {
				s.reopened = &reopenedStatsDay{ends: make(map[string]int64)}
			}
			r := s.reopened
			r.ends[row.MAC] = max(r.ends[row.MAC], row.RawEnd)
			if r.err == nil && row.Sampled {
				r.err = r.add(row.RX, row.TX)
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	s.dailyPartial = bad
	return nil
}

func (s *legacyStatsSnapshot) addToday() error {
	today := s.now.Format(time.DateOnly)
	if s.days[today] == nil {
		s.days[today] = &legacyStatsDay{}
	}
	var total Bucket
	for _, b := range s.hourly {
		total.counterUnverified = total.counterUnverified || b.counterUnverified
		if b.Sampled {
			if err := total.add(b.RX, b.TX); err != nil {
				return err
			}
		}
	}
	d := s.days[today]
	if r := s.reopened; r != nil {
		if r.err != nil {
			return r.err
		}
		// 旧时区的原始点可能已经不在今天，不能把截短的本地日当作完整账期。
		d.partial = d.partial || r.partial || total.Sampled != r.Sampled || total.RX != r.RX || total.TX != r.TX
		r.counterUnverified = d.counterUnverified || total.counterUnverified
		if total.Sampled {
			total = r.Bucket
		}
	}
	if total.Sampled {
		d.Bucket = total
	} else if total.counterUnverified {
		d.counterUnverified = true
	}
	return nil
}

func (s *legacyStatsSnapshot) window(span string) ([]Bucket, bool, error) {
	if span == "today" {
		return s.hourly, s.hourlyPartial, nil
	}
	if s.dailyErr != nil {
		return nil, false, s.dailyErr
	}
	var dates []string
	switch span {
	case "week":
		dates = lastNDates(s.now, 7)
	case "month":
		dates = lastNDates(s.now, 30)
	case "all":
		dates = datesFromTo(s.earliest, s.now.Format(time.DateOnly))
	default:
		return nil, false, errStatsInput
	}
	partial := s.hourlyPartial || s.dailyPartial
	out := make([]Bucket, len(dates))
	for i, date := range dates {
		if d := s.days[date]; d != nil {
			if d.err != nil {
				return nil, false, d.err
			}
			partial = partial || d.partial
			out[i] = d.Bucket
		}
		out[i].Label = date[5:]
	}
	return out, partial, nil
}

// 同一台设备同一秒的镜像样本只记一笔。互相矛盾的记录不能建立基线。
type statsGroup struct {
	statsPoint
	conflict, partial bool
}

func (g *statsGroup) include(p statsPoint, partial bool) {
	if p.ts > g.ts {
		*g = statsGroup{statsPoint: p, partial: partial}
	} else if p.ts == g.ts {
		g.conflict = g.conflict || p != g.statsPoint
		g.partial = g.partial || partial
	}
}

type statsSeries struct {
	prev, current statsGroup
	started       bool
	end           int64
	late          []statsPoint
}

type hourLedger struct {
	out      []Bucket
	first    int64
	loc      *time.Location
	partial  bool
	reopened *reopenedStatsDay
	err      error
}

// 下一秒到来后才结算前一秒，避免先入账再撤销冲突行。未对齐的旧档只作缺测提示。
func (h *hourLedger) settle(mac string, s *statsSeries) {
	g := s.current
	if g.ts == 0 || h.err != nil {
		return
	}
	prev, first := s.prev, !s.started
	s.prev, s.current, s.started = g, statsGroup{}, true
	h.partial = h.partial || prev.partial
	if g.conflict || prev.conflict || first && prev.ts < s.end && (prev.ts != 0 || s.end >= h.first) {
		h.partial = true
		return
	}
	hour := time.Unix(g.ts, 0).In(h.loc).Hour()
	if prev.ts == 0 {
		// 首份累计可能含采样前的存量，保留下限但不能断言全天完整。
		if first && s.end < h.first && (g.rx != 0 || g.tx != 0) {
			h.out[hour].counterUnverified = true
		}
		return
	}
	if prev.source != g.source {
		h.partial = true
		return
	}
	rx, tx, gap, err := g.delta(prev.statsPoint)
	h.partial = h.partial || gap
	if err != nil || gap && rx == 0 && tx == 0 {
		h.err = err
		return
	}
	h.err = h.out[hour].add(rx, tx)
	if r := h.reopened; r != nil && r.err == nil && h.err == nil {
		if end := r.ends[mac]; prev.ts >= end {
			r.err = r.add(rx, tx)
		} else if g.ts > end {
			r.partial = true
		}
	}
}

func (h *hourLedger) accept(mac string, s *statsSeries, p statsPoint) {
	if p.ts > s.current.ts {
		h.settle(mac, s)
	}
	s.current.include(p, false)
}

// 正常写入顺序下只保留各 MAC 的基线及尚未结束的一秒。旧版乱序文件才需要排序。
// 重新读取只允许一次，沿用查询开始、结束时的整份文件身份检查。
func readHourlyStats(ctx context.Context, path string, match func(string) bool, now time.Time, ends map[string]int64, reopened *reopenedStatsDay) ([]Bucket, bool, error) {
	first, last := localDayStart(now).Unix(), tzlocal.DayStart(now, 1).Unix()
	cutoff := now.Unix() + 5
	labels := make(statsLabels)
	for buffered := false; ; buffered = true {
		series := make(map[string]*statsSeries)
		h := hourLedger{out: make([]Bucket, 24), first: first, loc: now.Location()}
		if reopened != nil {
			copyDay := *reopened
			h.reopened = &copyDay
		}
		retry := false
		partial, err := scanStatsRows(ctx, path, maxRawStatsBytes, 64<<10, func(line []byte) bool {
			if retry {
				return true
			}
			var row legacyStatsRow
			if !row.decodeUsing(line, labels) || row.TS == 0 || row.TS > cutoff || row.TS >= last {
				return false
			}
			if !match(row.MAC) {
				return true
			}
			s := series[row.MAC]
			if s == nil {
				s = &statsSeries{end: ends[row.MAC]}
				if s.end > cutoff {
					s.end = 0
				}
				series[row.MAC] = s
			}
			p := statsPoint{row.TS, row.RX, row.TX, row.Source, row.Parts}
			if !buffered && p.ts < s.current.ts {
				retry = true
			} else if p.ts < first || p.ts <= s.end {
				// 向东换区后封账点可能落入本地日内，仍然只能作为下一段的起点。
				s.prev.include(p, row.Partial)
			} else {
				h.partial = h.partial || row.Partial
				if row.CounterUnverified {
					h.out[time.Unix(p.ts, 0).In(h.loc).Hour()].counterUnverified = true
				}
				if buffered {
					s.late = append(s.late, p)
				} else {
					h.accept(row.MAC, s, p)
				}
			}
			return true
		})
		if err != nil {
			return nil, false, err
		}
		if retry {
			continue
		}
		for mac, s := range series {
			if err := ctx.Err(); err != nil {
				return nil, false, err
			}
			if buffered {
				slices.SortFunc(s.late, func(a, b statsPoint) int { return cmp.Compare(a.ts, b.ts) })
				for _, p := range s.late {
					h.accept(mac, s, p)
				}
			}
			h.settle(mac, s)
		}
		if h.err != nil {
			return nil, false, h.err
		}
		if reopened != nil {
			*reopened = *h.reopened
		}
		for i := range h.out {
			h.out[i].Label = twoDigit(i) + ":00"
		}
		return h.out, partial || h.partial, nil
	}
}

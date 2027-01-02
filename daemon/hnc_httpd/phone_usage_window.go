package main

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"hnc.io/dpid/tzlocal"
)

// 计费时区随首次有效采样固定。命名时区保存规则名，只有系统本身给出
// 固定偏移（或未命名的 Local）时才保存为固定偏移。
type puBillingZone struct {
	Name   string `json:"name"`
	Fixed  bool   `json:"fixed,omitempty"`
	Offset int    `json:"offset_seconds"`
	loc    *time.Location
}

func puFirstZone(now time.Time) *puBillingZone {
	loc := now.Location()
	name := loc.String()
	start, end := now.ZoneBounds()
	_, offset := now.Zone()
	fixed := start.IsZero() && end.IsZero() || name == "" || name == "Local"
	if fixed {
		name = now.Format("UTC-07:00")
		loc = time.FixedZone(name, offset)
	}
	return &puBillingZone{Name: name, Fixed: fixed, Offset: offset, loc: loc}
}

func (z *puBillingZone) resolve() error {
	if z == nil {
		return nil
	}
	if z.Name == "" || len(z.Name) > 64 || z.Offset < -24*3600 || z.Offset > 24*3600 {
		return fmt.Errorf("计费时区无效")
	}
	if z.Fixed {
		z.loc = time.FixedZone(z.Name, z.Offset)
		return nil
	}
	var err error
	z.loc, err = tzlocal.LoadNamed(z.Name)
	return err
}

// 查询、校准和配置写入可能早于首拍，需与恢复路径选择同一份状态。
func puBillingAt(dir string, e *puEngine, now time.Time) (time.Time, error) {
	var zone *puBillingZone
	if e != nil && e.loaded.Load() {
		e.mu.Lock()
		zone = e.zone
		e.mu.Unlock()
	} else if st, err := puReadState(dir); err != nil {
		return now, fmt.Errorf("流量采样状态不可读，已保留原件：%w", err)
	} else if st != nil {
		zone = st.Zone
	}
	if zone != nil {
		now = now.In(zone.loc)
	}
	return now, nil
}

// 与接口计数器同时提交，只证明本次连续采样区间。零流量日无须写空日账，
// Recorded 列出本账期可能需要的非空日，防止日账丢失也被当成零流量。
type puCoverage struct {
	ManualDays []int64         `json:"manual_days,omitempty"` // 同次开机尚未核验补采的计费日零点
	From       int64           `json:"from"`
	FromNsec   int             `json:"from_nsec,omitempty"`
	Through    int64           `json:"through"`
	Recorded   map[string]bool `json:"recorded,omitempty"`
}

func (e *puEngine) sampleCoverage() puCoverage {
	e.mu.Lock()
	c, loaded := e.coverage, e.loaded.Load()
	c.Recorded = maps.Clone(c.Recorded)
	c.ManualDays = slices.Clone(c.ManualDays)
	e.mu.Unlock()
	if !loaded && c.Through == 0 {
		if saved, err := puReadState(e.hncDir); err == nil && saved != nil {
			return saved.Coverage
		}
	}
	return c
}

func puSpansDay(from, midnight, now int64) bool {
	return from > 0 && from < midnight && now-from > int64(puCoverageGap/time.Second)
}

// 旧账没有版本号。已记录日界时，读账与恢复采样必须按同一组实际起止秒核对。
func (d *puDay) uncertainBounds(midnight, end int64) bool {
	return d.Version == 0 || d.DayStart != 0 && (d.DayStart != midnight || d.DayEnd != end)
}

// 调用方持 e.mu。只有成功消费本轮计数器时才推进覆盖末端。换代、复位或
// 无法找回的接口会中断覆盖，已保存的同索引缺行基线仍可在重现时续算。
func (e *puEngine) acceptCounters(now time.Time, next map[string]puCtr, d *puDay, midnight, cellFrom int64) {
	prev := e.coverage.Through
	continuous := e.baseline && e.coverage.From > 0 && prev <= now.Unix()
	for name, old := range e.prev {
		if puClassifyIface(name, e.lastHS) != puClassCell {
			continue
		}
		cur, ok := next[name]
		if !ok || (cur.MissingAt > 0) != (old.MissingAt > 0) || old.Ifindex > 0 && cur.Ifindex > 0 && old.Ifindex != cur.Ifindex || cur.Rx < old.Rx || cur.Tx < old.Tx {
			continuous = false
			break
		}
	}
	if !continuous {
		e.coverage.From, e.coverage.FromNsec = now.Unix(), now.Nanosecond()
	}
	e.prev, e.baseline = next, true
	e.coverage.Through = now.Unix()
	if d == nil {
		return
	}
	end := tzlocal.DayStart(now, 1).Unix()
	// 缺行期间其他接口仍在采样，不能把它们的时刻当作蜂窝差分起点。
	if cellFrom > 0 && (prev == 0 || cellFrom < prev) {
		prev = cellFrom
	}
	uncertain := puSpansDay(prev, midnight, now.Unix())
	if d.uncertainBounds(midnight, end) {
		// 无法拆分旧版当日总数。此后单独保留能够证实日期的新差分。
		d.Version, d.DayStart, d.DateUncertain = 1, 0, true
		d.ConfirmedCell = nil
	}
	if uncertain {
		if !d.DateUncertain {
			// 某个蜂窝口晚于其他接口恢复，原本确认过的当天流量仍然有效。
			d.ConfirmedCell = maps.Clone(d.Cell)
		}
		d.DateUncertain = true
	}
	if d.DayStart == 0 {
		d.DayStart, d.DayEnd = midnight, end
	}
	if e.coverage.Recorded == nil {
		e.coverage.Recorded = map[string]bool{}
	}
	if !e.coverage.Recorded[d.Date] {
		cut := tzlocal.CivilDate(now, -32).Format("20060102")
		for k := range e.coverage.Recorded {
			if k < cut {
				delete(e.coverage.Recorded, k)
			}
		}
		e.coverage.Recorded[d.Date] = true
	}
}

func (g puCellGap) crosses(boundary int64) bool {
	return g.From < boundary && boundary <= g.Until
}

func (d *puDay) crossesCycleStart(start time.Time) bool {
	return d.DateUncertain && d.Date == start.Format("20060102") || d.hasGapAt(start.Unix())
}

func (d *puDay) hasGapAt(boundary int64) bool {
	for _, g := range d.CellGaps {
		if g.crosses(boundary) {
			return true
		}
	}
	return false
}

func (c puCoverage) incomplete(start, now time.Time, days []*puDay) bool {
	if c.Through == 0 && len(days) == 0 {
		return false
	}
	_, full, _ := calWindowStart(start, days, "", now, c)
	return !full
}

func puUncertainDays(days []*puDay) bool {
	for _, d := range days {
		if d.DateUncertain || d.hasGapAt(d.DayStart) {
			return true
		}
	}
	return false
}

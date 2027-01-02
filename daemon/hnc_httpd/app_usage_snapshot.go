package main

import (
	"encoding/json"
	"maps"
	"math"
	"slices"
	"unicode/utf8"
)

// 读者需要可变副本叠加模拟数据。锁内只复制对象和引用的表，
// 在锁外校验私有副本、过滤旧模拟行。日文件沿用原来的严格解码。
func copyAppUsageDay(dir, date string) (*appUsageDay, error) {
	appUsage.mu.Lock()
	d := currentAppDayLocked(dir, date)
	if d != nil {
		d = d.querySnapshot()
	}
	appUsage.mu.Unlock()
	if d == nil {
		var err error
		d, err = readAppUsageDay(dir, date)
		if err != nil || d == nil {
			return nil, err
		}
	} else {
		if !validAppDate(d.Date) || !validAppCells(d) {
			return nil, errAppDay
		}
		for _, weight := range d.FPW {
			if math.IsNaN(weight) || math.IsInf(weight, 0) {
				return nil, errAppDay
			}
		}
		if !d.validQueryText() {
			// 极少数内存来源含无效 UTF-8。沿用磁盘编码的替换和重名键顺序。
			b, err := json.Marshal(d)
			var normalized appUsageDay
			if err != nil || json.Unmarshal(b, &normalized) != nil {
				return nil, errAppDay
			}
			d = &normalized
		}
	}
	d.dropStoredSimulation()
	return d, nil
}

// 日表的查询投影与持久化字段一致。不要带出采样器私有标志或上次查询生成的模拟标签。
// 调用者持 appUsage.mu。复制后校验，仍须保留空小时和损坏的 nil 去向供校验器判断。
func (d *appUsageDay) querySnapshot() *appUsageDay {
	c := &appUsageDay{
		Date:     d.Date,
		Hours:    cloneUsageHours(d.Hours),
		Apps:     maps.Clone(d.Apps),
		Seen:     cloneUsageIndex(d.Seen),
		Inferred: cloneUsageIndex(d.Inferred),
		FP:       cloneUsageIndex(d.FP),
		FPW:      cloneUsageIndex(d.FPW),
		User:     cloneUsageIndex(d.User),
	}
	if d.WriteGapAfter != nil {
		at := *d.WriteGapAfter
		c.WriteGapAfter = &at
	}
	if len(d.EventLoss) != 0 {
		c.EventLoss = slices.Clone(d.EventLoss)
	}
	if len(d.Active) != 0 {
		c.Active = cloneUsageHours(d.Active)
	}
	if len(d.Unknown) != 0 {
		c.Unknown = make(map[string]*appUnknownAgg, len(d.Unknown))
		for k, a := range d.Unknown {
			if a == nil {
				c.Unknown[k] = nil
				continue
			}
			item := *a
			item.M = append([]string(nil), a.M...)
			c.Unknown[k] = &item
		}
	}
	return c
}

func cloneUsageHours[T any](hours map[string]map[string]T) map[string]map[string]T {
	out := maps.Clone(hours)
	for h, rows := range hours {
		out[h] = maps.Clone(rows)
	}
	return out
}

// 可选字段的空表按 omitempty 的读回结果返回 nil。
func cloneUsageIndex[T any](in map[string]T) map[string]T {
	if len(in) == 0 {
		return nil
	}
	return maps.Clone(in)
}

func validUsageKeys[T any](m map[string]T) bool {
	for key := range m {
		if !utf8.ValidString(key) {
			return false
		}
	}
	return true
}

// 日期、小时与缺口原因已由 validAppDate 和 validAppCells 限定为 ASCII。
func (d *appUsageDay) validQueryText() bool {
	for _, cells := range d.Hours {
		if !validUsageKeys(cells) {
			return false
		}
	}
	for _, cells := range d.Active {
		if !validUsageKeys(cells) {
			return false
		}
	}
	for id, a := range d.Apps {
		if !utf8.ValidString(id) || !utf8.ValidString(a.Name) || !utf8.ValidString(a.Category) {
			return false
		}
	}
	for key, a := range d.Unknown {
		if !utf8.ValidString(key) || !utf8.ValidString(a.S) {
			return false
		}
		for _, mac := range a.M {
			if !utf8.ValidString(mac) {
				return false
			}
		}
	}
	return validUsageKeys(d.Seen) && validUsageKeys(d.Inferred) &&
		validUsageKeys(d.FP) && validUsageKeys(d.FPW) && validUsageKeys(d.User)
}

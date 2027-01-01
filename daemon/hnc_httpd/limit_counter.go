package main

import (
	"math"
	"time"
)

const (
	unverifiedCounter = "counter_unverified"
	pendingCounter    = "counter_pending"
)

// 同一绑定在读数恢复后能从既有基线补计。缺少起点时，恢复读数也不能证明此前的用量。
func (u *usageAcc) waitForCounter(o devObs) {
	reason := pendingCounter
	if !u.HavePrev || o.binding != u.PrevBinding {
		reason = unverifiedCounter
	}
	if u.DayGap == "" || u.DayGap == pendingCounter {
		u.DayGap = reason
	}
	if u.MonthGap == "" || u.MonthGap == pendingCounter {
		u.MonthGap = reason
	}
}

// 各列顺序与看门狗相同，依次为 IPv4 收发、IPv6 收发。额外保存各列上次
// 复位的结转量，两轮策略调度之间多次归零也只会计入一次。
type counterParts struct {
	Split      bool     `json:"split"`
	CarryKnown bool     `json:"carry_known,omitempty"`
	Values     [4]int64 `json:"values"`
	Carry      [4]int64 `json:"carry,omitzero"`
}

func (p counterParts) valid(rx, tx int64) bool {
	if !p.Split {
		return p == (counterParts{})
	}
	for i, n := range p.Values {
		if n < 0 || p.Carry[i] < 0 {
			return false
		}
	}
	return counterSum(p.Values[0], p.Values[2]) == rx && counterSum(p.Values[1], p.Values[3]) == tx
}

func counterSum(a, b int64) int64 {
	return a + min(b, math.MaxInt64-a)
}

// 邻居信息可在两次采样之间重发。控制器可能第一次见到这笔计数，
// 用原始采样时间确定所属周期和速率间隔，旧表仍沿用文件时间。
func counterSampleTime(row map[string]any, stamp, now time.Time) (time.Time, bool) {
	raw, exists := row["stats_at_ms"]
	if !exists {
		return stamp, true
	}
	at, ok := toInt64(raw)
	if !ok || at < 1000 || at > math.MaxInt64/int64(time.Millisecond) ||
		at > now.UnixMilli()+5000 || at > stamp.UnixMilli()+5000 {
		return stamp, false
	}
	return time.UnixMilli(at), true
}

// 旧设备表没有分族字段。若新字段存在，则必须完整且与原合计一致。
func readCounterParts(row map[string]any, rx, tx int64) (counterParts, bool) {
	var p counterParts
	// 看门狗读取失败后仍可展示旧累计。即使文件和邻居时间刷新，也不能推进差分基线。
	if cached, exists := row["stats_cached"]; exists && cached != false {
		return p, false
	}
	raw, split := row["stats_families"]
	carry, hasCarry := row["stats_carry"]
	if !split {
		return p, !hasCarry
	}
	read := func(v any, to *[4]int64) bool {
		a, ok := v.([]any)
		if !ok || len(a) != len(to) {
			return false
		}
		for i, n := range a {
			value, ok := toInt64(n)
			if !ok || value < 0 {
				return false
			}
			to[i] = value
		}
		return true
	}
	p.Split, p.CarryKnown = true, hasCarry
	ok := read(raw, &p.Values) && (!hasCarry || read(carry, &p.Carry)) && p.valid(rx, tx)
	return p, ok
}

// 只有旧的单次分族快照以回退表示复位。新版结转列已经包含所有可核实的复位，
// 此时下降只能证明有缺口，不能把其他地址的存量再次扣费。
func (p counterParts) delta(prev counterParts, rx, tx int64) (int64, int64, bool) {
	legacy := !p.CarryKnown && !prev.CarryKnown && p.Carry == [4]int64{} && prev.Carry == [4]int64{}
	dr, dt, gap, overflow := p.checkedDelta(prev, rx, tx, legacy)
	return dr, dt, gap || overflow
}

// 历史和配额共用逐列差分。先作差再求和，避免绝对值相加溢出。
// 历史接口遇溢出拒绝响应，配额只使用仍然可信的列。
func (p counterParts) checkedDelta(prev counterParts, rx, tx int64, legacyReset bool) (int64, int64, bool, bool) {
	if !p.Split || !prev.Split {
		return max(rx, 0), max(tx, 0), rx < 0 || tx < 0, false
	}
	var sum [2]int64
	var gap, overflow bool
	for i, cur := range p.Values {
		carry := p.Carry[i] - prev.Carry[i]
		diff := cur - prev.Values[i]
		if legacyReset && diff < 0 {
			diff = cur
		}
		if carry < 0 || diff < -carry {
			gap = true
			continue
		}
		if diff > math.MaxInt64-carry || diff+carry > math.MaxInt64-sum[i%2] {
			overflow = true
			continue
		}
		sum[i%2] += diff + carry
	}
	return sum[0], sum[1], gap, overflow
}

func validStatsBinding(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

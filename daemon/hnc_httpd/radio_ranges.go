package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"hnc_httpd/internal/qmibands"
)

// Android system selection channels limit background network selection.
// They do not imply a change of serving cell. Preserve the complete list
// of RANs, never treat an empty return value as a restorable baseline.
type rangeOptions struct {
	LTE []int `json:"lte"`
	NR  []int `json:"nr"`
}
type rangeRow struct {
	ran   int
	bands []int
}
type rangeRows []rangeRow
type rangePlan struct {
	Before string
	Family string
	Digest string
}

func decimalField(s string, limit int) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 0 && n <= limit && strconv.Itoa(n) == s
}

func parseRanges(line string, baseline bool) (rangeRows, bool) {
	if baseline {
		return parseRangeTable(line, 0)
	}
	return parseRangeTable(line, 1)
}

// Return only the band lists. Ownership compares the complete canonical
// table from RadioCards, including every channel, without rewriting it.
func parseRangeTable(line string, maxChannels int) (rangeRows, bool) {
	if len(line) == 0 || len(line) > 2048 {
		return nil, false
	}
	var rows rangeRows
	prev, hasChannels := 0, false
	for _, s := range strings.Split(line, ";") {
		parts := strings.Split(s, ":")
		if len(parts) != 3 {
			return nil, false
		}
		n, ok := decimalField(parts[0], 6)
		if !ok || n <= prev || n == 4 || n == 5 {
			return nil, false
		}
		prev = n
		row := rangeRow{ran: n}
		last := 0
		for _, b := range strings.Split(parts[1], ",") {
			v, ok := decimalField(b, 512)
			if !ok || v <= last || n == 3 && v > 256 || len(row.bands) == 8 {
				return nil, false
			}
			row.bands = append(row.bands, v)
			last = v
		}
		if parts[2] != "-" {
			if maxChannels == 0 || hasChannels || len(row.bands) != 1 || (n != 3 && n != 6) {
				return nil, false
			}
			last := -1 // LTE EARFCN zero is valid.
			for i, field := range strings.Split(parts[2], ",") {
				v, ok := decimalField(field, 3279165)
				if i >= maxChannels || !ok || v <= last || !validRangeChannel(n, row.bands[0], v) {
					return nil, false
				}
				last = v
			}
			hasChannels = true
		}
		rows = append(rows, row)
	}
	return rows, true
}

func validRangeChannel(ran, b, channel int) bool {
	rat := "LTE"
	if ran == 6 {
		rat = "NR"
	}
	_, status := qmibands.NewTarget(rat, b, channel)
	return status == qmibands.Observed
}
func rangeHash(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}
func (r rangeRows) options(mask int) rangeOptions {
	o := rangeOptions{LTE: []int{}, NR: []int{}}
	for _, v := range r {
		if v.ran == 3 && radioComparable(mask)&radioLTE != 0 {
			o.LTE = v.bands
		}
		if v.ran == 6 && mask&radioNR != 0 {
			o.NR = v.bands
		}
	}
	return o
}

// Android sends the whole table, even for a single EARFCN. Some
// Qualcomm RILs drop an omitted RAT or GERAN DCS1800 on replay.
// This applies only to NEW HAL offers. Never strand an RC3 journal
// or reuse these constraints for a NAS write or a different chipset.
func (r rangeRows) qualcommReplayRisk(mask int) string {
	var seen [7]bool
	for _, row := range r {
		if row.ran == 1 && slices.Contains(row.bands, 12) {
			return "部分高通机型整表写回时可能丢失现有 2G 频段，已跳过系统选网试用。"
		}
		seen[row.ran] = true
	}
	const geran = 1<<0 | 1<<1 | 1<<15
	const utran = 1<<2 | 1<<7 | 1<<8 | 1<<9 | 1<<14 | 1<<16
	mask = radioComparable(mask)
	if mask&geran != 0 && !seen[1] || mask&utran != 0 && !seen[2] ||
		mask&radioLTE != 0 && !seen[3] || mask&radioNR != 0 && !seen[6] {
		return "原表缺少其他已允许的制式，整表写入可能影响其他网络。可另查高通频段与小区。"
	}
	return ""
}

func (p rangePlan) valid(mask int) bool {
	r, ok := parseRanges(p.Before, true)
	if !ok || !validCardBinding(p.Digest) || p.Digest == rangeHash(p.Before) {
		return false
	}
	o := r.options(mask)
	switch p.Family {
	case "lte":
		return len(o.LTE) > 1
	case "nr":
		return len(o.NR) > 1
	case "lte_channel":
		return len(o.LTE) > 0
	case "nr_channel":
		return len(o.NR) > 0
	}
	return false
}

func rangeTarget(before string, mask int, req radioLockRequest) (rangePlan, string, bool) {
	r, ok := parseRanges(before, true)
	if !ok {
		return rangePlan{}, "", false
	}
	ran := 3
	if req.Family == "nr" || req.Family == "nr_channel" {
		ran = 6
	}
	want := slices.Clone(req.Bands)
	channel := "-"
	if strings.HasSuffix(req.Family, "_channel") {
		if req.Band == nil || req.Channel == nil || req.Bands != nil || req.PCI != nil || req.SCS != nil || !validRangeChannel(ran, *req.Band, *req.Channel) {
			return rangePlan{}, "", false
		}
		want = []int{*req.Band}
		channel = strconv.Itoa(*req.Channel)
	} else if req.hasCell() {
		return rangePlan{}, "", false
	}
	if len(want) < 1 || len(want) > 8 {
		return rangePlan{}, "", false
	}
	slices.Sort(want)
	out := strings.Split(before, ";")
	for i, v := range r {
		if v.ran != ran {
			continue
		}
		var keep []string
		for j, b := range want {
			if !slices.Contains(v.bands, b) || j > 0 && b == want[j-1] {
				return rangePlan{}, "", false
			}
			keep = append(keep, strconv.Itoa(b))
		}
		out[i] = fmt.Sprintf("%d:%s:%s", ran, strings.Join(keep, ","), channel)
	}
	after := strings.Join(out, ";")
	p := rangePlan{Before: before, Family: req.Family, Digest: rangeHash(after)}
	return p, after, p.valid(mask)
}

func (c *radioTrialController) getRanges(ctx context.Context, slot int, id string, recovery bool) (string, string) {
	op := "RANGES"
	if recovery {
		op = "CHECK_RANGES"
	}
	line := c.bridge(ctx, fmt.Sprintf("%s %d %s", op, slot, id))
	if line == "EMPTY" {
		return "", "系统未返回可核对的选网列表。"
	}
	if !strings.HasPrefix(line, "RANGES ") {
		return "", cardReason(line)
	}
	line = strings.TrimPrefix(line, "RANGES ")
	var ok bool
	if recovery {
		// A stable CHECK_RANGES can report another application's
		// multi-channel selection. Only a replacement can have more
		// than one channel. Keep the RadioAccessSpecifier limit.
		_, ok = parseRangeTable(line, 32)
	} else {
		_, ok = parseRanges(line, false)
	}
	if !ok {
		return "", "系统选网列表无法完整核对，未覆盖原有配置。"
	}
	return line, ""
}

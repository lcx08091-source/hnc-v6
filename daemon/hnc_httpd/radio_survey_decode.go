package main

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Survey results are returned only to the initiating local request. A search
// can include other networks and is never promoted to a neighbor list.
type radioSurveyResult struct {
	Kind      string      `json:"kind"`
	State     string      `json:"state"`
	Detail    string      `json:"detail"`
	Available bool        `json:"available"`
	Slot      int         `json:"slot"`
	TS        int64       `json:"ts"`
	Serving   []radioCell `json:"serving"`
	Neighbors []radioCell `json:"neighbors"`
	Networks  []radioCell `json:"networks"`
	Stale     int         `json:"stale_count"`
	Ignored   int         `json:"ignored_count"`
}

const surveyByteLimit = 8 << 10

func surveyNumber(s string, bits int) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, bits)
	return n, err == nil && strconv.FormatInt(n, 10) == s
}

// Wire format, in elapsedRealtime milliseconds:
// HNC-CELL-1 kind COMPLETE|PARTIAL slot start finish rowCount overflowCount
// LTE|NR band arfcn pci registered connection rsrp rsrq timestamp
// Never reflect the helper's raw stdout or stderr. A malformed or truncated
// response is different from a complete callback containing zero records.
func decodeRadioSurvey(raw, kind string, uptime time.Duration) (radioSurveyResult, bool) {
	var none radioSurveyResult
	if len(raw) > surveyByteLimit || uptime <= 0 || (kind != "refresh" && kind != "scan") {
		return none, false
	}
	lines := strings.Split(raw, "\n")
	header := strings.Split(lines[0], " ")
	if len(header) != 8 || header[0] != "HNC-CELL-1" || header[1] != kind ||
		(header[2] != "COMPLETE" && !(header[2] == "PARTIAL" && kind == "scan")) {
		return none, false
	}
	var h [5]int64
	for i := range h {
		n, ok := surveyNumber(header[3+i], 64)
		if !ok || n < 0 {
			return none, false
		}
		h[i] = n
	}
	slot, start, end, count, overflow := h[0], h[1], h[2], h[3], h[4]
	nowMS := uptime.Milliseconds()
	windowMS := int64(6000)
	if kind == "scan" {
		windowMS = 15000
	}
	// A partial scan may finish later while Android acknowledges the stop.
	// That extra time never extends the measurement window.
	// /proc/uptime is normally quantized to 10 ms.
	if slot < 1 || slot > 2 || start <= 0 || end < start || end-start > 24000 ||
		header[2] == "COMPLETE" && end-start > windowMS ||
		end > nowMS+50 || end < nowMS-3000 || count > 64 || count != int64(len(lines)-1) ||
		overflow > 65535 || overflow > 0 && count != 64 {
		return none, false
	}
	r := radioSurveyResult{
		Kind: kind, State: "complete", Slot: int(slot), TS: time.Now().Unix(),
		Ignored: int(overflow), Serving: []radioCell{}, Neighbors: []radioCell{}, Networks: []radioCell{},
	}
	if header[2] == "PARTIAL" {
		r.State = "partial"
	}
	// Use only fields present in this one callback stream. Matching radio
	// parameters may be reused by different sites, so do not combine fields.
	type observation struct {
		latest   radioCell
		band     string // Conflict detection only, never fill a missing field.
		conflict bool
	}
	seen := make(map[radioKey]*observation)
	for _, line := range lines[1:] {
		f := strings.Split(line, " ")
		if len(f) != 9 || (f[0] != "LTE" && f[0] != "NR") || (f[4] != "0" && f[4] != "1") {
			return none, false
		}
		for _, v := range f[1:8] {
			if _, ok := surveyNumber(v, 32); !ok {
				return none, false
			}
		}
		ms, ok := surveyNumber(f[8], 64)
		if !ok {
			return none, false
		}
		if ms < start || ms > end || ms-start > windowMS {
			r.Stale++
			continue
		}
		rf := radioFields{
			"mBand": f[1], "mEarfcn": f[2], "mNrArfcn": f[2], "mPci": f[3],
			"mRegistered": f[4], "mCellConnectionStatus": f[5],
			"rsrp": f[6], "ssRsrp": f[6], "rsrq": f[7], "ssRsrq": f[7],
		}
		role := "observed"
		if kind == "refresh" {
			role = rf.role()
			if role == "" || (role == "primary" && f[4] != "1") || (f[4] == "1" && f[5] == "0") {
				r.Ignored++
				continue
			}
		}
		c, valid := rf.cell(f[0], role, "", false)
		if !valid || (c.PCI == 0 && c.ARFCN == 0 && c.Band == "" && c.RSRP == nil) {
			r.Ignored++
			continue
		}
		age := int((end - ms) / 1000)
		c.Age, c.stamp = &age, time.Duration(ms)*time.Millisecond
		key := c.key()
		old := seen[key]
		if old == nil {
			seen[key] = &observation{latest: c, band: c.Band}
			continue
		}
		if old.latest.Role != c.Role || old.band != "" && c.Band != "" && old.band != c.Band {
			old.conflict = true
		}
		if old.band == "" {
			old.band = c.Band
		}
		if old.latest.stamp < c.stamp {
			old.latest = c
		}
	}
	for _, sample := range seen {
		c := sample.latest
		switch {
		case sample.conflict:
			r.Ignored++
		case kind == "scan":
			r.Networks = append(r.Networks, c)
		case c.Role == "neighbor":
			r.Neighbors = append(r.Neighbors, c)
		default:
			r.Serving = append(r.Serving, c)
		}
	}
	for _, list := range [][]radioCell{r.Serving, r.Neighbors, r.Networks} {
		slices.SortFunc(list, func(a, b radioCell) int {
			return cmp.Or(cmp.Compare(a.Role, b.Role), cmp.Compare(a.RAT, b.RAT),
				cmp.Compare(a.ARFCN, b.ARFCN), cmp.Compare(a.PCI, b.PCI))
		})
	}
	r.Available = len(r.Serving)+len(r.Neighbors)+len(r.Networks) > 0
	switch {
	case r.State == "partial":
		r.Detail = "搜索达到时间上限，仅列出截止前收到的记录。"
	case kind == "scan":
		r.Detail = "系统已结束本次搜索。结果可能含其他网络，无法据此确定可接入的小区。"
	case len(r.Neighbors) == 0:
		r.Detail = "系统未返回新的邻区记录，可能受缓存或刷新频率限制。"
	default:
		r.Detail = "仅列出本次刷新开始后的测量，信号强度不代表网速。"
	}
	return r, true
}

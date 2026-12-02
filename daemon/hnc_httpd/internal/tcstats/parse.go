// Package tcstats 解析 tc 文本回退引擎提供的 HTB 类统计。
package tcstats

import (
	"bufio"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Class 单个 HTB 类的真实内核统计计数(Netlink 与 tc -s 文本解析共用)。
type Queue struct {
	BacklogBytes uint64 `json:"backlog_bytes"`
	QLen         uint64 `json:"qlen"`
}

type Class struct {
	CeilKbps         uint64 `json:"ceil_kbps,omitempty"`
	BytesUnavailable bool   `json:"-"`
	Queue            *Queue `json:"queue"`
	ClassID          string `json:"class_id"`
	ParentID         string `json:"parent_id,omitempty"`
	SentBytes        uint64 `json:"sent_bytes"`
	SentPkts         uint64 `json:"sent_pkts"`
	Drops            uint64 `json:"drops"`
	Overlimits       uint64 `json:"overlimits"`
	Requeues         uint64 `json:"requeues,omitempty"`
}

// ── 纯函数 tc -s class show 文本回退解析器 ─────────────────────────────

var (
	tcSentLineRE    = regexp.MustCompile(`Sent\s+(\d+)\s+bytes\s+(\d+)\s+pkts?\s*\(\s*dropped\s+(\d+)\s*,\s*overlimits\s+(\d+)(?:[\s,]+requeues\s+(\d+))?\s*\)`)
	tcBacklogLineRE = regexp.MustCompile(`^backlog\s+([0-9]+)b\s+([0-9]+)p(?:\s|$)`)
)

// ParseClasses 解析 `tc -s class show dev <iface>` 输出文本(纯函数)。
// 精确兼容:
//
//	class htb 1:2 parent 1:1 leaf 1002: prio 0 rate 10Mbit ceil 10Mbit ...
//	 Sent 123456 bytes 789 pkt (dropped 12, overlimits 34 requeues 0)
func ParseClasses(out string) map[string]Class {
	res := make(map[string]Class)
	if strings.TrimSpace(out) == "" {
		return res
	}

	var cur *Class
	flush := func() {
		if cur != nil && cur.ClassID != "" {
			res[cur.ClassID] = *cur
			cur = nil
		}
	}

	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		rawLine := sc.Text()
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		// 顶格或新一段 "class <kind> <maj:min> ..."
		if strings.HasPrefix(trimmed, "class ") {
			flush()
			fields := strings.Fields(trimmed)
			if len(fields) >= 3 && fields[1] == "htb" {
				cid := NormalizeClassID(fields[2])
				parent := ""
				var ceil uint64
				for i := 3; i < len(fields); i++ {
					switch {
					case fields[i] == "root":
						parent = "root"
					case fields[i] == "parent" && i+1 < len(fields):
						parent = NormalizeClassID(fields[i+1])
					case fields[i] == "ceil" && i+1 < len(fields):
						if bps := ParseRateBytesPerSecond(fields[i+1]); bps > 0 {
							ceil = uint64(bps) * 8 / 1000
						}
					}
				}
				cur = &Class{
					ClassID:          cid,
					ParentID:         parent,
					CeilKbps:         ceil,
					BytesUnavailable: true,
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		if m := tcBacklogLineRE.FindStringSubmatch(trimmed); len(m) == 3 {
			bytes, bErr := strconv.ParseUint(m[1], 10, 64)
			pkts, pErr := strconv.ParseUint(m[2], 10, 64)
			if bErr == nil && pErr == nil {
				cur.Queue = &Queue{BacklogBytes: bytes, QLen: pkts}
			}
		}
		if m := tcSentLineRE.FindStringSubmatch(trimmed); len(m) >= 5 {
			var byteErr error
			cur.SentBytes, byteErr = strconv.ParseUint(m[1], 10, 64)
			cur.BytesUnavailable = byteErr != nil
			cur.SentPkts, _ = strconv.ParseUint(m[2], 10, 64)
			cur.Drops, _ = strconv.ParseUint(m[3], 10, 64)
			cur.Overlimits, _ = strconv.ParseUint(m[4], 10, 64)
			if len(m) >= 6 && m[5] != "" {
				cur.Requeues, _ = strconv.ParseUint(m[5], 10, 64)
			}
		}
	}
	flush()
	return res
}

func NormalizeClassID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return s
	}
	maj := strings.TrimLeft(parts[0], "0")
	if maj == "" {
		maj = "0"
	}
	min := strings.TrimLeft(parts[1], "0")
	if parts[1] != "" && min == "" {
		min = "0"
	}
	return maj + ":" + min
}

// ParseRateBytesPerSecond 解析 tc 速率字面值并换算为字节每秒。
func ParseRateBytesPerSecond(raw string) int64 {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "0" {
		return 0
	}
	idx := 0
	for idx < len(s) && ((s[idx] >= '0' && s[idx] <= '9') || s[idx] == '.') {
		idx++
	}
	if idx == 0 {
		return 0
	}
	val, err := strconv.ParseFloat(s[:idx], 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
		return 0
	}
	unit := strings.TrimSpace(s[idx:])
	switch unit {
	case "gbit", "gbps":
		return int64((val * 1_000_000_000.0) / 8.0)
	case "mbit", "mbps", "":
		return int64((val * 1_000_000.0) / 8.0)
	case "kbit", "kbps":
		return int64((val * 1_000.0) / 8.0)
	case "bps", "bit":
		return int64(val / 8.0)
	default:
		return 0
	}
}

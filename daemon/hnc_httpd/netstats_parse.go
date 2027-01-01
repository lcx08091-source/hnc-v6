// netstats_parse.go — v5.21 解析 `dumpsys netstats` 输出(系统自己的流量统计, 设置里
// 「流量使用」就是它), 用于和 HNC 自采的 phone_usage 对账(stats_calibration.go)。
//
// AOSP NetworkStatsService.dump(Android 7 → 16 基本不变):
//
//	Active interfaces:
//	  iface=rmnet_data2 ident=[{type=MOBILE, ratType=COMBINED, subscriberId=460001..., metered=true, defaultNetwork=true, oemManaged=OEM_NONE, subId=1}]
//	Dev stats:
//	  Pending bytes: 1234
//	  Complete history:                          (--full; 否则 "History since boot:")
//	  ident=[{type=MOBILE, ...}] uid=-1 set=ALL tag=0x0
//	    NetworkStatsHistory: bucketDuration=3600
//	      st=1727654400 rb=123 rp=4 tb=56 tp=7 op=0
//	Xt stats:            (同上; 含 TetherOffload/BPF provider 补报的分流字节)
//	UID stats:           (--uid / detail 才有; uid=-5 即 UID_TETHERING 热点)
//	UID tag stats:       (--tag / detail)
//
// 各版本差异(都按「可选字段」处理):
//   - NetworkIdentity.toString: A9-11 "{type=MOBILE, subType=COMBINED, subscriberId=460001..., metered=true}";
//     A12+ subType→ratType, 加 oemManaged; A13+ Wi-Fi 多 wifiNetworkKey="SSID"(可含逗号);
//     A14+ 加 subId=N。subscriberId 在 dump 里被 scrub 成前 6 位 + "..."。
//   - type 通常是名字(MOBILE/WIFI/ETHERNET/BLUETOOTH), 个别 ROM 打数字(0/1/9/7)。
//   - NetworkStatsHistory 行: st 为秒; rb/rp/tb/tp/op 某些字段可能缺省。
//   - 头部行在 A13+ 的 IndentingPrintWriter 下仍在第 0 列; 为稳妥按 trim 后文本识别。
//
// 解析是流式的, keep 回调可以丢掉不关心的 key(UID stats 可能有上百个 uid)。

package main

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"hnc.io/dpid/bytestats"
)

// nsIdent NetworkIdentity 的一个成员
type nsIdent struct {
	Type       string // MOBILE / WIFI / ETHERNET / BLUETOOTH / ...
	Subscriber string // scrub 后的 subscriberId(如 "460001..."), 去掉末尾 "..."; 空=无
	SubID      int    // -1 = dump 里没有
	Metered    int8   // -1 未知, 0 false, 1 true
	Roaming    bool
}

type nsBucket = bytestats.NetstatsBucket

// nsKey 一条 ident+uid+set+tag 及其历史桶
type nsKey struct {
	Section   string // dev / xt / uid / uidtag
	History   bytestats.NetstatsHistory
	Idents    []nsIdent
	UID       int
	Set       string
	Tag       string
	BucketSec int64
	Buckets   []nsBucket
}

// NetworkIdentitySet 共用一份计数，只有成员一致的字段才能用于归属。
func (k *nsKey) Primary() nsIdent {
	if len(k.Idents) == 0 {
		return nsIdent{SubID: -1, Metered: -1}
	}
	id := k.Idents[0]
	for _, other := range k.Idents[1:] {
		if id.Type != other.Type {
			id.Type = ""
		}
		if id.SubID != other.SubID || id.Subscriber != other.Subscriber || id.Metered != other.Metered {
			id.SubID, id.Subscriber = -1, ""
		}
		if id.Metered != other.Metered {
			id.Metered = -1
		}
	}
	return id
}

type nsDump struct {
	Keys     []*nsKey
	Sections map[string]bool // 出现过的段(dev/xt/uid/uidtag)
	FullSec  map[string]bool // 段是 Complete history
	BootSec  map[string]bool // 段出现过 History since boot
	Lines    int
}

const (
	nsUIDAll       = -1 // UID_ALL(Dev/Xt 的 key)
	nsUIDTethering = -5 // UID_TETHERING
)

var (
	nsQuotedRE  = regexp.MustCompile(`"(?:[^"\\]|\\.)*(?:"|$)`)
	nsIdentRE   = regexp.MustCompile(`\{[^{}]*\}`)
	nsTypeRE    = regexp.MustCompile(`(?:^|\{|,\s*)type=([A-Za-z0-9_]+)`)
	nsSubscrRE  = regexp.MustCompile(`subscriberId=([^,}\s]+)`)
	nsSubIDRE   = regexp.MustCompile(`(?:^|\{|,\s*)subId=([^,}\s]*)`)
	nsMeteredRE = regexp.MustCompile(`(?:^|\{|,\s*)metered=(true|false)`)
	nsRoamingRE = regexp.MustCompile(`(?:^|\{|,\s*)roaming=(true|false)`)
	nsBucketRE  = regexp.MustCompile(`^NetworkStatsHistory:\s*bucketDuration=(\d+)(?:\s|$)`)
)

// nsTypeName 数字 type → 名字(ConnectivityManager.TYPE_*)
func nsTypeName(s string) string {
	switch s {
	case "0":
		return "MOBILE"
	case "1":
		return "WIFI"
	case "7":
		return "BLUETOOTH"
	case "9":
		return "ETHERNET"
	case "17":
		return "VPN"
	}
	u := strings.ToUpper(s)
	if u == "TYPE_VPN" {
		return "VPN"
	}
	return u
}

func nsParseIdent(clean string) nsIdent {
	id := nsIdent{SubID: -1, Metered: -1}
	if m := nsTypeRE.FindStringSubmatch(clean); m != nil {
		id.Type = nsTypeName(m[1])
	}
	if m := nsSubscrRE.FindStringSubmatch(clean); m != nil {
		v := strings.TrimSuffix(m[1], "...")
		if v != "null" {
			id.Subscriber = v
		}
	}
	if fields := nsSubIDRE.FindAllStringSubmatch(clean, 2); len(fields) > 0 {
		n, err := strconv.ParseInt(fields[0][1], 10, 32)
		if len(fields) != 1 || err != nil || n < -1 || n == 0 || n == math.MaxInt32 {
			id.Subscriber = ""
		} else {
			id.SubID = int(n)
		}
	}
	if m := nsMeteredRE.FindStringSubmatch(clean); m != nil {
		if m[1] == "true" {
			id.Metered = 1
		} else {
			id.Metered = 0
		}
	}
	if m := nsRoamingRE.FindStringSubmatch(clean); m != nil {
		id.Roaming = m[1] == "true"
	}
	return id
}

func nsParseIdentSet(s string) []nsIdent {
	// SSID 可以含逗号、花括号和转义引号，须在切分身份集合前跳过引号内的文本。
	if strings.Contains(s, `"`) {
		s = nsQuotedRE.ReplaceAllString(s, "")
	}
	segs := nsIdentRE.FindAllString(s, -1)
	if len(segs) == 0 && strings.TrimSpace(s) != "" {
		segs = []string{s}
	}
	out := make([]nsIdent, 0, len(segs))
	for _, seg := range segs {
		out = append(out, nsParseIdent(seg))
	}
	return out
}

// parseNetstatsDump 流式解析。keep(section, uid) 返回 false 的 key 不保留桶(省内存)。
func parseNetstatsDump(r io.Reader, keep func(section string, uid int) bool) (*nsDump, error) {
	d := &nsDump{Sections: map[string]bool{}, FullSec: map[string]bool{}, BootSec: map[string]bool{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	section := ""
	var history bytestats.NetstatsHistory
	var cur *nsKey
	type historyKey struct {
		section string
		title   bytestats.NetstatsHistory
		key     bytestats.NetstatsKey
	}
	seen := map[historyKey]*nsKey{}
	sectionBytes := map[string]uint64{}
	for sc.Scan() {
		d.Lines++
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasSuffix(line, ":") {
			sec, title := bytestats.ParseNetstatsHeader(line, false)
			switch {
			case sec != "":
				section, history, cur = sec, bytestats.HistoryUnspecified, nil
				d.Sections[sec] = true
				continue
			case title != bytestats.HistoryUnspecified && section != "":
				history, cur = title, nil
				if title == bytestats.HistoryComplete {
					d.FullSec[section] = true
				} else {
					d.BootSec[section] = true
				}
				continue
			case raw[0] != ' ' && raw[0] != '\t':
				// 第 0 列的其他标题（Active interfaces、Stats Providers 等）结束当前段。
				section, cur = "", nil
				continue
			}
		}
		if section == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "ident="):
			cur = nil
			key, ok := bytestats.ParseNetstatsKey(line)
			if !ok || keep != nil && !keep(section, key.UID) {
				continue
			}
			hk := historyKey{section, history, key}
			if cur = seen[hk]; cur != nil {
				continue
			}
			cur = &nsKey{Section: section, History: history, Idents: nsParseIdentSet(key.Ident),
				UID: key.UID, Set: key.Set, Tag: key.Tag}
			if key.UID == nsUIDAll && (section == "xt" || section == "dev") {
				seen[hk] = cur
			}
			d.Keys = append(d.Keys, cur)
		case cur != nil && strings.HasPrefix(line, "NetworkStatsHistory:"):
			m := nsBucketRE.FindStringSubmatch(line)
			if m == nil {
				return nil, fmt.Errorf("系统统计第 %d 行的计数桶时长无效", d.Lines)
			}
			dur, err := strconv.ParseInt(m[1], 10, 64)
			if err != nil || dur <= 0 || cur.BucketSec > 0 && cur.BucketSec != dur {
				return nil, fmt.Errorf("系统统计第 %d 行的计数桶时长无效", d.Lines)
			}
			cur.BucketSec = dur
		case cur != nil && strings.HasPrefix(line, "st="):
			b, ok := bytestats.ParseNetstatsBucket(line)
			if !ok || cur.BucketSec <= 0 || b.St > math.MaxInt64-cur.BucketSec {
				return nil, fmt.Errorf("系统统计第 %d 行的计数桶不完整", d.Lines)
			}
			// 两个合法 long 或多条合法记录相加，也可能让最终流量溢出。
			if n := b.Rx + b.Tx; n > math.MaxInt64-sectionBytes[section] {
				return nil, fmt.Errorf("系统统计第 %d 行的累计字节数溢出", d.Lines)
			} else {
				sectionBytes[section] += n
			}
			cur.Buckets = append(cur.Buckets, b)
		}
	}
	// 保留完整的原始身份和段名，避免合并同一订阅的不同网络。时间相同但数值
	// 不同的两份记录无法确定先后，此时不得以系统值覆盖本机。
	for _, k := range seen {
		slices.SortFunc(k.Buckets, func(a, b nsBucket) int { return cmp.Compare(a.St, b.St) })
		k.Buckets = slices.Compact(k.Buckets)
		for i := 1; i < len(k.Buckets); i++ {
			if k.Buckets[i-1].St+k.BucketSec > k.Buckets[i].St {
				return nil, fmt.Errorf("系统统计包含重叠的计数桶")
			}
		}
	}
	return d, sc.Err()
}

// nsCountable 求总量时要的 key: tag=0x0(非 tag 细分), set 不是 DBG_VPN_IN/OUT(调试重复计数)
func nsCountable(k *nsKey) bool {
	if k.Tag != "0x0" && k.Tag != "0" {
		return false
	}
	if n, err := strconv.Atoi(k.Set); err == nil && n >= 1000 {
		return false
	}
	return !strings.HasPrefix(strings.ToUpper(k.Set), "DBG_VPN")
}

// nsWindowBytes 该 key 在 [from, to) 内的 rx/tx(秒)。桶与窗口部分重叠时按时长比例折算;
// 尚未结束的桶(end > now)只按 [st, now] 摊。
func nsWindowBytes(k *nsKey, from, to, now int64) (float64, float64) {
	dur := k.BucketSec
	if dur <= 0 {
		dur = 3600
	}
	var rx, tx float64
	for _, b := range k.Buckets {
		end := b.St + dur
		if end > now {
			end = now
		}
		if end <= b.St { // 未来桶/刚开的桶: 看起点是否在窗口内
			if b.St >= from && b.St < to {
				rx += float64(b.Rx)
				tx += float64(b.Tx)
			}
			continue
		}
		lo, hi := b.St, end
		if from > lo {
			lo = from
		}
		if to < hi {
			hi = to
		}
		if hi <= lo {
			continue
		}
		f := float64(hi-lo) / float64(end-b.St)
		rx += float64(b.Rx) * f
		tx += float64(b.Tx) * f
	}
	return rx, tx
}

// nsEarliest 各 key 最早的桶起点(0 = 无桶)
func nsEarliest(keys []*nsKey) int64 {
	var e int64
	for _, k := range keys {
		for _, b := range k.Buckets {
			if e == 0 || b.St < e {
				e = b.St
			}
		}
	}
	return e
}

// 时间窗口优先完整段。开机段是它的子集，旧 ROM 可能只有无段头记录。
func (d *nsDump) windowHistory(section string) bytestats.NetstatsHistory {
	if d.FullSec[section] {
		return bytestats.HistoryComplete
	}
	if d.BootSec[section] {
		return bytestats.HistorySinceBoot
	}
	return bytestats.HistoryUnspecified
}

// nsSelect 挑某段里满足条件的可计 key
func (d *nsDump) nsSelect(section string, uid int, typ string) []*nsKey {
	var out []*nsKey
	if d == nil {
		return nil
	}
	history := d.windowHistory(section)
	for _, k := range d.Keys {
		if history != bytestats.HistoryUnspecified && k.History != history {
			continue
		}
		if k.Section != section || k.UID != uid || !nsCountable(k) {
			continue
		}
		if typ != "" && k.Primary().Type != typ {
			continue
		}
		out = append(out, k)
	}
	return out
}

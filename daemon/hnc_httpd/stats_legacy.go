package main

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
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

type legacyStatsRow struct {
	MAC     string `json:"mac"`
	TS      *int64 `json:"ts"`
	Date    string `json:"date"`
	RX      *int64 `json:"rx"`
	TX      *int64 `json:"tx"`
	Sampled *bool  `json:"sampled"`
	Partial bool   `json:"partial"`
}

func (r *legacyStatsRow) decode(line []byte) bool {
	if r.decodeSample(line) {
		return true
	}
	// 把通用解码的临时对象留在本分支，避免每条固定格式样本都在堆上分配整行。
	var row legacyStatsRow
	if json.Unmarshal(line, &row) != nil {
		return false
	}
	*r = row
	return true
}

// ./bin/stats_sample.sh 的固定行占绝大多数。只接受四个字段的精确字面布局，
// 四个值必须各自完整通过与通用路径相同的校验。空格、其他顺序、扩展
// 及任何未匹配内容均交还完整 JSON 解码，不能在任意位置抽取计数。
func (r *legacyStatsRow) decodeSample(line []byte) bool {
	body, ok := bytes.CutPrefix(line, []byte(`{"ts":`))
	if !ok || len(body) == 0 || body[len(body)-1] != '}' {
		return false
	}
	tsText, body, ok := bytes.Cut(body[:len(body)-1], []byte(`,"mac":"`))
	if !ok {
		return false
	}
	macText, body, ok := bytes.Cut(body, []byte(`","rx":`))
	if !ok || len(macText) != 17 {
		return false
	}
	rxText, txText, ok := bytes.Cut(body, []byte(`,"tx":`))
	if !ok {
		return false
	}
	ts, tsOK := statsUint(tsText)
	rx, rxOK := statsUint(rxText)
	tx, txOK := statsUint(txText)
	mac := strings.ToLower(string(macText))
	if !tsOK || ts == 0 || !rxOK || !txOK || !validMAC(mac) {
		return false
	}
	*r = legacyStatsRow{MAC: mac, TS: &ts, RX: &rx, TX: &tx}
	return true
}

func statsUint(v []byte) (int64, bool) {
	if len(v) == 0 || len(v) > 19 || len(v) > 1 && v[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(string(v), 10, 63)
	return int64(n), err == nil
}

// 与归档脚本共用同一行约定。json/v2 检查完整语法、UTF-8 和重名键；
// 直接读取顶层原文，额外拒绝转义键、大小写别名和被解成零值的 null。
// 扩展字段可带对象和数组，但内部字段绝不作为本行的计数或时间。
func (r *legacyStatsRow) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	if start, err := d.ReadToken(); err != nil || start.Kind() != '{' {
		return errStatsInput
	}
	*r = legacyStatsRow{}
	var counters [3]int64
	var extra map[string]bool
	for d.PeekKind() == '"' {
		name, err := d.ReadValue()
		if err != nil || bytes.IndexByte(name, '\\') >= 0 {
			return errStatsInput
		}
		key := string(name[1 : len(name)-1])
		switch key {
		case "mac":
			v, err := d.ReadValue()
			if err != nil || v.Kind() != '"' || len(v) != 19 {
				return errStatsInput
			}
			r.MAC = strings.ToLower(string(v[1:18]))
			if !validMAC(r.MAC) {
				return errStatsInput
			}
		case "date":
			v, err := d.ReadValue()
			if err != nil || v.Kind() != '"' || len(v) != 12 {
				return errStatsInput
			}
			r.Date = string(v[1:11])
			if _, err := time.Parse(time.DateOnly, r.Date); err != nil || r.Date < "1970-01-01" {
				return errStatsInput
			}
		case "ts", "rx", "tx":
			v, err := d.ReadValue()
			if err != nil || v.Kind() != '0' {
				return errStatsInput
			}
			n, ok := statsUint(v)
			if !ok {
				return errStatsInput
			}
			switch key {
			case "ts":
				if n == 0 {
					return errStatsInput
				}
				counters[0], r.TS = n, &counters[0]
			case "rx":
				counters[1], r.RX = n, &counters[1]
			case "tx":
				counters[2], r.TX = n, &counters[2]
			}
		case "name":
			if d.PeekKind() != '"' || d.SkipValue() != nil {
				return errStatsInput
			}
		case "partial", "sampled":
			v, err := d.ReadValue()
			if err != nil || v.Kind() != 'f' && v.Kind() != 't' {
				return errStatsInput
			}
			value := v.Kind() == 't'
			if key == "sampled" {
				r.Sampled = &value
			} else {
				r.Partial = value
			}
		default:
			fold := strings.ToLower(string(name[1 : len(name)-1]))
			switch fold {
			case "mac", "date", "ts", "rx", "tx", "name", "partial", "sampled":
				return errStatsInput
			}
			if extra == nil {
				extra = make(map[string]bool)
			}
			if extra[fold] || !skipStatsExtension(d) {
				return errStatsInput
			}
			extra[fold] = true
		}
	}
	if end, err := d.ReadToken(); err != nil || end.Kind() != '}' {
		return errStatsInput
	}
	if r.MAC == "" || r.RX == nil || r.TX == nil || (r.TS == nil) == (r.Date == "") {
		return errStatsInput
	}
	// 仅日表允许“没有可用区间”，且不得同时带有非零用量。
	if r.Sampled != nil && !*r.Sampled && (r.TS != nil || *r.RX != 0 || *r.TX != 0) {
		return errStatsInput
	}
	return nil
}

// 扩展对象连同最外层记录最多嵌套 32 层，和 ./bin/stats_rollup.sh 保持一致。
func skipStatsExtension(d *jsontext.Decoder) bool {
	for {
		if _, err := d.ReadToken(); err != nil || d.StackDepth() > 32 {
			return false
		}
		if d.StackDepth() == 1 {
			return true
		}
	}
}

type statsPoint struct{ ts, rx, tx int64 }
type statsSeries struct {
	base         statsPoint
	baseConflict bool
	basePartial  bool
	points       []statsPoint
}

// 采样和归档脚本持有目录锁，旧系统可没有 flock。打开前和结束后
// 同时核对锁和两份文件的代次，防止短写、轮转或跨代拼接。
func legacySources(dir, span string) ([2]os.FileInfo, error) {
	var files [2]os.FileInfo
	for i, name := range []string{"stats_raw.jsonl", "stats_daily.jsonl"} {
		if i == 1 && span == "today" {
			break
		}
		st, err := output.HistoryFileInfo(filepath.Join(dir, "data", name))
		if err == nil {
			files[i] = st
		} else if !os.IsNotExist(err) {
			return files, err
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "run", "stats_raw.lock.d")); !os.IsNotExist(err) {
		return files, errStatsInput
	}
	return files, nil
}

func readLegacyStats(ctx context.Context, dir, span, mac string, now time.Time) ([]Bucket, bool, error) {
	before, err := legacySources(dir, span)
	if err != nil {
		return nil, false, err
	}
	data, partial, err := aggregateLegacyStats(ctx, dir, span, mac, now)
	if err != nil {
		return nil, false, err
	}
	after, err := legacySources(dir, span)
	if err != nil || !sameStatusFile(before[0], after[0]) || !sameStatusFile(before[1], after[1]) {
		return nil, false, errStatsInput
	}
	return data, partial, nil
}

func aggregateLegacyStats(ctx context.Context, dir, span, mac string, now time.Time) ([]Bucket, bool, error) {
	// 别名只用于选取记录。同一设备更换地址后，两个计数器仍需分别求差。
	var aliases map[string]string
	if mac != "" {
		var err error
		aliases, _, err = cachedMACAliases(dir)
		if err != nil {
			return nil, false, err
		}
		mac = resolveMACAlias(aliases, mac)
	}
	match := func(m string) bool { return mac == "" || resolveMACAlias(aliases, m) == mac }
	hourly, partial, err := readHourlyStats(ctx, filepath.Join(dir, "data", "stats_raw.jsonl"), match, now)
	if err != nil || span == "today" {
		return hourly, partial, err
	}
	const layout = "2006-01-02"
	today := now.Format(layout)
	earliest := today
	lower := tzlocal.CivilDate(now, -89).Format(layout)
	weekStart := tzlocal.CivilDate(now, -6).Format(layout)
	monthStart := tzlocal.CivilDate(now, -29).Format(layout)
	counts := map[string]*Bucket{}
	var sumErr error
	bad, err := scanStatsRows(ctx, filepath.Join(dir, "data", "stats_daily.jsonl"), maxDailyStatsBytes, 64<<10, func(line []byte) bool {
		var row legacyStatsRow
		if !row.decode(line) {
			return false
		}
		if row.Date == "" || row.Date > today {
			return false
		}
		if !match(row.MAC) {
			return true
		}
		earliest = min(earliest, max(lower, row.Date))
		if row.Date < lower || span == "week" && row.Date < weekStart || span == "month" && row.Date < monthStart {
			return true
		}
		if row.Partial {
			partial = true
		}
		if row.Sampled != nil && !*row.Sampled {
			return true
		}
		b := counts[row.Date]
		if b == nil {
			b = &Bucket{}
			counts[row.Date] = b
		}
		if sumErr == nil {
			sumErr = b.add(*row.RX, *row.TX)
		}
		return true
	})
	if err != nil {
		return nil, false, err
	}
	if sumErr != nil {
		return nil, false, sumErr
	}
	var total Bucket
	for _, b := range hourly {
		if b.Sampled {
			if err := total.add(b.RX, b.TX); err != nil {
				return nil, false, err
			}
		}
	}
	if total.Sampled {
		counts[today] = &total
	}
	var dates []string
	switch span {
	case "week":
		dates = lastNDates(now, 7)
	case "month":
		dates = lastNDates(now, 30)
	case "all":
		dates = datesFromTo(earliest, today)
	default:
		return nil, false, errStatsInput
	}
	out := make([]Bucket, len(dates))
	for i, date := range dates {
		if b := counts[date]; b != nil {
			out[i] = *b
		}
		out[i].Label = date[5:]
	}
	return out, partial || bad, nil
}

// 只保留每个原始地址午夜前的最后基线和本地今日的样本。按本地钟点
// 展示，夏令时回拨日重复的小时相加，23 点仍然可见。
func readHourlyStats(ctx context.Context, path string, match func(string) bool, now time.Time) ([]Bucket, bool, error) {
	first, last := localDayStart(now).Unix(), tzlocal.DayStart(now, 1).Unix()
	cutoff := now.Unix() + 5
	series := make(map[string]*statsSeries)
	var marked bool
	partial, err := scanStatsRows(ctx, path, maxRawStatsBytes, 64<<10, func(line []byte) bool {
		var row legacyStatsRow
		if !row.decode(line) || row.TS == nil || *row.TS > cutoff || *row.TS >= last {
			return false
		}
		if !match(row.MAC) {
			return true
		}
		s := series[row.MAC]
		if s == nil {
			s = &statsSeries{}
			series[row.MAC] = s
		}
		p := statsPoint{*row.TS, *row.RX, *row.TX}
		if p.ts < first {
			switch {
			case p.ts > s.base.ts:
				s.base = p
				s.baseConflict = false
				s.basePartial = row.Partial
			case p.ts == s.base.ts:
				s.baseConflict = s.baseConflict || p != s.base
				s.basePartial = s.basePartial || row.Partial
			}
		} else {
			marked = marked || row.Partial
			s.points = append(s.points, p)
		}
		return true
	})
	if err != nil {
		return nil, false, err
	}
	partial = partial || marked
	out := make([]Bucket, 24)
	for i := range out {
		out[i].Label = twoDigit(i) + ":00"
	}
	for _, s := range series {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		points := s.points
		sort.Slice(points, func(i, j int) bool { return points[i].ts < points[j].ts })
		prev := s.base
		// 只有实际参与今日差分的午夜前最后一条基线才能传递不完整标志。
		if len(points) > 0 && s.basePartial {
			partial = true
		}
		if len(points) > 0 && s.baseConflict {
			prev = statsPoint{}
			partial = true
		}
		for i := 0; i < len(points); {
			p := points[i]
			i++
			// 相同秒的镜像行只计一次。数值互相矛盾时，不猜测先后或跨过它求差。
			conflict := false
			for i < len(points) && points[i].ts == p.ts {
				if points[i] != p {
					conflict = true
				}
				i++
			}
			if conflict {
				partial = true
				prev = statsPoint{}
				continue
			}
			if prev.ts != 0 {
				rx, tx := p.rx-prev.rx, p.tx-prev.tx
				if rx < 0 || tx < 0 {
					partial = true
				}
				if rx >= 0 && tx >= 0 || rx > 0 || tx > 0 {
					hour := time.Unix(p.ts, 0).In(now.Location()).Hour()
					if err := out[hour].add(max(rx, 0), max(tx, 0)); err != nil {
						return nil, false, err
					}
				}
			}
			prev = p
		}
	}
	return out, partial, nil
}

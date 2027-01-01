package main

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"math"
	"strconv"
	"strings"
	"time"
)

// 解码成功的样本必须有非负收发计数，日表的 TS 为零。旧版未写 sampled 即实测。
// 这些约定只在解码处判断一次，消费侧不再为每行分配三个数字指针。
type legacyStatsRow struct {
	Source, MAC, Date                   string
	TS, RX, TX                          int64
	Sampled, Partial, CounterUnverified bool
	RawStart, RawEnd, RawPoints         int64
	Parts                               counterParts
}

// 查询结束即释放。只复用短标签，不能因输入值各不相同而无上限增长。
type statsLabels map[string]string

func (labels statsLabels) text(b []byte) string {
	if s, ok := labels[string(b)]; ok {
		return s
	}
	s := string(b)
	if labels != nil && len(b) <= 96 && len(labels) < 2048 {
		labels[s] = s
	}
	return s
}

func (r *legacyStatsRow) decode(line []byte) bool {
	return r.decodeUsing(line, nil)
}

func (r *legacyStatsRow) decodeUsing(line []byte, labels statsLabels) bool {
	if r.decodeSample(line, labels) {
		return true
	}
	// 通用解码的临时对象留在本分支，避免固定格式样本在堆上分配整行。
	var row legacyStatsRow
	if json.Unmarshal(line, &row) != nil {
		return false
	}
	*r = row
	return true
}

// 读取 ./bin/stats_sample.sh 固定格式的四列和随后的逗号。
// 分隔符、列数或数值不符时返回空切片，交给完整解码器判断。
func readSampleQuad(b []byte, dst *[4]int64) []byte {
	for i := range dst {
		sep := []byte{','}
		if i == len(dst)-1 {
			sep = []byte("],")
		}
		word, tail, ok := bytes.Cut(b, sep)
		if !ok {
			return nil
		}
		if dst[i], ok = statsUint(word); !ok {
			return nil
		}
		b = tail
	}
	return b
}

// 只识别写入器的精确布局。空格、字段重排、扩展和转义都回到完整 JSON 解码。
func (r *legacyStatsRow) decodeSample(line []byte, labels statsLabels) bool {
	body, ok := bytes.CutPrefix(line, []byte(`{"ts":`))
	if !ok || len(body) == 0 || body[len(body)-1] != '}' {
		return false
	}
	stamp, body, ok := bytes.Cut(body[:len(body)-1], []byte{','})
	if !ok {
		return false
	}
	var source string
	if value, found := bytes.CutPrefix(body, []byte(`"counter_source":"`)); found {
		raw, rest, ok := bytes.Cut(value, []byte(`",`))
		if !ok {
			return false
		}
		source = labels.text(raw)
		if !validLegacyCounterSource(source) {
			return false
		}
		body = rest
	}
	var parts counterParts
	if value, found := bytes.CutPrefix(body, []byte(`"stats_families":[`)); found {
		parts.Split = true
		body = readSampleQuad(value, &parts.Values)
		if carry, found := bytes.CutPrefix(body, []byte(`"stats_carry":[`)); found {
			parts.CarryKnown = true
			body = readSampleQuad(carry, &parts.Carry)
		}
	}
	macField, ok := bytes.CutPrefix(body, []byte(`"mac":"`))
	if !ok {
		return false
	}
	macText, body, ok := bytes.Cut(macField, []byte(`","rx":`))
	if !ok || len(macText) != 17 {
		return false
	}
	rxText, txText, ok := bytes.Cut(body, []byte(`,"tx":`))
	if !ok {
		return false
	}
	ts, tsOK := statsUint(stamp)
	rx, rxOK := statsUint(rxText)
	tx, txOK := statsUint(txText)
	mac := strings.ToLower(labels.text(macText))
	if !tsOK || ts == 0 || !rxOK || !txOK || !validMAC(mac) || !parts.valid(rx, tx) {
		return false
	}
	*r = legacyStatsRow{MAC: mac, Source: source, TS: ts, RX: rx, TX: tx, Sampled: true, Parts: parts}
	return true
}

// 与归档脚本共用 IPv4@接口@归属代次格式。旧版多地址按字典序用 ! 分隔。
func validLegacyCounterSource(value string) bool {
	if value == "" || len(value) > 32768 {
		return false
	}
	for entry := range strings.SplitSeq(value, "!") {
		ip, rest, ok := strings.Cut(entry, "@")
		if !ok {
			return false
		}
		iface, binding, ok := strings.Cut(rest, "@")
		if !ok || iface == "" || !validStatsBinding(binding) {
			return false
		}
		for _, ch := range iface {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '_' || ch == ':' || ch == '-') {
				return false
			}
		}
		n := 0
		for octet := range strings.SplitSeq(ip, ".") {
			if len(octet) == 0 || len(octet) > 3 {
				return false
			}
			if _, err := strconv.ParseUint(octet, 10, 8); err != nil {
				return false
			}
			n++
		}
		if n != 4 {
			return false
		}
	}
	return true
}

func statsUint(v []byte) (int64, bool) {
	if len(v) == 0 || len(v) > 19 || len(v) > 1 && v[0] == '0' {
		return 0, false
	}
	// 19 位十进制数可以完整放入 uint64。扫描后再检查有符号上限，不截断高位。
	var n uint64
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint64(c-'0')
	}
	return int64(n), n <= math.MaxInt64
}

// 与归档脚本共用同一行约定。json/v2 检查完整语法、UTF-8 和重名键；
// 直接读取顶层原文，额外拒绝转义键、大小写别名和被解成零值的 null。
// 扩展字段可带对象和数组，但内部字段绝不作为本行的计数或时间。
func (r *legacyStatsRow) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	if start, err := d.ReadToken(); err != nil || start.Kind() != '{' {
		return errStatsInput
	}
	*r = legacyStatsRow{RX: -1, TX: -1, Sampled: true}
	var extra map[string]bool
	for d.PeekKind() == '"' {
		name, err := d.ReadValue()
		if err != nil || bytes.IndexByte(name, '\\') >= 0 {
			return errStatsInput
		}
		key := string(name[1 : len(name)-1])
		switch key {
		case "counter_source":
			v, err := d.ReadValue()
			if err != nil || v.Kind() != '"' {
				return errStatsInput
			}
			r.Source = string(v[1 : len(v)-1])
			if !validLegacyCounterSource(r.Source) {
				return errStatsInput
			}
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
		case "ts", "rx", "tx", "raw_start", "raw_end", "raw_points":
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
				r.TS = n
			case "rx":
				r.RX = n
			case "tx":
				r.TX = n
			case "raw_start":
				r.RawStart = n
			case "raw_end":
				r.RawEnd = n
			case "raw_points":
				r.RawPoints = n
			}
		case "name":
			if d.PeekKind() != '"' || d.SkipValue() != nil {
				return errStatsInput
			}
		case "stats_families", "stats_carry":
			values := &r.Parts.Values
			if key == "stats_carry" {
				r.Parts.CarryKnown = true
				values = &r.Parts.Carry
			} else {
				r.Parts.Split = true
			}
			if start, err := d.ReadToken(); err != nil || start.Kind() != '[' {
				return errStatsInput
			}
			for i := range values {
				v, err := d.ReadValue()
				if err != nil {
					return errStatsInput
				}
				n, ok := statsUint(v)
				if !ok {
					return errStatsInput
				}
				values[i] = n
			}
			if end, err := d.ReadToken(); err != nil || end.Kind() != ']' {
				return errStatsInput
			}
		case "partial", "sampled", "counter_unverified":
			v, err := d.ReadValue()
			if err != nil || v.Kind() != 'f' && v.Kind() != 't' {
				return errStatsInput
			}
			value := v.Kind() == 't'
			switch key {
			case "sampled":
				r.Sampled = value
			case "counter_unverified":
				r.CounterUnverified = value
			default:
				r.Partial = value
			}
		default:
			fold := strings.ToLower(string(name[1 : len(name)-1]))
			switch fold {
			case "mac", "date", "ts", "rx", "tx", "name", "partial", "sampled", "counter_source", "stats_families", "stats_carry", "counter_unverified", "raw_start", "raw_end", "raw_points":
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
	if r.MAC == "" || r.RX < 0 || r.TX < 0 || (r.TS == 0) == (r.Date == "") {
		return errStatsInput
	}
	if r.Parts.CarryKnown && !r.Parts.Split || r.Parts.Split && (r.TS == 0 || !r.Parts.valid(r.RX, r.TX)) {
		return errStatsInput
	}
	// 仅日表允许“没有可用区间”，且不得同时带有非零用量。
	if !r.Sampled && (r.TS != 0 || r.RX != 0 || r.TX != 0) {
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

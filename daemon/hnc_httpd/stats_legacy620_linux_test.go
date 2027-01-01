// 与 ./bin/stats_rollup.sh 的统计行约定对照。直接调用聚合器和健康检查，
// 只把文件放在 t.TempDir 中，不读取系统网络状态。
package main

import (
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const statsMAC620 = "aa:bb:cc:dd:ee:05"

func statsClock620() time.Time { return time.Date(2026, 6, 2, 13, 45, 0, 0, time.UTC) }

func rawStats620(ts, rx, tx int64) string {
	return fmt.Sprintf(`{"ts":%d,"mac":%q,"rx":%d,"tx":%d}`, ts, statsMAC620, rx, tx)
}

func TestStatsLegacy620RawValidation(t *testing.T) {
	now := statsClock620()
	base := rawStats620(now.Unix()-30, 100, 10)
	valid := rawStats620(now.Unix(), 120, 11)
	replace := func(from, to string) string { return strings.Replace(valid, from, to, 1) }
	for _, tc := range []struct{ name, line string }{
		{"malformed", replace(`"rx":`, `"bad":,"rx":`)},
		{"duplicate", replace(`"rx":`, `"rx":9000000,"rx":`)},
		{"mixed_case", replace(`"rx":`, `"RX":9000000,"rx":`)},
		{"wrong_case_only", replace(`"rx":`, `"RX":`)},
		{"escaped_key", replace(`"rx"`, `"r\u0078"`)},
		{"escaped_extension", replace(`"rx":`, `"m\u0065ta":1,"rx":`)},
		{"extension_alias", replace(`"rx":`, `"meta":1,"Meta":2,"rx":`)},
		{"mixed_ts_date", replace(`"ts":`, `"date":"2026-06-02","ts":`)},
		{"nested_only", replace(`"rx":120`, `"child":{"rx":9000000}`)},
		{"nested_decoded_duplicate", replace(`"rx":`, `"child":{"tag":1,"ta\u0067":2},"rx":`)},
		{"nested_duplicate", replace(`"rx":`, `"child":{"tag":1,"tag":2},"rx":`)},
		{"too_deep", replace(`"rx":`, `"child":`+strings.Repeat("[", 32)+"0"+strings.Repeat("]", 32)+`,"rx":`)},
		{"leading_zero", replace(`"rx":120`, `"rx":0120`)},
		{"plus", replace(`"rx":120`, `"rx":+120`)},
		{"false_zero", replace(`"rx":120,"tx":11`, `"sampled":false,"rx":0,"tx":0`)},
		{"missing_tx", replace(`,"tx":11`, "")},
		{"nested_counter", replace(`"rx":120`, `"rx":{"rx":9000000}`)},
		{"sampled_false", replace(`"rx":`, `"sampled":false,"rx":`)},
		{"sampled_null", replace(`"rx":`, `"sampled":null,"rx":`)},
		{"null_partial", replace(`"rx":`, `"partial":null,"rx":`)},
		{"name_type", replace(`"rx":`, `"name":{},"rx":`)},
		{"null_name", replace(`"rx":`, `"name":null,"rx":`)},
		{"negative_zero", replace(`"rx":120`, `"rx":-0`)},
		{"overflow", replace(`"rx":120`, `"rx":9223372036854775808`)},
		{"exponent", replace(`"rx":120`, `"rx":12e1`)},
		{"fraction", replace(`"rx":120`, `"rx":120.0`)},
		{"number_text", replace(`"rx":120`, `"rx":"120"`)},
		{"mac_escape", replace(`aa:bb`, `aa\u003abb`)},
		{"bad_suffix", valid + `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "data", "stats_raw.jsonl")
			writeFileT(t, path, base+"\n"+tc.line)
			rows, partial, err := readLegacyStats(t.Context(), dir, "today", "", now)
			if err != nil || !partial || len(rows) != 24 || rows[now.Hour()].Sampled {
				t.Errorf("坏行参与了差分或未标异常 partial=%t err=%v", partial, err)
			}
			if age, status, reason := shLastSample(dir, now.Unix(), true); age != 30 || status != "partial" || reason != "invalid_tail" {
				t.Errorf("异常尾行谎报新采样 age=%d status=%s reason=%s", age, status, reason)
			}
			writeFileT(t, path, tc.line+"\n")
			if rows, _, err := readLegacyStats(t.Context(), dir, "today", "", now); err == nil || rows != nil {
				t.Error("仅含坏行时返回了正常结果")
			}
			if age, status, _ := shLastSample(dir, now.Unix(), true); age != -1 || status != "invalid" {
				t.Errorf("无法确认采样却报告 age=%d status=%s", age, status)
			}
		})
	}
}

func TestStatsLegacy620Supported(t *testing.T) {
	now := statsClock620()
	for _, tc := range []struct {
		name, extension string
		partial         bool
	}{
		{"old", "", false},
		{"max_depth", `"child":` + strings.Repeat("[", 31) + "0" + strings.Repeat("]", 31) + ",", false},
		{"nested_escaped", `"child":{"r\u0078":9000000},`, false},
		{"nested", `"child":{"rx":9000000,"tx":13,"ts":100},`, false},
		{"extension", `"meta":[1,true,{"rx":1777}],"extra":null,`, false},
		{"name", `"name":"设备 \\ \"rx\":9000000","sampled":true,"partial":false,`, false},
		{"partial", `"partial":true,`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			before := rawStats620(now.Unix()-30, math.MaxInt64-20, 2)
			line := fmt.Sprintf(`{ "ts" : %d, "mac": %q, %s "rx":%d,"tx":2 }`, now.Unix(), strings.ToUpper(statsMAC620), tc.extension, int64(math.MaxInt64))
			writeFileT(t, filepath.Join(dir, "data", "stats_raw.jsonl"), before+"\r\n"+line)
			rows, partial, err := readLegacyStats(t.Context(), dir, "today", statsMAC620, now)
			if err != nil || partial != tc.partial || len(rows) != 24 || !rows[now.Hour()].Sampled || rows[now.Hour()].RX != 20 || rows[now.Hour()].TX != 0 {
				t.Errorf("真实差分应为 20/0，partial=%t err=%v", partial, err)
			}
			want := "ok"
			if tc.partial {
				want = "partial"
			}
			if age, status, _ := shLastSample(dir, now.Unix(), true); age != 0 || status != want {
				t.Errorf("有效尾行 age=%d status=%s", age, status)
			}
		})
	}
}

func TestStatsLegacy620Daily(t *testing.T) {
	now := statsClock620()
	prefix := `{"date":"2026-06-01","mac":"aa:bb:cc:dd:ee:05",`
	valid := prefix + `"rx":3,"tx":1,"name":"phone"}`
	for _, tc := range []struct{ name, line string }{
		{"case", prefix + `"rx":30,"RX":31,"tx":2}`},
		{"duplicate", prefix + `"rx":30,"rx":31,"tx":2}`},
		{"escaped", prefix + `"\u0072x":30,"tx":2}`},
		{"mixed", prefix + `"ts":1780344000,"rx":30,"tx":2}`},
		{"date", strings.Replace(valid, "2026-06-01", "2026-02-30", 1)},
		{"date_escape", strings.Replace(valid, "2026-06-01", `\u0032026-06-01`, 1)},
		{"epoch", strings.Replace(valid, "2026-06-01", "1969-12-31", 1)},
		{"name_type", prefix + `"name":77,"rx":30,"tx":2}`},
		{"invalid_zero", prefix + `"sampled":false,"rx":3,"tx":2}`},
		{"null_flags", prefix + `"sampled":null,"rx":30,"tx":2}`},
		{"partial_text", prefix + `"partial":"true","rx":30,"tx":2}`},
		{"negative", prefix + `"rx":-1,"tx":2}`},
		{"overflow", prefix + `"rx":9223372036854775808,"tx":2}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "data", "stats_daily.jsonl")
			writeFileT(t, file, valid+"\n"+tc.line)
			rows, partial, err := readLegacyStats(t.Context(), dir, "week", "", now)
			if err != nil || !partial || len(rows) != 7 || !rows[5].Sampled || rows[5].RX != 3 || rows[5].TX != 1 {
				t.Errorf("旧日表应仅采信 3/1，partial=%t err=%v", partial, err)
			}
			writeFileT(t, file, tc.line)
			if rows, _, err := readLegacyStats(t.Context(), dir, "week", "", now); err == nil || rows != nil {
				t.Error("全坏日表不能当作正常空历史")
			}
		})
	}
}

func TestStatsLegacy620PartialBase(t *testing.T) {
	now := statsClock620()
	start := localDayStart(now).Unix()
	base := rawStats620(start-10, 20, 10)
	last := rawStats620(start, 27, 11)
	mark := func(s string) string { return strings.Replace(s, "{", `{"partial":true,`, 1) }
	for _, tc := range []struct {
		name    string
		lines   []string
		partial bool
	}{
		{"used", []string{mark(base), last}, true},
		{"superseded", []string{base, mark(rawStats620(start-20, 10, 9)), last}, false},
		{"duplicate_base", []string{mark(base), base, last}, true},
		{"duplicate_last", []string{base, last, mark(last)}, true},
		{"unrelated", []string{base, strings.Replace(mark(last), statsMAC620, "aa:bb:cc:dd:ee:04", 1), last}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFileT(t, filepath.Join(dir, "data", "stats_raw.jsonl"), strings.Join(tc.lines, "\n"))
			rows, partial, err := readLegacyStats(t.Context(), dir, "today", statsMAC620, now)
			if err != nil || partial != tc.partial || len(rows) != 24 || !rows[0].Sampled || rows[0].RX != 7 || rows[0].TX != 1 {
				t.Errorf("应为 7/1，partial=%v，实际 partial=%v err=%v %+v", tc.partial, partial, err, rows)
			}
		})
	}
}

func TestStatsLegacy620HTTP(t *testing.T) {
	dir := t.TempDir()
	defer simStores.Delete(dir)
	s := newServer(dir)
	path := filepath.Join(dir, "data", "stats_raw.jsonl")
	const endpoint = "/api/stats?range=today"
	start := localDayStart(time.Now())
	before := rawStats620(start.Unix()-10, 81, 20)
	last := rawStats620(start.Unix(), 88, 20)
	invalid := strings.Replace(last, "{", `{"sampled":false,`, 1)
	writeFileT(t, path, invalid)
	readStats620(t, s, endpoint, 503, "unavailable")
	writeFileT(t, path, before+"\n"+invalid)
	rows := readStats620(t, s, endpoint, 200, "partial")
	if len(rows.Buckets) != 24 || rows.Buckets[start.Hour()].Sampled {
		t.Fatal("无有效时间区间却产生了样本")
	}
	writeFileT(t, path, before+"\n"+strings.Replace(last, "{", `{"partial":true,`, 1))
	rows = readStats620(t, s, endpoint, 200, "partial")
	if len(rows.Buckets) != 24 || !rows.Buckets[start.Hour()].Sampled || rows.Buckets[start.Hour()].RX != 7 || rows.Buckets[start.Hour()].TX != 0 {
		t.Fatal("可信部分未返回 7/0")
	}
	writeFileT(t, path, before+"\n"+last)
	readStats620(t, s, endpoint, 200, "ok")
}

// 同一行在前面增加 JSON 空格后不再是采样脚本的固定格式。穷举每一位置
// 的单字节变异，对照完整解码，确保快捷读取不会漏掉边界、语法或数值检查。
func TestStatsLegacy620SampleParity(t *testing.T) {
	for _, seed := range []string{
		rawStats620(1, 0, 0),
		rawStats620(statsClock620().Unix(), 120, 11),
		rawStats620(math.MaxInt64, math.MaxInt64, math.MaxInt64),
		`{"ts":1790000000,"counter_source":"192.0.2.1@wlan2@B1","mac":"AA:BB:CC:DD:EE:FF","rx":0,"tx":7}`,
		`{"ts":1,"counter_source":"192.0.2.1@wlan2@V4!192.0.2.2@usb0@V6","stats_families":[1,2,3,4],"mac":"AA:BB:CC:DD:EE:FF","rx":4,"tx":6}`,
		`{"ts":1790000000,"counter_source":"192.0.2.1@wlan2@G1","stats_families":[9007199254740993,0,1,2],"stats_carry":[23,0,0,9223372036854775807],"mac":"aa:bb:cc:dd:ee:05","rx":9007199254740994,"tx":2}`,
	} {
		check := func(line string) {
			var got, reference legacyStatsRow
			ok := got.decode([]byte(line))
			full := reference.decode([]byte(" " + line))
			if ok != full || ok && !reflect.DeepEqual(got, reference) {
				t.Fatalf("带前导空格与固定格式解析不一致 %q %v/%v", line, ok, full)
			}
		}
		check(seed)
		for i := range len(seed) {
			check(seed[:i] + seed[i+1:])
			for _, c := range []byte(" 09Aez:+-.{}[]@!,\"\\\t\x00\xff") {
				check(seed[:i] + string([]byte{c}) + seed[i+1:])
				check(seed[:i] + string([]byte{c}) + seed[i:])
			}
		}
	}
}

// 末尾才出现的同秒冲突会推翻此前已看到的两段增量。
// 回到按时间排序时，已封日的后续累计也必须从原值重算。
func TestStatsReorderedDuplicateAtClose(t *testing.T) {
	now := statsClock620()
	day := localDayStart(now).Unix()
	file := filepath.Join(t.TempDir(), "stats_raw.jsonl")
	sample := func(sec, n int64) string { return rawStats620(day+sec, n, n*2) }
	ordinary := []string{sample(-1, 100), sample(5, 110), sample(10, 120), sample(15, 140), sample(20, 160)}
	for _, tc := range []struct {
		name            string
		extra           string
		partial         bool
		total, reopened int64
	}{
		{"mirror", sample(10, 120), false, 60, 50},
		{"conflict", sample(10, 121), true, 30, 20},
		{"late_base", sample(-2, 98), false, 60, 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := append(ordinary, tc.extra)
			writeFileT(t, file, strings.Join(rows, "\n")+"\n")
			closed := &reopenedStatsDay{ends: map[string]int64{statsMAC620: day + 5}}
			hours, partial, err := readHourlyStats(t.Context(), file, func(string) bool { return true }, now, nil, closed)
			if err != nil || partial != tc.partial || len(hours) != 24 || !hours[0].Sampled || hours[0].RX != tc.total || hours[0].TX != tc.total*2 || closed.err != nil || closed.partial || closed.RX != tc.reopened || closed.TX != tc.reopened*2 {
				t.Fatalf("乱序入账异常 %v partial=%v hours=%+v 封账后=%+v", err, partial, hours, closed)
			}
		})
	}
}

func TestStatsIntegerRange(t *testing.T) {
	for _, n := range []int64{0, 1, 57, 1024, 1 << 32, 1<<53 + 1, 1 << 62, math.MaxInt64} {
		if got, ok := statsUint([]byte(fmt.Sprint(n))); !ok || got != n {
			t.Fatalf("数值 %d 读成 %d/%t", n, got, ok)
		}
	}
	for _, s := range []string{"", "00", "03", "-0", "+1", "1e3", " 2", "7\n", "9223372036854775808", "9999999999999999999", "18446744073709551616", "0.0", "0xF"} {
		if _, ok := statsUint([]byte(s)); ok {
			t.Fatalf("非法读数被接受 %q", s)
		}
	}
}

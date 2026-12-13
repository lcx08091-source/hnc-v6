// 与 ./bin/stats_rollup.sh 的统计行约定对照。直接调用聚合器和健康检查，
// 只把文件放在 t.TempDir 中，不读取系统网络状态。
package main

import (
	"fmt"
	"math"
	"path/filepath"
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

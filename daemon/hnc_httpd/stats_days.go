// stats_days.go — 按天文件的统计辅助(本地日零点 / UTC 命名的 run/stats.YYYYMMDD.jsonl
// 文件集合 / 在线分钟)。
//
// v5.10.0 曾让 /api/stats?source=dpi 直接聚合 DPI 归因链(本文件原名
// dpi_stats_source.go), 但界面一直用 legacy(iptables 采样, data/stats_raw.jsonl),
// dpi 那条只有测试在调。v5.33 删掉了第二个统计源, source=dpi 与历史的
// source=shadow 一样按 legacy 处理; 应用口径的流量走 /api/dpi_history。

package main

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"hnc.io/dpid/tzlocal"
)

// localDayStart 返回 t 所在本地日的首个实际时刻。
func localDayStart(t time.Time) time.Time {
	return tzlocal.DayStart(t, 0)
}

// dayFileKeys v5.11: 返回覆盖 [from, to] 时间窗所需的按日文件名键(YYYYMMDD),
// 取本地日期与 UTC 日期的并集并去重、升序。
//
// 背景: dpid 的 stats.YYYYMMDD.jsonl 按 UTC 日期命名, self_attrib.* 按本地
// 日期命名(见 src/dpid/output/history.go trimDailyFiles 注释)。读侧只按
// 其中一种算日期, 在非 UTC 时区必然漏掉窗口一端的文件。并集最多多打开一个
// 文件, 调用方再按行时间戳过滤, 因此既不漏也不重复计数。
func dayFileKeys(from, to time.Time) []string {
	if to.Before(from) {
		from, to = to, from
	}
	seen := map[string]bool{}
	var keys []string
	add := func(start, end time.Time) {
		// 遍历日期标签，避免跳过午夜后把 01 点带到后面的普通日期。
		d, last := tzlocal.CivilDate(start, 0), tzlocal.CivilDate(end.In(start.Location()), 0)
		for !d.After(last) {
			k := d.Format("20060102")
			if !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
			d = d.AddDate(0, 0, 1)
		}
	}
	add(from, to)
	add(from.UTC(), to.UTC())
	sort.Strings(keys)
	return keys
}

// 早期看门狗曾把时间戳写成空值。只修复这一种已知前缀，仍严格解码
// 余下字段，避免把损坏或截断的分钟记录当作整小时。
var onlineEmptyTimestamp = regexp.MustCompile(`^\{\s*"t"\s*:\s*,`)

const (
	// onlineLegacyRowMin v5.30 之前的行没有 m 字段: 那时一行 = 一次 ~55 分钟的
	// 采样, 按 60 分钟算(与旧读侧「一行 1 小时」一致, 历史数据不变)。
	onlineLegacyRowMin = 60
	// onlineDayMaxMin 一天最多 24 小时(别名合并后新旧 MAC 同一时段都有记录时不超)。
	onlineDayMaxMin = 24 * 60
)

// onlineMinutesByMAC v5.30 T1a: 读取 run/online_hours.jsonl, 返回每个 mac
// 每天的在线分钟数 {mac: {day: 分钟}}。watchdog 5 分钟采样、按分钟累计,
// 每 ~55 分钟 / 跨日 / 退出时落一行 {"t","day","mac","m"}; 有 m 按 m 算,
// 旧行没有 m 按 onlineLegacyRowMin 算。now 注入(测试不读真实时钟)。
func onlineMinutesByMAC(hncDir string, days int, now time.Time) map[string]map[string]int {
	data, _, _ := readOnlineMinutes(context.Background(), hncDir, days, now)
	return data
}

func readOnlineMinutes(ctx context.Context, dir string, days int, now time.Time) (map[string]map[string]int, bool, error) {
	out := make(map[string]map[string]int)
	path := filepath.Join(dir, "run", "online_hours.jsonl")
	cutoff := tzlocal.CivilDate(now, 1-days).Format("20060102")
	today := now.Format("20060102")
	aliases, _, aliasErr := cachedMACAliases(dir)
	if aliasErr != nil {
		return nil, false, aliasErr
	}
	partial, err := scanStatsRows(ctx, path, maxOnlineStatsBytes, 256<<10, func(line []byte) bool {
		var row struct {
			Day string         `json:"day"`
			MAC string         `json:"mac"`
			M   jsontext.Value `json:"m"`
			T   *int64         `json:"t"`
		}
		if onlineEmptyTimestamp.Match(line) {
			line = onlineEmptyTimestamp.ReplaceAll(line, []byte(`{"t":0,`))
		}
		if json.Unmarshal(line, &row, json.RejectUnknownMembers(true)) != nil || !validMAC(strings.ToLower(row.MAC)) {
			return false
		}
		if _, err := time.Parse("20060102", row.Day); err != nil || row.Day > today {
			return false
		}
		mins := onlineLegacyRowMin
		if row.M != nil && (json.Unmarshal(row.M, &mins) != nil || mins <= 0 || mins > onlineDayMaxMin) {
			return false
		}
		if row.Day < cutoff {
			return true
		}
		mac := resolveMACAlias(aliases, row.MAC)
		if out[mac] == nil {
			out[mac] = make(map[string]int)
		}
		out[mac][row.Day] = min(onlineDayMaxMin, out[mac][row.Day]+mins)
		return true
	})
	if err != nil {
		return nil, false, err
	}
	return out, partial, nil
}

// onlineNowFn /api/online_hours 的「现在」(测试注入, 不读真实时钟)。
var onlineNowFn = time.Now

// onlineHoursFromMinutes /api/online_hours 的 hours 字段(兼容旧前端): 分钟 / 60
// 向下取整 —— 不再「有一行就是 1 小时」; 不足 1 小时的天不出现。
func onlineHoursFromMinutes(mins map[string]map[string]int) map[string]map[string]int {
	out := make(map[string]map[string]int, len(mins))
	for mac, days := range mins {
		for day, m := range days {
			if m < 60 {
				continue
			}
			if out[mac] == nil {
				out[mac] = map[string]int{}
			}
			out[mac][day] = m / 60
		}
	}
	return out
}

// onlineHoursByMAC 按天的在线小时数(= onlineHoursFromMinutes(onlineMinutesByMAC))。
func onlineHoursByMAC(hncDir string, days int) map[string]map[string]int {
	return onlineHoursFromMinutes(onlineMinutesByMAC(hncDir, days, onlineNowFn()))
}

// apiOnlineHours GET /api/online_hours?days=7 — 设备在线时长
// (F5: 家长管控场景"今日在线 X 小时")。
func (s *server) apiOnlineHours(w http.ResponseWriter, r *http.Request) {
	days := 7
	if d := r.URL.Query().Get("days"); d == "30" {
		days = 30
	}
	// v5.30 T1a: online_min = 按天在线分钟(新); hours = 分钟 / 60 向下取整(兼容旧前端)。
	now, pending := clockReportAt(s.hncDir, onlineNowFn())
	mins, partial, err := readOnlineMinutes(r.Context(), s.hncDir, days, now)
	if err != nil {
		statsUnavailable(w)
		return
	}
	mins = s.simMergeOnlineMinutes(mins, now)
	body := map[string]any{
		"window_end": now.Format(time.DateOnly),
		"ok":         true, "available": true, "data_status": statsDataStatus(partial, len(mins) > 0),
		"days":       days,
		"hours":      onlineHoursFromMinutes(mins),
		"online_min": mins,
	}
	if pending {
		body["clock_pending"] = true
	}
	writeJSON(w, http.StatusOK, body)
}

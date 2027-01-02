package main

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestStatsTimelineStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		synctest.Sleep(time.Until(time.Date(2026, 10, 6, 12, 0, 0, 0, time.Local)))
		dir := clockTestDir(t)
		s := &server{hncDir: dir}
		defer simStores.Delete(dir)
		first := localDayStart(time.Now()).Unix()
		row := func(at, rx, tx int64) string { return rawStats620(first+at, rx, tx) + "\n" }
		path := filepath.Join(dir, "data", "stats_raw.jsonl")
		const endpoint = "/api/stats?range=today&include=week,month"
		for _, tc := range []struct {
			name, raw, status string
			rx                float64
			gap               bool
		}{
			{"single", row(1, 12, 0), "empty", 0, true},
			{"zero", row(1, 0, 0) + row(2, 10, 0), "ok", 10, false},
			{"ordered", row(2, 12, 12) + row(1, 0, 9), "ok", 12, true},
			{"midnight", row(-5, 12, 0) + row(1, 19, 0), "ok", 7, false},
			{"unchanged", row(1, 12, 0) + row(2, 12, 0), "ok", 0, true},
		} {
			writeFileT(t, path, tc.raw)
			body := panelRead(t, s.apiStats, endpoint, 200)
			all := body["included"].(map[string]any)
			delete(body, "included")
			all["today"] = body
			for span, data := range all {
				w := data.(map[string]any)
				b := w["buckets"].([]any)
				i := len(b) - 1
				if span == "today" {
					i = 0
				}
				if (w["counter_unverified"] == true) != tc.gap || w["data_status"] != tc.status || b[i].(map[string]any)["rx"] != tc.rx {
					t.Errorf("%s %s 起点缺口=%v 状态=%v 用量=%v", tc.name, span, w["counter_unverified"], w["data_status"], b[i])
				}
			}
		}
		writeFileT(t, path, row(-100, 10, 0)+row(1, 15, 0))
		daily := filepath.Join(dir, "data", "stats_daily.jsonl")
		writeFileT(t, daily, fmt.Sprintf(`{"date":"2026-09-29","mac":%q,"rx":3,"tx":0,"counter_unverified":true}`, statsMAC620))
		all := panelRead(t, s.apiStats, endpoint, 200)["included"].(map[string]any)
		if all["month"].(map[string]any)["counter_unverified"] != true || all["week"].(map[string]any)["counter_unverified"] == true {
			t.Error("七天前的起点缺口只能影响近 30 日窗")
		}
		for _, dup := range []string{"range=month", "mac=" + statsMAC620 + "&mac=", "source=legacy&source=legacy"} {
			w := httptest.NewRecorder()
			s.apiStats(w, httptest.NewRequest("GET", endpoint+"&"+dup, nil))
			if w.Code != 400 {
				t.Errorf("重复参数 %s 得到 %d", dup, w.Code)
			}
		}
	})
}

func TestStatsTimelineClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Date(2026, 9, 30, 23, 59, 0, 0, time.Local)
		synctest.Sleep(time.Until(now))
		dir := clockTestDir(t)
		s := &server{hncDir: dir}
		defer simStores.Delete(dir)
		trusted := now.Add(2 * time.Minute)
		stamp := trusted.Unix()
		writeFileT(t, filepath.Join(dir, "data", "clock_hwm"), fmt.Sprintln(stamp))
		writeFileT(t, filepath.Join(dir, "data", "stats_raw.jsonl"), rawStats620(stamp-10, 0, 0)+"\n"+rawStats620(stamp, 23, 0))
		writeFileT(t, filepath.Join(dir, "run", "online_hours.jsonl"), fmt.Sprintf(`{"day":"20261001","mac":%q,"m":1}`, statsMAC620))
		writeFileT(t, filepath.Join(dir, "data", "dpi_history", "stats."+trusted.UTC().Format("20060102")+".jsonl"), fmt.Sprintf(`{"t":%d,"mac":%q,"rx":23}`, stamp, statsMAC620))
		check := func(pending bool) {
			t.Helper()
			stats := panelRead(t, s.apiStats, "/api/stats?include=week", 200)
			online := panelRead(t, s.apiOnlineHours, "/api/online_hours", 200)
			dpi := panelRead(t, s.apiDPIHistory, "/api/dpi_history", 200)
			for key, r := range map[string]map[string]any{"today": stats, "week": stats["included"].(map[string]any)["week"].(map[string]any), "online": online, "dpi": dpi} {
				if (r["clock_pending"] == true) != pending || r["window_end"] != "2026-10-01" {
					t.Errorf("%s 时钟待确认=%v，窗口结束=%v", key, r["clock_pending"], r["window_end"])
				}
			}
			if stats["data_status"] != "ok" || stats["buckets"].([]any)[0].(map[string]any)["rx"] != float64(23) || online["data_status"] != "ok" || dpi["total_rx"] != float64(23) {
				t.Errorf("未保留可信日期的记录 热点=%v 在线=%v DPI=%v", stats["data_status"], online["data_status"], dpi["total_rx"])
			}
		}
		check(true)
		synctest.Sleep(2 * time.Minute)
		check(false)
	})
}

func TestStatsTimelineDPIEvidence(t *testing.T) {
	s, dir, now := historyAPIFixture620(t)
	putHistory620(t, dir, now, historyRow620(now, 0, 0))
	got := panelRead(t, func(w http.ResponseWriter, r *http.Request) { s.apiDPIHistoryAt(w, r, now) }, "/api/dpi_history?raw=1", 200)
	raw := got["raw"].([]any)[0].(map[string]any)
	byHour := got["by_hour"].([]any)
	if raw["rx"] != float64(0) || raw["tx"] != float64(0) || byHour[now.Hour()].(map[string]any)["sampled"] != true || byHour[now.Hour()-1].(map[string]any)["sampled"] != false {
		t.Errorf("DPI 丢失零值或小时采样证据 raw=%v 本小时=%v 前一小时=%v", raw, byHour[now.Hour()], byHour[now.Hour()-1])
	}
}

func TestStatsTimelineFamilyDelta(t *testing.T) {
	now := statsClock620()
	at := now.Unix()
	pair := func(rx, tx int64, fields string) string {
		line := rawStats620(at, rx, tx)
		return line[:len(line)-1] + fields + "}\n"
	}
	start := rawStats620(at-60, 120, 60)
	start = start[:len(start)-1] + `,"stats_families":[100,40,20,20],"stats_carry":[0,0,0,0]}` + "\n"
	for _, tc := range []struct {
		name, last       string
		rx, tx           int64
		partial, sampled bool
	}{
		{"legacy", pair(130, 63, ""), 10, 3, false, true},
		{"stable", pair(130, 63, `,"stats_families":[104,42,26,21]`), 10, 3, false, true},
		{"masked_reset", pair(121, 63, `,"stats_families":[1,42,120,21]`), 100, 3, true, true},
		{"reset_zero", pair(20, 60, `,"stats_families":[0,40,20,20]`), 0, 0, true, false},
		{"bad_parts", pair(130, 63, `,"stats_families":[100,41,10,22]`), 0, 0, true, false},
		{"negative", pair(130, 63, `,"stats_families":[-1,41,131,22]`), 0, 0, true, false},
		{"short", pair(130, 63, `,"stats_families":[130,41,0]`), 0, 0, true, false},
		{"null", pair(130, 63, `,"stats_families":[130,41,null,22]`), 0, 0, true, false},
		{"carry_only", pair(130, 63, `,"stats_carry":[100,0,0,0]`), 0, 0, true, false},
		{"explicit_zero_carry", pair(121, 63, `,"stats_families":[1,42,120,21],"stats_carry":[0,0,0,0]`), 100, 3, true, true},
		{"lost_carry", pair(121, 63, `,"stats_families":[1,42,120,21],"stats_carry":[1,0,0,0]`), 100, 3, true, true},
		{"carry", pair(32, 63, `,"stats_families":[2,42,30,21],"stats_carry":[130,0,0,0]`), 42, 3, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFileT(t, filepath.Join(dir, "data", "stats_raw.jsonl"), start+tc.last)
			rows, partial, err := readLegacyStats(t.Context(), dir, "today", "", now)
			if err != nil {
				t.Fatal(err)
			}
			b := rows[now.Hour()]
			if b.RX != tc.rx || b.TX != tc.tx || b.Sampled != tc.sampled || partial != tc.partial {
				t.Errorf("实际 %+v 部分=%v，期望 %d/%d 采样=%v 部分=%v", b, partial, tc.rx, tc.tx, tc.sampled, tc.partial)
			}
		})
	}
}

func TestStatsTimelineCarry(t *testing.T) {
	now := statsClock620()
	line := func(ts, rx, tx int64, parts, carry string) string {
		return fmt.Sprintf(`{"ts":%d,"counter_source":"192.0.2.2@wlan2@one","stats_families":[%s],"stats_carry":[%s],"mac":%q,"rx":%d,"tx":%d}`+"\n", now.Unix()+ts, parts, carry, statsMAC620, rx, tx)
	}
	base := line(-120, 120, 150, "100,90,20,60", "0,0,0,0")
	second := line(-60, 190, 120, "10,100,180,20", "100,0,0,60")
	third := line(0, 90, 155, "30,120,60,35", "100,0,180,60")
	for _, tc := range []struct {
		name, origin string
		rx, tx       int64
		partial      bool
	}{
		{"carry", base, 250, 65, false},
		{"old", strings.Replace(base, `,"stats_carry":[0,0,0,0]`, "", 1), 240, 45, true},
		{"regression", strings.Replace(base, `[0,0,0,0]`, `[120,0,0,0]`, 1), 240, 65, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFileT(t, filepath.Join(dir, "data", "stats_raw.jsonl"), tc.origin+third+second+second)
			for _, span := range []string{"today", "week", "month"} {
				rows, partial, err := readLegacyStats(t.Context(), dir, span, "", now)
				if err != nil {
					t.Fatal(err)
				}
				i := len(rows) - 1
				if span == "today" {
					i = now.Hour()
				}
				b := rows[i]
				if b.RX != tc.rx || b.TX != tc.tx || !b.Sampled || partial != tc.partial {
					t.Errorf("%s 计数=%+v 缺口=%t，期望 %d/%d 缺口=%t", span, b, partial, tc.rx, tc.tx, tc.partial)
				}
			}
		})
	}
}

func timelineSim(t *testing.T) *server {
	t.Helper()
	dir := clockTestDir(t)
	t.Cleanup(func() { simStores.Delete(dir) })
	writeFileT(t, simPath(dir), `{"enabled":true,"seed":100,"devices":[{"mac":"02:5e:00:00:00:01","rx_bps":1000}]}`)
	return &server{hncDir: dir}
}

func TestStatsTimelineSimulation(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		s := timelineSim(t)
		s.simViews(first)
		now := end.Add(-time.Second)
		var expected, dpi [24]int64
		for at := first; at.Before(now); at = at.Add(time.Second) {
			expected[at.Hour()] += 1000
		}
		views, _ := s.simViews(now)
		buckets := make([]Bucket, 24)
		simMergeStats(views, now, "today", "", buckets)
		for _, row := range s.simHistRows(first.Unix(), now, "") {
			dpi[time.Unix(row.Ts, 0).In(now.Location()).Hour()] += int64(row.RX)
		}
		for h, want := range expected {
			b := buckets[h]
			if b.Sampled != (want > 0) || b.RX != want || dpi[h] != want {
				t.Errorf("%d 点模拟计量，期望 %d，统计 %d 采样=%t DPI=%d", h, want, b.RX, b.Sampled, dpi[h])
			}
		}
	})
}

func TestStatsTimelinePreviewSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		synctest.Sleep(time.Until(time.Date(2026, 10, 6, 0, 1, 0, 0, time.Local)))
		s := timelineSim(t)
		now := time.Now().Unix()
		writeFileT(t, filepath.Join(s.hncDir, "data", "stats_raw.jsonl"), rawStats620(now-1, 0, 0)+"\n"+rawStats620(now, 23, 7))
		const endpoint = "/api/stats?include=week,month"
		// 首分钟只有这一台模拟设备，速率 1000 B/s，零点回填系数 0.35。
		const preview = 21000.0
		for _, mac := range []string{"", "02:5e:00:00:00:01", statsMAC620} {
			body := panelRead(t, s.apiStats, endpoint+"&mac="+mac, 200)
			windows := body["included"].(map[string]any)
			delete(body, "included")
			windows["today"] = body
			for span, data := range windows {
				window := data.(map[string]any)
				buckets := window["buckets"].([]any)
				i := len(buckets) - 1
				if span == "today" {
					i = 0
				}
				for j, row := range buckets {
					b := row.(map[string]any)
					if j == i {
						continue
					}
					if b["sim_included"] != nil || b["sim"] != nil || b["sim_rx"] != nil || b["sim_tx"] != nil {
						t.Errorf("%s 无模拟采样却标记了来源 %v", span, b)
					}
				}
				b := buckets[i].(map[string]any)
				if mac == statsMAC620 {
					if b["rx"] != 23.0 || b["tx"] != 7.0 || b["sim_included"] != nil || window["sim_included"] != nil {
						t.Errorf("%s 真实设备被计入模拟量 %v", span, b)
					}
					continue
				}
				pure := mac != ""
				for _, row := range []map[string]any{window, b} {
					if row["sim_included"] != true || (row["sim"] == true) != pure || row["sim_rx"] != preview || row["sim_tx"] != 0.0 {
						t.Errorf("%s mac=%s 模拟来源不符 sim=%v included=%v rx=%v tx=%v", span, mac, row["sim"], row["sim_included"], row["sim_rx"], row["sim_tx"])
					}
				}
				if pure && (b["rx"] != preview || b["tx"] != 0.0) || !pure && (b["rx"] != preview+23 || b["tx"] != 7.0) {
					t.Errorf("%s mac=%s 合计不符 %v", span, mac, b)
				}
			}
		}
	})
}

func TestStatsTimelineOverflow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		synctest.Sleep(time.Until(time.Date(2026, 10, 6, 12, 30, 0, 0, time.Local)))
		s := timelineSim(t)
		now := time.Now().Unix()
		writeFileT(t, filepath.Join(s.hncDir, "data", "stats_raw.jsonl"), rawStats620(now-1, 0, 0)+"\n"+rawStats620(now, math.MaxInt64, 0))
		for _, span := range []string{"today", "week", "month"} {
			w := httptest.NewRecorder()
			s.apiStats(w, httptest.NewRequest("GET", "/api/stats?range="+span, nil))
			if w.Code != http.StatusServiceUnavailable {
				t.Errorf("%s 叠加模拟读数后溢出，实际 HTTP %d", span, w.Code)
			}
		}
	})
}

func TestStatsTimelineArchivedBaseline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{hncDir: clockTestDir(t)}
		defer simStores.Delete(s.hncDir)
		synctest.Sleep(time.Until(time.Date(2026, 10, 6, 9, 30, 0, 0, time.Local)))
		at := localDayStart(time.Now()).Unix()
		raw := rawStats620(at-300, 100, 10) + "\n" + rawStats620(at+15, 170, 15) + "\n" + rawStats620(at+30, 180, 18) + "\n"
		end := func(mac string, offset int64) string {
			return fmt.Sprintf(`{"raw_start":%d,"raw_end":%d,"raw_points":3,"date":"2026-10-05","mac":%q,"rx":60,"tx":3}`, at-800, at+offset, mac)
		}
		writeFileT(t, filepath.Join(s.hncDir, "data", "stats_raw.jsonl"), raw)
		for _, tc := range []struct {
			name, daily string
			rx, tx      float64
			status      string
		}{
			{"archived", end(statsMAC620, -60), 10, 3, "partial"},
			{"shifted", end(statsMAC620, 15), 10, 3, "ok"},
			{"shifted_missing", end(statsMAC620, 5), 10, 3, "partial"},
			{"same", end(statsMAC620, -300), 80, 8, "ok"},
			{"older", end(statsMAC620, -600), 80, 8, "ok"},
			{"other", end("02:00:00:00:12:34", -60), 80, 8, "ok"},
			{"future", end(statsMAC620, 86400), 80, 8, "ok"},
			{"unreadable", "{", 80, 8, "ok"},
		} {
			writeFileT(t, filepath.Join(s.hncDir, "data", "stats_daily.jsonl"), tc.daily)
			today := panelRead(t, s.apiStats, "/api/stats", 200)
			joint := panelRead(t, s.apiStats, "/api/stats?include=week,month", 200)
			if !reflect.DeepEqual(today["buckets"], joint["buckets"]) || today["data_status"] != joint["data_status"] {
				t.Errorf("%s 单窗与合并读取不一致", tc.name)
			}
			windows := joint["included"].(map[string]any)
			windows["today"] = today
			for key, data := range windows {
				body := data.(map[string]any)
				if tc.name == "unreadable" && key != "today" {
					if body["data_status"] != "unavailable" {
						t.Errorf("%s 坏日表未隔离", key)
					}
					continue
				}
				b := body["buckets"].([]any)
				i := len(b) - 1
				if key == "today" {
					i = 0
				}
				buf := b[i].(map[string]any)
				if body["data_status"] != tc.status || buf["rx"] != tc.rx || buf["tx"] != tc.tx {
					t.Errorf("%s %s 今日计量 %v/%v %v，期望 %.0f/%.0f %s", tc.name, key, buf["rx"], buf["tx"], body["data_status"], tc.rx, tc.tx, tc.status)
				}
			}
		}
	})
}

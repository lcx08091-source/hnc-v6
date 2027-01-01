// 用独立的 UTC 样本核验真实的本地日期。可用 zdump -v -c 2020,2027 核对。
// 哈瓦那 2025 年 11 月 2 日有两个午夜。2026 年 11 月是否回拨取决于时区库版本。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func calendarCases620(t *testing.T, check func(*testing.T, time.Time, time.Time)) {
	t.Helper()
	for _, c := range []struct{ zone, first, end string }{
		{"America/Santiago", "2026-09-06T04:00:00Z", "2026-09-07T03:00:00Z"},
		{"America/Havana", "2026-03-08T05:00:00Z", "2026-03-09T04:00:00Z"},
		{"Africa/Cairo", "2026-04-23T22:00:00Z", "2026-04-24T21:00:00Z"},
		{"America/Santiago", "2026-04-04T03:00:00Z", "2026-04-05T04:00:00Z"},
		{"America/Havana", "2025-11-02T04:00:00Z", "2025-11-03T05:00:00Z"},
		{"America/Havana", "2026-11-01T04:00:00Z", "2026-11-02T05:00:00Z"},
		{"Africa/Cairo", "2026-10-28T21:00:00Z", "2026-10-29T22:00:00Z"},
		{"Asia/Shanghai", "2026-09-05T16:00:00Z", "2026-09-06T16:00:00Z"},
		{"UTC", "2026-02-16T00:00:00Z", "2026-02-17T00:00:00Z"},
		{"Asia/Kolkata", "2026-02-15T18:30:00Z", "2026-02-16T18:30:00Z"},
		{"America/St_Johns", "2026-02-16T03:30:00Z", "2026-02-17T03:30:00Z"},
		{"Australia/Lord_Howe", "2026-10-03T13:30:00Z", "2026-10-04T13:00:00Z"},
		{"Australia/Lord_Howe", "2026-04-04T13:00:00Z", "2026-04-05T13:30:00Z"},
	} {

		loc, err := time.LoadLocation(c.zone)
		if err != nil {
			t.Fatal(err)
		}
		parse := func(s string) time.Time {
			x, err := time.Parse(time.RFC3339, s)
			if err != nil {
				t.Fatal(err)
			}
			return x.In(loc)
		}
		first, end := parse(c.first), parse(c.end)
		if c.zone == "America/Havana" && c.first == "2026-11-01T04:00:00Z" {
			// 2026c 在当日结束夏令时，2026f 全日保留 UTC−04。
			if _, off := end.Zone(); off == -4*3600 {
				end = parse("2026-11-02T04:00:00Z")
			}
		}
		t.Run(c.zone+"/"+first.Format("2006-01-02"), func(t *testing.T) {
			for _, x := range []time.Time{first, end} {
				if x.Add(-time.Second).Day() == x.Day() {
					t.Fatalf("本地数据库日期边界与样本不符 %v", x)
				}
			}
			check(t, first, end)
		})
	}
}

func TestCalendar620CivilWindow(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		now := first.Add(11 * time.Hour)
		for _, v := range []struct {
			name string
			got  time.Time
		}{
			{"stats", localDayStart(now)}, {"quota", dayStart(now)}, {"billing", billingPeriodStart(now, first.Day())},
			{"phone", puMidnight(now)}, {"app-expiry", nextLocalMidnight(first.Add(-time.Minute))},
		} {
			if !v.got.Equal(first) {
				t.Errorf("%s 得到 %s，预期 %s", v.name, v.got, first)
			}
		}
		// 手机套餐只支持 1..28，超范围按 1 号回退，热点账日支持到 31。
		cycle := first
		if first.Day() > 28 {
			cycle = time.Date(first.Year(), first.Month(), 1, 0, 0, 0, 0, first.Location())
		}
		if got := puCycleStart(now, first.Day()); !got.Equal(cycle) {
			t.Errorf("手机账日 %v 预期 %v", got, cycle)
		}
		// 当地午间窗口与 UTC 同日，不应额外打开窗口之外的文件。
		if got := dayFileKeys(now, now); !slices.Equal(got, []string{now.Format("20060102")}) {
			t.Errorf("午间文件范围 %v", got)
		}
		// 跨日后半小时仍须包括新日文件，不能沿用上个跳时日的 01 点。
		next := end.Add(30 * time.Minute)
		if got := dayFileKeys(first, next); !slices.Contains(got, next.Format("20060102")) {
			t.Errorf("跨日文件范围 %v 缺 %s", got, next.Format("20060102"))
		}
		if got := lastNDates(next, 2); !slices.Equal(got, []string{first.Format("2006-01-02"), next.Format("2006-01-02")}) {
			t.Errorf("最近两日 %v", got)
		}
	})
}

func TestCalendar620DPIAndBilling(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		s, dir, _ := historyAPIFixture620(t)
		t.Cleanup(func() { simStores.Delete(s.hncDir) })
		yesterday, now := first.Add(-10*time.Minute), first.Add(2*time.Hour)
		// 各样本的前一天均为完整 24 小时。覆盖昨天 00 点的有效记录和前天 23 点的干扰记录。
		previous := first.Add(-24 * time.Hour)
		lines := map[string]string{}
		for i, at := range []time.Time{previous.Add(-10 * time.Minute), previous.Add(10 * time.Minute), yesterday, first.Add(10 * time.Minute)} {
			name := filepath.Join(dir, "stats."+at.UTC().Format("20060102")+".jsonl")
			lines[name] += historyRow620(at, []uint64{1000, 17, 100, 3}[i], 0)
		}
		for name, line := range lines {
			writeFileT(t, name, line)
		}
		rec := httptest.NewRecorder()
		s.apiDPIHistoryAt(rec, httptest.NewRequest("GET", "/api/dpi_history?days=1", nil), now)
		var body struct {
			TX    uint64 `json:"total_tx"`
			Start string `json:"window_start"`
			Count int    `json:"sample_count"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != 200 {
			t.Fatalf("DPI API %d %v", rec.Code, err)
		}
		if body.TX != 3 || body.Count != 1 || body.Start != first.Format("2006-01-02") {
			t.Errorf("DPI 今日误含昨日或漏计 %+v", body)
		}
		rec = httptest.NewRecorder()
		s.apiDPIHistoryAt(rec, httptest.NewRequest("GET", "/api/dpi_history?days=2", nil), now)
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != 200 {
			t.Fatalf("DPI API %d %v", rec.Code, err)
		}
		if body.TX != 120 || body.Count != 3 || body.Start != previous.Format("2006-01-02") {
			t.Errorf("DPI 近两日误收前天或漏计昨日首小时 %+v", body)
		}
		out := s.usageMonthSnapshot(context.Background(), now, billingPeriodStart(now, first.Day()), first.Day())
		if out == nil {
			t.Fatal("计费周期不可读")
		}
		p := out["devices"].(map[string]rxTxPair)["aa:bb:cc:dd:ee:02"]
		if p.TX != 3 || out["since"] != first.Unix() {
			t.Errorf("账期起点或总量错误 since=%v tx=%d，应为 %d 和 3", out["since"], p.TX, first.Unix())
		}
	})
}

func TestCalendar620QuotaControl(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		// 所有通知和执行均由现有控制器测试夹具截断，只改临时 rules.json。
		f := newFixture(t)
		f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
		if resp := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "0.001", "action": "block"}); !resp.OK {
			t.Fatal(resp)
		}
		path := filepath.Join(f.dir, "data", "dpi_history", "stats."+first.UTC().Format("20060102")+".jsonl")
		before := first.Add(-10 * time.Minute)
		prior := filepath.Join(f.dir, "data", "dpi_history", "stats."+before.UTC().Format("20060102")+".jsonl")
		lines := map[string]string{prior: usageRow620(before, tMAC, 2<<20, 0)}
		lines[path] += usageRow620(first.Add(10*time.Minute), tMAC, 3, 0)
		for name, line := range lines {
			writeFileT(t, name, line)
		}
		f.c.tick(first.Add(30 * time.Minute))
		_, q := hnc04View(t, f.c, tMAC)
		if f.rules[tMAC].Blocked || q["used_today"] != uint64(3) {
			t.Errorf("昨日超额导致今日误控 blocked=%v used_today=%v，今日实际 3 B", f.rules[tMAC].Blocked, q["used_today"])
		}
	})
}

func TestCalendar620PhoneAndStats(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		dir := clockTestDir(t)
		now := first.Add(2 * time.Hour)
		var raw string
		for _, p := range []struct {
			at    time.Time
			value int
		}{
			{first.Add(-90 * time.Minute), 100}, {first.Add(-10 * time.Minute), 190}, {first.Add(10 * time.Minute), 193},
		} {
			raw += fmt.Sprintf("{\"mac\":%q,\"ts\":%d,\"rx\":%d,\"tx\":0}\n", tMAC, p.at.Unix(), p.value)
		}
		writeFileT(t, filepath.Join(dir, "data", "stats_raw.jsonl"), raw)
		buckets, partial, err := readLegacyStats(context.Background(), dir, "today", tMAC, now)
		if err != nil {
			t.Fatal(err)
		}
		var total int64
		for _, b := range buckets {
			total += b.RX
		}
		if total != 3 || partial {
			t.Errorf("今日链路统计 rx=%d partial=%v，预期 3 B", total, partial)
		}

		for i, at := range []time.Time{first.Add(-time.Minute), first, end} {
			d := newPuDay(at.Format("20060102"))
			d.Wifi[0] = []uint64{100, 3, 7}[i]
			if err := puSaveDay(dir, d); err != nil {
				t.Fatal(err)
			}
		}
		e := &puEngine{hncDir: dir}
		for _, v := range []struct {
			period string
			at     time.Time
			want   uint64
		}{{"today", now, 3}, {"7d", end.Add(30 * time.Minute), 110}} {
			r := e.report(v.period, v.at)
			totals, ok := r["totals"].(map[string]puRxTx)
			if !ok {
				t.Fatalf("账单异常 %v", r)
			}
			if got := totals["wifi"].Total; got != v.want {
				t.Errorf("本机账单 %s 实际 %d，预期 %d，日期 %v", v.period, got, v.want, r["by_day"])
			}
		}
	})
}

func TestCalendar620AppExpiration(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		dir, s := period620Setup(t)
		before := first.Add(-10 * time.Minute)
		if err := saveAppUsageDay(dir, period620Day(before, period620Dev)); err != nil {
			t.Fatal(err)
		}
		limit := appTimeLimit{MAC: period620Dev, AppID: "douyin", Minutes: 1, Ts: before.Add(-time.Hour).Unix()}
		x := connSources{apps: appControlsFile{TimeLimits: []appTimeLimit{limit}}}
		items, err := s.connBlockDerivedFrom(x, before)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) == 0 {
			t.Fatal("前置时长未达限")
		}
		if items[0].Until != first.Unix() {
			t.Errorf("封锁截止 %d，预期 %d，目标规则在上日最后一小时已提前失效", items[0].Until, first.Unix())
		}
		prev := filterSync{State: actionStepVerified, At: before.Unix(), HadApps: true, ActiveApps: map[string]bool{appEvidenceKey(limit.MAC, connBlockSrcAppTime, limit.AppID): true}}
		if err := prev.store(dir, connSyncFile); err != nil {
			t.Fatal(err)
		}
		got, err := s.connBlockDerivedFrom(x, first.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) > 0 {
			t.Errorf("跨日后仍为昨天时长派生 %d 条限制", len(got))
		}
	})
}

func TestCalendar620OnlineCutoff(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		dir := clockTestDir(t)
		now := end.AddDate(0, 0, 5).Add(30 * time.Minute)
		prev := first.Add(-time.Minute).Format("20060102")
		cur := first.Format("20060102")
		writeFileT(t, filepath.Join(dir, "run", "online_hours.jsonl"), fmt.Sprintf(`{"day":"%s","mac":"%s","m":15}
{"day":"%s","mac":"%s","m":7}
`, prev, tMAC, cur, tMAC))
		m, partial, err := readOnlineMinutes(context.Background(), dir, 7, now)
		if err != nil || partial || m[tMAC][prev] != 0 || m[tMAC][cur] != 7 {
			t.Errorf("7 天在线时长边界 %v partial=%v err=%v，应仅取 %s", m[tMAC], partial, err, cur)
		}
	})
}

// 萨摩亚在 2011-12-29 后直接进入 31 日。UTC 流水仍可能以 30 日命名，
// 手机本地日表则不应访问跳过的日期，更不能陷入循环。
func TestCalendar620SkippedDay(t *testing.T) {
	loc, err := time.LoadLocation("Pacific/Apia")
	if err != nil {
		t.Fatal(err)
	}
	from, to := time.Date(2011, 12, 29, 23, 59, 0, 0, loc), time.Date(2011, 12, 31, 0, 1, 0, 0, loc)
	if got := dayFileKeys(from, to); !slices.Equal(got, []string{"20111229", "20111230", "20111231"}) {
		t.Fatalf("遗漏 UTC 文件 %v", got)
	}
	dir := clockTestDir(t)
	for _, date := range []string{"20111229", "20111230", "20111231"} {
		if err := puSaveDay(dir, newPuDay(date)); err != nil {
			t.Fatal(err)
		}
	}
	e := &puEngine{hncDir: dir}
	for _, reader := range []*puEngine{nil, e} {
		days, err := puReadDays(dir, reader, from, to)
		if err != nil {
			t.Fatal(err)
		}
		if len(days) != 2 || days[0].Date != "20111229" || days[1].Date != "20111231" {
			t.Errorf("跨跳日读取本地账单 %v", days)
		}
	}
}

func TestCalendar620Calibration(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		now := first.Add(12 * time.Hour)
		d := newPuDay(first.Format("20060102"))
		d.Hours[fmt.Sprint(first.Hour())] = &puHour{}
		if got, ok := calDayTime(d.Date, first.Location()); !ok || !got.Equal(first) {
			t.Errorf("校准日期 %s 还原为 %v，预期 %v", d.Date, got, first)
		}
		ws, full, why := calWindowStart(first, []*puDay{d}, d.Date, now, puCoverage{From: first.Unix(), Through: now.Unix()})
		if !full || why != "" || !ws.Equal(first) {
			t.Errorf("完整账期起点 %v 完整=%t 原因=%q，预期 %v", ws, full, why, first)
		}
		d.Hours = map[string]*puHour{"3": {}}
		ws, full, why = calWindowStart(first.Add(-24*time.Hour), []*puDay{d}, d.Date, now, puCoverage{})
		expected := time.Date(first.Year(), first.Month(), first.Day(), 4, 0, 0, 0, first.Location())
		if full || why != "" || !ws.Equal(expected) {
			t.Errorf("首个不完整时段为 03 点，校准窗口为 %v 完整=%t 原因=%q，预期当地 %v", ws, full, why, expected)
		}
		ws, full, why = calWindowStart(first.Add(-24*time.Hour), []*puDay{d}, d.Date, end.Add(12*time.Hour), puCoverage{})
		if full || why != "" || !ws.Equal(end) {
			t.Errorf("已有 24h 后，校准窗口为 %v 完整=%t 原因=%q，预期下一日首 %v", ws, full, why, end)
		}
	})
}

func TestCalendar620Anchor(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		dir := clockTestDir(t)
		for i, at := range []time.Time{first.Add(-time.Minute), first, end} {
			d := newPuDay(at.Format("20060102"))
			d.Cell["1|Carrier"] = [2]uint64{[]uint64{100, 3, 7}[i], 0}
			if err := puSaveDay(dir, d); err != nil {
				t.Fatal(err)
			}
		}
		c := puConfig{AnchorGB: map[string]float64{"1": 1}, AnchorBase: map[string]uint64{"1": 1000}, AnchorAt: map[string]int64{"1": end.Add(10 * time.Minute).Unix()}}
		if err := puMigrateCycleAnchors(dir, &c, first.Format("20060102"), end, end.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got := c.AnchorBase["1"]; got != 997 {
			t.Errorf("计费日后移一天，手动校准锚点基准 %d，预期仅扣除 3 B 后为 997 B", got)
		}
	})
}

func TestCalendar620CalibrationBuckets(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		// 对账按本地整点合并，只有真实完整的小时才能参与比较。
		boundary := time.Date(first.Year(), first.Month(), first.Day(), 4, 0, 0, 0, first.Location())
		for _, at := range []time.Time{boundary, boundary.Add(-time.Minute)} {
			if got := calCeilHour(at); !got.Equal(boundary) {
				t.Errorf("校准热点起点 %v 舍入为 %v，预期 %v", at, got, boundary)
			}
		}
		now := first.Add(6 * time.Hour)
		d := newPuDay(first.Format("20060102"))
		d.Hours[fmt.Sprint(first.Hour())] = &puHour{}
		key := &nsKey{Section: "xt", UID: nsUIDAll, Tag: "0x0", Idents: []nsIdent{{Type: "MOBILE", Metered: 1}}, BucketSec: 60, Buckets: []nsBucket{{St: first.Add(-time.Minute).Unix(), Rx: 100}, {St: first.Unix(), Rx: 3}}}
		dump := &nsDump{Keys: []*nsKey{key}, Sections: map[string]bool{"xt": true}}
		result := calCompute(calInput{Now: now, CycleStart: first, Earliest: d.Date, Days: []*puDay{d}, Xt: dump})
		if r := result.NetstatsCellBySim; len(r) != 1 || r[0].TodayTotal != 3 {
			t.Errorf("系统 netstats 今日明细 %+v，预期 3 B", r)
		}
	})
}

func TestCalendar620ForegroundAndGuardian(t *testing.T) {
	calendarCases620(t, func(t *testing.T, first, end time.Time) {
		before, now := first.Add(-10*time.Minute), first.Add(2*time.Hour)
		train, test := fcEvalSplit([]fcSample{{ts: before.Unix()}, {ts: first.Unix()}}, now)
		if len(train) != 1 || len(test) != 1 {
			t.Errorf("昨天训练、今天评估各 1 条，实际 %d/%d", len(train), len(test))
		}
		key := &nsKey{Section: "uid", UID: 12000, Tag: "0x0", Set: "FOREGROUND", Idents: []nsIdent{{Type: "WIFI"}}, BucketSec: 60, Buckets: []nsBucket{{St: before.Unix(), Rx: 100}, {St: first.Unix(), Rx: 3}}}
		c := &guardianNetstatsCacheEntry{dump: &nsDump{Keys: []*nsKey{key}}}
		for _, sample := range []struct {
			period string
			want   uint64
		}{{"today", 3}, {"7d", 103}, {"30d", 103}} {
			result := guardianAggregateNetstatsSplits(c, nil, sample.period, "wifi", now)
			if got := result[key.UID].fgRx; got != sample.want {
				t.Errorf("守护页 %s 应用前台 Wi-Fi 得到 %d B，预期 %d B", sample.period, got, sample.want)
			}
		}
		m := newFgModel()
		m.day = &fgDay{Date: before.Format("20060102"), Devices: map[string][]fgSession{tMAC: {{Start: first.Add(-time.Minute).Unix(), End: first.Unix(), App: "douyin"}}}}
		m.devs[tMAC] = &fgDev{open: true, shown: "douyin"}
		m.rollDayLocked(first.Add(time.Second))
		if got := m.day.Devices[tMAC]; len(got) != 1 || got[0].Start != first.Unix() {
			t.Errorf("当天续段 %+v，预期起点 %d", got, first.Unix())
		}
	})
}

// 样本文件按当前进程本地时区归档。可用 TZ=America/Santiago、America/Havana、
// Africa/Cairo 复测短日次日 00:30，UTC 和 Asia/Shanghai 为无跳变对照。
func TestCalendar620LabelWindows(t *testing.T) {
	for _, now := range []time.Time{
		time.Date(2026, 9, 7, 0, 30, 0, 0, time.Local),
		time.Date(2026, 3, 9, 0, 30, 0, 0, time.Local),
		time.Date(2026, 4, 25, 0, 30, 0, 0, time.Local),
	} {
		t.Run(now.Format("20060102"), func(t *testing.T) {
			dir := clockTestDir(t)
			prevDate := now.Add(-12 * time.Hour).Format("20060102")
			var wantDays int
			for _, age := range []time.Duration{25 * time.Hour, 24 * time.Hour, 23*time.Hour + 45*time.Minute, 5 * time.Hour, time.Minute} {
				at := now.Add(-age)
				if err := appendSelfFG(dir, at, selfFGRecord{Ts: at.Unix(), Pkg: "com.app", Source: "activities"}); err != nil {
					t.Fatal(err)
				}
				appendSample(t, dir, at, evalSample{Ts: at.Unix(), UID: 12000, Pkg: "com.app"})
				if at.Format("20060102") >= prevDate {
					wantDays++
				}
			}
			if got := summarizeSelfFG(dir, now).Switches24h; got != 4 {
				t.Errorf("24h 前台切换 %d，预期 4", got)
			}
			if rows, _, _ := loadEvalSamples(dir, 1, now.Add(-24*time.Hour).Unix(), now); len(rows) != 4 {
				t.Errorf("24h 评估样本 %d，预期 4", len(rows))
			}
			if rows := loadRecentSelfFG(dir, 2, now); len(rows) != wantDays {
				t.Errorf("两个自然日前台记录 %d，预期 %d", len(rows), wantDays)
			}
			if rows, _, _, err := readDistillLabelSamples(dir, 2, startupCursor{}, now); err != nil || len(rows) != wantDays {
				t.Errorf("两个自然日蒸馏记录 %d，预期 %d，err=%v", len(rows), wantDays, err)
			}
		})
	}
}

func TestCalendar620ClockRollback(t *testing.T) {
	now := time.Date(2026, 2, 1, 14, 30, 0, 0, time.Local)
	dir := clockTestDir(t)
	for _, at := range []time.Time{now, now.Add(time.Minute)} {
		if err := appendSelfFG(dir, at, selfFGRecord{Ts: at.Unix(), Pkg: "com.app", Source: "activities"}); err != nil {
			t.Fatal(err)
		}
		appendSample(t, dir, at, evalSample{Ts: at.Unix(), UID: 12000, Pkg: "com.app"})
	}
	if sum := summarizeSelfFG(dir, now); sum.Switches24h != 1 || sum.LastTs != now.Unix() {
		t.Fatalf("时钟回退后不能把未来记录计入已发生的切换 %+v", sum)
	}
	rows, _, _ := loadEvalSamples(dir, 1, now.Add(-24*time.Hour).Unix(), now)
	if len(rows) != 1 || rows[0].Ts != now.Unix() {
		t.Fatal("评估样本必须落在指定的窗口之内")
	}
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type statsResult620 struct {
	Available bool                      `json:"available"`
	Status    string                    `json:"data_status"`
	Minutes   map[string]map[string]int `json:"online_min"`
	Buckets   []struct {
		RX, TX  int64
		Sampled bool
	} `json:"buckets"`
}

func readStats620(t *testing.T, s *server, path string, code int, want string) statsResult620 {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", path, nil)
	if r.URL.Path == "/api/online_hours" {
		s.apiOnlineHours(w, r)
	} else {
		s.apiStats(w, r)
	}
	var res statsResult620
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != code || res.Status != want || res.Available != (code == 200) {
		t.Errorf("%s 得到 %d %s available=%v，期望 %d %s %v", path, w.Code, res.Status, res.Available, code, want, err)
	}
	if code != 200 && (res.Minutes != nil || res.Buckets != nil) {
		t.Errorf("失败仍返回用量")
	}
	return res
}

func TestStatsInput620ReadSafety(t *testing.T) {
	for _, tc := range []struct{ name, url string }{
		{"data/stats_raw.jsonl", "/api/stats?range=today"}, {"data/stats_daily.jsonl", "/api/stats?range=week"}, {"run/online_hours.jsonl", "/api/online_hours"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := newServer(dir)
			defer simStores.Delete(dir)
			p := filepath.Join(dir, tc.name)
			readStats620(t, s, tc.url, 200, "empty")
			requireReadonlyFIFO620(t, p, func() { readStats620(t, s, tc.url, 503, "unavailable") })
			cleanup := func() {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			}
			cleanup()
			q := filepath.Join(dir, "unrelated")
			writeFileT(t, q, "{}\n")
			for _, link := range []func(string, string) error{os.Symlink, os.Link} {
				if err := link(q, p); err != nil {
					t.Fatal(err)
				}
				readStats620(t, s, tc.url, 503, "unavailable")
				cleanup()
			}
			writeFileT(t, p, "this is a damaged row\n")
			readStats620(t, s, tc.url, 503, "unavailable")
			writeFileT(t, p, strings.Repeat("x", 1<<20)+"\n")
			readStats620(t, s, tc.url, 503, "unavailable")
			writeFileT(t, p, "")
			f, e := os.OpenFile(p, os.O_RDWR, 0600)
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
				t.Fatal(e)
			}
			readStats620(t, s, tc.url, 503, "unavailable")
			if e = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); e != nil {
				t.Fatal(e)
			}
			readStats620(t, s, tc.url, 200, "empty")
		})
	}
}

func TestStatsInput620SupportedRows(t *testing.T) {
	dir := t.TempDir()
	s := newServer(dir)
	defer simStores.Delete(dir)
	raw := filepath.Join(dir, "data/stats_raw.jsonl")
	daily := filepath.Join(dir, "data/stats_daily.jsonl")
	const a = "aa:bb:cc:dd:ee:01"
	const b = "aa:bb:cc:dd:ee:02"
	const today = "/api/stats?range=today"
	start := localDayStart(time.Now())
	row := func(mac string, ts, rx, tx int64) string {
		return fmt.Sprintf("{\"mac\":%q,\"ts\":%d,\"rx\":%d,\"tx\":%d}\n", mac, start.Unix()+ts, rx, tx)
	}
	pre := row(a, -10, 101, 202)
	writeFileT(t, raw, pre)
	readStats620(t, s, today, 200, "empty")
	writeFileT(t, raw, pre+row(a, 0, 101, 202))
	zero := readStats620(t, s, today, 200, "ok")
	if len(zero.Buckets) != 24 || !zero.Buckets[0].Sampled || zero.Buckets[0].RX != 0 || zero.Buckets[1].Sampled {
		t.Error("零增量与未观测时段混淆")
	}
	writeFileT(t, filepath.Join(dir, "data/mac_aliases.json"), fmt.Sprintf(`{"%s":"%s"}`, b, a))
	real := row(strings.ToUpper(a), 1, 111, 222) + pre + row(b, 1, 9000, 8000) + row(b, -1, 8900, 7970)
	partial := real + "{\n" + row(a, 0, -1, 0)
	writeFileT(t, raw, partial)
	got := readStats620(t, s, today+"&mac="+a, 200, "partial")
	if len(got.Buckets) != 24 || got.Buckets[0].RX != 110 || got.Buckets[0].TX != 50 {
		t.Errorf("旧地址必须独立作差，坏行不得更改基准 %+v", got.Buckets)
	}
	writeFileT(t, raw, real)
	writeFileT(t, daily, fmt.Sprintf("{\"mac\":%q,\"date\":%q,\"rx\":11,\"tx\":33}\n", b, start.AddDate(0, 0, -1).Format("2006-01-02")))
	got = readStats620(t, s, "/api/stats?range=week&mac="+a, 200, "ok")
	if len(got.Buckets) != 7 || got.Buckets[5].TX != 33 || !got.Buckets[5].Sampled || got.Buckets[6].RX != 110 || got.Buckets[4].Sampled {
		t.Errorf("按日聚合错误 %+v", got.Buckets)
	}
	writeFileT(t, daily, "{\n")
	readStats620(t, s, today, 200, "ok")
	readStats620(t, s, "/api/stats?range=week", 503, "unavailable")
	// 读取后半段计数器回卷，不把丢失区间解释为零字节。
	writeFileT(t, raw, pre+row(a, 0, 111, 222)+row(a, 1, 10, 11))
	got = readStats620(t, s, today, 200, "partial")
	if len(got.Buckets) != 24 || got.Buckets[0].RX != 10 || got.Buckets[0].TX != 20 {
		t.Fatal(got)
	}
}

func TestStatsInput620OnlineMinutes(t *testing.T) {
	dir := t.TempDir()
	s := newServer(dir)
	defer simStores.Delete(dir)
	p := filepath.Join(dir, "run/online_hours.jsonl")
	const mac = "aa:bb:cc:dd:ee:01"
	const url = "/api/online_hours"
	day := time.Now().Format("20060102")
	row := fmt.Sprintf("{\"day\":%q,\"mac\":%q,\"m\":5}\n", day, mac)
	writeFileT(t, p, row)
	if got := readStats620(t, s, url, 200, "ok"); got.Minutes[mac][day] != 5 {
		t.Fatal(got)
	}
	writeFileT(t, p, row+"{\n"+strings.Replace(row, `"m":5`, `"m":null`, 1)+strings.Replace(row, day, "20990345", 1))
	got := readStats620(t, s, url, 200, "partial")
	if got.Minutes[mac][day] != 5 || len(got.Minutes[mac]) != 1 {
		t.Errorf("损坏的分钟被折算成整小时或超期 %v", got.Minutes)
	}
	writeFileT(t, p, strings.Replace(row, `"m":5`, `"m":9223372036854775807`, 1)+row)
	got = readStats620(t, s, url, 200, "partial")
	if got.Minutes[mac][day] != 5 {
		t.Errorf("超大分钟计数污染后续记录 %v", got.Minutes)
	}
}

func TestStatsInput620PrecisionAndCalendar(t *testing.T) {
	dir := t.TempDir()
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 1, 23, 59, 59, 0, loc)
	start := localDayStart(now)
	if now.Sub(start) < 24*time.Hour {
		t.Fatal("用例未覆盖回拨日")
	}
	raw := filepath.Join(dir, "data/stats_raw.jsonl")
	const mac = "aa:bb:cc:dd:ee:01"
	const base = int64(1) << 53
	sample := func(h int, rx int64) string {
		return fmt.Sprintf("{\"mac\":%q,\"ts\":%d,\"rx\":%d,\"tx\":8}\n", mac, start.Add(time.Duration(h)*time.Hour).Unix(), rx)
	}
	read := func(span string) ([]Bucket, bool, error) { return readLegacyStats(t.Context(), dir, span, mac, now) }
	writeFileT(t, raw, sample(2, base+2)+sample(1, base+1)+sample(0, base)+sample(1, base+1)+sample(24, base+3))
	hourly, bad, err := read("today")
	if err != nil || bad || len(hourly) != 24 || hourly[1].RX != 2 || hourly[23].RX != 1 || !hourly[23].Sampled {
		t.Fatalf("精度或回拨时段错误 %v %v %+v", err, bad, hourly)
	}
	writeFileT(t, raw, sample(0, 10)+sample(1, 20)+sample(1, 40)+sample(2, 60)+sample(3, 70))
	hourly, bad, err = read("today")
	if err != nil || !bad || len(hourly) != 24 || hourly[1].Sampled || hourly[2].RX != 10 {
		t.Fatalf("同秒冲突跨区间作差 %v %v %+v", err, bad, hourly)
	}
	daily := filepath.Join(dir, "data/stats_daily.jsonl")
	day := func(label string, rx int64) string {
		return fmt.Sprintf("{\"mac\":%q,\"date\":%q,\"rx\":%d,\"tx\":33}\n", mac, label, rx)
	}
	writeFileT(t, raw, sample(0, 8)+sample(1, 8))
	writeFileT(t, daily, day("1970-01-01", 812)+day("2026-11-01", 111)+day("2026-10-31", 19))
	days, bad, err := read("all")
	if err != nil || bad || len(days) != 90 || !days[89].Sampled || days[89].RX != 0 || days[88].RX != 19 {
		t.Fatalf("跨度异常或有效零差分未取代当日旧合计 %v %+v", err, days)
	}
	writeFileT(t, daily, day("2026-10-31", math.MaxInt64)+day("2026-10-31", 1))
	if data, _, err := read("month"); !errors.Is(err, errStatsInput) || data != nil {
		t.Fatalf("合计溢出当正常 %v %+v", err, data)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if data, _, err := readLegacyStats(ctx, dir, "today", mac, now); !errors.Is(err, context.Canceled) || data != nil {
		t.Fatalf("请求取消后仍返回合计 %v", err)
	}
	if err := os.Truncate(raw, maxRawStatsBytes+1); err != nil {
		t.Fatal(err)
	}
	if data, _, err := read("today"); !errors.Is(err, errStatsInput) || data != nil {
		t.Fatalf("读取超限记录 %v", err)
	}
}

func TestStatsInput620MinuteWindowAndAliases(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	const a = "aa:bb:cc:dd:ee:01"
	const b = "aa:bb:cc:dd:ee:02"
	writeFileT(t, filepath.Join(dir, "data/mac_aliases.json"), fmt.Sprintf(`{"%s":"%s"}`, b, a))
	sample := func(days int, mac, m string) string {
		return fmt.Sprintf("{\"t\":,\"day\":%q,\"mac\":%q%s}\n", now.AddDate(0, 0, days).Format("20060102"), mac, m)
	}
	rows := sample(0, a, "") + sample(0, b, `,"m":3`) + sample(-6, a, `,"m":4`) + sample(-7, b, `,"m":13`) + sample(1, b, `,"m":2`)
	for _, bad := range []string{`,"m":null`, `,"m":-2`, `,"m":0`, `,"m":1,"m":1`, `,"m":"8"`, `,"M":5`, `,"m":`} {
		rows += sample(0, a, bad)
	}
	writeFileT(t, filepath.Join(dir, "run/online_hours.jsonl"), rows)
	got, bad, err := readOnlineMinutes(t.Context(), dir, 7, now)
	if err != nil || !bad || len(got) != 1 || len(got[a]) != 2 || got[a]["20261213"] != 63 || got[a]["20261207"] != 4 {
		t.Fatalf("跨日或别名聚合 %v %v %v", got, bad, err)
	}
}

func TestStatsInput620WriterInFlight(t *testing.T) {
	dir := t.TempDir()
	s := newServer(dir)
	defer simStores.Delete(dir)
	const mac = "aa:bb:cc:dd:ee:01"
	today := localDayStart(time.Now())
	rows := fmt.Sprintf("{\"ts\":%d,\"mac\":%q,\"rx\":0,\"tx\":10}\n{\"ts\":%d,\"mac\":%q,\"rx\":1,\"tx\":20}\n", today.Unix()-1, mac, today.Unix(), mac)
	writeFileT(t, filepath.Join(dir, "data/stats_raw.jsonl"), rows)
	lock := filepath.Join(dir, "run/stats_raw.lock.d")
	if err := os.MkdirAll(filepath.Join(lock, "123"), 0700); err != nil {
		t.Fatal(err)
	}
	readStats620(t, s, "/api/stats?range=today", 503, "unavailable")
	if err := os.RemoveAll(lock); err != nil {
		t.Fatal(err)
	}
	readStats620(t, s, "/api/stats?range=today", 200, "ok")
	writeFileT(t, macAliasesPath(dir), "{")
	readStats620(t, s, "/api/stats?range=today&mac="+mac, 503, "unavailable")
	readStats620(t, s, "/api/online_hours", 503, "unavailable")
	readStats620(t, s, "/api/stats?range=today", 200, "ok")
}

func TestStatsInput620ArchivedIntervals(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 10, 20, 13, 0, 0, 0, time.UTC)
	const row = `{"date":"2026-10-19","mac":"aa:bb:cc:dd:ee:01","rx":0,"tx":0`
	for _, tc := range []struct {
		flags            string
		sampled, partial bool
	}{{"", true, false}, {`,"sampled":false`, false, false}, {`,"sampled":false,"partial":true`, false, true}, {`,"partial":true`, true, true}} {
		writeFileT(t, filepath.Join(dir, "data/stats_daily.jsonl"), row+tc.flags+"}\n")
		days, bad, err := readLegacyStats(t.Context(), dir, "week", "", now)
		if err != nil || bad != tc.partial || len(days) != 7 || days[5].Sampled != tc.sampled {
			t.Errorf("归档标志 %q 错误 %v/%t/%v", tc.flags, err, bad, days)
		}
	}
}

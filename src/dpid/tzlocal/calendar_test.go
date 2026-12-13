package tzlocal

import (
	"testing"
	"time"
)

func calendarZone(t *testing.T, zone string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func TestCalendar620Year(t *testing.T) {
	// 包括半小时偏移与一次仅调整半小时的夏令时。全天遍历防止跳时后的日期沿用 01 点。
	for _, zone := range []string{"UTC", "Asia/Shanghai", "Asia/Kolkata", "America/St_Johns", "America/Havana", "America/Santiago", "Africa/Cairo", "Australia/Lord_Howe"} {
		t.Run(zone, func(t *testing.T) {
			loc := calendarZone(t, zone)
			for date := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC); date.Year() == 2026; date = date.AddDate(0, 0, 1) {
				y, m, d := date.Date()
				at := time.Date(y, m, d, 12, 0, 0, 0, loc)
				start, end := DayStart(at, 0), DayStart(at, 1)
				if start.Location() != loc || !start.Equal(DateStart(y, m, d, loc)) || !CivilDate(start, 0).Equal(date) || !CivilDate(start.Add(-time.Nanosecond), 0).Before(date) ||
					!CivilDate(end.Add(-time.Nanosecond), 0).Equal(date) || !CivilDate(end, -1).Equal(date) || !DayStart(end, -1).Equal(start) || !end.After(start) {
					t.Fatalf("%v 的日界 %v 至 %v", date, start, end)
				}
			}
		})
	}
}

func TestCalendar620Discontinuities(t *testing.T) {
	for _, c := range []struct{ zone, date, first string }{
		{"America/Santiago", "2026-09-06", "2026-09-06T04:00:00Z"},
		{"Africa/Cairo", "2026-04-24", "2026-04-23T22:00:00Z"},
		{"America/Havana", "2026-11-01", "2026-11-01T04:00:00Z"},
		{"Atlantic/Azores", "2026-10-25", "2026-10-25T00:00:00Z"},
		// 先经历一分钟 00:00，又回拨到前日 22:01。仍必须取第一次日首。
		{"America/Goose_Bay", "1988-10-30", "1988-10-30T02:00:00Z"},
		// 萨摩亚整天跳过 12 月 30 日，账期边界自然落在 31 日零点。
		{"Pacific/Apia", "2011-12-30", "2011-12-30T10:00:00Z"},
	} {
		t.Run(c.zone, func(t *testing.T) {
			loc := calendarZone(t, c.zone)
			date, err := time.Parse("2006-01-02", c.date)
			if err != nil {
				t.Fatal(err)
			}
			first, err := time.Parse(time.RFC3339, c.first)
			if err != nil {
				t.Fatal(err)
			}
			y, m, d := date.Date()
			if got := DateStart(y, m, d, loc); !got.Equal(first) {
				t.Errorf("%v 预期 %v", got, first)
			}
			if got := DayStart(first.In(loc).Add(-time.Second), 1); !got.Equal(first) {
				t.Errorf("前一天求次日日首 %v 预期 %v", got, first)
			}
			if got := DayStart(first.In(loc).Add(8*time.Hour), 0); !got.Equal(first) {
				t.Errorf("当日日首 %v 预期 %v", got, first)
			}
		})
	}
}

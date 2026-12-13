package tzlocal

import "time"

// CivilDate 取得 t 在其所属时区的年月日，再偏移 days 个日期。
// 返回值以 UTC 零点承载日期，仅用于日历运算、标签和文件名，不能直接当成本地时间戳。
func CivilDate(t time.Time, days int) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d+days, 0, 0, 0, 0, time.UTC)
}

// DayStart 返回 t 所在时区偏移 days 个自然日后的日首。0 代表今日，1 代表明日。
// 日首不一定是 00:00。反向枚举日期请使用 CivilDate，以免在整个日期被跳过时反复访问同一天。
func DayStart(t time.Time, days int) time.Time {
	return firstLocalInstant(CivilDate(t, days), t.Location())
}

// DateStart 返回指定年月日在 loc 的首个时刻。月、日越界按公历归一化，
// 午夜重复取第一次，午夜跳过取该日首个有效时刻，整天跳过取下一可用日首。
func DateStart(y int, m time.Month, d int, loc *time.Location) time.Time {
	return firstLocalInstant(time.Date(y, m, d, 0, 0, 0, 0, time.UTC), loc)
}

// HourStart 取本地自然日内指定整点对应的最早时刻，供按当地时钟编号的小时桶使用。
// 跳过的钟点取下个有效时刻，重复的钟点取第一次出现，24 代表下一日首。
func HourStart(t time.Time, hour int) time.Time {
	y, m, d := t.Date()
	return firstLocalInstant(time.Date(y, m, d, hour, 0, 0, 0, time.UTC), t.Location())
}

// 本地午夜可能不存在，直接在当地构造 time.Date 会被 Go 归到前一天。
// 在覆盖全部 IANA 偏移量的 UTC 窗口里，按先后顺序检查每段固定偏移。
// 每段内取“目标本地时间”和“该段生效时刻”中较晚者，落在段外才检查下一段。
func firstLocalInstant(date time.Time, loc *time.Location) time.Time {
	if loc == time.UTC {
		return date
	}
	const span = 24 * time.Hour
	end := date.Add(span)
	for begin := date.Add(-span).In(loc); begin.Before(end); {
		_, offset := begin.Zone()
		candidate := date.Add(-time.Duration(offset) * time.Second).In(loc)
		if candidate.Before(begin) {
			candidate = begin
		}
		_, next := begin.ZoneBounds()
		if next.IsZero() || candidate.Before(next) || !next.After(begin) {
			return candidate
		}
		begin = next
	}
	return end.In(loc)
}

// 按本地时钟比较最近七天的同一小时。旧记录按采样结束时刻，新行按实际事件时间。
package alert

import (
	"bufio"
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
	"hnc.io/dpid/tzlocal"
)

const (
	anomalyBaselineDays = 7
	anomalyCooldown     = 24 * time.Hour
)

// 每个窗口单独记录覆盖。没有有效行的时段不进分母，有其他设备
// 记录而本设备没有记录的时段才可按本设备用量为零参与平均。
type trafficWindow struct {
	from, to time.Time // 左闭右开，样本精度为秒
	totals   map[string]uint64
	failed   bool
	hourly   bool
}

func trafficHour(start, end time.Time) *trafficWindow {
	// 样本 t=14:00:00 代表上一批增量，属于 (13:00:00,14:00:00]。
	return &trafficWindow{
		from:   start.Add(time.Second),
		hourly: true,
		to:     end.Truncate(time.Second).Add(time.Second),
		totals: make(map[string]uint64),
	}
}

func (w *trafficWindow) hasCandidate(floor uint64) bool {
	if w.failed {
		return false
	}
	for _, total := range w.totals {
		if total >= floor {
			return true
		}
	}
	return false
}

// 冷却区间是 [记录时刻, 记录时刻+24h)。时间戳按秒保存。
func anomalySince(now time.Time) int64 { return now.Add(-anomalyCooldown).Unix() + 1 }

func detectAnomalyTraffic(cfg Config, uc AlertConfig) (int, error) {
	an := uc.AnomalyTraffic
	if !an.Enabled || an.RatioThreshold <= 0 {
		return 0, nil
	}
	now := nowLocal()
	start := tzlocal.HourStart(now, now.Hour())
	prev := start.Add(-time.Second)
	// 每轮同时复核刚结束的一个本地小时，覆盖跨整点扫描和迟到的采样。
	// 用日历边界合并回拨的两段同名小时，并跳过不存在的钟点。
	starts := []time.Time{tzlocal.HourStart(prev, prev.Hour()), start}
	current := []*trafficWindow{trafficHour(starts[0], start), trafficHour(start, now)}
	dirs := historyDirsForHNC(cfg.HNCDir)
	scanErr := readTrafficWindows(dirs, current)
	var history []*trafficWindow
	prior := make([][]*trafficWindow, len(current))
	for i, cur := range current {
		if !cur.hasCandidate(uint64(an.MinBytes)) {
			continue
		}
		at := starts[i]
		for d := 1; d <= anomalyBaselineDays; d++ {
			day := tzlocal.DayStart(at, -d)
			if tzlocal.CivilDate(day, 0) != tzlocal.CivilDate(at, -d) {
				continue
			}
			w := trafficHour(tzlocal.HourStart(day, at.Hour()), tzlocal.HourStart(day, at.Hour()+1))
			prior[i] = append(prior[i], w)
			history = append(history, w)
		}
	}
	if len(history) == 0 {
		return 0, scanErr
	}
	scanErr = errors.Join(scanErr, readTrafficWindows(dirs, history))
	recent, err := recentMACs(cfg.AlertsJSONLPath, "anomaly_traffic", anomalySince(now))
	if err != nil {
		return 0, errors.Join(scanErr, err)
	}
	emitted := 0
	for i, cur := range current {
		total := map[string]float64{}
		days := 0
		for _, w := range prior[i] {
			if w.failed || len(w.totals) == 0 {
				continue
			}
			days++
			for mac, b := range w.totals {
				total[mac] += float64(b)
			}
		}
		if days == 0 {
			continue
		}
		for mac, used := range cur.totals {
			sum, known := total[mac]
			if !known || used < uint64(an.MinBytes) || recent[mac] {
				continue
			}
			base := max(sum/float64(days), 4<<20)
			ratio := float64(used) / base
			if ratio < an.RatioThreshold {
				continue
			}
			host := lookupHostname(cfg.DevicesJSON, mac)
			if host == "" {
				host = mac
			}
			at := starts[i]
			a := Alert{
				ID:     makeAlertID("anomaly_traffic", mac, at.Unix()),
				Ts:     now.Unix(),
				Kind:   "anomaly_traffic",
				MAC:    mac,
				Detail: fmt.Sprintf("%s 在 %s 时段使用 %s，是历史同时段基线的 %.1f 倍（近一周有 %d 天记录）", host, at.Format("01-02 15:04"), formatBytes(used), ratio, days),
				Extra: map[string]interface{}{
					"current_bytes":  used,
					"baseline_bytes": uint64(base),
					"baseline_days":  days,
					"ratio":          ratio,
					"hour":           at.Hour(),
					"hour_start":     at.Unix(),
				},
			}
			if err := appendAlert(cfg.AlertsJSONLPath, a); err != nil {
				scanErr = errors.Join(scanErr, err)
				continue
			}
			recent[mac] = true
			emitted++
		}
	}
	if emitted > 0 && !inQuietHours(now, uc.UnknownDevice) {
		cfg.emit("anomaly")
	}
	return emitted, scanErr
}

// nowLocal v5.12: 告警侧的"现在", 带真实本地时区。可在测试中替换。
var nowLocal = func() time.Time { return time.Now().In(tzlocal.Location()) }

// dayFileKeys v5.12: 返回覆盖 [from, to] 所需的 stats 日文件键(YYYYMMDD),
// 取本地日期与 UTC 日期的并集、去重、升序(与 hnc_httpd v5.11 dayFileKeys 同款)。
// stats.*.jsonl 按 UTC 日期命名(output/history.go pathFor), 调用方只按本地
// 日期找文件时, UTC+8 下本地 0-8 点的行落在前一个 UTC 日文件里就读不到。
// 并集最多多开一个文件, 行再按时间戳过滤, 不漏也不重复计数。
func dayFileKeys(from, to time.Time) []string {
	if to.Before(from) {
		from, to = to, from
	}
	seen := map[string]bool{}
	var keys []string
	add := func(start, end time.Time) {
		last := tzlocal.CivilDate(end, 0)
		for d := tzlocal.CivilDate(start, 0); !d.After(last); d = d.AddDate(0, 0, 1) {
			k := d.Format("20060102")
			if !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	add(from, to)
	add(from.UTC(), to.UTC())
	sort.Strings(keys)
	return keys
}

func historyDirsForHNC(hncDir string) []string {
	return []string{
		filepath.Join(hncDir, "data", "dpi_history"),
		filepath.Join(hncDir, "run"),
	}
}

func sumByMAC(dir string, startTs, endTs int64, out map[string]uint64) error {
	loc := tzlocal.Location()
	w := &trafficWindow{from: time.Unix(startTs, 0).In(loc), to: time.Unix(endTs, 0).In(loc), totals: out}
	return readTrafficWindows([]string{dir}, []*trafficWindow{w})
}

// 同一文件覆盖相邻小时或跨 UTC 日界时只扫一次。读取失败保留错误，
// 排除受影响窗口的部分合计，缺失文件则只表示没有来自该文件的记录。
func readTrafficWindows(dirs []string, windows []*trafficWindow) error {
	if len(dirs) == 0 {
		return nil
	}
	coverage, err := output.ReadHistoryCoverage(dirs[0])
	if err != nil {
		for _, w := range windows {
			w.failed = true
		}
		return err
	}
	byDay := make(map[string][]*trafficWindow)
	for _, w := range windows {
		if !w.from.Before(w.to) {
			continue
		}
		if coverage.Missing(w.from.Unix(), w.to.Unix()-1, w.hourly) {
			w.failed = true
			continue
		}
		for _, key := range dayFileKeys(w.from, w.to.Add(-time.Second)) {
			byDay[key] = append(byDay[key], w)
		}
	}
	var scanErr error
	for key, group := range byDay {
		// 与历史接口一致。新目录缺少该日文件时才查旧目录。同一份日文件
		// 里的两条相同行可以是独立事件，不能按内容压成一条。
		for _, dir := range dirs {
			path := filepath.Join(dir, "stats."+key+".jsonl")
			err := readTrafficFile(path, group)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				scanErr = errors.Join(scanErr, fmt.Errorf("流量历史 %s: %w", key, err))
				if !errors.Is(err, errUncertainTraffic) {
					for _, w := range group {
						w.failed = true
					}
				}
			}
			break
		}
	}
	return scanErr
}

var errUncertainTraffic = errors.New("流量样本无法核实所属时段")

func readTrafficFile(path string, group []*trafficWindow) error {
	f, size, err := output.OpenHistorySnapshot(path)
	if err != nil {
		return err
	}
	defer f.Close()
	src := &io.LimitedReader{R: f, N: size}
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 8192), 64<<10)
	var uncertain error
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r struct {
			Ts            int64   `json:"t"`
			MAC           string  `json:"mac"`
			TX            *uint64 `json:"tx"`
			RX            *uint64 `json:"rx"`
			TimeUncertain bool    `json:"time_uncertain"`
			EventTime     bool    `json:"event_time"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return err
		}
		for _, w := range group {
			at := r.Ts
			if r.EventTime && w.hourly {
				// 真实流事件按 [起点, 终点) 归属。旧样本仍按 (起点, 终点]。
				at++
			}
			if at < w.from.Unix() || at >= w.to.Unix() {
				continue
			}
			if r.TimeUncertain {
				w.failed = true
				uncertain = errUncertainTraffic
				break
			}
			mac := normalizeMAC(r.MAC)
			if mac == "" || r.TX == nil && r.RX == nil {
				return errors.New("无效流量样本")
			}
			total := w.totals[mac]
			for _, part := range []*uint64{r.TX, r.RX} {
				if part == nil {
					continue
				}
				if *part > ^uint64(0)-total {
					return errors.New("流量累计溢出")
				}
				total += *part
			}
			w.totals[mac] = total
			break
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if src.N != 0 {
		return io.ErrUnexpectedEOF
	}
	return uncertain
}

// jsonExtractString returns the value of the first occurrence of `key` in
// the form `"key":"value"`. Returns "" if not present. Tolerant of
// surrounding spaces. Does NOT handle escape sequences — none of our
// fields contain them (MACs and IDs are [a-z0-9_:-]).
//
// CR-3 fix: After finding a match with strings.Index, verify that the
// preceding non-whitespace character is '{' or ',' to confirm the match
// is a real JSON key position, not a substring inside a string value.
// When a false match is rejected, we also skip past the enclosing string
// value (looking for the next unescaped '"') so that escaped quotes like
// \" inside JSON values cannot fool subsequent searches.
func jsonExtractString(buf []byte, key string) string {
	s := string(buf)
	searchFrom := 0
	for {
		i := strings.Index(s[searchFrom:], key)
		if i < 0 {
			return ""
		}
		i += searchFrom
		// Verify this is a key position: preceding non-whitespace char
		// should be '{' or ',' (i.e. we are at a real object key, not
		// inside a string value).
		j := i - 1
		if j >= 0 {
			for j >= 0 && (s[j] == ' ' || s[j] == '\n' || s[j] == '\r' || s[j] == '\t') {
				j--
			}
		}
		if j < 0 || s[j] == '{' || s[j] == ',' {
			// This is a key position, extract the value.
			i += len(key)
			end := strings.IndexByte(s[i:], '"')
			if end < 0 {
				return ""
			}
			return s[i : i+end]
		}
		// False match — likely inside a string value. Skip past the
		// match, then advance to the closing '"' of the surrounding
		// string so escaped quotes (\") within values cannot produce
		// false positives on subsequent iterations.
		searchFrom = i + len(key)
		for searchFrom < len(s) && s[searchFrom] != '"' {
			searchFrom++
		}
		if searchFrom < len(s) {
			searchFrom++ // skip past closing '"'
		}
	}
}

// lookupHostname best-effort reads hotspotd's devices.json and returns the
// hostname for the given MAC. Used to make the alert text human-readable.
func lookupHostname(devicesPath, mac string) string {
	b, err := runfs.ReadRegular(devicesPath, 4<<20)
	if err != nil {
		return ""
	}
	// Find `"<mac>":{...` and pull "hostname":"..." within the block.
	key := `"` + mac + `":{`
	i := strings.Index(string(b), key)
	if i < 0 {
		return ""
	}
	tail := string(b[i+len(key):])
	// CR-4 fix: use brace-depth counting to find the correct closing '}'.
	// The device object may contain nested structures (e.g. "ips":[...])
	// so a naive strings.Index(tail, "}") could truncate the block early.
	// String-aware: braces inside JSON string values (e.g. hostname "my}device")
	// are skipped so they cannot corrupt the depth counter.
	depth := 1
	j := 0
	inStr := false
	esc := false
	for j < len(tail) && depth > 0 {
		c := tail[j]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
		} else {
			if c == '"' {
				inStr = true
			} else if c == '{' {
				depth++
			} else if c == '}' {
				depth--
			}
		}
		if depth > 0 {
			j++
		}
	}
	if depth != 0 {
		return ""
	}
	block := "{" + tail[:j] + "}"
	return jsonExtractString([]byte(block), `"hostname":"`)
}

func formatBytes(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(n)/float64(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/float64(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

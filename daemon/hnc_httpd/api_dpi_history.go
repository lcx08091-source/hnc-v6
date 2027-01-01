// 设备应用历史优先读取 data/dpi_history 下按 UTC 日期保存的 JSONL。
// 以本地自然日为窗口，按应用、小时和设备聚合。raw=1 同时流式返回原始行。
// history_status 明确区分有效样本、空窗口、部分样本和读取失败。
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/tzlocal"
)

const (
	statsFilePrefix    = "stats."
	statsFileSuffix    = ".jsonl"
	statsPrimaryDirRel = "data/dpi_history"
	statsDirRel        = "run"
	defaultDays        = 1
	maxDays            = 7
)

// 现有文件无效不能回落到同日期的旧副本，只有主文件确实不存在时才查旧目录。
func statsHistoryPath(hncDir, dayKey string) (string, error) {
	if hncDir == "" {
		return "", os.ErrInvalid
	}
	if _, err := time.Parse("20060102", dayKey); err != nil {
		return "", os.ErrInvalid
	}
	name := statsFilePrefix + dayKey + statsFileSuffix
	for _, base := range []string{statsPrimaryDirRel, statsDirRel} {
		path := filepath.Join(hncDir, base, name)
		if _, err := output.HistoryFileInfo(path); err == nil {
			return path, nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	return "", os.ErrNotExist
}

func resolveStatsJSONLPath(hncDir, dayKey string) (string, bool) {
	path, err := statsHistoryPath(hncDir, dayKey)
	return path, err == nil
}

type histRow struct {
	Ts            int64  `json:"t"`
	MAC           string `json:"mac"`
	App           string `json:"app,omitempty"`
	AppID         string `json:"app_id,omitempty"`
	Cat           string `json:"cat,omitempty"`
	TX            uint64 `json:"tx"`
	RX            uint64 `json:"rx"`
	EventTime     bool   `json:"event_time,omitempty"`
	TimeUncertain bool   `json:"time_uncertain,omitempty"`
	// 旧行可按 JSON 语法读取，但没有计数证据时不能参与展示或结算。
	missingCounters bool
}

// 写者省略单向的零值。至少要有一个明确的非负整数，不能把
// 两个计数都缺失或任一显式 null 当作可用于解除配额的实测零。
type historyCounter struct {
	value   uint64
	present bool
}

func (c *historyCounter) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	v, err := d.ReadValue()
	if err != nil || v.Kind() != '0' {
		return errors.New("历史计数必须是非负整数")
	}
	c.value, err = strconv.ParseUint(string(v), 10, 64)
	c.present = err == nil
	return err
}

type appBucket struct {
	Name string `json:"name"`
	Cat  string `json:"cat,omitempty"`
	TX   uint64 `json:"tx"`
	RX   uint64 `json:"rx"`
}

type hourBucket struct {
	Sampled bool   `json:"sampled"`
	Hour    int    `json:"hour"`
	TX      uint64 `json:"tx"`
	RX      uint64 `json:"rx"`
}

type clientAppRow struct {
	AppID string `json:"app_id"`
	Name  string `json:"name"`
	Cat   string `json:"cat,omitempty"`
	TX    uint64 `json:"tx"`
	RX    uint64 `json:"rx"`
}

type clientBucket struct {
	MAC   string         `json:"mac"`
	Total uint64         `json:"total"`
	Apps  []clientAppRow `json:"apps"`
}

func (s *server) apiDPIHistory(w http.ResponseWriter, r *http.Request) {
	s.apiDPIHistoryAt(w, r, time.Now())
}

// 日期窗口和逐小时统计采用同一时刻的同一时区，防止跨日或时区切换造成错位。
func (s *server) apiDPIHistoryAt(w http.ResponseWriter, r *http.Request, now time.Time) {
	// Parse `days` (default 1, capped to maxDays).
	days := defaultDays
	if q := strings.TrimSpace(r.URL.Query().Get("days")); q != "" {
		if v, err := strconv.Atoi(q); err == nil && v > 0 {
			days = v
		}
	}
	if days > maxDays {
		days = maxDays
	}

	includeRaw := r.URL.Query().Get("raw") == "1"

	// v5.10.0 (F2): mac= 过滤 —— 只统计该设备的行, 供设备卡内嵌流量曲线。
	// 规范化为小写(写侧 MAC 大小写不敏感, 读侧统一小写比较)。
	macFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mac")))

	// v5.11: 窗口 = [本地零点-(days-1)天, now], 与本文件头注释"today only /
	// hour-of-day local time"一致。旧实现按"当前 UTC 日"取文件且不按时间戳
	// 过滤: UTC+8 下 days=1 实际是本地 08:00 起(凌晨看到的是昨天 08:00 以后),
	// 与 by_hour 的本地小时口径打架。现按窗口覆盖的日期集合找文件(dpid 以
	// UTC 日期命名, 见 dayFileKeys)并按行 t 过滤。
	now, pending := clockReportAt(s.hncDir, now)
	windowStart := tzlocal.DayStart(now, 1-days)
	fromTs, toTs := windowStart.Unix(), now.Unix()

	// 每个日期只扫描一次。默认只保留聚合桶，显式 raw=1 也逐行输出。
	aliases, _, aliasErr := cachedMACAliases(s.hncDir)
	resolve := func(mac string) string { return resolveMACAlias(aliases, mac) }
	if macFilter != "" {
		macFilter = resolve(macFilter)
	}
	raw := newHistoryStream(w, includeRaw)
	count := 0
	reason := historyWriterStatus(s.hncDir, fromTs, toTs)
	note := func(s string) {
		if reason == "" {
			reason = s
		}
	}
	// 只限制不同键的明细展开。遇到异常高基数时仍保留已验证的总量与原始行。
	slots, keyBytes := 32768, 4<<20
	reserve := func(n int) bool {
		if slots == 0 || n > keyBytes {
			note("truncated")
			return false
		}
		slots--
		keyBytes -= n
		return true
	}

	byApp := map[string]*appBucket{} // app_id -> bucket
	byHour := make([]hourBucket, 24) // hour-of-day local time
	for i := range byHour {
		byHour[i].Hour = i
	}
	byClient := map[string]map[string]*appBucket{} // mac -> app_id -> bucket
	var totalTx, totalRx uint64

	add := func(row histRow) bool {
		if r.Context().Err() != nil {
			return false
		}
		if row.Ts <= 0 || row.missingCounters {
			note("invalid_row")
			return true
		}
		if row.Ts < fromTs || row.Ts > toTs {
			return true
		}
		if row.TimeUncertain {
			note("writer_failed")
			return true
		}
		if row.MAC != "" {
			row.MAC = resolve(strings.ToLower(row.MAC))
			if !macRE.MatchString(row.MAC) {
				note("invalid_row")
				return true
			}
		}
		if macFilter != "" && row.MAC != macFilter {
			return true
		}
		remaining := ^uint64(0) - totalTx - totalRx
		if row.TX > remaining || row.RX > remaining-row.TX {
			note("invalid_row")
			return true
		}
		if !raw.add(row) {
			return false
		}
		count++
		totalTx += row.TX
		totalRx += row.RX
		h := time.Unix(row.Ts, 0).In(now.Location()).Hour()
		byHour[h].Sampled = true
		byHour[h].TX += row.TX
		byHour[h].RX += row.RX
		if row.AppID == "" {
			return true
		}
		cost := len(row.AppID) + len(row.App) + len(row.Cat)
		update := func(buckets map[string]*appBucket) bool {
			b := buckets[row.AppID]
			if b == nil {
				if !reserve(cost) {
					return false
				}
				b = &appBucket{Name: row.App, Cat: row.Cat}
				buckets[row.AppID] = b
			}
			b.TX += row.TX
			b.RX += row.RX
			return true
		}
		if !update(byApp) || row.MAC == "" {
			return true
		}
		per := byClient[row.MAC]
		if per == nil {
			if !reserve(len(row.MAC)) {
				return true
			}
			per = map[string]*appBucket{}
			byClient[row.MAC] = per
		}
		update(per)
		return true
	}
	if aliasErr != nil {
		// 损坏的设备归属表不能按主动解绑处理，原始明细也不能绕过该判断。
		reason = "aliases_unavailable"
	} else {
		for _, day := range dayFileKeys(windowStart, now) {
			path, err := statsHistoryPath(s.hncDir, day)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				note("read_failed")
				continue
			}
			if status := walkHistJSONL(path, add); status == "cancelled" {
				return
			} else {
				note(status)
			}
		}
		for _, row := range s.simHistRows(fromTs, now, macFilter) {
			if !add(row) {
				return
			}
		}

	}
	clientList := make([]clientBucket, 0, len(byClient))
	for mac, apps := range byClient {
		cb := clientBucket{MAC: mac}
		for id, b := range apps {
			cb.Apps = append(cb.Apps, clientAppRow{AppID: id, Name: b.Name, Cat: b.Cat, TX: b.TX, RX: b.RX})
			cb.Total += b.TX + b.RX
		}
		sort.Slice(cb.Apps, func(i, j int) bool {
			return (cb.Apps[i].TX + cb.Apps[i].RX) > (cb.Apps[j].TX + cb.Apps[j].RX)
		})
		// Cap per-client app list at 10 to keep payload small. The UI shows
		// the top-N anyway; clients with 50+ apps don't render well.
		if len(cb.Apps) > 10 {
			cb.Apps = cb.Apps[:10]
		}
		clientList = append(clientList, cb)
	}
	sort.Slice(clientList, func(i, j int) bool {
		return clientList[i].Total > clientList[j].Total
	})

	// by_app as a sorted slice with the app_id as the key field.
	type appRow struct {
		ID   string `json:"app_id"`
		Name string `json:"name"`
		Cat  string `json:"cat,omitempty"`
		TX   uint64 `json:"tx"`
		RX   uint64 `json:"rx"`
	}
	appList := make([]appRow, 0, len(byApp))
	for id, b := range byApp {
		appList = append(appList, appRow{ID: id, Name: b.Name, Cat: b.Cat, TX: b.TX, RX: b.RX})
	}
	sort.Slice(appList, func(i, j int) bool {
		return (appList[i].TX + appList[i].RX) > (appList[j].TX + appList[j].RX)
	})

	status := "available"
	switch {
	case count == 0 && reason != "":
		status = "unavailable"
	case count == 0:
		status, reason = "empty", "no_samples"
	case reason != "":
		status = "partial"
	}
	resp := map[string]interface{}{
		"history_status": status,
		"history_reason": reason,
		"ok":             true,
		"generated_at":   now.Unix(),
		"days_requested": days,
		"window_start":   windowStart.Format("2006-01-02"), // v5.11: 本地日期(旧为 UTC)
		"window_end":     now.Format("2006-01-02"),
		"sample_count":   count,
		"total_tx":       totalTx,
		"total_rx":       totalRx,
		"by_app":         appList,
		"by_hour":        byHour,
		"by_client":      clientList,
	}
	if pending {
		resp["clock_pending"] = true
	}
	if includeRaw {
		if err := raw.finish(resp); err != nil && r.Context().Err() == nil {
			log.Printf("DPI 历史响应未写完：%v", err)
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// 写失败标记保留原始采样时间，历史缺口只影响覆盖对应日期的查询。
func historyWriterStatus(root string, from, to int64) string {
	reason, _ := historyWriterIssues(root, from, from, to)
	return reason
}

// 配额的月账和日账使用同一份缺口记录，避免补写在两次读取之间完成。
func historyWriterIssues(root string, from, day, to int64) (string, bool) {
	coverage, err := output.ReadHistoryCoverage(filepath.Join(root, statsPrimaryDirRel))
	if err != nil {
		return "read_failed", true
	}
	if coverage.Missing(from, to, false) {
		return "writer_failed", day == from || coverage.Missing(day, to, false)
	}
	return "", false
}

// 请求 raw=1 时先写原始数组，再追加聚合字段。沿用 writeJSON 的响应头。
type historyStream struct {
	dst     *bufio.Writer
	enc     *json.Encoder
	started bool
}

func newHistoryStream(w http.ResponseWriter, on bool) *historyStream {
	if !on {
		return nil
	}
	setNoStore(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	dst := bufio.NewWriter(w)
	_, _ = dst.WriteString("{\"raw\":[")
	return &historyStream{dst: dst, enc: json.NewEncoder(dst)}
}

func (s *historyStream) add(row histRow) bool {
	if s == nil {
		return true
	}
	if s.started && s.dst.WriteByte(',') != nil {
		return false
	}
	s.started = true
	return s.enc.Encode(row) == nil
}

func (s *historyStream) finish(summary map[string]any) error {
	b, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	if _, err = s.dst.WriteString("],"); err != nil {
		return err
	}
	if _, err = s.dst.Write(b[1:]); err != nil {
		return err
	}
	return s.dst.Flush()
}

// 沿用每个日文件 10 MiB、每行 256 KiB 上限。截断及坏行保留先前完整样本并明示状态。
func walkHistJSONL(path string, visit func(histRow) bool) string {
	budget := int64(10 << 20)
	return walkHistoryBudget(path, &budget, 256<<10, visit)
}

// 计费与应用统计共用快照读取和行校验。计费月跨多份文件，另设总预算。
func walkHistoryBudget(path string, budget *int64, lineLimit int, visit func(histRow) bool) string {
	f, size, err := output.OpenHistorySnapshot(path)
	if err != nil {
		return "read_failed"
	}
	defer f.Close()
	return walkHistorySnapshot(f, size, budget, lineLimit, func(row histRow, _ int64) bool { return visit(row) })
}

// 偏移取行首。旧末行没有换行符时，写者追加的分隔符不能让这条旧记录跨过分界。
func walkHistorySnapshot(f io.Reader, size int64, budget *int64, lineLimit int, visit func(histRow, int64) bool) string {
	limit := *budget
	n := min(size, limit)
	*budget -= n
	limited := &io.LimitedReader{R: f, N: n}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 4096), lineLimit)
	reason := ""
	if size > limit {
		reason = "truncated"
	}
	var start, offset int64
	sc.Split(func(b []byte, atEOF bool) (int, []byte, error) {
		if size > limit && atEOF && len(b) > 0 && bytes.IndexByte(b, '\n') < 0 {
			return len(b), nil, nil
		}
		advance, line, err := bufio.ScanLines(b, atEOF)
		start = offset
		offset += int64(advance)
		return advance, line, err
	})
	type historyInput struct {
		histRow
		RX historyCounter `json:"rx"`
		TX historyCounter `json:"tx"`
	}
	var input historyInput
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		input = historyInput{}
		if err := jsonv2.Unmarshal(sc.Bytes(), &input); err != nil {
			if reason == "" {
				reason = "invalid_row"
			}
			continue
		}
		row := input.histRow
		row.missingCounters = !input.RX.present && !input.TX.present
		row.RX, row.TX = input.RX.value, input.TX.value
		if !visit(row, start) {
			return "cancelled"
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		return "truncated"
	}
	if sc.Err() != nil || limited.N != 0 {
		return "read_failed"
	}
	return reason
}

// 旧读者仍可获取有界文件内的完整记录，HTTP 请求使用上面的流式入口。
func readHistJSONL(path string) []histRow {
	var out []histRow
	walkHistJSONL(path, func(r histRow) bool { out = append(out, r); return true })
	return out
}

// rc30.4: traffic history readout.
//
// dpid emits one JSONL row per (15-min tick, client, app) to:
//
//	$HNC_DIR/run/stats.YYYYMMDD.jsonl
//
// This handler reads the requested number of days (default: today only,
// max: 7), aggregates rows server-side into two views the UI uses directly:
//
//  1. by_app:  pie-chart input { app_id -> {name, cat, tx, rx} }
//  2. by_hour: 24-hour line-chart input [{hour, tx, rx}, ...] (hour-of-day,
//     local time, summed across all clients)
//  3. by_client_app: per-client breakdown { mac -> { app_id -> {name, tx, rx} } }
//
// The raw samples are NOT returned by default (would be ~5000 rows for a
// week × small household). Pass `raw=1` to include them — useful for tools.
package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	statsFilePrefix    = "stats."
	statsFileSuffix    = ".jsonl"
	statsPrimaryDirRel = "data/dpi_history"
	statsDirRel        = "run"
	defaultDays        = 1
	maxDays            = 7
)

// resolveStatsJSONLPath 优先查找 data/dpi_history/stats.YYYYMMDD.jsonl, 不存在时回退查找旧 run/stats.YYYYMMDD.jsonl。
func resolveStatsJSONLPath(hncDir, dayKey string) (string, bool) {
	if hncDir == "" || dayKey == "" {
		return "", false
	}
	name := statsFilePrefix + dayKey + statsFileSuffix
	primary := filepath.Join(hncDir, "data", "dpi_history", name)
	if st, err := os.Stat(primary); err == nil && !st.IsDir() {
		return primary, true
	}
	legacy := filepath.Join(hncDir, statsDirRel, name)
	if st, err := os.Stat(legacy); err == nil && !st.IsDir() {
		return legacy, true
	}
	return "", false
}

// histRow matches the on-disk JSONL schema written by dpid/output/history.go
type histRow struct {
	Ts    int64  `json:"t"`
	MAC   string `json:"mac"`
	App   string `json:"app,omitempty"`
	AppID string `json:"app_id,omitempty"`
	Cat   string `json:"cat,omitempty"`
	TX    uint64 `json:"tx,omitempty"`
	RX    uint64 `json:"rx,omitempty"`
}

type appBucket struct {
	Name string `json:"name"`
	Cat  string `json:"cat,omitempty"`
	TX   uint64 `json:"tx"`
	RX   uint64 `json:"rx"`
}

type hourBucket struct {
	Hour int    `json:"hour"`
	TX   uint64 `json:"tx"`
	RX   uint64 `json:"rx"`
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
	windowStart := localDayStart(now).AddDate(0, 0, -(days - 1))
	fromTs, toTs := windowStart.Unix(), now.Unix()

	// Collect rows across the requested window.
	rows := make([]histRow, 0, 1024)
	resolve := macAliasResolver(s.hncDir) // v5.21: 合并过的旧 MAC 历史归到新 MAC
	if macFilter != "" {
		macFilter = resolve(macFilter)
	}
	for _, dayKey := range dayFileKeys(windowStart, now) {
		path, ok := resolveStatsJSONLPath(s.hncDir, dayKey)
		if !ok {
			continue
		}
		readRows := readHistJSONL(path)
		for _, r := range readRows {
			if r.Ts < fromTs || r.Ts > toTs {
				continue
			}
			if r.MAC != "" {
				r.MAC = resolve(r.MAC)
			}
			if macFilter != "" && r.MAC != macFilter {
				continue
			}
			rows = append(rows, r)
		}
	}

	rows = append(rows, s.simHistRows(fromTs, toTs, macFilter)...) // 模拟环境; 关闭时 nil

	// Aggregation pass.
	byApp := map[string]*appBucket{} // app_id -> bucket
	byHour := make([]hourBucket, 24) // hour-of-day local time
	for i := range byHour {
		byHour[i].Hour = i
	}
	byClient := map[string]map[string]*appBucket{} // mac -> app_id -> bucket
	var totalTx, totalRx uint64

	for _, row := range rows {
		// by_app
		if row.AppID != "" {
			b := byApp[row.AppID]
			if b == nil {
				b = &appBucket{Name: row.App, Cat: row.Cat}
				byApp[row.AppID] = b
			}
			b.TX += row.TX
			b.RX += row.RX
		}
		// by_hour: local-time hour of the row's timestamp
		t := time.Unix(row.Ts, 0).In(now.Location())
		h := t.Hour()
		if h >= 0 && h < 24 {
			byHour[h].TX += row.TX
			byHour[h].RX += row.RX
		}
		// by_client.app
		if row.MAC != "" && row.AppID != "" {
			perClient := byClient[row.MAC]
			if perClient == nil {
				perClient = map[string]*appBucket{}
				byClient[row.MAC] = perClient
			}
			b := perClient[row.AppID]
			if b == nil {
				b = &appBucket{Name: row.App, Cat: row.Cat}
				perClient[row.AppID] = b
			}
			b.TX += row.TX
			b.RX += row.RX
		}
		totalTx += row.TX
		totalRx += row.RX
	}

	// Convert by_client to a sorted, capped slice for serialization.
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

	resp := map[string]interface{}{
		"ok":             true,
		"generated_at":   now.Unix(),
		"days_requested": days,
		"window_start":   windowStart.Format("2006-01-02"), // v5.11: 本地日期(旧为 UTC)
		"window_end":     now.Format("2006-01-02"),
		"sample_count":   len(rows),
		"total_tx":       totalTx,
		"total_rx":       totalRx,
		"by_app":         appList,
		"by_hour":        byHour,
		"by_client":      clientList,
	}
	if includeRaw {
		resp["raw"] = rows
	}
	writeJSON(w, http.StatusOK, resp)
}

// readHistJSONL streams the JSONL file line-by-line, parsing each row.
// Returns an empty slice on missing file / parse errors — never panics.
// Bounded by file size, not row count: reads at most the first 10 MB
// (typical is <500 KB/day). v6 review fix: 旧实现超过 10MB 时 return nil,
// 整日数据被静默丢弃, 与"截断读"的注释矛盾 —— 改为 LimitedReader 真截断,
// 保留前 10MB 行, 宁可少报不可缺天。
func readHistJSONL(path string) []histRow {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	lr := io.LimitReader(f, 10*1024*1024)
	out := make([]histRow, 0, 256)
	sc := bufio.NewScanner(lr)
	// Allow longer lines than the default 64 KB — paranoid; rows are ~100 B.
	sc.Buffer(make([]byte, 0, 4096), 256*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var r histRow
		if err := json.Unmarshal(line, &r); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out
}

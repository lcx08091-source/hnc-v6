package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func TestDPIHistoryWriterRange(t *testing.T) {
	s, dir, now := historyAPIFixture620(t)
	first := now.Add(-13 * time.Hour)
	last := now.Add(-10 * time.Hour)
	marker := filepath.Join(dir, "stats.write_err")
	writeFileT(t, marker, first.Format(time.RFC3339)+": through="+last.Format(time.RFC3339)+"\n等待补写\n")
	for _, tc := range []struct {
		from, to time.Time
		want     string
	}{
		{first.Add(-time.Hour), first.Add(-time.Second), ""},
		{first, first, "writer_failed"},
		{last.Add(-time.Hour), last, "writer_failed"},
		{last.Add(time.Second), now, ""},
	} {
		if got := historyWriterStatus(s.hncDir, tc.from.Unix(), tc.to.Unix()); got != tc.want {
			t.Errorf("故障覆盖 %v 至 %v，查询 %v 至 %v，取得 %q", first, last, tc.from, tc.to, got)
		}
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
}

func TestDPIHistoryUncertainWindow(t *testing.T) {
	s, dir, now := historyAPIFixture620(t)
	day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	valid := historyRow620(now, 41, 15)
	uncertain := strings.Replace(historyRow620(now.Add(-time.Minute), 900, 81), "{", "{\"time_uncertain\":true,", 1)
	putHistory620(t, dir, now, uncertain+valid)
	rec := httptest.NewRecorder()
	s.apiDPIHistoryAt(rec, httptest.NewRequest("GET", "/api/dpi_history?days=1&raw=1", nil), now)
	var got struct {
		Status  string `json:"history_status"`
		Reason  string `json:"history_reason"`
		Samples int    `json:"sample_count"`
		TX      uint64 `json:"total_tx"`
		Raw     []histRow
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "partial" || got.Reason != "writer_failed" || got.Samples != 1 || got.TX != 41 || len(got.Raw) != 1 {
		t.Errorf("时间不确定的样本进入了分时统计 %+v", got)
	}
	h := readPolicyHistory(t.Context(), s.hncDir, day, day, now.Add(time.Second), nil)
	const mac = "aa:bb:cc:dd:ee:02"
	if !h.dayIssue || h.issue != "writer_failed" || h.day[mac] != 56 || h.month[mac].TX != 41 || h.month[mac].RX != 15 {
		t.Errorf("未按可信样本计算配额 %+v", h)
	}
	h = readPolicyHistory(t.Context(), s.hncDir, now, now, now.Add(time.Second), nil)
	if h.dayIssue || h.issue != "" || h.day[mac] != 56 {
		t.Fatalf("同一文件中的其他时段受到了影响 %+v", h)
	}
}

func TestDPIHistoryWriterRecoveryToBill(t *testing.T) {
	s, dir, _ := historyAPIFixture620(t)
	old := output.HistoryDir
	output.HistoryDir = dir
	t.Cleanup(func() { output.HistoryDir = old })
	zone := time.FixedZone("quarter", 5*3600+45*60)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, zone)
	at := start.Add(time.Minute)
	const mac, client, remote, host = "aa:bb:cc:dd:ee:02", "192.168.43.10", "203.0.113.10", "upos-sz-mirrorcos.bilivideo.com"
	w := output.NewWriter(filepath.Join(s.hncDir, "run", "dpi_state.json"), "test")
	h := output.NewHistorySampler(w)
	h.Tick(start.Add(-time.Minute))
	names := output.NewIPNameTable()
	w.SetIPNameTable(names)
	names.RecordDNS(host, []string{remote}, 300, start.Add(-time.Minute))
	w.RecordDNS(mac, client, "192.168.43.1", host, start.Add(-time.Minute))
	w.RecordFlow(mac, client, remote, false, 443, 940, true, start.Add(-time.Second))
	w.RecordFlow(mac, client, remote, false, 443, 33, false, start)
	path := filepath.Join(dir, "stats.20261130.jsonl")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	h.Tick(at)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := historyWriterStatus(s.hncDir, start.Unix(), at.Unix()); got != "writer_failed" {
		t.Fatalf("跨日故障被隐藏 %q", got)
	}
	// 剩余空间只够待补批次时，连错误提示都可能写不进同一块盘。
	if err := os.Remove(filepath.Join(dir, "stats.write_err")); err != nil {
		t.Fatal(err)
	}
	if got := historyWriterStatus(s.hncDir, start.Unix(), at.Unix()); got != "writer_failed" {
		t.Fatalf("待补文件未能证明受影响时段 %q", got)
	}
	if got := historyWriterStatus(s.hncDir, start.Add(time.Second).Unix(), at.Unix()); got != "" {
		t.Fatalf("待补批次影响到后续时段 %q", got)
	}
	for range 2 {
		output.NewHistorySampler(output.NewWriter("", "test")).Tick(at)
	}
	bill := readPolicyHistory(t.Context(), s.hncDir, start, start, at, nil)
	if bill.issue != "" || bill.day[mac] != 33 || bill.month[mac].TX != 0 || bill.month[mac].RX != 33 {
		t.Fatalf("恢复后的当日和当月账单错误 %+v", bill)
	}
	rec := httptest.NewRecorder()
	s.apiDPIHistoryAt(rec, httptest.NewRequest("GET", "/api/dpi_history?days=1&raw=1", nil), at)
	var got struct {
		Status string `json:"history_status"`
		Raw    []struct {
			T     int64  `json:"t"`
			RX    uint64 `json:"rx"`
			Event bool   `json:"event_time"`
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Status != "available" || len(got.Raw) != 1 || got.Raw[0].RX != 33 || got.Raw[0].T != start.Unix() || !got.Raw[0].Event {
		t.Fatalf("恢复后的事件明细不含完整采样证据 %s %v", rec.Body, err)
	}
}

// stats.write_err 只代表本轮能恢复的故障。补写成功也不能抹去更早中断的缺口。
func TestDPIHistoryEarlierGapAfterRetry(t *testing.T) {
	s, dir, now := historyAPIFixture620(t)
	file := filepath.Join(dir, "stats.gaps")
	at := now.Add(-time.Hour).Unix()
	raw, err := json.Marshal([][2]int64{{at - 120, at - 60}, {at, at + 10}})
	if err != nil {
		t.Fatal(err)
	}
	writeFileT(t, file, string(raw))
	for _, c := range []struct {
		start, end int64
		want       string
	}{
		{-121, -121, ""}, {-60, -60, "writer_failed"}, {-59, -1, ""}, {-1, 0, "writer_failed"}, {11, 100, ""},
	} {
		if got := historyWriterStatus(s.hncDir, at+c.start, at+c.end); got != c.want {
			t.Errorf("区间 %d..%d 得到 %q，期望 %q", c.start, c.end, got, c.want)
		}
	}
	h := readPolicyHistory(t.Context(), s.hncDir, now.Add(-2*time.Hour), now.Add(-10*time.Minute), now, nil)
	if h.issue != "writer_failed" || h.dayIssue {
		t.Fatalf("当日以外的账期缺口错误 %+v", h)
	}
	writeFileT(t, file, "[[0")
	if got := historyWriterStatus(s.hncDir, at, at+1); got != "read_failed" {
		t.Fatalf("损坏的缺口表 %q", got)
	}
}

// 短暂跳到次月后，采样前已校正。隔天读账不能把这段未核实的流量计入新配额。
func TestDPIHistoryFutureAcrossBillingDay(t *testing.T) {
	s, dir, _ := historyAPIFixture620(t)
	old := output.HistoryDir
	output.HistoryDir = dir
	t.Cleanup(func() { output.HistoryDir = old })
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	start, tick := day.Add(-17*time.Minute), day.Add(-2*time.Minute)
	future, good := day.Add(2*time.Minute), day.Add(11*time.Minute)
	hwm := filepath.Join(s.hncDir, "data", "clock_hwm")
	setClock := func(at time.Time) { writeFileT(t, hwm, strconv.FormatInt(at.Unix(), 10)) }
	const mac, client, remote, host = "aa:bb:cc:dd:ee:02", "192.168.43.10", "203.0.113.10", "upos-sz-mirrorcos.bilivideo.com"
	w := output.NewWriter(filepath.Join(s.hncDir, "run", "dpi_state.json"), "test")
	h := output.NewHistorySampler(w)
	setClock(start)
	h.Tick(start)
	feed := func(at time.Time, tx uint64) {
		names := output.NewIPNameTable()
		w.SetIPNameTable(names)
		names.RecordDNS(host, []string{remote}, 300, at)
		w.RecordDNS(mac, client, "192.168.43.1", host, at)
		w.RecordFlow(mac, client, remote, false, 443, tx, true, at)
	}
	feed(future, 96<<20)
	setClock(tick)
	h.Tick(tick)
	setClock(good)
	feed(good, 7<<20)
	now := day.Add(13 * time.Minute)
	h.Tick(now)
	bill := readPolicyHistory(t.Context(), s.hncDir, day, day, now.Add(time.Second), nil)
	decision := evalQuota(&quotaPolicy{DailyGB: .05, Action: "block"}, bill.day[mac], bill.month[mac].TX)
	rec := httptest.NewRecorder()
	s.apiDPIHistoryAt(rec, httptest.NewRequest("GET", "/api/dpi_history?days=1&raw=1", nil), now)
	var view struct {
		Total  uint64 `json:"total_tx"`
		Reason string `json:"history_reason"`
		Raw    []histRow
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if decision.overDay || decision.overMonth || decision.state != "ok" || bill.day[mac] != 7<<20 || bill.month[mac].TX != 7<<20 || bill.issue != "writer_failed" ||
		view.Total != 7<<20 || view.Reason != "writer_failed" || len(view.Raw) != 1 || view.Raw[0].Ts != good.Unix() {
		t.Fatalf("未来日期误计到新账期，配额=%+v 账单=%+v 明细=%+v", decision, bill, view)
	}
}

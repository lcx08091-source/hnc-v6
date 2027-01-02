// 以 UTC 日期分文件，按采样时刻、设备 MAC 与应用 ID 记录上下行增量。
// 默认每 15 分钟采样，停机时补记最后一段。32 天保留期覆盖完整计费月。
// 保留旧 JSONL 字段。event_time 区分真实流事件和旧采样结束时刻，time_uncertain 表示不能计入分时账单。

package output

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/clockhwm"
	"hnc.io/dpid/runfs"
)

// Tunables. Exported so the main entrypoint can override for tests, but the
// defaults are what production uses.
var (
	// RC2: moved out of 32M tmpfs (/data/local/hnc/run) to persistent storage
	// (/data/local/hnc/data/dpi_history) so 32-day JSONL retention (~13MB) never
	// pressures tmpfs or disappears across reboots.
	HistoryDir         = "/data/local/hnc/data/dpi_history"
	HistorySampleEvery = 15 * time.Minute
	// v5.12: 7 → 32。alert/quota.go 的月度配额按自然月(本地时区 1 号 0 点
	// 至今)读 stats.YYYYMMDD.jsonl, 旧的 7 天保留期让每月 8 号以后只剩最近
	// 7 天数据 → 月用量严重少算、配额告警永不触发。32 = 最长自然月 31 天
	// + 1 天余量(文件按 UTC 日期命名, UTC+8 下本地 1 号 0-8 点的行落在上月
	// 最后一个 UTC 日文件里)。磁盘估算: 每天 ~400KB(见文件头), 32 天 ≈ 13MB。
	// 注意: anomaly 的 7 日同时段基线(alert.anomalyBaselineDays)、
	// /api/dpi_history 的 maxDays=7 都是各自独立的窗口常量, 不随此值变化;
	// 文件格式也不变(httpd 按设备汇总本月流量会读同一批文件)。
	HistoryRetainDays = 32
	HistoryFilePrefix = "stats."
	HistoryFileSuffix = ".jsonl"
)

// historySample matches what we serialize to JSONL. Field tags are short to
// keep file size small; we serialize a lot of these.
type historySample struct {
	Ts            int64  `json:"t"`
	MAC           string `json:"mac"`
	App           string `json:"app,omitempty"`
	AppID         string `json:"app_id,omitempty"`
	Cat           string `json:"cat,omitempty"`
	TX            uint64 `json:"tx,omitempty"`
	RX            uint64 `json:"rx,omitempty"`
	EventTime     bool   `json:"event_time,omitempty"`
	TimeUncertain bool   `json:"time_uncertain,omitempty"`
	checked       bool
}

// 只在 Writer.mu 下修改。每个应用对象有自己的未采字节，DNS 和握手
// 不推进时间。跨小时、跨 UTC 文件或驱逐设备时先收好上一段。
type historyDelta struct {
	at        int64
	tx, rx    uint64
	uncertain bool
	checked   bool
}

type historyCapture struct {
	loc       *time.Location
	watermark int64
	sealed    []historySample
	gapAt     time.Time
}

func (c *historyCapture) record(mac string, app *labelStat, now int64, bytes uint64, tx bool) {
	d := &app.history
	if bytes > ^uint64(0)-d.tx-d.rx {
		// 单个方向或总和将回卷时，保留两笔原始增量，交给读者检查累计上限。
		c.seal(mac, app)
	} else if d.checked && (d.uncertain || !validHistoryTime(now, c.watermark, c.loc)) {
		// 已在受阻采样中核过时间。回拨后即使秒值相同也要分开记账。
		c.seal(mac, app)
	} else if (d.tx != 0 || d.rx != 0) && d.at != now && mac != "" {
		_, a := time.Unix(d.at, 0).In(c.loc).Zone()
		_, b := time.Unix(now, 0).In(c.loc).Zone()
		// 同一小时也可能先回拨再恢复。合并前保留跨过可信下界的两段。
		if d.at-now > clockhwm.BackTolerance || d.at/86400 != now/86400 ||
			(d.at+int64(a))/3600 != (now+int64(b))/3600 ||
			clockhwm.Sane(d.at, c.watermark) != clockhwm.Sane(now, c.watermark) {
			c.seal(mac, app)
		}
	}
	d.checked = false
	d.at = now
	if tx {
		d.tx += bytes
	} else {
		d.rx += bytes
	}
}

func (c *historyCapture) seal(mac string, app *labelStat) {
	if app == nil || app.history.tx == 0 && app.history.rx == 0 {
		return
	}
	if mac = normalizeHistMAC(mac); mac == "" {
		return
	}
	if len(c.sealed) >= historyRetryRows {
		app.history.uncertain = true
		if c.gapAt.IsZero() || app.history.at < c.gapAt.Unix() {
			c.gapAt = time.Unix(app.history.at, 0).In(c.loc)
		}
		return
	}
	c.sealed = append(c.sealed, app.takeHistory(mac))
}

func (app *labelStat) takeHistory(mac string) historySample {
	d := app.history
	app.history = historyDelta{}
	return historySample{Ts: d.at, MAC: mac, AppID: app.ID, App: app.Name, Cat: app.Category, TX: d.tx, RX: d.rx, EventTime: true, TimeUncertain: d.uncertain, checked: d.checked}
}

// 追加重试缓存不随故障时长无限增长。
// 单个失败批次在内存中整体保留，磁盘按完整记录分页提交。
const historyRetryRows = 8192

type HistorySampler struct {
	w         *Writer
	dir       string
	mu        sync.Mutex
	enabled   bool
	started   bool
	loaded    bool
	blocked   *[2]int64
	lastGood  int64
	pending   []historySample
	pendingAt time.Time
	position  *historyPosition
	saved     os.FileInfo
	journaled int // pending 开头已由当前待补文件保存的行数
	dirty     bool
	gapAt     time.Time
}

func NewHistorySampler(w *Writer) *HistorySampler {
	return &HistorySampler{w: w, dir: HistoryDir, enabled: true}
}

func (h *HistorySampler) SetEnabled(v bool) {
	h.mu.Lock()
	h.enabled = v
	h.mu.Unlock()
}

// Tick 在当前周期只持有采样锁，文件操作不占用采集写锁。
// 重试期间继续按真实采样时刻记录增量，避免跨日恢复后全部落到新一天。
func (h *HistorySampler) Tick(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.enabled {
		return
	}
	tick := h.sampleClock(now)
	if !h.started {
		h.started = true
		h.w.mu.Lock()
		h.w.history.loc = now.Location()
		h.w.history.watermark = tick.watermark
		h.w.mu.Unlock()
	}
	if !h.loaded {
		if err := h.loadPending(now.Location()); err != nil {
			h.updateBlocked(tick, true)
			log.Printf("DPI 历史待补写：%v", err)
			return
		}
		if err := h.preserveInterrupted(); err != nil {
			// 在缺口持久化之前保留原提示，下次再试。
			h.updateBlocked(tick, true)
			log.Printf("DPI 历史中断提示未转存：%v", err)
			return
		}
		if h.blocked == nil {
			if err := h.setBlocked(nil); err != nil {
				log.Printf("DPI 历史受阻时段未转存：%v", err)
			}
		}
		h.loaded = true
	}
	if len(h.pending) > 0 || h.saved != nil {
		if err := h.retry(now); err != nil {
			if len(h.pending) == 0 {
				h.updateBlocked(tick, true)
				h.warn(h.pendingAt, h.pendingAt, err)
				return
			}
			more, blocked := h.collect(tick, true)
			if len(more) > 0 {
				h.pending = append(h.pending, more...)
				h.dirty = true
			}
			h.warn(h.pendingAt, h.pendingAt, errors.Join(err, h.savePending(h.pendingSize())))
			h.updateBlocked(tick, blocked)
			return
		}
		if !h.gapAt.IsZero() {
			h.warn(h.gapAt, now, errors.New("重试缓存已满，后续增量无法精确分时"))
			h.gapAt = time.Time{}
		}
	}
	rows, blocked := h.collect(tick, false)
	if len(rows) > 0 {
		if err := h.append(rows, time.Unix(rows[0].Ts, 0).In(now.Location())); err != nil {
			if h.position == nil {
				err = errors.Join(err, h.savePending(h.pendingSize()))
			}
			h.warn(h.pendingAt, h.pendingAt, err)
		}
	}
	h.updateBlocked(tick, blocked)
	h.trimOldFiles(now)
}

func (h *HistorySampler) commitNextDay() (int, error) {
	day := h.pendingAt.UTC().Truncate(24 * time.Hour)
	end := day.Add(24 * time.Hour).Unix()
	n := 1
	for n < len(h.pending) && h.pending[n].Ts >= day.Unix() && h.pending[n].Ts < end {
		n++
	}
	page := h.pendingSize()
	if h.position != nil {
		if h.position.Count > n {
			return 0, os.ErrInvalid
		}
		n = h.position.Count
	} else {
		n = min(n, page)
	}
	return n, h.commitDay(n, page)
}

// 同一 UTC 日的连续样本合并写一次，行内保留原时间。每次成功后
// 立即移出已提交的部分，避免后一个文件写失败导致前一天重复记账。
func (h *HistorySampler) retry(recoveredAt time.Time) error {
	for len(h.pending) > 0 {
		n, err := h.commitNextDay()
		if err != nil {
			return err
		}
		h.position = nil
		h.dirty = true
		clear(h.pending[:n])
		h.pending = h.pending[n:]
		h.journaled = max(0, h.journaled-n)
		if len(h.pending) > 0 {
			h.pendingAt = time.Unix(h.pending[0].Ts, 0).In(h.pendingAt.Location())
		}
	}
	h.pending = nil
	// 先清原故障提示，最后才撤掉可校验的补写证据。清理中断后，下一次
	// 启动仍能核对已提交字节并继续清理，不会把旧错误永久留在账单上。
	if !recoveredAt.IsZero() && !h.gapAt.IsZero() {
		if err := h.saveGap(h.gapAt.Unix(), recoveredAt.Unix()); err != nil {
			return err
		}
	} else if !recoveredAt.IsZero() {
		marker := filepath.Join(h.dir, "stats.write_err")
		if _, err := HistoryFileInfo(marker); err == nil {
			if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return h.clearPending()
}

// 待补文件和错误提示共用首行。满盘时即使错误提示没写成，读者也能
// 通过这一行判断受影响的窗口，无需打开整个批次。
func historyHeader(from, through time.Time, rows []historySample) string {
	if through.Before(from) {
		from, through = through, from
	}
	for _, row := range rows {
		if row.Ts < from.Unix() {
			from = time.Unix(row.Ts, 0).In(from.Location())
		}
		if row.Ts > through.Unix() {
			through = time.Unix(row.Ts, 0).In(through.Location())
		}
	}
	return from.Format(time.RFC3339) + ": through=" + through.Format(time.RFC3339) + "\n"
}

func (h *HistorySampler) warn(from, through time.Time, err error) {
	log.Printf("DPI 历史待补写：%v", err)
	path := filepath.Join(h.dir, "stats.write_err")
	st, e := HistoryFileInfo(path)
	if e != nil && !os.IsNotExist(e) {
		return
	}
	rows := h.pending
	var suffix string
	if h.saved != nil && h.dirty && h.journaled < len(rows) {
		// 待补文件仍覆盖旧前缀。只标记本次未能发布的增量，并绑定旧文件。
		rows = rows[h.journaled:]
		from = time.Unix(rows[0].Ts, 0).In(from.Location())
		through = from
		suffix = "unstaged_after=" + strconv.FormatUint(h.savedInode(), 10) + "\n"
	}
	text := historyHeader(from, through, rows) + suffix + err.Error() + "\n"
	if st != nil && st.Size() == int64(len(text)) {
		if b, readErr := runfs.ReadRegularTail(path, st, st.Size()); readErr == nil && string(b) == text {
			return
		}
	}
	if e := runfs.WriteAtomic(path, []byte(text), 0600, true); e != nil {
		log.Printf("DPI 历史写入提示失败：%v", e)
	}
}

const histStaleRandMACAgeSec = 24 * 3600

func isLocallyAdministeredHistMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	switch mac[1] {
	case '2', '3', '6', '7', 'a', 'b', 'e', 'f':
		return true
	default:
		return false
	}
}

type historyTick struct {
	at        time.Time
	trusted   bool
	watermark int64
}

// 本批与磁盘、进程两份水位中的较大值比较，避免叠加回拨容差。
// 只有可信采样才推进进程水位，磁盘水位允许由时钟服务修正。
func (h *HistorySampler) sampleClock(now time.Time) historyTick {
	st, err := clockhwm.Load(filepath.Join(filepath.Dir(h.dir), "clock_hwm"))
	trusted := err == nil && dailyRetentionClockOK(h.dir, now) &&
		validHistoryTime(now.Unix(), max(h.lastGood, st.Unix), now.Location())
	if trusted {
		h.lastGood = max(h.lastGood, now.Unix())
	}
	return historyTick{at: now, trusted: trusted, watermark: max(h.lastGood, st.Unix)}
}

// 旧待补无法加载或重试队列已满时，扫描仍留在采集端的增量，不消费它们。
func (h *HistorySampler) updateBlocked(tick historyTick, blocked bool) {
	if !blocked {
		// 日文件仍被占用时，只有整批已进入可核实的待补文件才可撤销提示。
		if h.blocked != nil && (len(h.pending) == 0 || !h.dirty && h.journaled == len(h.pending)) {
			if err := h.setBlocked(nil); err != nil {
				log.Printf("DPI 历史受阻时段未清除：%v", err)
			}
		}
		return
	}
	w := h.w
	w.mu.Lock()
	var span *[2]int64
	include := func(at int64) {
		if span == nil {
			span = &[2]int64{at, at}
		}
		span[0] = max(1, min(span[0], at))
		span[1] = max(1, span[1], at)
	}
	if !w.history.gapAt.IsZero() {
		// 只有已淘汰的增量缺少结束点，仍须保守覆盖到采样时刻。
		include(w.history.gapAt.Unix())
		include(tick.at.Unix())
	}
	for i := range w.history.sealed {
		row := &w.history.sealed[i]
		include(row.Ts)
		if !row.checked {
			row.TimeUncertain = row.TimeUncertain || !tick.validEvent(row.Ts, w.history.watermark)
			row.checked = true
		}
	}
	for _, client := range w.clients {
		if client == nil || normalizeHistMAC(client.ClientMAC) == "" {
			continue
		}
		for _, app := range client.Apps {
			if app != nil && (app.history.tx != 0 || app.history.rx != 0) {
				d := &app.history
				include(d.at)
				if !d.checked {
					d.uncertain = d.uncertain || !tick.validEvent(d.at, w.history.watermark)
					d.checked = true
				}
			}
		}
	}
	w.history.watermark = tick.watermark
	w.mu.Unlock()
	if span != nil {
		if err := h.setBlocked(span); err != nil {
			log.Printf("DPI 历史受阻时段未保存：%v", err)
		}
	}
}

func (h *HistorySampler) collect(tick historyTick, limited bool) ([]historySample, bool) {
	now := tick.at
	w := h.w
	w.mu.Lock()
	c := &w.history
	c.loc = now.Location()
	previous := c.watermark
	if limited && len(h.pending)+len(c.sealed) > historyRetryRows {
		w.mu.Unlock()
		return nil, true
	}
	blocked := false
	out := c.sealed
	c.sealed = nil
	gap := c.gapAt
	c.gapAt = time.Time{}
	for key, client := range w.clients {
		if client == nil {
			continue
		}
		mac := normalizeHistMAC(client.ClientMAC)
		if mac == "" {
			continue
		}
		for _, app := range client.Apps {
			if app == nil || app.history.tx == 0 && app.history.rx == 0 {
				continue
			}
			if limited && len(h.pending)+len(out) >= historyRetryRows {
				blocked = true
				break
			}
			out = append(out, app.takeHistory(mac))
		}
		if blocked {
			break
		}
		if isLocallyAdministeredHistMAC(mac) && client.LastSeen > 0 && now.Unix()-client.LastSeen > histStaleRandMACAgeSec {
			w.removeClientLocked(key)
		}
	}
	if !blocked {
		c.watermark = tick.watermark
	}
	w.mu.Unlock()
	if !gap.IsZero() {
		err := h.saveGap(gap.Unix(), now.Unix())
		if err != nil {
			blocked = true
			w.mu.Lock()
			if c.gapAt.IsZero() || gap.Before(c.gapAt) {
				c.gapAt = gap
			}
			w.mu.Unlock()
		}
		h.warn(gap, now, errors.Join(errors.New("历史缓存已满，部分时段或已淘汰设备的用量不完整"), err))
	}
	for i := range out {
		if !out[i].checked && !tick.validEvent(out[i].Ts, previous) {
			out[i].TimeUncertain = true
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Ts < out[j].Ts })
	return out, blocked
}

// 以事件首次经过的采样窗口为准，不能等写盘解除后再用恢复时刻重判。
func (t historyTick) validEvent(ts, previous int64) bool {
	return t.trusted && validHistoryTime(ts, previous, t.at.Location()) && validHistoryTime(t.at.Unix(), ts, t.at.Location())
}

// 已确认过午夜后，即使回拨仍在校时容差内，也不能重新扣到昨天。
func validHistoryTime(ts, lastGood int64, loc *time.Location) bool {
	if !clockhwm.Sane(ts, lastGood) {
		return false
	}
	return ts >= lastGood || time.Unix(ts, 0).In(loc).YearDay() == time.Unix(lastGood, 0).In(loc).YearDay()
}

func (h *HistorySampler) append(samples []historySample, now time.Time) error {
	if len(samples) == 0 {
		return nil
	}
	h.pending = samples
	h.pendingAt = now
	h.dirty = true
	return h.retry(time.Time{})
}

func (h *HistorySampler) pathFor(t time.Time) string {
	day := t.UTC().Format("20060102")
	return filepath.Join(h.dir, HistoryFilePrefix+day+HistoryFileSuffix)
}

// dpi_history 与 self_studio 共用父目录 data 的时钟记录。未核实的日期不能触发删除。
func dailyRetentionClockOK(dir string, now time.Time) bool {
	return clockhwm.FileSane(filepath.Join(filepath.Dir(filepath.Clean(dir)), "clock_hwm"), now.Unix())
}

// trimDailyFiles deletes <prefix>*.jsonl files in dir that are older than
// retainDays. Uses filepath.Glob + date parsing so non-standard names and
// files beyond the 30-day name-iteration window are also cleaned up.
// BUG-002 (回移自 5.9.91 分叉): 旧实现只按名字迭代 (retainDays+1)→30 天,
// 名字不标准或超过 30 天的文件永远漏清。
//
// 回移时修正了分叉版的两个 bug:
//  1. TrimPrefix(base, prefix+".") —— prefix 自带尾点, 永远剥不掉, 日期解析
//     全部失败退回 mtime 分支, 按日期的清理从未生效;
//  2. time.Parse 得到 UTC 零点再与本地 now 的 maxAge 比瞬间, UTC+8 时区下
//     保留窗口边界的文件会被提前 8 小时误删。改为按 YYYYMMDD 日期字符串
//     比较(字典序即时间序), 且 cutoff 取本地/UTC 两个基的较小者, 混合命名
//     基(history 用 UTC、self_attrib 用本地)都只晚删不早删。
//
// 返回值表示已扫描。时钟未核实时，调用方不能将当天标为已处理。
func trimDailyFiles(dir, prefix string, retainDays int, now time.Time) bool {
	if ensureHistoryDir(dir, false) != nil || !dailyRetentionClockOK(dir, now) {
		return false
	}
	cutoffLocal := now.AddDate(0, 0, -retainDays).Format("20060102")
	cutoffUTC := now.UTC().AddDate(0, 0, -retainDays).Format("20060102")
	cutoff := cutoffLocal
	if cutoffUTC < cutoffLocal {
		cutoff = cutoffUTC
	}
	hardCap := now.AddDate(0, 0, -30) // 30 天硬上限(名字不标准时的 mtime 兜底)
	files, err := filepath.Glob(filepath.Join(dir, prefix+"*.jsonl"))
	if err != nil {
		return false
	}
	for _, f := range files {
		fi, err := os.Lstat(f)
		if err != nil || !regularHistoryFile(fi) {
			continue
		}
		base := filepath.Base(f)
		dateStr := strings.TrimSuffix(strings.TrimPrefix(base, prefix), ".jsonl")
		if len(dateStr) == 8 && isDigits(dateStr) {
			if dateStr < cutoff {
				_ = os.Remove(f)
			}
			continue
		}
		// 名字不标准: 回退按 mtime 与 30 天硬上限比
		if fi.ModTime().Before(hardCap) {
			_ = os.Remove(f)
		}
	}
	return true
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

// trimOldFiles deletes JSONL files older than HistoryRetainDays. Thin wrapper
// over trimDailyFiles with the history sampler's UTC naming base.
func (h *HistorySampler) trimOldFiles(now time.Time) {
	trimDailyFiles(h.dir, HistoryFilePrefix, HistoryRetainDays, now)
}

var histMacRe = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)

// normalizeHistMAC lower-cases and validates the MAC address. Bad MACs are
// dropped (return "") so we never have inconsistent keys in history files.
func normalizeHistMAC(mac string) string {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !histMacRe.MatchString(mac) {
		return ""
	}
	return mac
}

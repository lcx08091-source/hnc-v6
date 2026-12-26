// 以 UTC 日期分文件，按采样时刻、设备 MAC 与应用 ID 记录上下行增量。
// 默认每 15 分钟采样，停机时补记最后一段。32 天保留期覆盖完整计费月。
// 历史文件保持原 JSONL 字段 t、mac、app、app_id、cat、tx、rx。

package output

import (
	"bufio"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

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
	Ts    int64  `json:"t"`
	MAC   string `json:"mac"`
	App   string `json:"app,omitempty"`
	AppID string `json:"app_id,omitempty"`
	Cat   string `json:"cat,omitempty"`
	TX    uint64 `json:"tx,omitempty"`
	RX    uint64 `json:"rx,omitempty"`
}

// 计数对象的生存期就是一次归属。设备淘汰后即使 MAC 和应用 ID 相同，
// 新对象仍从零累计。
type historyCounters struct{ tx, rx uint64 }

// 每个样本约 88 字节（64 位），追加重试缓存不随故障时长无限增长。
// 单个失败批次即使超过上限也整体保留，避免部分提交。
const historyRetryRows = 8192

type HistorySampler struct {
	w         *Writer
	mu        sync.Mutex
	enabled   bool
	last      map[*labelStat]historyCounters
	pending   []historySample
	pendingAt time.Time
	gapAt     time.Time
}

func NewHistorySampler(w *Writer) *HistorySampler {
	return &HistorySampler{w: w, enabled: true}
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
	if len(h.pending) > 0 {
		if err := h.retry(); err != nil {
			old := h.last
			more := h.collect(now)
			if len(more) > 0 {
				if h.gapAt.IsZero() && len(h.pending)+len(more) <= historyRetryRows {
					h.pending = append(h.pending, more...)
				} else {
					// 超限后保留累计游标，恢复时仍能补回存活对象的总量。
					h.last = old
					if h.gapAt.IsZero() {
						h.gapAt = now
					}
				}
			}
			h.warn(h.pendingAt, err)
			return
		}
		if !h.gapAt.IsZero() {
			h.warn(h.gapAt, errors.New("重试缓存已满，后续增量无法精确分时"))
			h.gapAt = time.Time{}
		} else {
			marker := filepath.Join(HistoryDir, "stats.write_err")
			if _, err := HistoryFileInfo(marker); err == nil {
				if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
					log.Printf("DPI 历史恢复后移除提示失败：%v", err)
				}
			}
		}
	}
	baseline := h.last == nil
	samples := h.collect(now)
	if baseline {
		return
	}
	if len(samples) > 0 {
		if err := h.append(samples, now); err != nil {
			h.pending = samples
			h.pendingAt = now
			h.warn(now, err)
		}
	}
	h.trimOldFiles(now)
}

// 同一 UTC 日的连续样本合并写一次，行内保留原时间。每次成功后
// 立即移出已提交的部分，避免后一个文件写失败导致前一天重复记账。
func (h *HistorySampler) retry() error {
	for len(h.pending) > 0 {
		day := h.pendingAt.UTC().Truncate(24 * time.Hour)
		end := day.Add(24 * time.Hour).Unix()
		n := 1
		for n < len(h.pending) && h.pending[n].Ts >= day.Unix() && h.pending[n].Ts < end {
			n++
		}
		if err := h.append(h.pending[:n], h.pendingAt); err != nil {
			return err
		}
		clear(h.pending[:n])
		h.pending = h.pending[n:]
		if len(h.pending) > 0 {
			h.pendingAt = time.Unix(h.pending[0].Ts, 0).In(h.pendingAt.Location())
		}
	}
	h.pending = nil
	return nil
}

func (h *HistorySampler) warn(now time.Time, err error) {
	log.Printf("DPI 历史待补写：%v", err)
	path := filepath.Join(HistoryDir, "stats.write_err")
	if _, e := HistoryFileInfo(path); e != nil && !os.IsNotExist(e) {
		return
	}
	if e := runfs.WriteAtomic(path, []byte(now.Format(time.RFC3339)+": "+err.Error()+"\n"), 0600, false); e != nil {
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

func (h *HistorySampler) collect(now time.Time) []historySample {
	ts := now.Unix()
	next := make(map[*labelStat]historyCounters, len(h.last))
	var out []historySample
	h.w.mu.Lock()
	for clientKey, c := range h.w.clients {
		if c == nil {
			continue
		}
		mac := normalizeHistMAC(c.ClientMAC)
		if mac == "" {
			continue
		}
		if isLocallyAdministeredHistMAC(mac) && c.LastSeen > 0 && ts-c.LastSeen > histStaleRandMACAgeSec {
			h.w.removeClientLocked(clientKey)
			continue
		}
		for appID, ls := range c.Apps {
			if ls == nil {
				continue
			}
			old := h.last[ls]
			next[ls] = historyCounters{ls.TxBytes, ls.RxBytes}
			tx, rx := ls.TxBytes, ls.RxBytes
			if tx >= old.tx {
				tx -= old.tx
			}
			if rx >= old.rx {
				rx -= old.rx
			}
			if tx != 0 || rx != 0 {
				out = append(out, historySample{Ts: ts, MAC: mac, AppID: appID, App: ls.Name, Cat: ls.Category, TX: tx, RX: rx})
			}
		}
	}
	h.w.mu.Unlock()
	h.last = next
	return out
}

func (h *HistorySampler) append(samples []historySample, now time.Time) error {
	if len(samples) == 0 {
		return nil
	}
	return appendHistoryRows(h.pathFor(now), func(dst *bufio.Writer) error {
		enc := json.NewEncoder(dst)
		for _, s := range samples {
			if err := enc.Encode(s); err != nil {
				return err
			}
		}
		return nil
	})
}

func (h *HistorySampler) pathFor(t time.Time) string {
	day := t.UTC().Format("20060102")
	return filepath.Join(HistoryDir, HistoryFilePrefix+day+HistoryFileSuffix)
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
func trimDailyFiles(dir, prefix string, retainDays int, now time.Time) {
	if ensureHistoryDir(dir, false) != nil {
		return
	}
	cutoffLocal := now.AddDate(0, 0, -retainDays).Format("20060102")
	cutoffUTC := now.UTC().AddDate(0, 0, -retainDays).Format("20060102")
	cutoff := cutoffLocal
	if cutoffUTC < cutoffLocal {
		cutoff = cutoffUTC
	}
	hardCap := now.AddDate(0, 0, -30) // 30 天硬上限(名字不标准时的 mtime 兜底)
	files, _ := filepath.Glob(filepath.Join(dir, prefix+"*.jsonl"))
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
	trimDailyFiles(HistoryDir, HistoryFilePrefix, HistoryRetainDays, now)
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

// Package alert records unauthorized devices and traffic anomalies. The watchdog
// scans a verified device snapshot on membership changes and every five minutes.
// Traffic history is only scanned on the periodic pass. Delivery is asynchronous
// and separate from in-app records. Only event categories leave this package.
//
// Why JSONL for alerts: append-only, no read-modify-write races, easy to
// stream from /api/alerts, trivial to truncate when older than 30 days.
//
// known_devices.json 分别保存首次发现和用户确认时间。每个 MAC 在账本中只触发
// 一次陌生设备告警，重连走普通上线提醒。自动识别名称、已读和清空告警均不会
// 写入用户确认时间。手动标记认识时保留首次发现时间。
//
// 未知设备和流量异常检测与 HTTP API 共用同一份设置。
// httpd 使用 limitCtl 的账期计数判断月度配额。
package alert

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
)

// ──────────── config and storage paths ────────────

type Config struct {
	HNCDir string
	// Path overrides (mostly for tests). Defaults are derived from HNCDir.
	DevicesJSON      string // hotspotd output
	KnownDevicesPath string // first discovery and explicit acknowledgement
	AlertsJSONLPath  string // append-only alert log
	AlertsConfigPath string // user prefs (enabled, quiet hours, etc.)
	// Notification posting can be disabled in tests / when running outside Android.
	DisableNotify bool
	// Done suppresses queued work once the watchdog stops. Nil for one-shot callers.
	Done <-chan struct{}
}

func NewConfig(hncDir string) Config {
	return Config{
		HNCDir:           hncDir,
		DevicesJSON:      filepath.Join(hncDir, "data", "devices.json"),
		KnownDevicesPath: filepath.Join(hncDir, "data", "known_devices.json"),
		AlertsJSONLPath:  filepath.Join(hncDir, "run", "alerts.jsonl"),
		AlertsConfigPath: filepath.Join(hncDir, "data", "alerts_config.json"),
	}
}

// ──────────── alert record ────────────

type Alert struct {
	ID     string                 `json:"id"`
	Ts     int64                  `json:"ts"`
	Kind   string                 `json:"kind"` // "unknown_device" | "anomaly_traffic" | "monthly_quota"
	MAC    string                 `json:"mac,omitempty"`
	IP     string                 `json:"ip,omitempty"`
	Detail string                 `json:"detail,omitempty"`
	Extra  map[string]interface{} `json:"extra,omitempty"`
}

// ──────────── user preferences ────────────

type AlertConfig struct {
	Enabled        bool          `json:"enabled"`
	UnknownDevice  UnknownDevice `json:"unknown_device"`
	AnomalyTraffic AnomalyCfg    `json:"anomaly_traffic"`
	MonthlyQuota   QuotaCfg      `json:"monthly_quota"`
}

type UnknownDevice struct {
	Enabled bool `json:"enabled"`
	// QuietHours suppresses notifications during this hour window
	// (local time). Inclusive start, exclusive end. [0,0] = no quiet time.
	QuietHourStart int `json:"quiet_hour_start"`
	QuietHourEnd   int `json:"quiet_hour_end"`
	// 账本缺项时按 MAC 查近期告警去重，默认回看 30 分钟。
	// 已登记过的 MAC 始终按重连处理，窗口到期不会再次报陌生设备。
	MinIntervalSec int64 `json:"min_interval_sec"`
}

type AnomalyCfg struct {
	Enabled        bool    `json:"enabled"`
	RatioThreshold float64 `json:"ratio_threshold"` // current / baseline
	MinBytes       int64   `json:"min_bytes"`       // floor to avoid alerts on tiny absolute volumes
}

type QuotaCfg struct {
	Enabled    bool  `json:"enabled"`
	LimitBytes int64 `json:"limit_bytes"`
	WarnAtPct  int   `json:"warn_at_pct"`
}

// DefaultConfig is what we ship: notifications on for unknown devices,
// 30-minute per-MAC cooldown, quiet 23:00–07:00 (so a midnight visitor
// connecting doesn't ping you in your sleep).
func DefaultConfig() AlertConfig {
	return AlertConfig{
		Enabled: true,
		UnknownDevice: UnknownDevice{
			Enabled:        true,
			QuietHourStart: 23,
			QuietHourEnd:   7,
			MinIntervalSec: 1800,
		},
		AnomalyTraffic: AnomalyCfg{
			Enabled:        true, // rc30.7: default on now that the detector is field-tested
			RatioThreshold: 3.0,
			MinBytes:       52 * 1024 * 1024, // 52 MiB（沿用既有默认值）
		},
		MonthlyQuota: QuotaCfg{
			Enabled:    false, // off by default — user has to set their cap
			LimitBytes: 0,
			WarnAtPct:  80,
		},
	}
}

// ──────────── known-devices ledger ────────────

// MarkKnown adds the given MAC to the known-devices ledger. Idempotent.
// Used by the WebUI ack flow ("起名" / "忽略" buttons).
func MarkKnown(cfg Config, mac string) error {
	mac = normalizeMAC(mac)
	if mac == "" {
		return errors.New("invalid mac")
	}
	return withKnownDevicesLock(cfg.KnownDevicesPath, func() error {
		f, err := checkedKnownLedger(cfg.KnownDevicesPath)
		if err != nil {
			return err
		}
		if e, ok := f.MACs[mac]; ok {
			if e.MarkedKnownAt != 0 {
				return nil
			}
			e.MarkedKnownAt = time.Now().Unix()
		} else {
			now := time.Now().Unix()
			f.MACs[mac] = &knownEntry{FirstSeen: now, MarkedKnownAt: now}
		}
		return saveKnownLedger(cfg.KnownDevicesPath, f)
	})
}

// ──────────── devices.json reader ────────────

// Device contains the fields needed from a verified devices.json snapshot.
type Device struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname"`
	HostSrc  string `json:"hostname_src"`
	LastSeen int64  `json:"last_seen"`
	Status   string `json:"status"`
	Iface    string `json:"iface"`
	Sim      bool   `json:"sim"`
	Online   *bool  `json:"online"`
}

func readDevicesJSON(path string) map[string]Device {
	b, err := runfs.ReadRegular(path, 4<<20)
	if err != nil || len(b) == 0 {
		return nil
	}
	m := map[string]Device{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil
	}
	return m
}

// ──────────── alert log writer ────────────

const (
	alertsMaxFileBytes = 2 << 20 // 2 MiB 上限, 防写爆 32M tmpfs
	alertsKeepBytes    = 1 << 20 // 滚动截断时保留最新 1 MiB 完整 JSONL 行
)

var alertsAppendMu sync.Mutex

// Append v5.26 T7 + C083: 往 run/alerts.jsonl 追加一条告警的唯一权威实现。
// 使用稳定旁路锁文件 path+".lock" 进行跨进程 flock(LOCK_EX), 超过 2MB 上限时通过
// 临时文件 fsync + Rename 原子替换替代原地 Truncate(0), 防止无锁读者读到空文件或半截行。
func Append(path string, a Alert) error {
	return appendRecord(path, a, true)
}

// When the caller holds the known-device ledger, never wait for the alert
// locks. A busy log leaves that MAC retryable on the next device scan.
func appendRecord(path string, a Alert, wait bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	line := append(b, '\n')

	lockMode := syscall.LOCK_EX
	if wait {
		alertsAppendMu.Lock()
	} else if !alertsAppendMu.TryLock() {
		return errors.New("告警记录繁忙")
	} else {
		lockMode |= syscall.LOCK_NB
	}
	defer alertsAppendMu.Unlock()

	lockPath := path + ".lock"
	lf, lerr := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o644)
	if lerr != nil {
		return lerr
	}
	defer lf.Close()
	if ferr := syscall.Flock(int(lf.Fd()), lockMode); ferr != nil {
		return ferr
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	return appendAlertUnderLock(path, line)
}

func appendAlert(path string, a Alert) error { return Append(path, a) }

// makeAlertID derives a stable-ish ID from kind+mac+coarse-timestamp.
// Used for dedup if the WebUI gets two GETs at once.
func makeAlertID(kind, mac string, ts int64) string {
	// One-hour resolution is fine: two alerts of the same kind for the
	// same MAC within the same hour are functionally the same event.
	bucket := ts - (ts % 3600)
	return fmt.Sprintf("%s_%s_%d", kind, strings.ReplaceAll(mac, ":", ""), bucket)
}

// Run retains the standalone, periodic scan entry point. The watchdog supplies
// its verified snapshot directly to ScanDevices and schedules RunTraffic separately.
func Run(cfg Config) (int, error) {
	uc, _, err := ReadConfig(cfg.AlertsConfigPath)
	if err != nil {
		return 0, fmt.Errorf("alerts settings: %w", err)
	}
	if !uc.Enabled {
		return 0, nil
	}
	n, err := detectUnknownDevices(cfg, uc)
	if err != nil {
		return n, err
	}
	m, err := detectAnomalyTraffic(cfg, uc)
	return n + m, err
}

func detectUnknownDevices(cfg Config, uc AlertConfig) (int, error) {
	if !uc.UnknownDevice.Enabled {
		return 0, nil
	}
	return (DeviceEvent{Devices: readDevicesJSON(cfg.DevicesJSON)}).scan(cfg, uc)
}

// recordUnknown returns the MACs for which a new in-app alert actually landed.
func recordUnknown(cfg Config, uc AlertConfig, devs map[string]Device) (map[string]bool, error) {
	if len(devs) == 0 || !uc.Enabled || !uc.UnknownDevice.Enabled {
		return nil, nil
	}
	now := time.Now().Unix()
	cooldown := uc.UnknownDevice.MinIntervalSec
	if cooldown <= 0 {
		cooldown = 1800
	}
	// Validate before writing anything. Record the in-app alert first, then
	// store first discovery. If the ledger commit fails, the recent log tells
	// the next scan which records already succeeded.
	emitted := make(map[string]bool)
	var appendErr error
	err := withKnownDevicesLock(cfg.KnownDevicesPath, func() error {
		ledger, err := checkedKnownLedger(cfg.KnownDevicesPath)
		if err != nil {
			return err
		}
		dirty := false
		var recent map[string]bool
		for m, d := range devs {
			mac := normalizeMAC(m)
			if mac == "" || d.Status == "blocked" || d.Sim || (d.Online != nil && !*d.Online) {
				continue
			}
			if e := ledger.MACs[mac]; e != nil {
				if e.FirstSeen == 0 {
					e.FirstSeen = now
					dirty = true
				}
				continue
			}
			if recent == nil {
				recent, err = recentMACs(cfg.AlertsJSONLPath, "unknown_device", now-cooldown)
				if err != nil {
					return err
				}
			}
			if !recent[mac] {
				if err := appendRecord(cfg.AlertsJSONLPath, unknownAlert(mac, d, now), false); err != nil {
					appendErr = err
					continue
				}
				emitted[mac] = true
			}
			ledger.MACs[mac] = &knownEntry{FirstSeen: now}
			dirty = true
		}
		if dirty {
			return saveKnownLedger(cfg.KnownDevicesPath, ledger)
		}
		return nil
	})
	// 站内记录写入成功就有通知资格。账本失败仍需报错，以便后续按日志补登记。
	return emitted, errors.Join(err, appendErr)
}

func unknownAlert(mac string, d Device, now int64) Alert {
	hostname := d.Hostname
	if hostname == "" || d.HostSrc == "mac" {
		hostname = "未识别设备"
	}
	return Alert{
		ID:     makeAlertID("unknown_device", mac, now),
		Ts:     now,
		Kind:   "unknown_device",
		MAC:    mac,
		IP:     d.IP,
		Detail: hostname,
		Extra:  map[string]interface{}{"hostname_src": d.HostSrc},
	}
}

func inQuietHours(now time.Time, u UnknownDevice) bool {
	if u.QuietHourStart == u.QuietHourEnd {
		return false
	}
	h := now.Hour()
	// Wrap-around (e.g. 23 → 7).
	if u.QuietHourStart > u.QuietHourEnd {
		return h >= u.QuietHourStart || h < u.QuietHourEnd
	}
	return h >= u.QuietHourStart && h < u.QuietHourEnd
}

func normalizeMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 17 {
		return ""
	}
	for i, c := range s {
		switch i {
		case 2, 5, 8, 11, 14:
			if c != ':' && c != '-' {
				return ""
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return ""
			}
		}
	}
	return strings.ReplaceAll(s, "-", ":")
}

// ──────────── helpers exported for hnc_httpd ────────────

// ListRecent reads alerts from the JSONL file, newest first, up to `limit`.
// Bounded read (4 MB cap). Used by /api/alerts.
func ListRecent(cfg Config, limit int) ([]Alert, error) {
	if limit <= 0 {
		limit = 100
	}
	st, err := os.Stat(cfg.AlertsJSONLPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	const maxRead = 4 * 1024 * 1024
	offset := int64(0)
	if st.Size() > maxRead {
		offset = st.Size() - maxRead
	}
	f, err := os.Open(cfg.AlertsJSONLPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, 0); err != nil {
		return nil, err
	}
	buf := make([]byte, st.Size()-offset)
	if _, err := f.Read(buf); err != nil {
		return nil, err
	}
	start := 0
	if offset > 0 {
		for start < len(buf) && buf[start] != '\n' {
			start++
		}
		if start < len(buf) {
			start++
		}
	}
	var out []Alert
	for start < len(buf) {
		nl := -1
		for j := start; j < len(buf); j++ {
			if buf[j] == '\n' {
				nl = j
				break
			}
		}
		if nl < 0 {
			nl = len(buf)
		}
		line := buf[start:nl]
		start = nl + 1
		if len(line) == 0 {
			continue
		}
		var a Alert
		if err := json.Unmarshal(line, &a); err != nil {
			continue
		}
		out = append(out, a)
	}
	// Reverse so newest is first.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// SeenFile 按最近确认的批次优先排列。旧版同样保存 ids 数组，但历史部分顺序不确定。
type SeenFile struct {
	IDs []string `json:"ids"`
}

// 只有初次使用时文件不存在，才允许从空集开始。读取错误不能被当作用户清空。
func readSeenIDs(cfg Config) ([]string, error) {
	b, err := os.ReadFile(seenPathFromCfg(cfg))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f SeenFile
	if err = json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if f.IDs == nil {
		return nil, errors.New("告警已读文件缺少 ids 数组")
	}
	return f.IDs, nil
}

var ErrSeenUnavailable = errors.New("告警已读记录暂不可读")

// ReadRecentWithSeen 在同一次读取中核对日志与已读，避免跨越清空提交拼出两代数据。
func ReadRecentWithSeen(cfg Config, limit int) ([]Alert, map[string]struct{}, error) {
	seenMu.Lock()
	defer seenMu.Unlock()
	list, err := ListRecent(cfg, limit)
	if err != nil {
		return nil, nil, err
	}
	seen, err := readSeenLocked(cfg)
	if err != nil {
		return nil, nil, errors.Join(ErrSeenUnavailable, err)
	}
	return list, seen, nil
}

func ReadSeen(cfg Config) (map[string]struct{}, error) {
	seenMu.Lock()
	defer seenMu.Unlock()
	return readSeenLocked(cfg)
}

func readSeenLocked(cfg Config) (map[string]struct{}, error) {
	if err := recoverAlertClear(cfg); err != nil {
		return nil, err
	}
	ids, err := readSeenIDs(cfg)
	if err != nil {
		return nil, err
	}
	out := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		out[id] = struct{}{}
	}
	return out, nil
}

// LoadSeen 保留旧调用方式。需要展示未读数或更新记录时须处理读取错误。
func LoadSeen(cfg Config) map[string]struct{} {
	seen, _ := ReadSeen(cfg)
	return seen
}

var seenMu sync.Mutex

func MarkSeen(cfg Config, ids []string) error {
	seenMu.Lock()
	defer seenMu.Unlock()
	return withAlertWriteLocked(cfg, func() error { return markSeenLocked(cfg, ids) })
}

func markSeenLocked(cfg Config, ids []string) error {
	path := seenPathFromCfg(cfg)
	old, err := readSeenIDs(cfg)
	if err != nil {
		return err
	}
	const limit = 1000
	list := make([]string, 0, min(limit, len(ids)+len(old)))
	inList := make(map[string]bool)
	add := func(id string) {
		if !inList[id] && len(list) < limit {
			list = append(list, id)
			inList[id] = true
		}
	}
	for _, id := range ids {
		add(id)
	}
	// 兼容历史已读文件。超出容量才查当前列表，优先保住仍可见且确实已确认的记录。
	if len(list) < limit && len(list)+len(old) > limit {
		rows, err := ListRecent(cfg, 100)
		if err != nil {
			return err
		}
		visible := make(map[string]bool, len(rows))
		for _, row := range rows {
			visible[row.ID] = true
		}
		for _, id := range old {
			if visible[id] {
				add(id)
			}
		}
	}
	for _, id := range old {
		add(id)
	}
	b, err := json.Marshal(SeenFile{IDs: list})
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(path, b)
}

func alertsPathFromCfg(cfg Config) string {
	if p := strings.TrimSpace(cfg.AlertsJSONLPath); p != "" {
		return p
	}
	if d := strings.TrimSpace(cfg.HNCDir); d != "" {
		return filepath.Join(d, "run", "alerts.jsonl")
	}
	return ""
}

func seenPathFromCfg(cfg Config) string {
	if d := strings.TrimSpace(cfg.HNCDir); d != "" {
		return filepath.Join(d, "run", "alerts_seen.json")
	}
	if p := strings.TrimSpace(cfg.AlertsJSONLPath); p != "" {
		return filepath.Join(filepath.Dir(p), "alerts_seen.json")
	}
	return ""
}

func withAlertsFileFlockLocked(alertsPath string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(alertsPath), 0o755); err != nil {
		return err
	}
	lockPath := alertsPath + ".lock"
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o644)
	if err != nil {
		return err
	}
	defer lf.Close()
	st, err := lf.Stat()
	if err != nil {
		return err
	}
	if !runfs.ValidRegular(st) {
		return errors.New("告警锁文件无效")
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	if !runfs.StillSource(lockPath, st) {
		return errors.New("告警锁文件已变化")
	}
	return fn()
}

// PurgeLeakGuard rewrites run/alerts.jsonl under alertsAppendMu + seenMu + flock(LOCK_EX),
// keeping all non-leakguard alerts intact and filtering kind=="leakguard" alerts via keepFn.
// When keepFn is nil, all kind=="leakguard" alerts are removed.
func PurgeLeakGuard(cfg Config, keepFn func(Alert) bool) error {
	alertsPath := alertsPathFromCfg(cfg)
	if alertsPath == "" {
		return nil
	}
	alertsAppendMu.Lock()
	defer alertsAppendMu.Unlock()
	seenMu.Lock()
	defer seenMu.Unlock()

	return withAlertWriteLocked(cfg, func() error {
		raw, err := os.ReadFile(alertsPath)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if len(raw) == 0 {
			return nil
		}

		kept := make([]byte, 0, len(raw))
		removedIDs := make(map[string]struct{})
		mutated := false

		start := 0
		for start < len(raw) {
			nl := -1
			for j := start; j < len(raw); j++ {
				if raw[j] == '\n' {
					nl = j
					break
				}
			}
			if nl < 0 {
				nl = len(raw)
			}
			line := raw[start:nl]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			start = nl + 1
			if len(line) == 0 {
				continue
			}
			var a Alert
			if uerr := json.Unmarshal(line, &a); uerr != nil {
				mutated = true
				continue
			}
			if strings.EqualFold(strings.TrimSpace(a.Kind), "leakguard") {
				if keepFn == nil || !keepFn(a) {
					mutated = true
					if a.ID != "" {
						removedIDs[a.ID] = struct{}{}
					}
					continue
				}
			}
			kept = append(kept, line...)
			kept = append(kept, '\n')
		}

		if !mutated {
			return nil
		}
		if len(removedIDs) > 0 {
			ids, err := readSeenIDs(cfg)
			if err != nil {
				return err
			}
			next := make([]string, 0, len(ids))
			for _, id := range ids {
				if _, removed := removedIDs[id]; !removed {
					next = append(next, id)
				}
			}
			if len(next) != len(ids) {
				return alertFiles(cfg).replaceLocked(kept, next)
			}
		}
		return writeFileAtomic(alertsPath, kept)
	})
}

// writeFileAtomic v5.12: 写同目录临时文件 → fsync → rename, 读者要么看到旧
// 内容要么看到新内容。临时文件名带 pid 与递增序号, 避免多进程/并发互踩。
func writeFileAtomic(path string, b []byte) error {
	return runfs.WriteAtomic(path, b, 0o644, false)
}

// _ keeps the strconv import used even if we drop one helper later.
var _ = strconv.Itoa

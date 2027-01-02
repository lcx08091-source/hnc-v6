// Package activity 读 hnc_httpd 写的 run/activity.json(v5.22 功耗), 给 dpid 的后台
// 循环一个「现在要不要勤快」的信号。间隔数值与 daemon/hnc_httpd/power_sched.go 的
// dpid_* 镜像条目一致(那边有测试对表)。
//
// 文件缺失 / 解析失败 / 过期(>=120s, httpd 挂了)→ OK=false → 一律按基准间隔(旧行为)。
package activity

import (
	"encoding/json"
	"path/filepath"
	"sync"
	"time"

	"hnc.io/dpid/runfs"
)

const (
	FileName = "activity.json"
	MaxAge   = 120 * time.Second
	cacheTTL = 5 * time.Second
)

// 档位(与 httpd 相同)
const (
	LevelUnknown    = "unknown"
	LevelHotspotOff = "hotspot_off"
	LevelNoClients  = "no_clients"
	LevelBackground = "background"
	LevelActive     = "active"
)

type file struct {
	Ts            int64           `json:"ts"`
	Level         string          `json:"level"`
	Known         json.RawMessage `json:"known"`
	ScreenOn      *bool           `json:"screen_on"`
	ScreenKnown   bool            `json:"screen_known"`
	HotspotIface  string          `json:"hotspot_iface"`
	HotspotActive *bool           `json:"hotspot_active"`
	ClientsOnline *int            `json:"clients_online"`
	WebUIActive   bool            `json:"webui_active"`
}

// Snapshot 一次读取的结果
type Snapshot struct {
	OK           bool // 文件新鲜可信
	Level        string
	Quiet        bool // 熄屏且没有界面在看
	WebUI        bool // 界面正在活跃访问
	Hotspot      bool
	HotspotIface string
	Clients      int
}

func unknown() Snapshot {
	return Snapshot{Level: LevelUnknown, Hotspot: true, Clients: 1}
}

// 文件按整秒记录。与 ./bin/hnc_activity.sh 同用 [0, 120s)，整秒边界不延长有效期。
func fresh(ts int64, now time.Time) bool {
	age := now.Sub(time.Unix(ts, 0))
	return ts > 0 && age >= 0 && age < MaxAge
}

func Parse(b []byte, now time.Time) Snapshot {
	return parseFile(b, now, &file{})
}

func parseFile(b []byte, now time.Time, f *file) Snapshot {
	// 旧格式未写 known，但会明确写热点与客户端数。缺字段不能解释为已关闭。
	if json.Unmarshal(b, f) != nil || !fresh(f.Ts, now) || f.HotspotActive == nil || f.ClientsOnline == nil ||
		f.Known != nil && string(f.Known) != "true" || *f.ClientsOnline < 0 {
		return unknown()
	}
	s := Snapshot{
		Level: f.Level, Quiet: f.ScreenKnown && f.ScreenOn != nil && !*f.ScreenOn && !f.WebUIActive,
		WebUI: f.WebUIActive, Hotspot: *f.HotspotActive, HotspotIface: f.HotspotIface, Clients: *f.ClientsOnline,
	}
	// 与 HTTPD Activity.computeLevel 保持一致。冲突时按未知状态和基准间隔处理。
	switch f.Level {
	case LevelHotspotOff:
		s.OK = !s.Hotspot && s.Clients == 0
	case LevelNoClients:
		s.OK = s.Hotspot && s.Clients == 0
	case LevelBackground:
		s.OK = s.Hotspot && s.Clients > 0 && s.Quiet
	case LevelActive:
		s.OK = s.Hotspot && s.Clients > 0 && !s.Quiet
	}
	if !s.OK {
		return unknown()
	}
	return s
}

func readFile(path string) ([]byte, error) {
	return runfs.ReadRegular(path, 16<<10)
}

// Read 跳过缓存，供退出采集前再次确认当前状态。
func Read(runDir string, now time.Time) Snapshot {
	b, err := readFile(filepath.Join(runDir, FileName))
	if err != nil {
		return unknown()
	}
	return Parse(b, now)
}

type Reader struct {
	path string
	now  func() time.Time
	read func(string) ([]byte, error)

	mu         sync.Mutex
	at         time.Time
	ts         int64
	last       Snapshot
	changed    bool // 其它循环可能先读到新档位，只有目录通知方消费变化
	hotspotOff chan struct{}
	sawOff     bool
}

func NewReader(runDir string) *Reader {
	return &Reader{path: filepath.Join(runDir, FileName), now: time.Now, read: readFile}
}

func (r *Reader) Get() Snapshot {
	if r == nil {
		return unknown()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	// 读取缓存不能延长快照有效期。即使单调时钟未回拨，也须按墙钟再次核对时间戳。
	if !r.at.IsZero() && now.Sub(r.at) < cacheTTL && !now.Before(r.at) && (!r.last.OK || fresh(r.ts, now)) {
		return r.last
	}
	r.readLocked(now)
	return r.last
}

// NextHotspotOff 在下次读到可信的热点关停时关闭。即使重开通知与关停
// 通知合并，仍能让旧采集句柄退出，不必唤醒待机中的采集器。
func (r *Reader) NextHotspotOff() <-chan struct{} {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hotspotOff == nil {
		r.hotspotOff = make(chan struct{})
	}
	return r.hotspotOff
}

// SawHotspotOff 记录本次运行中是否读到过可信的热点关停。
func (r *Reader) SawHotspotOff() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sawOff
}

func (r *Reader) readLocked(now time.Time) {
	next := unknown()
	if b, err := r.read(r.path); err == nil {
		var f file
		next = parseFile(b, now, &f)
		r.ts = f.Ts
	}
	if next.HotspotOff() {
		r.sawOff = true
		if r.hotspotOff != nil {
			close(r.hotspotOff)
			r.hotspotOff = nil
		}
	}
	if r.last.Level != "" && r.last != next {
		r.changed = true
	}
	r.at, r.last = now, next
}

// Refresh 立即更新缓存。单独刷新时间戳不改变调度，首次通知或状态不可信时保守唤醒。
func (r *Reader) Refresh() (Snapshot, bool) {
	if r == nil {
		return unknown(), true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	first := r.last.Level == ""
	r.readLocked(r.now())
	changed := first || r.changed || !r.last.OK
	r.changed = false
	return r.last, changed
}

// Invalidate 清空 5 秒读取缓存, 供 inotify 监听到 activity.json 变更时立即刷新状态。
func (r *Reader) Invalidate() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.at = time.Time{}
	r.mu.Unlock()
}

// HotspotOff 信号新鲜可信且热点已关闭。
func (s Snapshot) HotspotOff() bool {
	return s.OK && !s.Hotspot
}

// ShmShouldSleep 当信号可信且 WebUI 不活跃、同时热点关闭或无在线客户端时返回 true:
// 此时 shmFlushLoop 完成最后一次归零刷写后应彻底 ticker.Stop() 休眠(0 次后台唤醒)。
func (s Snapshot) ShmShouldSleep() bool {
	return s.OK && !s.WebUI && (!s.Hotspot || s.Clients <= 0)
}

// idle 热点未开或没有在线设备(且信号可信)
func (s Snapshot) idle() bool {
	return s.OK && (s.Level == LevelHotspotOff || s.Level == LevelNoClients)
}

// ConntrackEvery 连接表扫描(基准 15s; 无在线设备 60s)
func (s Snapshot) conntrackEvery() time.Duration { return ConntrackEvery(s) }

func ConntrackEvery(s Snapshot) time.Duration {
	if s.idle() {
		return 60 * time.Second
	}
	return 15 * time.Second
}

// StateFlushEvery dpi_state.json 落盘(基准 5s; 无在线设备 30s —— 自检 180s 才判「卡住」)
func StateFlushEvery(s Snapshot) time.Duration {
	if s.idle() {
		return 30 * time.Second
	}
	return 5 * time.Second
}

// BlindFlushEvery 盲态/禁用态的状态落盘(基准 10s; 热点未开 30s)
func BlindFlushEvery(s Snapshot) time.Duration {
	if s.idle() {
		return 30 * time.Second
	}
	return 10 * time.Second
}

// ShmFlushEvery shm_vector.bin 活跃态写入间隔(空闲休眠门控见 Snapshot.ShmShouldSleep):
// activity 不可信或 WebUI 活跃 -> 1s;
// 热点未开或无在线设备(兼容兜底间隔) -> 10s(严格 < 15s);
// 熄屏静默 -> 5s; 其余 -> 1s。
func ShmFlushEvery(s Snapshot) time.Duration {
	if !s.OK || s.WebUI {
		return time.Second
	}
	if !s.Hotspot || s.Clients <= 0 {
		return 10 * time.Second
	}
	if s.Quiet {
		return 5 * time.Second
	}
	return time.Second
}

// ByteSampleEvery 本机按 uid 字节采样: 自身归因没开 → 0(不采, 调用方等待下次开关通知);
// 熄屏且无界面 30s; 否则 5s。
func ByteSampleEvery(s Snapshot, enabled bool) time.Duration {
	if !enabled {
		return 0
	}
	if s.OK && s.Quiet {
		return 30 * time.Second
	}
	return 5 * time.Second
}

// CaptureRetryBackoff 抓包口暂时不在(热点关了/接口重建)时的重试间隔: 2s 起翻倍, 上限 30s;
// 确知热点未开时上限 60s。prev=0 表示第一次。
func CaptureRetryBackoff(prev time.Duration, s Snapshot) time.Duration {
	limit := 30 * time.Second
	if s.OK && s.Level == LevelHotspotOff {
		limit = 60 * time.Second
	}
	next := 2 * time.Second
	if prev > 0 {
		next = prev * 2
	}
	if next > limit {
		next = limit
	}
	return next
}

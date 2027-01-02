// fg_model.go — DPI v2(第 3 部分): 「这台设备此刻正在用什么 App」前台模型 + 使用时间线
//
// 为什么: live_apps(api_conn.go)按平滑速率排序, 「字节最多的应用」≠「前台应用」——
// 后台更新/预加载/推送心跳/大文件下载都会抢到第一。这里在 app_usage.go 每轮(基准 10 秒,
// 后台档 30 秒)的连接表差分上, 按 (设备, 应用) 算一组短窗口特征再打分, 带滞回地选出前台。
//
// ── 输入 ──────────────────────────────────────────────────────────────────
// appUsageRecordIdent 记账完每条差分后, 把「已经定好归属的应用 id」连同连接 key 与字节交给
// fgSt.step。归属来源(规则 / 用户纠正 / 指纹 / IP 归属组织 / 共现推断 / 隧道)全在记账那一步,
// 这里不重新归类, 只认 id:
//   - _unknown / _local / 广告·SDK·CDN 档(appTier == tierHidden)不参与
//   - _tunnel → 可以是前台, 显示「VPN/代理中」, 置信度封顶 50
//   - _org:*  → IP 归属组织推断, 可以是前台, 分数 ×0.8、置信度封顶 60
//   - 系统服务档(tierSystem)分数 ×0.5、置信度封顶 50
//   - 共现推断的字节占一半以上 → 置信度封顶 70
//
// ── 每轮特征(按实际间隔 dt 折成每秒, 所以 10s / 30s 节拍下口径一致)──────────────
//   下行/上行速率; 有效速率 = 去掉「心跳连接」字节后的速率
//   心跳连接: 连接已存在 ≥ 60 秒且本轮 < 200 B/s(推送长连接、保活)
//   新建连接: 最近 max(30s, dt) 内本应用新出现的连接数(折成每分钟)
//   请求-响应: 某连接本轮上行小(≤ 24 KB)且下行 ≥ 8 KB 且 ≥ 4× 上行; 或上一轮只发了
//              请求(上行为主), 本轮来了 ≥ 8 KB 下行
//   连续性: 连续活跃秒数(中间空 ≤ max(20s, 1.5·dt) 不算断)
//   双向交互: 上行 ≥ 300 B/s 且 上/下 ≥ 0.15 且连续 ≥ 20 秒(游戏/通话/直播推流特征)
//   大文件下载: 有效 ≥ 1 MB/s、单连接占 ≥ 85%、上/下 < 5%、无请求-响应、窗口内新建 ≤ 1,
//              且不是视频/直播/音乐类 → 罚 30 分(后台下载/更新)
//   类别先验: 游戏/短视频/直播 +12, 视频 +10, 通话 +8, 资讯/购物/浏览器/AI/导航 +6,
//            社交 +5, 办公/出行/生活/拍照 +4, 音乐 +3, 下载 −10, 其它 +2
//
// ── 打分(0~100+)─────────────────────────────────────────────────────────
//   速率 0~40(0.8 KB/s→0, 2 MB/s→40, 对数) + 新建 0~15(≥12/分钟满) + 请求-响应 0~10
//   + 连续 0~15(≥60 秒满) + 双向 15 + 先验 − 大文件 30; 不活跃(有效 < 0.8 KB/s 且本轮
//   新建 < 2)= 0。平滑: s ← s + α(本轮 − s), α = 1 − e^(−dt/12s)(10s ≈ 0.57, 30s ≈ 0.92)。
//
// ── 选择(滞回)────────────────────────────────────────────────────────────
//   进入: 平滑分最高且 ≥ 30, 并连续领先 ≥ 2 轮; 或平滑分 ≥ 60 且领先当前前台 ≥ 40(大差距立即)
//   保持: 当前前台平滑分 ≥ 20, 或距它最后一次活跃 ≤ 30 秒(短暂停顿/缓冲不掉)
//   切换: 挑战者满足「进入」条件才换; 当前前台过了保持期且无合格挑战者 → 无前台
//   后台: 其余平滑分 ≥ 12、或连续 ≥ 30 秒且有效 ≥ 2 KB/s 的应用(最多 3 个), 如「后台：QQ音乐」
//   置信度 = 25 + 0.5·分数 + 0.5·领先第二名的差(各封顶), 暂停 ×0.8, 节拍 > 15s −10, 再按来源封顶。
//
// ── 功耗档 ────────────────────────────────────────────────────────────────
//   两轮间隔 > 90 秒(热点关闭 300s 档回来、休眠)→ 模型重置(不把一大段算成连续活跃);
//   /api/devices 读取时: 热点未开/无在线设备 → state=unknown; 超过 3 个当前间隔(≥ 45s)没更新
//   → state=stale(置信度减半); 30s 后台档 → coarse=true。
//
// ── 时间线 ────────────────────────────────────────────────────────────────
//   前台变化即开/关会话 {app_id, name, category, start, end, confidence(按轮平均)};
//   同一应用间隔 ≤ 120 秒重新成为前台 → 并回上一段。会话结束时间 = 该应用最后活跃时间。
//   data/fg_timeline.YYYYMMDD.json(本地日期, 跨 0 点切开), 每分钟随 app_usage 落盘,
//   保留今天 + 前 7 天; 每天最多 128 台设备 × 600 段(满了丢最短的已结束段)。
//
//   GET /api/fg_timeline?mac=<可选>&days=1..8
//     → {sessions:[{mac,app_id,name,category,start,end,sec,confidence,open}],
//        by_app:[{app_id,name,category,fg_sec,fg_min,sessions,active_sec}], total_fg_sec, current}
//     active_sec = app_time.go 的「字节阈值」口径, 两种时长并列给出。
//   /api/devices[].fg = fgView(见下)。live_apps 保留不变。

package main

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/runfs"
	"hnc.io/dpid/tzlocal"
)

const (
	fgOrgPrefix  = "_org:"
	fgTunnelName = "VPN/代理中"

	fgActiveBps   = 800.0 // 有效速率 ≥ 0.8 KB/s 算活跃(与 app_time 的 8 KB/10s 同量级)
	fgWeakBps     = 200.0 // 本轮新建 ≥ 2 条时, ≥ 0.2 KB/s 也算活跃(文字聊天/轻交互)
	fgHBAge       = 60 * time.Second
	fgHBBps       = 200.0
	fgRRMaxUp     = 24 << 10
	fgRRMinDn     = 8 << 10
	fgNewWindow   = 30 * time.Second
	fgContGap     = 20 * time.Second
	fgBidirUpBps  = 300.0
	fgBidirRatio  = 0.15
	fgBulkBps     = 1 << 20
	fgBulkShare   = 0.85
	fgBulkUpRatio = 0.05
	fgBulkPenalty = 30.0
	fgTau         = 12.0 // 秒
	fgEnter       = 30.0
	fgStay        = 20.0
	fgBigMin      = 60.0
	fgBigMargin   = 40.0
	fgLeadTicks   = 2
	fgPauseHold   = 30 * time.Second
	fgBgMin       = 12.0
	fgBgMax       = 3
	fgGapReset    = 90 * time.Second
	fgAppDrop     = 10 * time.Minute
	fgCoarseSec   = 15.0

	fgMaxConns      = 1 << 16
	fgConnIdle      = 5 * time.Minute
	fgMaxDevs       = 256
	fgMaxAppsPerDev = 64
	fgMaxNewAt      = 64

	fgMergeGap        = 120 * time.Second
	fgKeepDays        = 7 // 今天 + 前 7 天
	fgMaxSessPerDev   = 600
	fgMaxDevsPerDay   = 128
	fgStaleMinSeconds = 45
)

// fgObs 一条已归属的差分(app_usage 记账步骤给)
type fgObs struct {
	MAC, ID, Name, Category, Key string
	Up, Dn                       uint64
	Inferred                     bool
	IsIPv6                       bool
	Closing                      bool
	DSCPClass                    uint8 // 0=None, 1=Low(CS1/LE), 2=Interactive, 3=Realtime(EF/AF4x/CS4)
}

type fgConn struct {
	first, last time.Time
	upOnly      bool // 上一轮只发了请求(上行为主、下行很少)
}

type fgFeat struct {
	DnBps, UpBps, EffBps float64
	NewWin               int
	NewPerMin            float64
	RR                   int
	HBShare              float64
	Conns                int
	ClosingConns         int
	CloseRatio           float64
	FastExit             bool
	TopShare             float64
	InfShare             float64
	V6Share              float64
	LowDSCPShare         float64
	IntDSCPShare         float64
	RTDSCPShare          float64
	Micro                fgMicroFeat
	Bulk, Bidir, Active  bool
}

type fgApp struct {
	id, name, cat string
	smooth, inst  float64
	prevInst      float64
	playBufSec    float64 // v7 虚拟播放缓冲池剩余秒数（消除 ABR 分片拉流静默期掉前台）
	contSec       float64
	activeSince   time.Time
	lastActive    time.Time
	lastSeen      time.Time
	newAt         []time.Time
	lead          int
	f             fgFeat
}

type fgBg struct {
	AppID    string `json:"app_id"`
	Name     string `json:"name"`
	Category string `json:"category,omitempty"`
	Label    string `json:"label,omitempty"` // 后台播放 / 下载中 / 后台活动
}

// fgView /api/devices[].fg
// fgCompanion v5.34: 正交伴随音视频轨(如边打微信语音/听网易云音乐边刷淘宝, 不抢夺主屏焦点)
type fgCompanion struct {
	AppID string `json:"app_id"`
	Name  string `json:"name"`
	Mode  string `json:"mode"` // "call" | "audio"
	Label string `json:"label"`
	Bps   int64  `json:"bps,omitempty"`
}

// fgDualStack v5.34: 前台应用实时 IPv6 流量占比与限速逃逸诊断状态
type fgDualStack struct {
	V6Pct       int     `json:"v6_pct"`
	QoSCov      string  `json:"qos_cov,omitempty"` // "dual_stack_ok" | "v6_escape_risk"
	EscapeAlert bool    `json:"escape_alert,omitempty"`
	LimitMbps   float64 `json:"limit_mbps,omitempty"`
	ActualMbps  float64 `json:"actual_mbps,omitempty"`
}

type fgView struct {
	State        string       `json:"state"`                  // active | paused | idle | stale | unknown
	ScreenState  string       `json:"screen_state,omitempty"` // v5.34: active | idle_audio | doze
	AppID        string       `json:"app_id"`
	Name         string       `json:"name"`
	Category     string       `json:"category"`
	Confidence   int          `json:"confidence"`
	Since        int64        `json:"since"`
	Reasons      []string     `json:"reasons"`
	EvidenceTags []string     `json:"evidence_tags,omitempty"` // v5.34: 极简可解释证据徽章(最多3枚)
	Companion    *fgCompanion `json:"companion,omitempty"`     // v5.34: 并行伴随通话/音频槽位
	DualStack    *fgDualStack `json:"dual_stack,omitempty"`    // v5.34: 双栈覆盖与逃逸告警
	Background   []fgBg       `json:"background"`
	Label        string       `json:"label"`
	BgLabel      string       `json:"bg_label,omitempty"`
	Score        int          `json:"score"`
	TickSec      int          `json:"tick_sec"`
	Coarse       bool         `json:"coarse,omitempty"`
	Stale        bool         `json:"stale,omitempty"`
	Updated      int64        `json:"updated"`
	Engagement   string       `json:"engagement,omitempty"` // v5.28 B4: 交互节拍(影子, fg_engagement.go)
}

type fgDev struct {
	apps    map[string]*fgApp
	cur     string // 经典模型的前台
	since   time.Time
	open    bool // 今天的时间线里该设备最后一段是打开的
	view    fgView
	lastObs time.Time
	// v5.27 T4: shown = 显示与时间线跟随的前台(classic 引擎时恒等于 cur, hmm 引擎时 = hmm.cur)
	shown        string
	hmm          *hmmDev
	hmmAt        time.Time // HMM 上一轮时刻(取这段时间内的启动事件)
	screenState  string    // "active" | "idle_audio" | "doze"
	quietSec     float64   // 连续全机静默秒数
	escapeStreak int       // 连续超限逃逸轮数
}

type fgSession struct {
	App   string  `json:"app_id"`
	Name  string  `json:"name"`
	Cat   string  `json:"category,omitempty"`
	Start int64   `json:"start"`
	End   int64   `json:"end"`
	Conf  float64 `json:"confidence"`
	N     int     `json:"n,omitempty"`
	// v5.28 B4: 该段的交互节拍直方图(每轮 +1)与主导标签(影子,
	// fg_engagement.go)。旧数据缺省零值, 兼容。
	EngN [3]int `json:"eng_n,omitempty"`
	Eng  string `json:"eng,omitempty"`
}

type fgDay struct {
	source     os.FileInfo // 上次成功读取或提交的快照
	legacy     bool        // 来自只读的旧目录，迁出时主文件必须仍不存在
	readErr    error       // 读取旧表失败后，新会话暂留内存，不能单独覆盖原件。
	saveFailed bool
	Date       string                 `json:"date"`
	Devices    map[string][]fgSession `json:"devices"`
}

type fgModel struct {
	// 日切和刷新按同一顺序提交，防止较早的刷新快照覆盖刚补齐的午夜段。
	// 写者先取 saveMu 再取 mu，查询只取 mu。
	saveMu  sync.Mutex
	pending map[string]*fgDay // 已结束但尚未写成的日期，最多保留前 fgKeepDays 天
	mu      sync.Mutex
	devs    map[string]*fgDev
	conns   map[string]*fgConn
	last    time.Time
	dt      float64
	day     *fgDay
	dirty   bool
	dir     string     // 落盘目录(load 设置; 为空 = 不落盘, 单测用)
	cmp     *fgCompare // v5.27 T4: 经典 / HMM 对比统计(fg_hmm.go)
	// engine v5.27 T4: 返回当前前台引擎; nil = 用 engineCur(load / flush / 切换动作时从
	// data/dpi_experiment.json 刷新, 每轮 step 不做文件 I/O)
	engine    func() string
	engineCur string
	// started v5.27 T4: (设备, (after, upTo]) 内有启动事件的应用; nil = startupEventsForHMM
	started  func(mac string, after, upTo int64) map[string]bool
	sideMB   map[string]map[string]fgMicroFeat
	sideHint map[string]fgDevSideHint
}

func (m *fgModel) setSidechan(mb map[string]map[string]fgMicroFeat, hints map[string]fgDevSideHint) {
	m.mu.Lock()
	m.sideMB = mb
	m.sideHint = hints
	m.mu.Unlock()
}

func (m *fgModel) countActiveEscapes(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, d := range m.devs {
		if d.view.DualStack != nil && d.view.DualStack.EscapeAlert && now.Unix()-d.view.Updated <= 60 {
			n++
		}
	}
	return n
}

func newFgModel() *fgModel {
	return &fgModel{devs: map[string]*fgDev{}, conns: map[string]*fgConn{}, cmp: newFgCompare()}
}

func (m *fgModel) engineLocked() string {
	if m.engine != nil {
		if m.engine() == fgEngineClass {
			return fgEngineClass
		}
		return fgEngineHMM
	}
	if m.engineCur == fgEngineClass {
		return fgEngineClass
	}
	return fgEngineHMM
}

// setEngine 切换动作写完文件后立即生效(不等下一次 flush)
func (m *fgModel) setEngine(eng string) {
	m.mu.Lock()
	m.engineCur = eng
	m.mu.Unlock()
}

// fgSt 全局模型: step 在 appUsage.mu 内调用(锁顺序 appUsage.mu → fgSt.mu); 请求路径只拿 fgSt.mu。
var fgSt = newFgModel()

func fgIsOrg(id string) bool    { return strings.HasPrefix(id, fgOrgPrefix) }
func fgIsTunnel(id string) bool { return id == tunnelAppID }

func fgCandidate(id, cat string) bool {
	if id == "" || id == appUnknownID || id == appLocalID {
		return false
	}
	return appTier(cat) != tierHidden
}

// fgCatPrior 类别先验分与理由标签
func fgCatPrior(cat string) (float64, string) {
	c := strings.ToLower(strings.TrimSpace(cat))
	switch c {
	case "short_video", "short-video":
		return 12, "短视频类"
	case "live", "live_stream", "live-stream":
		return 12, "直播类"
	case "video":
		return 10, "视频类"
	case "social_voip", "voip":
		return 8, "通话类"
	case "news", "reading":
		return 6, "资讯/阅读类"
	case "shopping":
		return 6, "购物类"
	case "browser":
		return 6, "浏览器"
	case "ai":
		return 6, "AI 助手"
	case "navigation":
		return 6, "导航类"
	case "social":
		return 5, "社交类"
	case "office", "travel", "life_service", "photo", "education":
		return 4, ""
	case "music", "audio", "podcast":
		return 3, "音乐/音频类"
	case "download", "app_store":
		return -10, "下载类"
	case tunnelCategory:
		return 0, ""
	}
	if strings.HasPrefix(c, "game") && !strings.Contains(c, "tool") {
		return 12, "游戏类"
	}
	if strings.Contains(c, "video") {
		return 10, "视频类"
	}
	if appTier(c) == tierSystem {
		return 0, ""
	}
	return 2, ""
}

func fgStreamingCat(cat string) bool {
	c := strings.ToLower(cat)
	return strings.Contains(c, "video") || strings.HasPrefix(c, "live") || c == "music" || c == "audio" || c == "podcast"
}

func fgMusicCat(cat string) bool {
	c := strings.ToLower(cat)
	return c == "music" || c == "audio" || c == "podcast"
}

func clamp01(x float64) float64 {
	if x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}

// fgScore 本轮分数(纯函数)
func fgVoipCat(cat string) bool {
	c := strings.ToLower(strings.TrimSpace(cat))
	return c == "voip" || c == "social_voip" || c == "call" || strings.Contains(c, "voip")
}

func fgScore(f fgFeat, contSec float64, id, cat string) float64 {
	if !f.Active {
		return 0
	}
	s := 0.0
	if f.EffBps > fgActiveBps {
		s += 40 * clamp01(math.Log10(f.EffBps/fgActiveBps)/math.Log10(2e6/fgActiveBps))
	}
	s += 15 * math.Min(f.NewPerMin, 12) / 12
	s += 10 * math.Min(float64(f.RR), 3) / 3
	s += 15 * math.Min(contSec, 60) / 60
	if f.Bidir {
		s += 15
	}
	p, _ := fgCatPrior(cat)
	s += p

	// v5.34 1) 亚秒级人类触控因果律增益 (兼容 H2/H3 单连接多路复用与微信纯文字聊天)
	mb := f.Micro
	nonPer := 1.0 - 0.85*clamp01(mb.Periodicity)
	if mb.CausalTurns > 0 {
		s += 14.0 * (math.Min(float64(mb.CausalTurns), 3.0) / 3.0) * nonPer
	}
	if mb.LightTurns > 0 && s < 32.0 && mb.Periodicity < 0.4 {
		// 拯救微信/IM 轻量文字互动 (字节极小但具备鲜明上行->下行亚秒级回合)
		s += 18.0 * math.Min(float64(mb.LightTurns), 2.0) / 2.0
	}
	if mb.D2CImpulse > 0.1 {
		s += 12.0 * clamp01(mb.D2CImpulse) * nonPer
	}
	if mb.CausalTurns >= 2 && mb.IBTCV >= 0.75 && mb.IBTEntropy >= 0.40 {
		// Barabasi 人类重尾非周期奖励
		s += 8.0 * clamp01((mb.IBTCV-0.5)/1.0)
	}
	if mb.Periodicity >= 0.45 {
		// 机器等间隔定时器 (15s/30s/60s 或双脉冲轮询) 惩罚
		s -= 26.0 * mb.Periodicity
	}

	// v5.34 2) 客户端上行原生 DSCP 侧信道修正 + P2P 伪造防欺骗护栏
	isTunOrSys := fgIsTunnel(id) || appTier(cat) == tierSystem
	isDlCat := cat == "download" || cat == "app_store"
	spoofedRT := f.Bulk || f.UpBps > 384*1024 || f.Conns > 12 || isDlCat
	if f.RTDSCPShare >= 0.25 && !spoofedRT {
		s += 18.0 * f.RTDSCPShare
	} else if f.RTDSCPShare >= 0.25 && f.Bulk {
		s -= 10.0
	} else if f.IntDSCPShare >= 0.30 && !isTunOrSys && !f.Bulk && !isDlCat {
		s += 8.0 * f.IntDSCPShare
	}
	if f.LowDSCPShare >= 0.50 {
		s -= 28.0 * f.LowDSCPShare
	}

	if f.Bulk {
		s -= fgBulkPenalty
	}
	switch {
	case fgIsOrg(id):
		s *= 0.8
	case appTier(cat) == tierSystem:
		s *= 0.5
	}
	if f.InfShare > 0.5 {
		s *= 0.9
	}
	// 硬封顶: 客户端 OS 内核显式标记 CS1/LE 后台清道夫流 (>=80%) 绝不超 14 分(稳居后台栏, 永不抢前台)
	if f.LowDSCPShare >= 0.80 && s > 14.0 {
		s = 14.0
	}
	if s < 0 {
		s = 0
	}
	return s
}

type fgAgg struct {
	name, cat       string
	dn, up, hb      uint64
	inf, v6Bytes    uint64
	lowB, intB, rtB uint64
	conns           map[string]uint64
	closingKeys     map[string]bool
	newTick, rr     int
	hasConnDetail   bool
}

// reset 清空设备状态(时间回退/长间隔/时钟跳变), 打开的会话在 at 收尾
func (m *fgModel) resetLocked(at time.Time) {
	for mac, d := range m.devs {
		end := at
		if a := d.apps[d.shown]; a != nil && !a.lastActive.IsZero() && a.lastActive.Before(at) {
			end = a.lastActive
		}
		m.closeSessionLocked(mac, d, end)
	}
	m.devs = map[string]*fgDev{}
	m.conns = map[string]*fgConn{}
	m.last = time.Time{}
	m.cmp.reset() // v5.27 T4: HMM 状态在 devs 里, 随之重置; 对比统计的段起点也重来
}

func (m *fgModel) reset(at time.Time) {
	m.mu.Lock()
	m.resetLocked(at)
	m.mu.Unlock()
}

// step 一轮。level = 当前活动档(仅用于 view 的 tick/粗略标记; 打分只看实际间隔)。
func (m *fgModel) step(now time.Time, obs []fgObs, level string) {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	dt := 10.0
	if !m.last.IsZero() {
		switch d := now.Sub(m.last); {
		case d <= 0:
			m.resetLocked(m.last)
		case d > fgGapReset:
			m.resetLocked(m.last.Add(appUsageEvery))
		default:
			dt = d.Seconds()
		}
	}
	firstTick := m.last.IsZero()
	m.last, m.dt = now, dt
	m.rollDayLocked(now)

	per := map[string]map[string]*fgAgg{}
	for _, o := range obs {
		if o.MAC == "" || !fgCandidate(o.ID, o.Category) {
			continue
		}
		if per[o.MAC] == nil {
			per[o.MAC] = map[string]*fgAgg{}
		}
		a := per[o.MAC][o.ID]
		if a == nil {
			a = &fgAgg{name: o.Name, cat: o.Category, conns: map[string]uint64{}, closingKeys: map[string]bool{}}
			per[o.MAC][o.ID] = a
		}
		b := o.Up + o.Dn
		a.dn += o.Dn
		a.up += o.Up
		if o.IsIPv6 {
			a.v6Bytes += b
		}
		switch o.DSCPClass {
		case 1:
			a.lowB += b
		case 2:
			a.intB += b
		case 3:
			a.rtB += b
		}
		if o.Closing && o.Key != "" {
			a.closingKeys[o.Key] = true
		}
		if o.Inferred {
			a.inf += b
		}
		if b == 0 && o.Closing {
			continue // 纯关闭状态通知不计入活跃新建与心跳统计
		}
		var c *fgConn
		isNew := false
		if o.Key != "" {
			a.hasConnDetail = true
			if _, dup := a.conns[o.Key]; !dup {
				c = m.conns[o.Key]
				if c == nil {
					c = &fgConn{first: now}
					if firstTick {
						c.first = now.Add(-fgHBAge) // 模型刚起: 已有连接按「老连接」算, 不当成新建
					} else {
						isNew = true
					}
					if len(m.conns) < fgMaxConns {
						m.conns[o.Key] = c
					}
				}
			} else {
				c = m.conns[o.Key]
			}
			a.conns[o.Key] += b
			if isNew {
				a.newTick++
			}
		}
		// 请求-响应
		if (o.Up > 0 && o.Up <= fgRRMaxUp && o.Dn >= fgRRMinDn && o.Dn >= 4*o.Up) ||
			(c != nil && c.upOnly && o.Dn >= fgRRMinDn) {
			a.rr++
		}
		if c != nil {
			c.upOnly = o.Up > 0 && o.Dn < 2*o.Up && o.Dn < fgRRMinDn
			c.last = now
		}
	}
	// 心跳字节按连接本轮合计判断(同一连接本轮可能有多条差分)
	for _, apps := range per {
		for _, a := range apps {
			for k, b := range a.conns {
				if c := m.conns[k]; c != nil && now.Sub(c.first) >= fgHBAge && float64(b)/dt < fgHBBps {
					a.hb += b
				}
			}
		}
	}
	for k, c := range m.conns {
		if now.Sub(c.last) > fgConnIdle && now.Sub(c.first) > fgConnIdle {
			delete(m.conns, k)
		}
	}

	macs := make([]string, 0, len(m.devs)+len(per))
	for mac := range m.devs {
		macs = append(macs, mac)
	}
	for mac := range per {
		if _, ok := m.devs[mac]; !ok {
			if len(m.devs) >= fgMaxDevs {
				continue
			}
			m.devs[mac] = &fgDev{apps: map[string]*fgApp{}}
			macs = append(macs, mac)
		}
	}
	sort.Strings(macs)
	for _, mac := range macs {
		d := m.devs[mac]
		m.stepDevLocked(mac, d, per[mac], now, dt, level)
		if len(d.apps) == 0 && d.cur == "" && now.Sub(d.lastObs) > fgAppDrop {
			delete(m.devs, mac)
		}
	}
}

func (m *fgModel) stepDevLocked(mac string, d *fgDev, aggs map[string]*fgAgg, now time.Time, dt float64, level string) {
	alpha := 1 - math.Exp(-dt/fgTau)
	gapTol := math.Max(fgContGap.Seconds(), 1.5*dt)
	win := math.Max(fgNewWindow.Seconds(), dt)
	if len(aggs) > 0 {
		d.lastObs = now
	}
	for id, g := range aggs {
		a := d.apps[id]
		if a == nil {
			if len(d.apps) >= fgMaxAppsPerDev {
				continue
			}
			a = &fgApp{id: id}
			d.apps[id] = a
		}
		a.name, a.cat = g.name, g.cat
		a.lastSeen = now
		for i := 0; i < g.newTick && len(a.newAt) < fgMaxNewAt; i++ {
			a.newAt = append(a.newAt, now)
		}
	}
	for id, a := range d.apps {
		// 新建窗口
		i := 0
		for i < len(a.newAt) && now.Sub(a.newAt[i]).Seconds() > win {
			i++
		}
		a.newAt = a.newAt[i:]
		g := aggs[id]
		var f fgFeat
		if m.sideMB != nil && m.sideMB[mac] != nil {
			f.Micro = m.sideMB[mac][id]
		}
		if g != nil {
			tot := g.dn + g.up
			eff := float64(tot-min(g.hb, tot)) / dt
			f.DnBps, f.UpBps, f.EffBps = float64(g.dn)/dt, float64(g.up)/dt, eff
			if tot > 0 {
				f.HBShare = float64(g.hb) / float64(tot)
				f.InfShare = float64(g.inf) / float64(tot)
				f.V6Share = float64(g.v6Bytes) / float64(tot)
				f.LowDSCPShare = float64(g.lowB) / float64(tot)
				f.IntDSCPShare = float64(g.intB) / float64(tot)
				f.RTDSCPShare = float64(g.rtB) / float64(tot)
			}
			f.Conns = len(g.conns)
			f.ClosingConns = len(g.closingKeys) + f.Micro.CloseEvents
			activeBase := max(f.Conns, len(g.closingKeys))
			if activeBase >= 2 && f.ClosingConns >= 2 {
				f.CloseRatio = math.Min(1.0, float64(f.ClosingConns)/float64(activeBase))
			}
			// 连接坍塌潮快退判据: >=2 条活跃连接同步 FIN/RST/CLOSE (>=70%) 且本轮几乎无新增有效吞吐
			if f.CloseRatio >= 0.70 && eff < fgActiveBps*2 && g.newTick == 0 {
				f.FastExit = true
			}
			var top uint64
			for _, b := range g.conns {
				top = max(top, b)
			}
			if tot > 0 && g.hasConnDetail {
				f.TopShare = float64(top) / float64(tot)
			}
			f.RR = g.rr
			f.NewWin = len(a.newAt)
			f.NewPerMin = float64(f.NewWin) / win * 60
			f.Active = !f.FastExit && (eff >= fgActiveBps || (g.newTick >= 2 && eff >= fgWeakBps) || f.Micro.CausalTurns >= 1 || f.Micro.LightTurns >= 1 || f.Micro.D2CImpulse >= 0.55)
		} else if f.Micro.CausalTurns >= 1 || f.Micro.LightTurns >= 1 {
			f.Active = true
		}
		if f.Active {
			if a.lastActive.IsZero() || now.Sub(a.lastActive).Seconds() > gapTol {
				a.activeSince = now.Add(-time.Duration(dt * float64(time.Second)))
			}
			a.lastActive = now
			a.contSec = now.Sub(a.activeSince).Seconds()
			f.Bidir = f.UpBps >= fgBidirUpBps && f.DnBps > 0 && f.UpBps/f.DnBps >= fgBidirRatio && a.contSec >= 20
			// v7: 同时捕获单连接下载(TopShare>=85%)与多线程分片下载簇(Conns>=2 且极低上下行比、零交互突发)
			isMultiBulk := f.Conns >= 2 && f.DnBps > 0 && f.UpBps/f.DnBps < 0.035 && f.NewWin <= 2
			f.Bulk = f.EffBps >= fgBulkBps && (f.TopShare >= fgBulkShare || isMultiBulk) && f.DnBps > 0 &&
				f.UpBps/f.DnBps < fgBulkUpRatio && f.RR == 0 && !fgStreamingCat(a.cat) &&
				!fgIsTunnel(id)
			// v7 虚拟播放缓冲动力学：流媒体高速拉取分片时充入等效播放缓冲，静默解码期线性消耗
			if fgStreamingCat(a.cat) && f.DnBps >= 350_000 {
				estPlayRate := 450_000.0 // 约 3.6 Mbps 等效稳态消耗码率
				a.playBufSec = math.Min(40.0, a.playBufSec+(f.DnBps*dt)/estPlayRate)
			}
		} else {
			if a.playBufSec > 0 {
				a.playBufSec = math.Max(0, a.playBufSec-dt)
			}
			if !a.lastActive.IsZero() && now.Sub(a.lastActive).Seconds() > gapTol && a.playBufSec <= 0 {
				a.contSec = 0
			}
		}
		a.f = f
		a.prevInst = a.inst
		a.inst = fgScore(f, a.contSec, id, a.cat)
		if f.FastExit {
			a.playBufSec = 0
			a.inst = 0
			a.smooth *= 0.25 // 上滑划掉应用连接坍塌潮: 1 轮内直接跌破 fgStay(20) 实现秒退
		} else {
			// 若流媒体处于 ABR 本地缓冲区播放期（0 网络字节但缓冲池未耗尽），仅对平滑分维持持有基线，不覆盖真实瞬时分 a.inst
			effInst := a.inst
			if effInst < 1.0 && a.playBufSec > 0 {
				effInst = 24.0
			}
			a.smooth += alpha * (effInst - a.smooth)
		}
		if a.smooth < 0.05 {
			a.smooth = 0
		}
	}
	for id, a := range d.apps {
		if id != d.cur && id != d.shown && (d.hmm == nil || id != d.hmm.cur) && now.Sub(a.lastSeen) > fgAppDrop {
			delete(d.apps, id)
		}
	}
	m.decideLocked(mac, d, now, dt, level, len(aggs) > 0)
}

func fgRank(d *fgDev) []*fgApp {
	list := make([]*fgApp, 0, len(d.apps))
	for _, a := range d.apps {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].smooth != list[j].smooth {
			return list[i].smooth > list[j].smooth
		}
		return list[i].id < list[j].id
	})
	return list
}

// fgIsCompanionCandidate 判断某应用当前是否处于「伴随通话 / 后台稳态听歌」模式:
// 当设备同时存在另一个具备明确用户触控交互(RR / 新建连接 / 触控微突发)的应用时, 将伴随流剥离到
// Companion 槽位, 避免边挂微信语音/听网易云音乐边逛淘宝时两者来回抢夺主屏焦点!
func fgIsCompanionCandidate(a *fgApp) (string, string, bool) {
	if a == nil || !a.f.Active && a.playBufSec <= 0 {
		return "", "", false
	}
	if fgVoipCat(a.cat) || (a.f.RTDSCPShare >= 0.25 && !a.f.Bulk && a.f.NewPerMin <= 3.0) ||
		(a.f.Bidir && a.f.EffBps >= 2000 && a.f.EffBps <= 350_000 && a.f.NewPerMin <= 2.5 && a.contSec >= 15) {
		return "call", "语音/实时通话", true
	}
	if fgMusicCat(a.cat) && a.f.NewPerMin < 2.5 && a.f.RR < 3 && a.f.Micro.CausalTurns <= 1 {
		return "audio", "后台音频播放", true
	}
	return "", "", false
}

func (m *fgModel) updateScreenStateLocked(mac string, d *fgDev, now time.Time, dt float64) {
	var totEff float64
	var totInter int
	var hasMediaOrCall bool
	for _, a := range d.apps {
		totEff += a.f.EffBps
		totInter += a.f.RR + a.f.Micro.CausalTurns + a.f.Micro.LightTurns
		if a.f.NewPerMin >= 4.0 && a.f.LowDSCPShare < 0.5 {
			totInter++
		}
		if _, _, ok := fgIsCompanionCandidate(a); ok {
			hasMediaOrCall = true
		} else if fgStreamingCat(a.cat) && (a.f.DnBps >= 80_000 || a.playBufSec > 0) {
			hasMediaOrCall = true
		}
	}
	var pushWake bool
	if m.sideHint != nil {
		if h, ok := m.sideHint[mac]; ok && h.LastPushWakeAt > 0 && now.Unix()-h.LastPushWakeAt <= 25 {
			pushWake = true
		}
	}
	if totEff < 350 && totInter == 0 && !hasMediaOrCall {
		d.quietSec += dt
	} else if !pushWake && (totInter >= 1 || hasMediaOrCall || totEff >= fgActiveBps*2) {
		d.quietSec = 0
	}
	switch {
	case d.quietSec >= 60 && !hasMediaOrCall:
		d.screenState = "doze"
	case totInter == 0 && hasMediaOrCall && d.quietSec >= 20:
		d.screenState = "idle_audio"
	case totInter >= 1 || totEff >= fgActiveBps:
		d.screenState = "active"
	default:
		if d.screenState == "" {
			d.screenState = "active"
		}
	}
}

func (m *fgModel) decideLocked(mac string, d *fgDev, now time.Time, dt float64, level string, traffic bool) {
	m.updateScreenStateLocked(mac, d, now, dt)
	rank := fgRank(d)

	// 正交因子解耦: 若排第 1 的是稳态通话/后台听歌, 而排第 2 的应用正发生明确主屏点按交互, 则将主屏让给交互应用!
	var companion string
	for _, a := range rank {
		if _, _, isComp := fgIsCompanionCandidate(a); isComp {
			companion = a.id
			break
		}
	}
	var focusRank []*fgApp
	var hasInteractiveOther bool
	for _, a := range rank {
		if _, _, isComp := fgIsCompanionCandidate(a); !isComp && a.smooth >= fgEnter &&
			(a.f.RR >= 2 || a.f.NewPerMin >= 4.0 || a.f.Micro.CausalTurns >= 1 || a.f.Micro.D2CImpulse >= 0.4) {
			hasInteractiveOther = true
			break
		}
	}
	for _, a := range rank {
		if _, _, isComp := fgIsCompanionCandidate(a); isComp && hasInteractiveOther {
			continue
		}
		focusRank = append(focusRank, a)
	}
	if len(focusRank) == 0 {
		focusRank = rank
	}

	enterThresh := fgEnter
	if d.screenState == "doze" {
		enterThresh = 52.0 // 锁屏休眠/推送唤醒期抬高门槛, 拦截后台静默同步篡位
	}
	var top *fgApp
	if len(focusRank) > 0 && focusRank[0].smooth >= enterThresh && focusRank[0].id != d.cur {
		top = focusRank[0]
	}
	for _, a := range rank {
		if a == top {
			a.lead++
		} else {
			a.lead = 0
		}
	}
	cur := d.apps[d.cur]
	if d.cur != "" && cur == nil {
		d.cur = ""
	}
	curScore := 0.0
	curOK := false
	if cur != nil {
		curScore = cur.smooth
		if cur.f.FastExit {
			curOK = false // 上滑关闭连接坍塌潮: 立即闭合会话, 跳过 30s fgPauseHold
		} else if d.screenState == "doze" && !fgMusicCat(cur.cat) && !fgVoipCat(cur.cat) {
			curOK = false
		} else {
			curOK = cur.smooth >= fgStay || (!cur.lastActive.IsZero() && now.Sub(cur.lastActive) <= fgPauseHold)
		}
	}
	prev := d.cur
	if top != nil {
		// v7 跨应用负相关交接冲激解锁：旧前台瞬时活动骤降(>75%)且新挑战者具备明确主动交互(RR/双向)时单轮秒切
		handoverImpulse := cur != nil && cur.prevInst >= 20 && cur.inst <= 0.25*cur.prevInst &&
			(top.f.RR >= 1 || top.f.Bidir || top.f.NewWin >= 2) && top.inst >= fgEnter
		qualified := top.lead >= fgLeadTicks || (top.smooth >= fgBigMin && top.smooth-curScore >= fgBigMargin) || handoverImpulse
		if qualified {
			d.cur = top.id
			top.lead = 0
		}
	}
	if d.cur == prev && cur != nil && !curOK {
		d.cur = ""
	}
	// v5.27 T4: HMM 每轮都算(影子); 引擎 = hmm 时显示与时间线跟随 HMM 的决定。
	hmmCur := m.hmmStepLocked(mac, d, now, dt, companion, d.screenState)
	useHMM := m.engineLocked() == fgEngineHMM
	shown := d.cur
	if useHMM {
		shown = hmmCur
	}
	if traffic {
		m.cmp.record(mac, now, dt, d.cur, hmmCur)
	}
	if shown != d.shown {
		if prev := d.shown; prev != "" {
			end := now
			if p := d.apps[prev]; p != nil && !p.lastActive.IsZero() {
				end = p.lastActive
			}
			m.closeSessionLocked(mac, d, end)
		}
		d.shown = shown
		if shown != "" {
			a := d.apps[shown]
			start := a.activeSince
			if start.IsZero() || start.After(now) {
				start = now
			}
			d.since = m.openSessionLocked(mac, d, fgSession{App: a.id, Name: fgDisplayName(a), Cat: a.cat, Start: start.Unix()})
		} else {
			d.since = time.Time{}
		}
	}
	d.view = m.buildViewLocked(d, rank, now, dt, level)
	if d.view.DualStack != nil && d.shown != "" && m.sideHint != nil {
		if h, ok := m.sideHint[mac]; ok && h.AppLimitsMbps != nil {
			if lim := h.AppLimitsMbps[d.shown]; lim > 0 {
				d.view.DualStack.LimitMbps = lim
				if d.view.DualStack.V6Pct >= 85 && d.view.DualStack.ActualMbps > math.Max(lim*1.5, 2.0) {
					d.escapeStreak++
				} else {
					d.escapeStreak = 0
				}
				if d.escapeStreak >= 2 {
					d.view.DualStack.EscapeAlert = true
					d.view.DualStack.QoSCov = "v6_escape_risk"
					if len(d.view.EvidenceTags) < 3 {
						d.view.EvidenceTags = append(d.view.EvidenceTags, "v6逃逸告警")
					} else {
						d.view.EvidenceTags[2] = "v6逃逸告警"
					}
				}
			}
		}
	}
	if useHMM && d.shown != "" {
		if a := d.apps[d.shown]; a != nil {
			d.view.Confidence = hmmConfidence(a, d.hmm.post, dt)
			d.view.Reasons = append(d.view.Reasons, "HMM 后验 "+strconv.Itoa(int(math.Round(d.hmm.post*100)))+"%")
		}
	}
	if d.shown != "" && d.open {
		end := now
		eng := ""
		if a := d.apps[d.shown]; a != nil {
			eng = fgEngagementOf(a.f) // v5.28 B4: 影子节拍
			if !a.lastActive.IsZero() {
				end = a.lastActive
			}
		}
		m.extendSessionLocked(mac, end, float64(d.view.Confidence), eng)
	}
}

// hmmStepLocked v5.27 T4: 用本轮各应用的分(a.inst)跑一轮 HMM, 返回 HMM 的前台("" = 无)
func (m *fgModel) hmmStepLocked(mac string, d *fgDev, now time.Time, dt float64, companion, screenState string) string {
	if d.hmm == nil {
		d.hmm = newHMMDev()
	}
	var started map[string]bool
	after := now.Add(-time.Duration(dt * float64(time.Second)))
	if !d.hmmAt.IsZero() && d.hmmAt.Before(now) {
		after = d.hmmAt
	}
	if m.started != nil {
		started = m.started(mac, after.Unix(), now.Unix())
	} else {
		started = startupEventsForHMM(mac, after.Unix(), now.Unix())
	}
	d.hmmAt = now

	activeStarted := false
	for sid := range started {
		if sa := d.apps[sid]; sa != nil && sa.f.Active {
			activeStarted = true
			break
		}
	}

	hasInteractiveOther := false
	hasSustainedInteractiveOther := false
	if companion != "" {
		for id, a := range d.apps {
			if id == companion || a.f.Bulk {
				continue
			}
			if _, _, isComp := fgIsCompanionCandidate(a); isComp {
				continue
			}
			if a.inst >= 25.0 || a.smooth >= 25.0 {
				hasInteractiveOther = true
				if a.contSec >= 18.0 || a.lead >= fgLeadTicks || started[id] {
					hasSustainedInteractiveOther = true
				}
			}
		}
	}

	inst := make(map[string]float64, len(d.apps))
	cats := make(map[string]string, len(d.apps))
	fexit := make(map[string]bool)
	hasCat := false
	for id, a := range d.apps {
		v := a.inst
		if a.playBufSec > 0 && v < 1.0 && !(activeStarted && !started[id]) {
			v = 24.0
		}
		if companion != "" && id == companion && hasInteractiveOther {
			if v > 12.0 {
				v = 12.0
			}
			if d.hmm.cur == companion && hasSustainedInteractiveOther {
				fexit[id] = true
			}
		}
		if screenState == "doze" && !fgMusicCat(a.cat) && !fgVoipCat(a.cat) && !started[id] && v < 52.0 && v > 12.0 {
			v = 12.0
		}
		inst[id] = v
		if a.cat != "" {
			cats[id] = a.cat
			hasCat = true
		}
		if a.f.FastExit {
			fexit[id] = true
		}
	}
	if hasCat {
		d.hmm.cats = cats
	} else {
		d.hmm.cats = nil
	}
	if len(fexit) > 0 {
		d.hmm.fastExit = fexit
	} else {
		d.hmm.fastExit = nil
	}
	hmmStep(d.hmm, inst, started, dt)
	if d.hmm.cur != "" && d.apps[d.hmm.cur] == nil {
		d.hmm.cur = ""
	}
	return d.hmm.cur
}

// fgConfCap 置信度按来源封顶(经典与 HMM 共用)
func fgConfCap(a *fgApp) float64 {
	capv := 95.0
	switch {
	case fgIsTunnel(a.id):
		capv = 50
	case fgIsOrg(a.id):
		capv = 60
	case appTier(a.cat) == tierSystem:
		capv = 50
	}
	if a.f.InfShare > 0.5 {
		capv = math.Min(capv, 70)
	}
	return capv
}

func fgConfidence(a *fgApp, second, dt float64) int {
	s := math.Min(a.smooth, 100)
	c := 25 + 0.5*s + 0.5*math.Min(math.Max(a.smooth-second, 0), 50)
	if !a.f.Active {
		c *= 0.8
	}
	if dt > fgCoarseSec {
		c -= 10
	}
	c = math.Max(0, math.Min(c, fgConfCap(a)))
	return int(math.Round(c))
}

// fgFmtRate 字节/秒 → "2.1 MB/s"
func fgFmtRate(bps float64) string {
	switch {
	case bps >= 1<<20:
		return strconv.FormatFloat(bps/(1<<20), 'f', 1, 64) + " MB/s"
	case bps >= 1<<10:
		return strconv.FormatFloat(bps/(1<<10), 'f', 0, 64) + " KB/s"
	}
	return strconv.FormatFloat(bps, 'f', 0, 64) + " B/s"
}

func fgReasons(a *fgApp) []string {
	var r []string
	f := a.f
	if fgIsTunnel(a.id) {
		r = append(r, "流量走 VPN/代理隧道, 看不到具体应用")
	}
	if fgIsOrg(a.id) {
		r = append(r, "按目的 IP 归属组织推断(无域名/规则命中)")
	}
	if !f.Active {
		r = append(r, "暂停中(30 秒内恢复仍算同一段)")
	}
	if f.Active && f.DnBps >= 1024 {
		p := "下行 "
		if a.contSec >= 30 {
			p = "持续下行 "
		}
		r = append(r, p+fgFmtRate(f.DnBps))
	}
	if f.Active && f.UpBps >= 100<<10 {
		r = append(r, "上行 "+fgFmtRate(f.UpBps))
	}
	if f.NewWin >= 2 {
		r = append(r, "新建 "+strconv.Itoa(f.NewWin)+" 个连接")
	}
	if f.RR > 0 {
		r = append(r, "请求-响应交互 "+strconv.Itoa(f.RR)+" 次")
	}
	if f.Bidir {
		r = append(r, "双向持续交互(游戏/通话特征)")
	}
	if a.contSec >= 60 {
		r = append(r, "连续活跃 "+strconv.Itoa(int(a.contSec/60))+" 分钟")
	}
	if _, lbl := fgCatPrior(a.cat); lbl != "" {
		r = append(r, lbl)
	}
	if f.InfShare > 0.5 {
		r = append(r, "部分归属为共现推测")
	}
	if f.HBShare > 0.5 {
		r = append(r, "以心跳/推送长连接为主")
	}
	return r
}

func fgDisplayName(a *fgApp) string {
	if fgIsTunnel(a.id) {
		return fgTunnelName
	}
	if a.name != "" {
		return a.name
	}
	return a.id
}

func (m *fgModel) buildViewLocked(d *fgDev, rank []*fgApp, now time.Time, dt float64, level string) fgView {
	v := fgView{State: "idle", Reasons: []string{}, Background: []fgBg{}, TickSec: int(math.Round(dt)),
		Coarse: dt > fgCoarseSec, Updated: now.Unix()}
	if a := d.apps[d.shown]; a != nil {
		second := 0.0
		for _, o := range rank {
			if o != a {
				second = o.smooth
				break
			}
		}
		v.AppID, v.Name, v.Category = a.id, fgDisplayName(a), a.cat
		v.Confidence = fgConfidence(a, second, dt)
		v.Engagement = fgEngagementOf(a.f) // v5.28 B4: 影子节拍
		v.Score = int(math.Round(a.smooth))
		v.Reasons = fgReasons(a)
		if !d.since.IsZero() {
			v.Since = d.since.Unix()
		}
		v.State = "active"
		if !a.f.Active {
			v.State = "paused"
		}
		v.Label = "正在用：" + v.Name
		if fgIsTunnel(a.id) {
			v.Label = fgTunnelName
		}
	}
	var names []string
	for _, o := range rank {
		// 后台列表用经典模型的(排除经典前台); hmm 引擎时也排除正在显示的前台
		if o.id == d.cur || o.id == d.shown || len(v.Background) >= fgBgMax {
			continue
		}
		if o.lastActive.IsZero() || now.Sub(o.lastActive) > 60*time.Second {
			continue
		}
		if !(o.smooth >= fgBgMin || (o.contSec >= 30 && o.f.EffBps >= 2048)) {
			continue
		}
		lbl := "后台活动"
		switch {
		case o.f.Bulk:
			lbl = "下载中"
		case fgMusicCat(o.cat):
			lbl = "后台播放"
		}
		v.Background = append(v.Background, fgBg{AppID: o.id, Name: fgDisplayName(o), Category: o.cat, Label: lbl})
		names = append(names, fgDisplayName(o))
	}
	// v5.34: 提取正交伴随通话/音频槽位 (排除已作为主屏焦点展示的应用)
	for _, o := range rank {
		if o.id == v.AppID {
			continue
		}
		if mode, lbl, ok := fgIsCompanionCandidate(o); ok {
			v.Companion = &fgCompanion{
				AppID: o.id,
				Name:  fgDisplayName(o),
				Mode:  mode,
				Label: lbl,
				Bps:   int64(math.Round(o.f.DnBps + o.f.UpBps)),
			}
			break
		}
	}
	v.ScreenState = d.screenState
	if v.ScreenState == "" {
		if v.State == "active" || v.State == "paused" {
			v.ScreenState = "active"
		} else {
			v.ScreenState = "doze"
		}
	}

	// v5.34: 提炼最多 3 枚用户可读微徽章 EvidenceTags & 双栈 IPv6 逃逸自检
	if a := d.apps[d.shown]; a != nil {
		var tags []string
		addTag := func(t string) {
			if len(tags) < 3 {
				tags = append(tags, t)
			}
		}
		if a.f.RTDSCPShare >= 0.25 {
			addTag("DSCP实时标")
		} else if a.f.IntDSCPShare >= 0.30 {
			addTag("DSCP交互标")
		}
		if a.f.Micro.D2CVerified >= 1 || a.f.Micro.D2CImpulse >= 0.55 {
			addTag("秒级紧耦合")
		}
		if a.f.Micro.CausalTurns >= 1 || a.f.Micro.LightTurns >= 1 || a.f.RR >= 2 {
			addTag("触控微突发")
		}
		if a.playBufSec > 0 && (!a.f.Active || a.inst < 1.0) {
			addTag("缓冲续播")
		}
		if len(tags) == 0 && a.f.NewWin >= 2 {
			addTag("多流并发")
		}

		v6Pct := int(math.Round(a.f.V6Share * 100))
		actualMbps := math.Round((a.f.DnBps*8.0/1e6)*10) / 10
		var limMbps float64
		if m.sideHint != nil {
			if h, ok := m.sideHint[d.shown]; !ok {
				// lookup by device mac in caller below
				_ = h
			}
		}
		_ = limMbps
		v.DualStack = &fgDualStack{
			V6Pct:      v6Pct,
			QoSCov:     "dual_stack_ok",
			ActualMbps: actualMbps,
		}
		v.EvidenceTags = tags
	} else if v.ScreenState == "doze" {
		v.EvidenceTags = []string{"锁屏休眠保护"}
	}

	if len(names) > 0 {
		v.BgLabel = "后台：" + strings.Join(names, "、")
	}
	if dt > fgCoarseSec && v.AppID != "" {
		v.Reasons = append(v.Reasons, "采样已放慢到 "+strconv.Itoa(v.TickSec)+" 秒(省电), 判断较粗")
	}
	_ = level
	return v
}

// ─── 时间线 ───────────────────────────────────────────────────────────

func fgMidnight(t time.Time) time.Time {
	return localDayStart(t)
}

// 启动时的墙钟可能还没校正。首次采样和切回旧日期都应先恢复该日的历史。
func (m *fgModel) useDayLocked(date string) {
	m.day = m.pending[date]
	delete(m.pending, date)
	m.dirty = m.day != nil
	var err error
	if m.day == nil && m.dir != "" {
		m.day, err = readFgDay(m.dir, date)
	}
	if m.day == nil {
		m.day = &fgDay{Date: date, Devices: map[string][]fgSession{}, readErr: err}
	}
}

func (m *fgModel) rollDayLocked(now time.Time) {
	date := now.Format("20060102")
	if m.day == nil {
		m.useDayLocked(date)
		return
	}
	if m.day.Date == date {
		return
	}
	mid := fgMidnight(now)
	type reopen struct {
		mac string
		s   fgSession
	}
	var re []reopen
	for mac, d := range m.devs {
		if !d.open {
			continue
		}
		l := m.day.Devices[mac]
		if n := len(l); n > 0 {
			s := l[n-1]
			if s.End > mid.Unix() {
				l[n-1].End = mid.Unix()
			}
			if d.shown != "" && s.End >= mid.Unix()-int64(fgPauseHold/time.Second) {
				l[n-1].End = mid.Unix() // 仍在用: 旧一天的段延到 0 点, 新一天从 0 点接上
				re = append(re, reopen{mac, fgSession{App: s.App, Name: s.Name, Cat: s.Cat, Start: mid.Unix(), End: s.End, Conf: s.Conf, N: 1}})
			}
			if l[n-1].End != s.End {
				m.dirty = true
			}
		}
		d.open = false
	}
	if m.dirty && m.dir != "" {
		if _, err := fgSaveDay(m.dir, m.day); err != nil {
			m.day.saveFailed = true
			if m.pending == nil {
				m.pending = make(map[string]*fgDay)
			}
			// 整张旧表移交给重试队列。新日使用独立对象，重试直接替换文件，不重复追加。
			m.pending[m.day.Date] = m.day
		}
	}
	m.useDayLocked(date)
	if len(m.pending) > fgKeepDays {
		oldest := ""
		for date := range m.pending {
			if oldest == "" || date < oldest {
				oldest = date
			}
		}
		delete(m.pending, oldest)
	}
	for _, r := range re {
		d := m.devs[r.mac]
		d.since = m.openSessionLocked(r.mac, d, r.s)
	}
}

// openSessionLocked 开一段(或并回同应用的上一段), 返回该段开始时间
func (m *fgModel) openSessionLocked(mac string, d *fgDev, s fgSession) time.Time {
	if m.day == nil {
		return time.Unix(s.Start, 0)
	}
	l, ok := m.day.Devices[mac]
	if !ok && len(m.day.Devices) >= fgMaxDevsPerDay {
		return time.Unix(s.Start, 0)
	}
	s.Start = max(s.Start, fgMidnight(m.last).Unix()) // 跨日从今天的日首算起
	if n := len(l); n > 0 {
		last := &l[n-1]
		s.Start = max(s.Start, last.End) // 和已记的上一段不重叠
		if last.App == s.App && s.Start-last.End <= int64(fgMergeGap/time.Second) {
			last.Name, last.Cat = s.Name, s.Cat
			last.End = max(last.End, s.End)
			d.open, m.dirty = true, true
			return time.Unix(last.Start, 0)
		}
	}
	if len(l) >= fgMaxSessPerDev {
		l = fgDropShortest(l)
	}
	s.End = max(s.Start, s.End)
	m.day.Devices[mac] = append(l, s)
	d.open, m.dirty = true, true
	return time.Unix(s.Start, 0)
}

func fgDropShortest(l []fgSession) []fgSession {
	if len(l) < 2 {
		return l
	}
	k := 0
	for i := 1; i < len(l)-1; i++ { // 最后一段可能还开着, 不丢
		if l[i].End-l[i].Start < l[k].End-l[k].Start {
			k = i
		}
	}
	return append(l[:k:k], l[k+1:]...)
}

func (m *fgModel) extendSessionLocked(mac string, end time.Time, conf float64, eng string) {
	if m.day == nil {
		return
	}
	l := m.day.Devices[mac]
	n := len(l)
	if n == 0 {
		return
	}
	s := &l[n-1]
	if e := end.Unix(); e > s.End {
		s.End = e
	}
	s.Conf = math.Round((s.Conf*float64(s.N)+conf)/float64(s.N+1)*10) / 10
	s.N++
	// v5.28 B4: 每轮把前台应用的节拍记进该段直方图, 主导标签随之更新
	if i := fgEngIdx(eng); i >= 0 {
		s.EngN[i]++
		if d := fgEngDominant(s.EngN); d != "" {
			s.Eng = d
		}
	}
	m.dirty = true
}

func (m *fgModel) closeSessionLocked(mac string, d *fgDev, end time.Time) {
	if !d.open || m.day == nil {
		d.open = false
		return
	}
	l := m.day.Devices[mac]
	if n := len(l); n > 0 {
		s := &l[n-1]
		if e := end.Unix(); e > s.End {
			s.End = e
		}
		m.dirty = true
	}
	d.open = false
}

func fgDayPath(hncDir, date string) string {
	return filepath.Join(hncDir, "data", "fg_timeline."+date+".json")
}

var errFgDay = errors.New("invalid foreground timeline")

func fgSaveDay(hncDir string, d *fgDay) (os.FileInfo, error) {
	if hncDir == "" || d == nil || !validAppDate(d.Date) || !d.validSessions() {
		return nil, errFgDay
	}
	if d.readErr != nil {
		return nil, d.readErr
	}
	path := fgDayPath(hncDir, d.Date)
	if err := backupDirCheck(filepath.Dir(path), false); err != nil {
		return nil, err
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	if len(b) > appDayMaxBytes {
		return nil, errFgDay
	}
	// 首次发布主文件前，也不能遮住刚恢复或替换的旧目录文件。
	previous := d.source
	if d.legacy || previous == nil {
		current, err := statusFileInfo(filepath.Join(hncDir, "run", filepath.Base(path)), appDayMaxBytes)
		if err != nil && !os.IsNotExist(err) || !sameStatusFile(previous, current) {
			return nil, errFgDay
		}
		previous = nil
	}
	// 单写者已持有 saveMu。提交前核对文件身份，无需每分钟重读整张日表。
	return runfs.PublishSnapshot(path, b, 0644, previous)
}

func readFgDay(hncDir, date string) (*fgDay, error) {
	if hncDir == "" || !validAppDate(date) {
		return nil, errFgDay
	}
	path := fgDayPath(hncDir, date)
	st, err := statusFileInfo(path, appDayMaxBytes)
	legacy := os.IsNotExist(err)
	if legacy {
		path = filepath.Join(hncDir, "run", filepath.Base(path))
		st, err = statusFileInfo(path, appDayMaxBytes)
		if os.IsNotExist(err) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	b, err := runfs.ReadRegularTail(path, st, appDayMaxBytes)
	if err != nil {
		return nil, err
	}
	var d fgDay
	if jsonv2.Unmarshal(b, &d, jsonv2.MatchCaseInsensitiveNames(true)) != nil ||
		d.Date != "" && d.Date != date || !d.validSessions() {
		return nil, errFgDay
	}
	d.Date, d.source, d.legacy = date, st, legacy
	return &d, nil
}

func (d *fgDay) validSessions() bool {
	if d.Devices == nil || len(d.Devices) > fgMaxDevsPerDay {
		return false
	}
	for mac, sessions := range d.Devices {
		if mac == "" || sessions == nil || len(sessions) > fgMaxSessPerDev {
			return false
		}
		for i := range sessions {
			s := &sessions[i]
			if s.App == "" || s.Start <= 0 || s.End < s.Start {
				return false
			}
		}
	}
	return true
}

func fgLoadDay(hncDir, date string) *fgDay {
	d, _ := readFgDay(hncDir, date)
	return d
}

// 加载前已在内存中记录的会话接到旧表末尾。重叠或超出上限时保留两份，不猜测合并。
func (d *fgDay) restore(old *fgDay, err error) {
	d.readErr = err
	if old == nil {
		return
	}
	for mac, rows := range d.Devices {
		prev := old.Devices[mac]
		if len(prev)+len(rows) > fgMaxSessPerDev || len(prev) > 0 && len(rows) > 0 && prev[len(prev)-1].End > rows[0].Start {
			d.readErr = errFgDay
			return
		}
		old.Devices[mac] = append(prev, rows...)
	}
	if len(old.Devices) > fgMaxDevsPerDay {
		d.readErr = errFgDay
		return
	}
	d.Devices, d.source, d.legacy = old.Devices, old.source, old.legacy
}

// 仅旧表未读出时随分钟刷新重试。saveMu 保护写者，读盘时不占用查询锁。
func (m *fgModel) retryDay(d *fgDay) {
	if d == nil || d.readErr == nil {
		return
	}
	old, err := readFgDay(m.dir, d.Date)
	m.mu.Lock()
	d.restore(old, err)
	m.mu.Unlock()
}

// load 设置落盘目录并载入今天已有的时间线(AppUsageLoop 启动时调用)
func (m *fgModel) load(hncDir string, now time.Time) {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dir != "" && m.dir != hncDir {
		m.resetLocked(m.last)
		m.pending, m.day, m.dirty = nil, nil, false
	}
	m.dir = hncDir
	if hncDir != "" {
		_ = os.MkdirAll(filepath.Join(hncDir, "data"), 0o755)
	}
	m.cmp.load(hncDir) // v5.27 T4: 对比统计
	m.engineCur = fgEngineFor(hncDir)
	date := now.Format("20060102")
	if m.day != nil && m.day.Date == date {
		if m.day.source == nil && hncDir != "" {
			m.day.restore(readFgDay(hncDir, date))
		}
	} else if d := fgLoadDay(hncDir, date); d != nil {
		m.day = d
	}
}

// flush 有变化就落盘, 并清理 7 天前的文件(随 appUsageFlush 每分钟一次)
func (m *fgModel) flush(now time.Time) {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	m.retryDay(m.day)
	m.mu.Lock()
	dir := m.dir
	pending := m.pending
	var cp *fgDay
	if dir != "" && m.dirty && m.day != nil {
		if m.day.readErr != nil {
			m.day.saveFailed = true
		} else {
			cp = m.day.copy()
			m.dirty = false
		}
	}
	var cmpB []byte // v5.27 T4: 对比统计随 fg 每分钟落盘
	if dir != "" && m.cmp.dirty {
		cmpB = m.cmp.snapshot(now)
		m.cmp.dirty = false
	}
	m.mu.Unlock()
	if dir == "" {
		return
	}
	if cmpB != nil {
		_ = discoverWriteAtomic(fgCmpPath(dir), cmpB)
	}
	if eng := fgEngineFor(dir); eng != "" { // 文件被手工改过也能在一分钟内生效
		m.mu.Lock()
		m.engineCur = eng
		m.mu.Unlock()
	}
	if cp != nil {
		st, err := fgSaveDay(dir, cp)
		m.mu.Lock()
		m.day.saveFailed = err != nil
		if err != nil {
			m.dirty = true
		} else {
			m.day.source, m.day.legacy = st, false
		}
		m.mu.Unlock()
	}
	cut := ""
	if clockSane(dir, now) {
		cut = tzlocal.CivilDate(now, -fgKeepDays).Format("20060102")
	}
	// saveMu 排除了写者并发改日；查询仍可读取未提交的完整旧表。
	// 某一天仍不可写时，保留该天并继续重试其他日期。
	for date, d := range pending {
		if date >= cut {
			m.retryDay(d)
			if _, err := fgSaveDay(dir, d); err != nil {
				continue
			}
		}
		m.mu.Lock()
		delete(m.pending, date)
		m.mu.Unlock()
	}
	if cut == "" {
		return
	}
	for _, sub := range []string{"data", "run"} {
		ents, _ := os.ReadDir(filepath.Join(dir, sub))
		for _, e := range ents {
			n := e.Name()
			if strings.HasPrefix(n, "fg_timeline.") && strings.HasSuffix(n, ".json") {
				if date := strings.TrimSuffix(strings.TrimPrefix(n, "fg_timeline."), ".json"); len(date) == 8 && date < cut {
					_ = os.Remove(filepath.Join(dir, sub, n))
				}
			}
		}
	}
}

func (d *fgDay) copy() *fgDay {
	out := *d
	out.Devices = make(map[string][]fgSession, len(d.Devices))
	for k, l := range d.Devices {
		out.Devices[k] = append([]fgSession{}, l...)
	}
	return &out
}

// dayCopy 某天时间线(今天和待重试日取内存副本, 其余读文件); openMAC = 今天仍打开着会话的设备
func (m *fgModel) dayCopy(date string) (*fgDay, map[string]bool, error) {
	m.mu.Lock()
	if m.day != nil && m.day.Date == date {
		cp := m.day.copy()
		open := map[string]bool{}
		for mac, d := range m.devs {
			if d.open {
				open[mac] = true
			}
		}
		m.mu.Unlock()
		return cp, open, cp.readErr
	}
	if d := m.pending[date]; d != nil {
		cp := d.copy()
		m.mu.Unlock()
		return cp, nil, cp.readErr
	}
	dir := m.dir
	m.mu.Unlock()
	if dir == "" {
		return nil, nil, nil
	}
	d, err := readFgDay(dir, date)
	return d, nil, err
}

// ─── 发布给 /api/devices ─────────────────────────────────────────────

func fgValidity(interval time.Duration) time.Duration {
	return max(3*interval, fgStaleMinSeconds*time.Second)
}

// fgApplyStale 读取时按活动档/更新时间修正(纯函数)。interval = app_usage 当前间隔。
func fgApplyStale(v fgView, now time.Time, level string, interval time.Duration) fgView {
	if level == lvlHotspotOff || level == lvlNoClients {
		return fgView{State: "unknown", Reasons: []string{"热点未开或无在线设备, 不判断前台"}, Background: []fgBg{},
			TickSec: v.TickSec, Stale: true, Updated: v.Updated}
	}
	lim := fgValidity(interval)
	if age := now.Sub(time.Unix(v.Updated, 0)); v.Updated > 0 && age > lim {
		v.State, v.Stale = "stale", true
		v.Confidence /= 2
		v.Reasons = append(append([]string(nil), v.Reasons...), "数据已 "+strconv.Itoa(int(age/time.Second))+" 秒未更新")
	}
	return v
}

// fgViews 每台设备的前台视图(已按活动档修正)
func (m *fgModel) views(now time.Time, level string, interval time.Duration) map[string]fgView {
	m.mu.Lock()
	out := make(map[string]fgView, len(m.devs))
	for mac, d := range m.devs {
		if d.view.Updated == 0 {
			continue
		}
		v := d.view
		v.Reasons = append([]string(nil), v.Reasons...)
		v.Background = append([]fgBg(nil), v.Background...)
		out[mac] = v
	}
	m.mu.Unlock()
	for mac, v := range out {
		out[mac] = fgApplyStale(v, now, level, interval)
	}
	return out
}

func fgViewsByMAC(now time.Time) map[string]fgView {
	return fgSt.views(now, activityNow().Level, powerCurrent("app_usage"))
}

// ─── API ─────────────────────────────────────────────────────────────

func (s *server) apiFgTimeline(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 {
		days = 1
	}
	if days > fgKeepDays+1 {
		days = fgKeepDays + 1
	}
	mac := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mac")))
	if mac != "" && !validMAC(mac) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mac"})
		return
	}
	now, pending := clockReportAt(s.hncDir, time.Now())
	out := s.fgTimelinePayload(fgSt, mac, days, now)
	if pending {
		out["clock_pending"] = true
	}
	writeJSON(w, http.StatusOK, out)
}

type fgOutSess struct {
	MAC        string `json:"mac"`
	AppID      string `json:"app_id"`
	Name       string `json:"name"`
	Category   string `json:"category"`
	Start      int64  `json:"start"`
	End        int64  `json:"end"`
	Sec        int64  `json:"sec"`
	Confidence int    `json:"confidence"`
	Open       bool   `json:"open"`
	Eng        string `json:"eng,omitempty"` // v5.28 B4: 该段主导交互节拍(影子)
}

type fgOutApp struct {
	AppID          string  `json:"app_id"`
	Name           string  `json:"name"`
	Category       string  `json:"category"`
	FgSec          int64   `json:"fg_sec"`
	FgMin          float64 `json:"fg_min"`
	Sessions       int     `json:"sessions"`
	ActiveSec      uint64  `json:"active_sec"`                // app_time.go 字节阈值口径(对照)
	ActiveRecorded bool    `json:"active_recorded,omitempty"` // 有对应样本，含确实记为零的时长
}

// 时间线和字节阈值时长各按选中设备计算覆盖。前台有记录不代表当天读到了对照时长。
func fgHistoryDate(h *appHistoryStatus, date string, err error) *appDaySample {
	if err != nil && h.reason == "" {
		h.reason = "read_failed"
		if errors.Is(err, errFgDay) || errors.Is(err, errAppDay) {
			h.reason = "invalid_day"
		}
	}
	h.samples = append(h.samples, appDaySample{date: date, failed: err != nil})
	return &h.samples[len(h.samples)-1]
}

func fgHistoryReport(h appHistoryStatus, out map[string]any) {
	missing := false
	for i, day := range h.samples {
		if h.byMAC && h.reason == "aliases_unavailable" {
			h.samples[i].failed = true
		}
		h.found = h.found || day.found
		missing = missing || !day.found
	}
	if h.found && missing && h.reason == "" && len(h.losses) == 0 && len(h.lastCommit) == 0 {
		h.reason = "missing_days"
	}
	h.report(out)
}

func (s *server) fgTimelinePayload(m *fgModel, mac string, days int, now time.Time) map[string]interface{} {
	history := appHistoryStatus{byMAC: mac != ""}
	resolve := history.resolver(s.hncDir)
	mac = resolve(mac)
	active := history
	active.selected, active.timeMAC = mac, resolve
	sample := s.usageObservation(now)
	// 一个采样窗口内也可能已断开或换主。只为仍有归属的原始设备标记进行中，
	// 合并后的历史时段不能借用另一台当前在线设备的地址。
	var online map[string][]string
	if sample != nil {
		online = s.currentDeviceIPs(now)
	}
	sessions := []fgOutSess{}
	byApp := map[string]*fgOutApp{}
	since := ""
	var pendingDates []string
	var total int64
	var engMix [3]int64 // v5.28 B4: 各节拍段的时长(秒)汇总
	for i := days - 1; i >= 0; i-- {
		date := tzlocal.CivilDate(now, -i).Format("20060102")
		d, open, err := m.dayCopy(date)
		fgSample := fgHistoryDate(&history, date, err)
		if d != nil {
			if d.saveFailed {
				pendingDates = append(pendingDates, date)
			}
			macs := make([]string, 0, len(d.Devices))
			for k := range d.Devices {
				if !isSimMAC(strings.ToLower(k)) {
					macs = append(macs, k)
				}
			}
			sort.Strings(macs)
			for _, raw := range macs {
				dm := resolve(raw)
				if mac != "" && dm != mac {
					continue
				}
				l := d.Devices[raw]
				if since == "" && len(l) != 0 {
					since = date
				}
				for j, ss := range l {
					sec := ss.End - ss.Start
					if sec < 0 {
						sec = 0
					}
					o := fgOutSess{MAC: dm, AppID: ss.App, Name: ss.Name, Category: ss.Cat, Start: ss.Start, End: ss.End,
						Sec: sec, Confidence: int(math.Round(ss.Conf)), Open: open[raw] && j == len(l)-1 && len(online[raw]) != 0, Eng: ss.Eng}
					if i := fgEngIdx(ss.Eng); i >= 0 {
						engMix[i] += sec
					}
					sessions = append(sessions, o)
					fgSample.add(sec > 0)
					a := byApp[ss.App]
					if a == nil {
						a = &fgOutApp{AppID: ss.App, Name: ss.Name, Category: ss.Cat}
						byApp[ss.App] = a
					}
					a.FgSec += sec
					a.Sessions++
					total += sec
				}
			}
		}
		// 对照: app_time 口径的活跃秒数
		ad, err := copyAppUsageDay(s.hncDir, date)
		activeSample := fgHistoryDate(&active, date, err)
		if i == 0 && err == nil {
			gap := s.appHistoryGap(now, ad)
			activeSample.failed = gap != ""
			if gap == "aliases_unavailable" {
				// 重启后也可能由同日回执发现别名表丢失，两个口径依赖同一份归属。
				history.reason, active.reason = gap, gap
			} else if active.reason == "" {
				active.reason = gap
			}
		}
		if !isSimMAC(mac) && active.recordWriteGap(s.hncDir, date, ad) {
			activeSample.failed = true
		}
		if ad != nil {
			active.addLosses(ad)
			for _, cells := range ad.Active {
				for mk, sec := range cells {
					sep := strings.IndexByte(mk, '|')
					if sep < 0 || (mac != "" && resolve(mk[:sep]) != mac) {
						continue
					}
					id := mk[sep+1:]
					a := byApp[id]
					if a == nil {
						meta := ad.Apps[id]
						a = &fgOutApp{AppID: id, Name: meta.Name, Category: meta.Category}
						if a.Name == "" {
							a.Name = id
						}
						byApp[id] = a
					}
					a.ActiveSec += uint64(sec)
					a.ActiveRecorded = true
					activeSample.add(sec > 0)
				}
			}
		}
	}
	sort.SliceStable(sessions, func(i, j int) bool {
		if sessions[i].Start != sessions[j].Start {
			return sessions[i].Start < sessions[j].Start
		}
		return sessions[i].MAC < sessions[j].MAC
	})
	apps := make([]fgOutApp, 0, len(byApp))
	for _, a := range byApp {
		a.FgMin = math.Round(float64(a.FgSec)/60*10) / 10
		apps = append(apps, *a)
	}
	sort.Slice(apps, func(i, j int) bool {
		if apps[i].FgSec != apps[j].FgSec {
			return apps[i].FgSec > apps[j].FgSec
		}
		if apps[i].ActiveSec != apps[j].ActiveSec {
			return apps[i].ActiveSec > apps[j].ActiveSec
		}
		return apps[i].AppID < apps[j].AppID
	})
	out := map[string]interface{}{
		"ok": true, "mac": mac, "days": days, "since": since, "now": now.Unix(),
		"window_start": tzlocal.DayStart(now, 1-days).Unix(),
		"sessions":     sessions, "by_app": apps, "total_fg_sec": total,
		"merge_gap_sec": int(fgMergeGap / time.Second), "keep_days": fgKeepDays + 1,
		// v5.28 B4: 前台时间线按节拍的时长占比(影子, 供人工判断合理性)
		"engagement_mix": map[string]int64{
			"interactive": engMix[0], "passive": engMix[1], "background": engMix[2],
		},
	}
	fgHistoryReport(history, out)
	comparison := map[string]any{}
	fgHistoryReport(active, comparison)
	out["active_history"] = comparison
	if len(pendingDates) > 0 {
		out["save_pending_dates"] = pendingDates
	}
	if mac != "" {
		out["current"] = nil
		if len(online[mac]) != 0 {
			if v, ok := m.views(now, activityNow().Level, powerCurrent("app_usage"))[mac]; ok {
				out["current"] = v
			}
		}
	}
	if !sample.current() {
		// 换代或过期只撤回实时标识，历史区间与已记秒数保持原值。
		if mac != "" {
			out["current"] = nil
		}
		for i := range sessions {
			sessions[i].Open = false
		}
	}
	return out
}

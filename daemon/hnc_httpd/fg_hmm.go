// fg_hmm.go — v5.27 T4 前台 HMM(影子运行, 可切换)
//
// 为什么: fg_model.go 的「打分 + 滞回」来回跳与切换慢都靠手调阈值。这里用 HMM 的在线前向
// 滤波: 人不会每 10 秒换一次 App(转移概率很小), 一次偶然的流量尖峰压不过「一直在用的那个」;
// 而启动事件(startup_fp.go)这种强证据能让它当轮切换。
//
// 边界(工作文档 §2): 默认启用智能防抖引擎(fg_engine = hmm), /api/devices[].fg 的前台应用和
// 前台时间线默认由 HMM 决定; 用户在设置里显式切回「经典(classic)」时才走经典模型。
// 后台列表仍用经典模型的。连接归属、限速、限时一律不变(前台只用于显示与时间线)。
// 挂在 fg_model.go 每轮上, 不新开循环。
//
// ── 模型(每台设备)───────────────────────────────────────────────────────
//
//	状态 = 该设备当前跟踪的、可当前台的应用(fgCandidate)+ _none(没有前台), 最多 12 个,
//	超了丢后验最低的; 新出现的应用初始 log 先验 = log(0.02)。
//	每轮(在 stepDevLocked 算完各应用本轮分 inst 之后):
//	  转移: p_stay = exp(−dt/τ); 各状态把 1−p_stay 的质量平均分给其他状态
//	  观测: log L(a) = κ·inst_a/100; log L(_none) = κ·θ/100; 本轮有启动事件的应用再 +η
//	  后验在 log 空间归一化(log-sum-exp)
//	  决定: 后验最大者 ≥ 0.55 → 它; 否则当前前台后验 ≥ 0.25 → 保持; 否则 _none
//	置信度 = round(100 × 后验), 按 fg_model 来源封顶(_org ≤ 60、隧道 / 系统类 ≤ 50、
//	共现为主 ≤ 70), 省电粗采样(dt > 15s)再扣减 10 分(上限 ≤ 85)。两轮间隔 > 90 秒 → 与经典模型一起重置。
//
// ── 引擎开关 ─────────────────────────────────────────────────────────────
//
//	data/dpi_experiment.json {"fg_engine":"hmm"|"classic"}, 按文件身份、时间和大小缓存读取, 缺失或未显式设为 classic = hmm。
//	action dpi_fg_engine {engine}。
//
// ── 对比统计(无论选哪个引擎都记)──────────────────────────────────────────
//
//	每台有流量的设备每轮: 两套引擎各自「是否切换」「本轮前台」, 累计到小时桶
//	{rounds, agree_rounds, sec, classic:{switches, short_segments}, hmm:{…}}
//	(short_segment = 持续 < 30 秒就结束的前台段)。run/fg_compare.json, 保留 7 天,
//	随 fg 每分钟落盘一次。GET /api/fg_compare?days=1|7。
package main

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	hmmTau          = 180.0 // 秒: 前台平均停留时间尺度; p_stay = exp(−dt/τ), 10 秒一轮 ≈ 0.946
	hmmKappa        = 4.0   // 观测强度: 本轮分 100 → 似然 ×e^4
	hmmTheta        = 20.0  // _none 的等效分数: 所有应用都低于它时「没有前台」占优
	hmmEta          = 2.5   // 启动事件的额外对数似然(≈ ×12)
	hmmInitPrior    = 0.02  // 新出现的应用的初始先验
	hmmMaxStates    = 12    // 含 _none
	hmmPick         = 0.55  // 后验最大者 ≥ 它才切过去
	hmmHold         = 0.25  // 当前前台后验 ≥ 它就保持
	hmmNone         = "_none"
	hmmShortSegS    = 30 // 短于 30 秒就结束的前台段算「短段」(来回跳)
	fgEngineHMM     = "hmm"
	fgEngineClass   = "classic"
	fgCmpKeepDays   = 7
	fgCmpDevIdleTTL = 30 * time.Minute
	fgCmpMaxDevs    = 256
)

// hmmDev 一台设备的 HMM 状态
type hmmDev struct {
	logp     map[string]float64 // 状态 → log 后验(已归一化)
	cur      string             // 当前决定("" = 没有前台)
	post     float64            // cur 的后验
	dwellSec map[string]float64 // v5.34 HSMM: 各状态已驻留秒数
	cats     map[string]string  // v5.34 HSMM: 应用类别 (空时严格退化为齐次 exp(-dt/180))
	fastExit map[string]bool    // v5.34 Fast-Exit: 连接坍塌潮信号
}

// hmmWeibullStay v5.34 类别自适应威布尔风险率半马尔可夫留存概率:
//   - 游戏/短视频/直播 (k=0.68, λ=420s): 递减风险率 DFR, 越沉浸越抗后台尖峰干扰;
//   - 工具/商店/下载 (k=1.55, λ=45s): 递增风险率 IFR, 即用即走快速释放焦点;
//   - 未指定类别 (cat=="", 单测默认): 严格退化为齐次马尔可夫 exp(-dt / hmmTau)。
func hmmWeibullStay(cat string, dSec, dt float64, fastExit bool) float64 {
	if fastExit {
		return math.Exp(-dt/12.0 - 2.2)
	}
	c := strings.ToLower(strings.TrimSpace(cat))
	if c == "" {
		return math.Exp(-dt / hmmTau)
	}
	k, lam := 1.0, hmmTau
	switch {
	case c == "short_video" || c == "short-video" || strings.HasPrefix(c, "live") || strings.HasPrefix(c, "game"):
		k, lam = 0.68, 420.0
	case strings.Contains(c, "video"):
		k, lam = 0.78, 360.0
	case c == "download" || c == "app_store" || strings.HasPrefix(c, "system"):
		k, lam = 1.55, 45.0
	case c == "shopping" || c == "browser" || c == "social" || c == "news" || c == "reading":
		k, lam = 0.90, 180.0
	}
	if k == 1.0 && lam == hmmTau {
		return math.Exp(-dt / hmmTau)
	}
	h1 := math.Pow((dSec+dt)/lam, k)
	h0 := 0.0
	if dSec > 0 {
		h0 = math.Pow(dSec/lam, k)
	}
	p := math.Exp(-(h1 - h0))
	if p < 0.01 {
		return 0.01
	}
	if p > 0.995 {
		return 0.995
	}
	return p
}

func newHMMDev() *hmmDev {
	return &hmmDev{logp: map[string]float64{hmmNone: 0}}
}

func logSumExp(m map[string]float64) float64 {
	mx := math.Inf(-1)
	for _, v := range m {
		if v > mx {
			mx = v
		}
	}
	if math.IsInf(mx, -1) {
		return mx
	}
	s := 0.0
	for _, v := range m {
		s += math.Exp(v - mx)
	}
	return mx + math.Log(s)
}

func (h *hmmDev) normalize() {
	z := logSumExp(h.logp)
	for k, v := range h.logp {
		h.logp[k] = v - z
	}
}

func (h *hmmDev) postOf(id string) float64 {
	if v, ok := h.logp[id]; ok {
		return math.Exp(v)
	}
	return 0
}

// hmmStep 一轮前向滤波 + 决定(纯函数式, 只改 h)。
// inst: 应用 → 本轮分(fgScore); started: 本轮有启动事件的应用。
func hmmStep(h *hmmDev, inst map[string]float64, started map[string]bool, dt float64) {
	// 状态集合: 跟随 d.apps(消失的应用移除, 新应用以 log(0.02) 先验加入)
	for id := range h.logp {
		if id == hmmNone {
			continue
		}
		if _, ok := inst[id]; !ok {
			delete(h.logp, id)
		}
	}
	ids := make([]string, 0, len(inst))
	for id := range inst {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, ok := h.logp[id]; !ok {
			h.logp[id] = math.Log(hmmInitPrior)
		}
	}
	h.normalize()
	// 超过上限: 丢后验最低的(_none 与当前前台不丢)
	for len(h.logp) > hmmMaxStates {
		low, lv := "", math.Inf(1)
		for id, v := range h.logp {
			if id == hmmNone || id == h.cur {
				continue
			}
			if v < lv || (v == lv && id > low) {
				low, lv = id, v
			}
		}
		if low == "" {
			break
		}
		delete(h.logp, low)
	}
	h.normalize()

	// 转移 (v5.34: 支持类别自适应威布尔风险率 HSMM 与连接坍塌快退; 无类别元数据时严格等价原齐次核)
	n := len(h.logp)
	if n > 1 {
		if len(h.cats) == 0 && len(h.fastExit) == 0 {
			stay := math.Exp(-dt / hmmTau)
			for id, v := range h.logp {
				p := math.Exp(v)
				np := stay*p + (1-stay)*(1-p)/float64(n-1)
				h.logp[id] = math.Log(math.Max(np, 1e-300))
			}
		} else {
			if h.dwellSec == nil {
				h.dwellSec = map[string]float64{}
			}
			outMass := 0.0
			stayP := make(map[string]float64, n)
			curP := make(map[string]float64, n)
			for id, v := range h.logp {
				p := math.Exp(v)
				curP[id] = p
				st := math.Exp(-dt / hmmTau)
				if id != hmmNone {
					st = hmmWeibullStay(h.cats[id], h.dwellSec[id], dt, h.fastExit[id])
				}
				stayP[id] = st
				outMass += (1.0 - st) * p
			}
			shareDenom := float64(n - 1)
			for id := range h.logp {
				inflow := (outMass - (1.0-stayP[id])*curP[id]) / shareDenom
				if inflow < 0 {
					inflow = 0
				}
				np := stayP[id]*curP[id] + inflow
				h.logp[id] = math.Log(math.Max(np, 1e-300))
			}
		}
	}
	// 观测（v7 补齐显式全网静默负证据：当所有候选应用均无瞬时活动且无启动信号时，加速收敛回 _none，消除锁屏僵尸前台）
	allSilent := len(started) == 0
	for _, v := range inst {
		if v >= 1.0 {
			allSilent = false
			break
		}
	}
	for id := range h.logp {
		if id == hmmNone {
			h.logp[id] += hmmKappa * hmmTheta / 100
			if allSilent {
				h.logp[id] += 1.45
			}
			continue
		}
		h.logp[id] += hmmKappa * inst[id] / 100
		if started[id] {
			h.logp[id] += hmmEta
		}
	}
	h.normalize()

	// 决定
	best, bv := "", math.Inf(-1)
	keys := make([]string, 0, len(h.logp))
	for id := range h.logp {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		if v := h.logp[id]; v > bv {
			best, bv = id, v
		}
	}
	switch {
	case math.Exp(bv) >= hmmPick:
		if best == hmmNone {
			h.cur = ""
		} else {
			h.cur = best
		}
	case h.cur != "" && h.postOf(h.cur) >= hmmHold:
		// 保持
	default:
		h.cur = ""
	}
	if h.dwellSec == nil {
		h.dwellSec = map[string]float64{}
	}
	for id := range h.dwellSec {
		if id != h.cur {
			delete(h.dwellSec, id)
		}
	}
	if h.cur != "" {
		h.dwellSec[h.cur] += dt
		h.post = h.postOf(h.cur)
	} else {
		h.post = h.postOf(hmmNone)
	}
}

// hmmConfidence round(100×后验), 按 fg_model 的来源封顶; 省电粗采样(dt > 15s)扣减 10 分(上限 ≤ 85)
func hmmConfidence(a *fgApp, post, dt float64) int {
	c := math.Min(100*post, fgConfCap(a))
	if dt > fgCoarseSec {
		c -= 10
	}
	return int(math.Round(math.Max(c, 0)))
}

// ─── 引擎开关 ─────────────────────────────────────────────────────────

const fgExperimentLimit = 64 << 10

func fgExperimentPath(hncDir string) string {
	return filepath.Join(hncDir, "data", "dpi_experiment.json")
}

var fgEngineCache struct {
	mu     sync.Mutex
	path   string
	info   os.FileInfo
	engine string
}

// 文件被等长替换时也要刷新。缺失或未显式设为 classic 时默认为 hmm。
func fgEngineFor(hncDir string) string {
	if hncDir == "" {
		return fgEngineHMM
	}
	p := fgExperimentPath(hncDir)
	info, err := statusFileInfo(p, fgExperimentLimit)
	if err != nil {
		return fgEngineHMM
	}
	fgEngineCache.mu.Lock()
	defer fgEngineCache.mu.Unlock()
	if fgEngineCache.path == p && sameStatusFile(fgEngineCache.info, info) {
		return fgEngineCache.engine
	}
	b, _, err := readRegularSnapshot(p, info, fgExperimentLimit)
	if err != nil {
		return fgEngineHMM
	}
	eng := fgEngineHMM
	var f struct {
		FgEngine string `json:"fg_engine"`
	}
	if jsontext.Value(b).IsValid() && json.Unmarshal(b, &f) == nil && strings.TrimSpace(f.FgEngine) == fgEngineClass {
		eng = fgEngineClass
	}
	fgEngineCache.path, fgEngineCache.info, fgEngineCache.engine = p, info, eng
	return eng
}

func saveFgEngineConfig(hncDir, eng string) error {
	release, err := acquireConfigWriteLock(hncDir)
	if err != nil {
		return err
	}
	defer release()
	path := fgExperimentPath(hncDir)
	m := map[string]json.RawMessage{}
	if raw, _, err := readBackupRegular(path, fgExperimentLimit); err == nil {
		if !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &m) != nil || m == nil {
			return fmt.Errorf("dpi_experiment.json 损坏，已保留原件")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	m["fg_engine"], err = json.Marshal(eng)
	if err != nil {
		return err
	}
	b, err := rpMarshalBounded(m, fgExperimentLimit, true)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return writeFileAtomic(path, b)
}

// actionDPIFgEngine 切换前台识别引擎(原子写, 保留文件里的其它键)。
func actionDPIFgEngine(hncDir string, p map[string]string) actionResp {
	eng := strings.TrimSpace(p["engine"])
	if eng != fgEngineClass && eng != fgEngineHMM {
		return actionResp{OK: false, Error: "invalid engine", Detail: "engine must be classic or hmm"}
	}
	if err := saveFgEngineConfig(hncDir, eng); err != nil {
		return actionResp{Error: "write failed", Detail: err.Error(), Status: actionStatusFailed}
	}
	fgEngineCache.mu.Lock()
	fgEngineCache.path = ""
	fgEngineCache.info = nil
	fgEngineCache.mu.Unlock()
	fgSt.mu.Lock()
	sameDir := fgSt.dir == hncDir
	fgSt.mu.Unlock()
	if sameDir {
		fgSt.setEngine(eng)
	}
	return actionResp{OK: true, Detail: "fg_engine=" + eng}
}

// ─── 对比统计 ─────────────────────────────────────────────────────────

type fgCmpEngine struct {
	Switches      int `json:"switches"`
	ShortSegments int `json:"short_segments"`
}

type fgCmpBucket struct {
	Hour    int64       `json:"hour"` // 小时起点(unix)
	Rounds  int         `json:"rounds"`
	Agree   int         `json:"agree_rounds"`
	Sec     float64     `json:"sec"` // 设备 × 秒(观测时长, 算「每小时」用)
	Classic fgCmpEngine `json:"classic"`
	HMM     fgCmpEngine `json:"hmm"`
}

type fgCmpFile struct {
	Schema  int            `json:"schema"`
	Buckets []*fgCmpBucket `json:"buckets"`
}

// fgCmpDev 每台设备两套引擎各自当前段的开始时间
type fgCmpDev struct {
	classicCur, hmmCur     string
	classicSince, hmmSince time.Time
	lastSeen               time.Time
}

type fgCompare struct {
	buckets map[int64]*fgCmpBucket
	devs    map[string]*fgCmpDev
	dirty   bool
	loaded  bool
}

func newFgCompare() *fgCompare {
	return &fgCompare{buckets: map[int64]*fgCmpBucket{}, devs: map[string]*fgCmpDev{}}
}

func fgCmpPath(hncDir string) string { return filepath.Join(hncDir, "run", "fg_compare.json") }

// forget 单台设备离线或遗忘时清理其段起点记录。
func (c *fgCompare) forget(mac string) {
	if c == nil || c.devs == nil {
		return
	}
	delete(c.devs, mac)
	if norm := strings.ToLower(strings.TrimSpace(mac)); norm != mac {
		delete(c.devs, norm)
	}
}

// pruneDevs 在 fgCompare 入口自洁: 驱逐静默超过 30 分钟的陈旧设备, 并强制执行 256 台硬上限。
func (c *fgCompare) pruneDevs(now time.Time, keepMAC string) {
	if c == nil || len(c.devs) == 0 {
		return
	}
	if !now.IsZero() {
		for k, d := range c.devs {
			if k == keepMAC {
				continue
			}
			if d == nil || (!d.lastSeen.IsZero() && now.Sub(d.lastSeen) > fgCmpDevIdleTTL) {
				delete(c.devs, k)
			}
		}
	}
	for len(c.devs) > fgCmpMaxDevs {
		var oldestKey string
		var oldestAt time.Time
		hasOldest := false
		for k, d := range c.devs {
			if k == keepMAC {
				continue
			}
			var ls time.Time
			if d != nil {
				ls = d.lastSeen
			}
			if !hasOldest || ls.Before(oldestAt) || (ls.Equal(oldestAt) && k < oldestKey) {
				oldestKey = k
				oldestAt = ls
				hasOldest = true
			}
		}
		if !hasOldest {
			break
		}
		delete(c.devs, oldestKey)
	}
}

func (c *fgCompare) bucket(now time.Time) *fgCmpBucket {
	h := now.Unix() / 3600 * 3600
	b := c.buckets[h]
	if b == nil {
		b = &fgCmpBucket{Hour: h}
		c.buckets[h] = b
		cut := h - fgCmpKeepDays*24*3600
		for k := range c.buckets {
			if k < cut {
				delete(c.buckets, k)
			}
		}
	}
	return b
}

// record 一台有流量的设备一轮: 两套引擎本轮的前台("" = 没有)
func (c *fgCompare) record(mac string, now time.Time, dt float64, classic, hmm string) {
	c.pruneDevs(now, "")
	d := c.devs[mac]
	if d == nil {
		// 第一次看到这台设备(或静默超 30m 重来): 当前段起点未知(since 为零值), 结束时不算短段
		d = &fgCmpDev{classicCur: classic, hmmCur: hmm}
		c.devs[mac] = d
	}
	d.lastSeen = now
	if len(c.devs) > fgCmpMaxDevs {
		c.pruneDevs(now, mac)
	}
	b := c.bucket(now)
	b.Rounds++
	b.Sec += dt
	if classic == hmm {
		b.Agree++
	}
	step := func(cur *string, since *time.Time, next string, e *fgCmpEngine) {
		if *cur == next {
			return
		}
		e.Switches++
		if *cur != "" && !since.IsZero() && now.Sub(*since) < hmmShortSegS*time.Second {
			e.ShortSegments++
		}
		*cur, *since = next, now
	}
	step(&d.classicCur, &d.classicSince, classic, &b.Classic)
	step(&d.hmmCur, &d.hmmSince, hmm, &b.HMM)
	c.dirty = true
}

// reset 模型整体重置时清空所有设备段起点(下一轮重新开始计)
func (c *fgCompare) reset() { c.devs = map[string]*fgCmpDev{} }

func (c *fgCompare) load(hncDir string) {
	if c.loaded {
		return
	}
	c.loaded = true
	b, err := os.ReadFile(fgCmpPath(hncDir))
	if err != nil || len(b) > 1<<20 {
		return
	}
	var f fgCmpFile
	if json.Unmarshal(b, &f) != nil {
		return
	}
	for _, x := range f.Buckets {
		if x != nil && x.Hour > 0 {
			if cur := c.buckets[x.Hour]; cur != nil {
				// 内存里已经记了的(load 之前)叠加上去
				x.Rounds += cur.Rounds
				x.Agree += cur.Agree
				x.Sec += cur.Sec
				x.Classic.Switches += cur.Classic.Switches
				x.Classic.ShortSegments += cur.Classic.ShortSegments
				x.HMM.Switches += cur.HMM.Switches
				x.HMM.ShortSegments += cur.HMM.ShortSegments
			}
			c.buckets[x.Hour] = x
		}
	}
}

func (c *fgCompare) snapshot(now time.Time) []byte {
	c.pruneDevs(now, "")
	cut := now.Unix()/3600*3600 - fgCmpKeepDays*24*3600
	f := fgCmpFile{Schema: 1}
	for h, b := range c.buckets {
		if h >= cut {
			cp := *b
			f.Buckets = append(f.Buckets, &cp)
		}
	}
	sort.Slice(f.Buckets, func(i, j int) bool { return f.Buckets[i].Hour < f.Buckets[j].Hour })
	b, _ := json.Marshal(f)
	return b
}

// summary days 天内合计
func (c *fgCompare) summary(now time.Time, days int) map[string]interface{} {
	c.pruneDevs(now, "")
	cut := now.Unix() - int64(days)*24*3600
	var tot fgCmpBucket
	for h, b := range c.buckets {
		if h+3600 <= cut {
			continue
		}
		tot.Rounds += b.Rounds
		tot.Agree += b.Agree
		tot.Sec += b.Sec
		tot.Classic.Switches += b.Classic.Switches
		tot.Classic.ShortSegments += b.Classic.ShortSegments
		tot.HMM.Switches += b.HMM.Switches
		tot.HMM.ShortSegments += b.HMM.ShortSegments
	}
	hours := tot.Sec / 3600
	perHour := func(n int) float64 {
		if hours <= 0 {
			return 0
		}
		return round2(float64(n) / hours)
	}
	eng := func(e fgCmpEngine) map[string]interface{} {
		return map[string]interface{}{
			"switches": e.Switches, "short_segments": e.ShortSegments,
			"switches_per_hour": perHour(e.Switches), "short_per_hour": perHour(e.ShortSegments),
		}
	}
	agree := 0.0
	if tot.Rounds > 0 {
		agree = math.Round(float64(tot.Agree)/float64(tot.Rounds)*1000) / 10
	}
	return map[string]interface{}{
		"rounds": tot.Rounds, "agree_rounds": tot.Agree, "agree_pct": agree,
		"device_hours": round2(hours), "classic": eng(tot.Classic), "hmm": eng(tot.HMM),
	}
}

// ─── API ──────────────────────────────────────────────────────────────

// apiFgCompare GET /api/fg_compare?days=1|7
func (s *server) apiFgCompare(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	days := 1
	if d := r.URL.Query().Get("days"); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || (n != 1 && n != 7) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "days must be 1 or 7"})
			return
		}
		days = n
	}
	out := fgSt.compareSummary(s.hncDir, time.Now(), days)
	out["ok"] = true
	out["days"] = days
	out["engine"] = fgEngineFor(s.hncDir)
	writeJSON(w, http.StatusOK, out)
}

func (m *fgModel) compareSummary(hncDir string, now time.Time, days int) map[string]interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dir == "" && hncDir != "" {
		// 还没 load 过(进程刚起 / 单测): 只读盘上的
		c := newFgCompare()
		c.load(hncDir)
		return c.summary(now, days)
	}
	return m.cmp.summary(now, days)
}

// actionstats.go — v5.28 A2: watchdog 动作记账(失败不再被吞掉)。
//
// 背景: v5.26 真机上 `action tc_uplink_healthy` 一直 exit 127(脚本里调
// 的命令不存在), Go 侧 `_ = runAction(...)` 丢掉返回码, 几个版本没人发现。
//
// runAction 在恢复动作读回后把同一份核验结果交给调度与记账。
// 直接运行的辅助命令由 record 记账，探测类动作允许表内的正常非零码。
// 十分钟分桶保留一天，每分钟随主循环写入 run/watchdog_actions.json。
// 主循环和辅助命令可能并发上报，统计和快照共用同一把锁。
package main

import (
	"encoding/json"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"hnc.io/dpid/runfs"
)

// actionNormalRC 每个动作「正常非零返回码」表(其余非零码都算失败)。
var actionNormalRC = map[string]map[int]bool{
	"is_doze":      {1: true},
	"iface_detect": {1: true},
}

const (
	// actionsFile 记账落盘路径(httpd /api/power 与自检读它)。
	actionsFile = runDir + "/watchdog_actions.json"
	// actionsFlushEvery 落盘节奏(随主循环 tick, 不新开循环)。
	actionsFlushEvery = 60 * time.Second
)

// actionFailed 单次调用结果是否算失败(分类规则见文件头)。
func actionFailed(name string, rc int, err error) bool {
	if err != nil {
		return true // 起进程失败 / 超时(runAction 已把超时写成 rc=-1 + err)
	}
	switch rc {
	case 126, 127, 64, -1:
		return true
	}
	if rc == 0 {
		return false
	}
	return !actionNormalRC[name][rc]
}

// actionBucketSec 记账桶宽。v5.28 审查: 原为整点小时桶, 而「最近 1 小时」只收起点在
// 窗口内的桶 —— 11:05 时 10:00 桶整个被丢, calls_1h 只剩 5 分钟的数据(自检
// 「调用偏多」「1 小时内出现 127」都会严重少算)。改为 10 分钟桶, 与窗口有重叠
// 就计入: 统计窗口为 60~70 分钟, 误差 ≤ 1/6。
const actionBucketSec = 600

// hourKey at 所属记账桶的起点(Unix 秒, 10 分钟对齐; 名字沿用)。
func hourKey(at time.Time) int64 { return at.Unix() / actionBucketSec * actionBucketSec }

type actionReceipt struct {
	at int64
	rc int
	actionVerdict
}

type actionHour struct {
	last, fail actionReceipt
	degraded   uint64
	calls      uint64
	fails      uint64
	totalMS    float64
	maxMS      float64
}

type actionCounter struct {
	buckets    map[int64]*actionHour // 十分钟起点 → 桶
	last, fail actionReceipt
	hasFail    bool
	lifeCalls  uint64
	lifeFails  uint64
}

type actionStats struct {
	mu       sync.Mutex
	m        map[string]*actionCounter
	clock    func() time.Time
	observed int64
}

var wdActions = &actionStats{
	m:     make(map[string]*actionCounter),
	clock: func() time.Time { return nowFn() },
}

// 生产环境在同一个锁内取时，避免把并发命令较早的启动时间误当作回拨。
// 只要任一动作或快照发现回拨就同时清理所有动作，防止下次刷盘时已追平。
func (s *actionStats) observeLocked(at time.Time) time.Time {
	if s.clock != nil {
		at = s.clock()
	}
	if at.Unix() < s.observed {
		for _, c := range s.m {
			c.discardFuture(at.Unix())
		}
	}
	s.observed = at.Unix()
	return at
}

// 校时回拨后删除整个未来桶，连同已混入未来记录的边界桶。
// 只跳过它们会在墙钟追平后重复告警。重建最近回执时保留更早桶内的真失败。
func (c *actionCounter) discardFuture(now int64) {
	if c.last.at <= now {
		return
	}
	c.last, c.fail = actionReceipt{}, actionReceipt{}
	c.hasFail = false
	for k, h := range c.buckets {
		if k > now || h.last.at > now {
			delete(c.buckets, k)
			continue
		}
		if h.last.at > c.last.at {
			c.last = h.last
		}
		if h.fails > 0 && (!c.hasFail || h.fail.at > c.fail.at) {
			c.fail = h.fail
			c.hasFail = true
		}
	}
}

// bucket 返回动作 name 在 at 所属的十分钟桶。
func (s *actionStats) bucket(name string, at time.Time) *actionHour {
	c := s.m[name]
	if c == nil {
		c = &actionCounter{buckets: make(map[int64]*actionHour)}
		s.m[name] = c
	}
	k := hourKey(at)
	h := c.buckets[k]
	if h == nil {
		// 顺带淘汰 24 小时以前的桶(懒清理, flush 也做一遍)。
		cutoff := at.Add(-24 * time.Hour).Unix()
		for kk := range c.buckets {
			if kk < cutoff {
				delete(c.buckets, kk)
			}
		}
		h = &actionHour{}
		c.buckets[k] = h
	}
	return h
}

// record 记一次动作调用。at 用 nowFn()(测试可拨)。
func (s *actionStats) record(name string, rc int, err error, ms float64, at time.Time) {
	// 无恢复上下文的调用无法确认降级。
	res := actionResult{exitCode: rc, err: err}
	if rc == 0 && err == nil {
		res.verdict = actionVerdict{result: "completed"}
	} else {
		res.verdict = classifyAction(name, nil, res)
	}
	s.recordResult(name, res, ms, at)
}

func (s *actionStats) recordResult(name string, res actionResult, ms float64, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at = s.observeLocked(at)
	h := s.bucket(name, at)
	c := s.m[name]
	h.calls++
	h.totalMS += ms
	h.maxMS = max(h.maxMS, ms)
	c.last = actionReceipt{at.Unix(), res.exitCode, res.verdict}
	h.last = c.last
	c.lifeCalls++
	if !res.verdict.completed() {
		h.fails++
		c.lifeFails++
		c.fail, h.fail = c.last, c.last
		c.hasFail = true
	} else if res.verdict.result == "degraded" {
		h.degraded++
	}
}

// wdActionOutItem run/watchdog_actions.json 里每个动作的条目。
type wdActionOutItem struct {
	Calls1H        uint64  `json:"calls_1h"`
	Fails1H        uint64  `json:"fails_1h"`
	Degraded1H     uint64  `json:"degraded_1h,omitempty"`
	LastResult     string  `json:"last_result,omitempty"`
	LastRC         int     `json:"last_rc"`
	LastFailRC     *int    `json:"last_fail_rc,omitempty"`
	LastFailReason string  `json:"last_fail_reason,omitempty"`
	LastFailAt     int64   `json:"last_fail_at"` // Unix 秒, 0=从未失败
	AvgMS          float64 `json:"avg_ms"`       // 1h 窗口内
	MaxMS          float64 `json:"max_ms"`       // 1h 窗口内
}

type wdActionOut struct {
	Schema      int                        `json:"schema"`
	Version     string                     `json:"version,omitempty"`
	VersionCode string                     `json:"version_code,omitempty"`
	GeneratedAt int64                      `json:"generated_at"`
	Actions     map[string]wdActionOutItem `json:"actions"`
	Order       []string                   `json:"order"` // 按 calls_1h 降序(前端小表用)
	// 规则健康检查判不了(netlink / iptables 跑不起来, 那一轮跳过)的累计次数
	// (看门狗启动以来; 自检「看门狗动作」行显示)。v5.33 起替代 v5.29–v5.32 的
	// native_mismatch(shell 对照已删)。只读快照, 不参与 actions 合计。
	NativeUnknown int `json:"native_unknown,omitempty"`
	// 设备发现写者(m4_owner.go)的写出次数 / 失败次数(自检「看门狗动作」行显示)。
	// v5.33: C 版发现删除, 影子比对(m4_checks / m4_mismatch)、写者开关(m4_owner)
	// 与切换次数(m4_switches)随之删除。
	M4GoWrites     uint64 `json:"m4_go_writes,omitempty"`
	M4GoWriteFails uint64 `json:"m4_go_write_fails,omitempty"`
}

// snapshot 只合计与最近一小时相交的十分钟桶。
func (s *actionStats) snapshot(now time.Time) wdActionOut {
	s.mu.Lock()
	defer s.mu.Unlock()
	now = s.observeLocked(now)
	out := wdActionOut{
		Schema:      1,
		Version:     currentWatchdogVersion(),
		VersionCode: versionCode,
		GeneratedAt: now.Unix(),
		Actions:     make(map[string]wdActionOutItem, len(s.m)),
	}
	if wdActionsSnapshotExtra != nil {
		out.NativeUnknown = wdActionsSnapshotExtra()
	}
	if wdActionsM4WriterExtra != nil {
		out.M4GoWrites, out.M4GoWriteFails = wdActionsM4WriterExtra()
	}
	for name, c := range s.m {
		var it wdActionOutItem
		var total float64
		it.LastRC, it.LastResult = c.last.rc, c.last.result
		if c.hasFail {
			it.LastFailAt = c.fail.at
			rc := c.fail.rc
			it.LastFailRC, it.LastFailReason = &rc, c.fail.reason
		}
		cutoff := now.Add(-time.Hour).Unix()
		for k, h := range c.buckets {
			if k < now.Add(-24*time.Hour).Unix() {
				delete(c.buckets, k)
				continue
			}
			if k > now.Unix() || k+actionBucketSec <= cutoff {
				continue
			}
			it.Calls1H += h.calls
			it.Fails1H += h.fails
			it.Degraded1H += h.degraded
			total += h.totalMS
			if h.maxMS > it.MaxMS {
				it.MaxMS = h.maxMS
			}
		}
		if it.Calls1H > 0 {
			it.AvgMS = total / float64(it.Calls1H)
		}
		out.Actions[name] = it
	}
	// order: calls_1h 降序, 同数按名字稳定
	for name := range out.Actions {
		out.Order = append(out.Order, name)
	}
	sort.Slice(out.Order, func(i, j int) bool {
		a, b := out.Actions[out.Order[i]], out.Actions[out.Order[j]]
		if a.Calls1H != b.Calls1H {
			return a.Calls1H > b.Calls1H
		}
		return out.Order[i] < out.Order[j]
	})
	return out
}

var wdAtomicSeq atomic.Uint64

// wdWriteAtomic 同目录唯一临时文件写完 fsync 再 rename, 任何一步失败(含 ENOSPC)立即删除 .tmp。
func wdWriteAtomic(path string, data []byte, mode os.FileMode) error {
	return runfs.WriteAtomic(path, data, mode, false)
}

// flush 原子写 run/watchdog_actions.json(tmp + fsync + rename)。
func (s *actionStats) flush(path string, now time.Time) error {
	out := s.snapshot(now)
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return wdWriteAtomic(path, b, 0o644)
}

// actionsTotal1H 所有动作 calls_1h 之和(自检「外部进程合计」口径)。
func (o wdActionOut) actionsTotal1H() uint64 {
	var n uint64
	for _, it := range o.Actions {
		n += it.Calls1H
	}
	return n
}

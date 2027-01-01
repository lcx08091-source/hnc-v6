// 手动 TCP 建连采样。仅在本机授权请求存续时运行，不发送应用数据。
// 不轮换目标，不借用 Autorate 的可配置目标或按流量猜测的备用出口。
package main

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"
)

const (
	qualitySamples = 10
	qualityTTL     = 5 * time.Minute
	qualityTimeout = 700 * time.Millisecond
)

type radioQualityResult struct {
	Available  bool    `json:"available"`
	Detail     string  `json:"detail"`
	Slot       int     `json:"slot"`
	TS         int64   `json:"ts"`
	Attempts   int     `json:"attempts"`
	Failed     int     `json:"failed"`
	P50MS      float64 `json:"p50_ms,omitzero"`
	P90MS      float64 `json:"p90_ms,omitzero"`
	Comparison string  `json:"comparison"`
	path       uint64
}

// 进程内只留一轮汇总。订阅序号仅用于区分换卡，不返回、不落盘。
type radioQualityHistory struct {
	mu     sync.Mutex
	last   *qualityBaseline
	expiry *time.Timer
}

type qualityBaseline struct {
	at                time.Time
	slot, sub, failed int
	p50, p90          float64
	path              uint64
}

// 只在本进程内比较路径。保留带随机种子的摘要，基线不留源地址和接口名。
var qualityPathSeed = maphash.MakeSeed()

func (prev *qualityBaseline) matches(r radioQualityResult, sub int) bool {
	return prev != nil && prev.slot == r.Slot && prev.sub == sub && prev.path == r.path
}

// 切卡、出口变化或中途无法复核时，恢复原链路也要重新建立基线。
// 只有同卡同链路下单纯的成功次数不足才可保留上次结果。
func (h *radioQualityHistory) discardChanged(r radioQualityResult, sub int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.last == nil || h.last.matches(r, sub) {
		return
	}
	if h.expiry != nil {
		h.expiry.Stop()
	}
	h.last, h.expiry = nil, nil
}

func (h *radioQualityHistory) compare(r radioQualityResult, sub int, now time.Time) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	prev := h.last
	curr := &qualityBaseline{now, r.Slot, sub, r.Failed, r.P50MS, r.P90MS, r.path}
	h.last = curr
	if h.expiry != nil {
		h.expiry.Stop()
	}
	h.expiry = time.AfterFunc(qualityTTL, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.last == curr {
			h.last, h.expiry = nil, nil
		}
	})
	// Android 在休眠期间可能暂停单调时钟。墙钟回拨或超龄也不可比较。
	if prev == nil ||
		now.Before(prev.at) || now.Sub(prev.at) >= qualityTTL ||
		now.UnixMilli() < prev.at.UnixMilli() || now.UnixMilli()-prev.at.UnixMilli() >= qualityTTL.Milliseconds() {
		return "已记录本轮。请保持上网卡、出口、位置和负载一致，在 5 分钟内再测一次。"
	}
	if !prev.matches(r, sub) {
		return "上网卡或蜂窝出口已变化，本轮单独记录。请在 5 分钟内保持条件一致再测。"
	}
	return fmt.Sprintf("同卡同目标上次 P50 %.1f ms，P90 %.1f ms，连接失败 %d/%d。仅作观察，未控制后台负载。", prev.p50, prev.p90, prev.failed, qualitySamples)
}

type qualityCard struct {
	physical  string
	tethered  bool
	slot, sub int
}

type qualityLink struct {
	device string
	index  int
	source netip.Addr
}

type qualityProbe struct {
	card    func(context.Context) (qualityCard, bool)
	link    func(context.Context, qualityCard) (qualityLink, bool)
	connect func(context.Context, qualityLink) (time.Duration, error)
	gap     time.Duration
}

func (s *server) radioQuality(ctx context.Context) (radioQualityResult, error) {
	if ctx.Err() != nil {
		return radioQualityResult{}, ctx.Err()
	}
	if runtime.GOOS != "android" || os.Geteuid() != 0 || s.simActive() || s.draining.Load() {
		return radioQualityResult{TS: time.Now().Unix(), Detail: "当前环境不支持本机蜂窝链路采样。"}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 19*time.Second)
	defer cancel()
	probe := qualityProbe{card: s.qualityCard, link: s.qualityLink, connect: qualityTCP, gap: 150 * time.Millisecond}
	return probe.sample(ctx, &s.radioAPI.quality)
}

func (p qualityProbe) sample(ctx context.Context, h *radioQualityHistory) (radioQualityResult, error) {
	var r radioQualityResult
	card, ok := p.card(ctx)
	unconfirmed := func(detail string) (radioQualityResult, error) {
		h.discardChanged(r, card.sub)
		r.Detail, r.TS = detail, time.Now().Unix()
		return r, ctx.Err()
	}
	if !ok || ctx.Err() != nil {
		return unconfirmed("未确认当前蜂窝上游和上网卡，未发起连接。")
	}
	var link qualityLink
	var values []time.Duration
	for i := 0; i < qualitySamples; i++ {
		if i != 0 {
			select {
			case <-ctx.Done():
				return unconfirmed("采样已中断，无法复核上网卡和出口。")
			case <-time.After(p.gap):
			}
		}
		path, ok := p.link(ctx, card)
		if !ok || i != 0 && path != link || ctx.Err() != nil {
			return unconfirmed("蜂窝路由或接口无法确认，已停止采样。")
		}
		link = path
		child, cancel := context.WithTimeout(ctx, qualityTimeout)
		d, err := p.connect(child, link)
		cancel()
		if ctx.Err() != nil {
			return unconfirmed("采样已中断，无法复核上网卡和出口。")
		}
		if errors.Is(err, errQualityBinding) {
			return unconfirmed("无法确认绑定蜂窝接口，未改用其他网络。")
		}
		r.Attempts++
		if err != nil || d <= 0 || d > qualityTimeout {
			r.Failed++
			continue
		}
		values = append(values, d)
	}
	if after, ok := p.card(ctx); !ok || after != card || ctx.Err() != nil {
		return unconfirmed("上游或上网卡已变化或无法复核，本次不作比较。")
	}
	if after, ok := p.link(ctx, card); !ok || after != link || ctx.Err() != nil {
		return unconfirmed("数据连接已变化或无法复核，本次不作比较。")
	}
	r.Slot = card.slot
	r.path = maphash.Comparable(qualityPathSeed, struct {
		qualityLink
		tethered bool
	}{link, card.tethered})
	if len(values) < 5 {
		return unconfirmed("成功连接不足 5 次，无法可靠估计延迟。连接失败不代表丢包。")
	}
	slices.Sort(values)
	n := len(values)
	// 中位数取两个中间值的均值，P90 使用最近秩。只计成功建连。
	median := (values[(n-1)/2] + values[n/2]) / 2
	ms := func(d time.Duration) float64 {
		return float64(max(d.Round(100*time.Microsecond), 100*time.Microsecond)) / float64(time.Millisecond)
	}
	r.P50MS, r.P90MS = ms(median), ms(values[(9*n-1)/10])
	now := time.Now()
	r.TS, r.Available = now.Unix(), true
	r.Detail = "本机使用蜂窝出口。"
	if card.tethered {
		r.Detail = "本机与热点使用同一蜂窝出口。"
	}
	r.Detail += "仅统计本机成功的 TCP 建连时间。连接失败不代表丢包，结果受目标和后台负载影响。"
	r.Comparison = h.compare(r, card.sub, now)
	return r, nil
}

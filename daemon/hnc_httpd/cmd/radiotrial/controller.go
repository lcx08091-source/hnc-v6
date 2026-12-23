//go:build hnc_trial_lab

// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"context"
	"fmt"
	"time"

	"hnc_httpd/internal/qmibands"
)

type controller struct {
	db     *journal
	phone  func(ctx context.Context, op, input string) string
	rats   func(context.Context) [2]string
	sample func(context.Context) (qmibands.MappingSample, bool)
	say    func(string)
}

func pause(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return ctx.Err() == nil
	}
}

type observation struct {
	frame qmibands.MappingFrame
	bands qmibands.MappingSample
}

// Bracket each private modem observation with Android identity, permission,
// network and cache checks. A stale Android icon alone is never sufficient.
func (c controller) observe(ctx context.Context, want pair) (observation, bool) {
	fail := func(msg string) (observation, bool) {
		if ctx.Err() != nil {
			msg = "采样超时或被中断。"
		}
		c.say(msg)
		return observation{}, false
	}
	at := time.Now()
	if ctx.Err() != nil {
		return fail("")
	}
	got, ok := parsePair(c.phone(ctx, "read", ""))
	if !ok {
		return fail("无法核对卡槽、通话状态或测量权限。")
	}
	if !sameSelection(got, want) {
		return fail("卡槽、上网卡或用户偏好与本阶段预期不一致。")
	}
	if got.link == "DOWN" {
		return fail("上网卡报告数据连接已断开，停止采样。")
	}
	rats := c.rats(ctx)
	expected := "nr"
	if want.mask[want.active-1]&nr == 0 {
		expected = "lte"
	}
	if got.link != "UP" || rats[want.active-1] != expected {
		if !pause(ctx, 1800*time.Millisecond) {
			return fail("")
		}
		if c.phone(ctx, "read", "") != want.line() {
			return fail("未能再次确认双卡偏好和上网卡数据连接。")
		}
		rats = c.rats(ctx)
	}
	if rats[want.active-1] != expected || rats[2-want.active] == "" || ctx.Err() != nil {
		return fail("Android 双卡制式缓存缺失或尚未跟上本阶段。")
	}
	sample, ok := c.sample(ctx)
	if !ok || ctx.Err() != nil {
		return fail("高通两路订阅未同时取得可核对的偏好和单一服务制式，或已有锁定信号。")
	}
	if expected == "nr" && !sample.Complete() {
		return fail("高通原始频段字段不完整，无法比对。")
	}
	if c.rats(ctx) != rats || c.phone(ctx, "read", "") != want.line() || ctx.Err() != nil {
		return fail("采样期间卡槽、制式、数据连接或权限发生变化。")
	}
	f := qmibands.MappingFrame{At: at, ActiveSlot: want.active, Binding: want.token, Slots: want.slots(rats), Clients: sample.Clients}
	if f.Slots != f.Clients && !(f.Slots[0] == f.Clients[1] && f.Slots[1] == f.Clients[0]) {
		return fail("Android 与高通两路的偏好或服务制式对不上。")
	}
	return observation{f, sample}, true
}

func (c controller) trial(ctx context.Context, p pair) bool {
	if !p.ready() {
		return false
	}
	c.say(fmt.Sprintf("卡 %d · 先核对两卡许可、数据连接、服务制式与高通两路原始配置。", p.active))
	first, ok := c.observe(ctx, p)
	if !ok || ctx.Err() != nil {
		c.say("试切前读数缺失或不一致，已停止，未改动网络。")
		return false
	}
	e, err := c.db.start(p)
	if err != nil {
		c.say("不能安全保存原偏好，已停止。请核对是否有上次未完成的记录。")
		return false
	}
	middle, seen, issued := c.change(ctx, e)
	if !issued {
		// A concurrent edit can equal our intended target even if we never
		// called the setter. Our own unissued operation has nothing to undo.
		c.say("试切未发出，未改动网络。")
		c.db.clear(e)
		return false
	}
	// Restoration is independent of terminal lifetime, observation deadline,
	// location access and data connectivity.
	final, restored := c.recover(e, !seen)
	if !restored {
		return false
	}
	if !seen {
		c.say("试切阶段缺少一致读数，本轮不推断双卡映射。")
		return false
	}
	if !connected(final, p) || ctx.Err() != nil {
		return false
	}
	c.say("正在复核两路频段配置，等待 5G 制式更新。")
	post, cancel := context.WithTimeout(ctx, 16*time.Second)
	defer cancel()
	if !pause(post, 2*time.Second) {
		return false
	}
	last, ok := c.observe(post, p)
	if !ok {
		c.say("恢复后未取得一致的双路读数，频段复核及动态映射未确认。")
		return false
	}
	if !first.bands.SamePolicy(last.bands) {
		c.say("高通两路原始配置与恢复后读数不一致。未向基带写入，请检查系统网络设置。")
		return false
	}
	c.say("高通双订阅 · 硬件频段清单、制式与 LTE、NR SA、NSA 原始配置前后一致。")
	frames := [3]qmibands.MappingFrame{first.frame, middle.frame, last.frame}
	slot := qmibands.InferPrimarySlot(frames, true, time.Now())
	if slot == 0 {
		c.say("双卡变化未形成唯一对应，本轮映射未确认。")
		return false
	}
	c.say(fmt.Sprintf("卡 %d · 系统制式缓存与对应高通服务读数均为 NR → LTE → NR。", p.active))
	c.say(fmt.Sprintf("本轮推测 · 卡 %d 对应高通主订阅，卡 %d 对应副订阅。不可沿用到下次。", slot, 3-slot))
	return true
}

// These status values are returned only before entering the Java setter.
// A refusal, timeout, malformed reply or lost response may have side effects.
func notSent(status string) bool {
	switch status {
	case "LOCATION", "CALL", "LOCKED", "MODEL", "DENIED", "UNAVAILABLE", "CHANGED":
		return true
	}
	return false
}

func (c controller) change(parent context.Context, e entry) (observation, bool, bool) {
	ctx, cancel := context.WithTimeout(parent, 16*time.Second)
	defer cancel()
	c.say("原偏好已保存。尝试仅暂停上网卡 5G 许可，随后自动核对和还原。")
	if current, err := c.db.load(); err != nil || current != e || ctx.Err() != nil || !e.fresh() {
		return observation{}, false, false
	}
	status := c.phone(ctx, "drop", e.original.line()+"\n")
	if notSent(status) {
		return observation{}, false, false
	}
	if status != "ACCEPTED" {
		c.say("试切请求没有获得确认，转入恢复核对。")
		return observation{}, false, true
	}
	if !pause(ctx, 3*time.Second) {
		return observation{}, false, true
	}
	mid, ok := c.observe(ctx, e.original.temporary())
	if ok {
		c.say("仅目标卡关闭 5G 许可，观察到 LTE，另一卡偏好未变。")
	} else {
		c.say("试切中未确认全部读数，提前结束采样。")
	}
	return mid, ok, true
}

func sameSelection(got, want pair) bool {
	got.link = want.link
	return got == want
}

func connected(v, original pair) bool {
	return v.active == original.active && v.preferred == original.preferred && v.link == "UP"
}

// A lost ACK can still be followed by a late change. Allow a bounded
// settling interval before accepting "already original". A write is only
// made from the exact temporary value on the original subscription.
func (c controller) recover(e entry, uncertain bool) (pair, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 32*time.Second)
	defer cancel()
	c.say("恢复核对中，请保持原卡，不要强停。")
	p := e.original
	i := p.active - 1
	target := p.temporary().mask[i]
	settle := time.Now()
	if uncertain && !e.attempted {
		settle = settle.Add(10 * time.Second)
	}
	previous := false
	var confirmed pair
	for ctx.Err() == nil {
		current, err := c.db.load()
		if err != nil || current != e {
			break
		}
		raw := c.phone(ctx, "verify", "")
		v, ok := parsePair(raw)
		if !ok {
			if raw == "CALL" || raw == "CHANGED" || raw == "DENIED" {
				c.say("通话、卡槽或系统权限检查未通过，已停止恢复。")
				break
			}
			previous = false
		} else if v.token != p.token {
			c.say("卡槽对应的订阅已变化，未覆盖新卡。")
			break
		} else if v.mask[i] == target {
			previous = false
			if !e.attempted {
				if !e.fresh() || ctx.Err() != nil {
					c.say("已超时、跨重启或无法核对本次启动，禁止自动写回。")
					break
				}
				next, err := c.db.markAttempt(e)
				if err != nil {
					break
				}
				e = next
				status := c.phone(ctx, "back", p.line()+"\n")
				if notSent(status) {
					// Re-arm only for a later explicit --restore, never loop the setter.
					c.say("系统暂不允许发起恢复，请先检查通话及卡槽。")
					if current, st, err := c.db.snapshot(); err == nil && current == e {
						e.attempted = false
						_, _ = c.db.publish(e, st)
					}
					return pair{}, false
				}
				if status != "ACCEPTED" {
					c.say("恢复请求未获确认，将按实际读回值核对。")
				}
				settle = time.Now()
			}
		} else if v.mask[i] != p.mask[i] {
			c.say("目标卡已是其他偏好，未覆盖外部修改。")
			break
		} else if v.mask != p.mask {
			c.say("另一卡偏好与原值不同，未改写另一卡。")
			break
		} else if !time.Now().Before(settle) {
			if previous && ctx.Err() == nil {
				confirmed = v
				break
			}
			previous = true
		}
		if !pause(ctx, 1500*time.Millisecond) {
			break
		}
	}
	if confirmed.token == "" {
		if e.attempted {
			c.say("已记录一次恢复尝试，不重复下发。请在系统设置核对原数据卡的 5G 开关。")
		}
		return pair{}, false
	}
	if !connected(confirmed, p) && pause(ctx, 3*time.Second) {
		v, ok := parsePair(c.phone(ctx, "verify", ""))
		if !ok || v.token != p.token || v.mask != p.mask {
			return pair{}, false
		}
		confirmed = v
	}
	if !c.db.clear(e) {
		return pair{}, false
	}
	c.say("双卡原始用户偏好连续两次读回一致，恢复记录已清除。")
	if connected(confirmed, p) {
		c.say("原上网卡数据连接已接通。未测试互联网访问。")
	} else {
		c.say("原上网卡数据连接尚未确认，请核对系统网络。不会再次写入。")
	}
	return confirmed, true
}

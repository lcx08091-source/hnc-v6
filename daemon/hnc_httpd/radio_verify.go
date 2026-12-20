package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const radioVerifyDuration = 30 * time.Second

// safeexec.Capture 可以用 errors.Join 同时报告进程状态和管道错误。
// 即使其中有 255，多个错误也不能当作完整的帮助结果。
func onlyRadioHelpExit(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		parts := joined.Unwrap()
		if len(parts) != 1 {
			return false
		}
		err = parts[0]
	}
	e, ok := err.(*exec.ExitError)
	return ok && e.ProcessState != nil && e.ExitCode() == 255
}

func radioHelpCapabilities(text string) (bool, bool) {
	if len(text) > 128<<10 || strings.ContainsRune(text, 0) || radioDumpFailure.MatchString(text) {
		return false, false
	}
	get, set, binary := false, false, false
	for row := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(row)
		switch line {
		case radioGetUser + " [-s SLOT_ID]":
			if get {
				return false, false
			}
			get = true
		case radioSetUser + " [-s SLOT_ID] [NETWORK_TYPES_BITMASK]":
			if set {
				return false, false
			}
			set = true
		default:
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "error:") || strings.HasPrefix(lower, "unknown command") ||
				strings.Contains(lower, "exception occurred") || strings.Contains(lower, "permission denied") ||
				strings.Contains(lower, "permission denial") || strings.Contains(lower, "securityexception") {
				return false, false
			}
			if set && strings.HasPrefix(line, "is bitmask in binary format.") {
				binary = true
			}
		}
	}
	return get, get && set && binary
}

// 只返回两个槽位的已知标志。没有用户标识、固件、原始 mask 或基站记录。
type radioSlotPreference struct {
	Slot  int  `json:"slot"`
	Known bool `json:"known"`
	LTE   bool `json:"lte"`
	NR    bool `json:"nr"`
}
type radioPreferenceCheck struct {
	Slots     [2]radioSlotPreference `json:"slots"`
	Syntax    bool                   `json:"syntax"`
	Exact     bool                   `json:"exact"`
	Idle      bool                   `json:"idle"`
	Paired    bool                   `json:"paired"`
	Qualified bool                   `json:"qualified"`
}

func (c *radioTrialController) slotMask(ctx context.Context, slot int) int {
	if slot < 1 || slot > 2 || ctx.Err() != nil {
		return 0
	}
	s, err := c.run(ctx, "cmd", "phone", radioGetUser, "-s", strconv.Itoa(slot-1))
	bits, ok := radioNamedTypes(s)
	if err != nil || !ok || ctx.Err() != nil {
		return 0
	}
	return bits
}

func (r radioReading) peerKey() string {
	if !r.exact || r.id == "" || r.peer.mask == 0 || !sigValidSubID(r.peer.sub) || r.sub == r.peer.sub {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("verify/%s/%d/%d", r.id, r.peer.sub, r.peer.mask))))
}

func (c *radioTrialController) peerMatches(ctx context.Context, r radioReading, expected string) bool {
	return expected != "" && r.peerKey() == expected && c.slotMask(ctx, 3-r.slot) == r.peer.mask
}

// 本机按需诊断独立于普通状态刷新。即使 Android 未给出数据卡映射，
// 也允许分别显示两个逻辑槽的制式，不能从读数推断当前上网卡。
func (c *radioTrialController) checkPreference(ctx context.Context) radioPreferenceStatus {
	c.token = ""
	c.verifyOffer = false
	r, err := c.read(ctx)
	help, helpErr := c.run(ctx, "cmd", "phone", "help")
	readable, syntax := radioHelpCapabilities(help)
	info := &radioPreferenceCheck{Syntax: helpErr == nil && syntax, Qualified: r.reversible && r.validationOnly, Idle: r.idle}
	var masks [2]int
	for i := range info.Slots {
		var m int
		if helpErr == nil && readable {
			m = c.slotMask(ctx, i+1)
		} else if r.exact && r.slot == i+1 {
			// 未声明 -s 的 ROM 可能忽略槽位参数。只沿用有独立证据的上网卡。
			m = r.mask
		}
		masks[i] = m
		info.Slots[i] = radioSlotPreference{Slot: i + 1, Known: m != 0, LTE: m&radioLTE != 0, NR: m&radioNR != 0}
	}
	if err != nil || r.slot < 1 || r.slot > 2 || r.mask != masks[r.slot-1] {
		r = radioReading{}
		info.Qualified, info.Idle = false, false
	} else {
		info.Exact = r.exact
		info.Paired = r.exact && r.peer.mask != 0 && r.peer.mask == masks[2-r.slot]
	}
	v := c.status("readonly", "本机尚未验证按卡写入和恢复。", r)
	v.Check = info
	switch {
	case !info.Slots[0].Known && !info.Slots[1].Known:
		v.Detail = "未取得有效的按卡偏好，请在系统设置中核对。"
	case !info.Qualified || !info.Syntax:
		// 仅发现读写命令不能证明固件具备可恢复的写权限。
	case !info.Paired || !info.Idle || !r.active || !r.connected || ctx.Err() != nil:
		v.Detail = "需核对两卡原值、空闲通话状态与蜂窝上网链路。"
	case r.mask&radioNR == 0:
		v.Detail = "当前上网卡已不允许 5G，无需临时关闭。"
	default:
		c.offer, c.offeredAt, c.token, c.verifyOffer = r, time.Now(), radioChallenge(), true
		v.State, v.Detail = "ready", "仅验证上网卡的 5G 偏好。30 秒后尝试恢复，不可保留。"
		v.CanVerify, v.Token = true, c.token
	}
	return v
}

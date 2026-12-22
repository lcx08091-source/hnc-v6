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
// 只有单个预期的进程退出才有完整结果，管道故障不能被退出码掩盖。
func onlyRadioExit(err error, code int) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		parts := joined.Unwrap()
		if len(parts) != 1 {
			return false
		}
		err = parts[0]
	}
	e, ok := err.(*exec.ExitError)
	return ok && e != nil && e.ProcessState != nil && e.ExitCode() == code
}

func onlyRadioHelpExit(err error) bool { return onlyRadioExit(err, 255) }

func radioHelpCapabilities(text string) (bool, bool) {
	if len(text) > 128<<10 || strings.ContainsRune(text, 0) || radioDumpFailure.MatchString(text) {
		return false, false
	}
	get, set, binary := false, false, false
	setIndent, ambiguous := -1, false
	// AOSP 先在总目录中列出不带参数的命令名，后面才是按槽语法。
	// 仅跳过首个目录中各一次的精确裸名，目录本身不能证明任何能力。
	first, _, _ := strings.Cut(text, "\n")
	inIndex := strings.TrimSuffix(first, "\r") == "Telephony Commands:"
	indexGet, indexSet, inDetails := false, false, false
	for row := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(row)
		indent := sigLineIndent(row)
		indexed := indexGet || indexSet
		if line != "" && indent == 0 {
			inIndex = inIndex && line == "Telephony Commands:"
			inDetails = line == "Allowed Network Types Commands:"
			if indexed && inDetails && (get || set) {
				// 不跨两个同名章节拼接读写语法。
				return false, false
			}
		}
		if inIndex && !get && !set && indent == 2 {
			if line == radioGetUser && !indexGet {
				indexGet = true
				continue
			}
			if line == radioSetUser && !indexSet {
				indexSet = true
				continue
			}
		}
		outsideDetails := indexed && !inDetails
		switch line {
		case radioGetUser + " [-s SLOT_ID]":
			if get || outsideDetails {
				return false, false
			}
			get = true
			setIndent = -1
		case radioSetUser + " [-s SLOT_ID] [NETWORK_TYPES_BITMASK]":
			if set || outsideDetails {
				return false, false
			}
			set = true
			setIndent = indent
		default:
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "error:") || strings.HasPrefix(lower, "unknown command") ||
				strings.HasPrefix(lower, "failure") || strings.HasPrefix(lower, "cmd:") ||
				strings.Contains(lower, "exception:") || strings.HasPrefix(lower, radioGetUser) ||
				strings.Contains(lower, "exception occurred") || strings.Contains(lower, "permission denied") ||
				strings.Contains(lower, "permission denial") || strings.Contains(lower, "securityexception") {
				return false, false
			}
			if strings.HasPrefix(lower, radioSetUser) {
				ambiguous = true
			}
			// 二进制参数说明必须属于本命令，不能借用后续子命令的帮助。
			if setIndent >= 0 && strings.HasPrefix(line, "is bitmask in binary format.") {
				ambiguous = ambiguous || binary || (indexed && indent <= setIndent)
				binary = true
			} else if line == "" || indent <= setIndent ||
				strings.HasPrefix(lower, "set-") || strings.HasPrefix(lower, "get-") {
				setIndent = -1
			}
		}
	}
	return get, get && set && binary && !ambiguous
}

// 只返回两个槽位的已知标志。没有用户标识、固件、原始 mask 或基站记录。
type radioSlotPreference struct {
	Slot  int  `json:"slot"`
	Known bool `json:"known"`
	LTE   bool `json:"lte"`
	NR    bool `json:"nr"`
}
type radioPreferenceCheck struct {
	// Keep the preferred mode out of Slots. Cached clients interpret a
	// known slot as a user permission, even when no such API exists.
	Preferred *radioSlotPreference   `json:"preferred,omitempty"`
	Typed     bool                   `json:"typed,omitempty"`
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

func (c *radioTrialController) peerConfirmed(ctx context.Context, r radioReading) bool {
	if r.peer.sub == 0 {
		return !r.validationOnly
	}
	return r.peer.mask != 0 && c.slotMask(ctx, 3-r.slot) == r.peer.mask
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
	for i := range masks {
		if helpErr == nil && readable {
			masks[i] = c.slotMask(ctx, i+1)
		} else if r.exact && r.slot == i+1 {
			// 未声明 -s 的 ROM 可能忽略槽位参数。只沿用有独立证据的上网卡。
			masks[i] = r.mask
		}
	}
	// 两槽命令同值本身不能证明 -s 被忽略。缺少绑定时保留命令观察值，
	// 但与独立原值或本次稍早的读取相矛盾时，冲突槽必须显示未知。
	conflict := false
	if r.slot >= 1 && r.slot <= 2 {
		active, other := r.slot-1, 2-r.slot
		if masks[active] != 0 && masks[active] != r.mask {
			masks[active], conflict = 0, true
		}
		if masks[other] != 0 && r.peer.mask != 0 && masks[other] != r.peer.mask {
			masks[other], conflict = 0, true
		}
	}
	for i, m := range masks {
		info.Slots[i] = radioSlotPreference{Slot: i + 1, Known: m != 0, LTE: m&radioLTE != 0, NR: m&radioNR != 0}
	}
	if err != nil || !r.exact || r.slot < 1 || r.slot > 2 || r.mask != masks[r.slot-1] {
		r = radioReading{}
		info.Qualified, info.Idle = false, false
	} else {
		info.Exact = r.exact
		info.Paired = r.exact && r.peer.mask != 0 && r.peer.mask == masks[2-r.slot]
	}
	v := c.status("readonly", "本机尚未验证按卡写入和恢复。", r)
	v.Check = info
	switch {
	case conflict:
		v.Detail = "按槽命令读数与原偏好不一致，冲突槽位标为未知。请在系统设置中核对。"
	case !info.Slots[0].Known && !info.Slots[1].Known:
		v.Detail = "未取得有效的按卡偏好，请在系统设置中核对。"
	case !info.Paired:
		v.Detail = "按槽命令读数未交叉核对，不能据此判断上网卡或写入能力。"
	case masks[0] == masks[1]:
		v.Detail = "两槽原偏好相同，无法验证命令能否区分卡槽。"
	case !info.Qualified || !info.Syntax:
		// 仅发现读写命令不能证明固件具备可恢复的写权限。
	case !info.Idle || !r.active || !r.connected || ctx.Err() != nil:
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

// A slots reply is a coarse observation. It must never become a writable
// radioReading, a validation challenge or a recovery snapshot.
func (c *radioTrialController) typedCheck(raw string, success bool) (radioPreferenceStatus, bool) {
	c.token, c.verifyOffer = "", false
	refused := func(detail string) (radioPreferenceStatus, bool) {
		return c.status("unavailable", detail, radioReading{}), true
	}
	if !success {
		switch decodeRadioAccess(raw, false).State {
		case "unsupported":
			return radioPreferenceStatus{}, false
		case "call":
			return refused("通话中，请结束后再核对。")
		case "locked":
			return refused("请回到机主用户并解锁后核对。")
		case "changed":
			return refused("未能稳定核对两张卡和默认上网卡，请在系统设置查看。")
		case "denied":
			return refused("系统拒绝读取双卡偏好，请在系统设置查看。")
		default:
			return refused("电话服务未返回有效的双卡偏好，请稍后重试。")
		}
	}
	const bad = "双卡偏好结果不完整，请重新核对。"
	if len(raw) > 128 {
		return refused(bad)
	}
	f := strings.Split(strings.TrimSuffix(raw, "\n"), " ")
	// Android 10/11 expose the preferred mode of the default data SIM.
	// It is neither the active slot nor an exact per-reason USER mask.
	if len(f) == 3 && f[0] == "HNC-PREFERRED-1" && (f[1] == "1" || f[1] == "2") {
		switch f[2] {
		case "LTE_NR", "LTE", "NR", "OTHER":
			slot, _ := strconv.Atoi(f[1])
			check := &radioPreferenceCheck{}
			check.Slots[0].Slot, check.Slots[1].Slot = 1, 2
			check.Preferred = &radioSlotPreference{Slot: slot, Known: true,
				LTE: f[2] == "LTE" || f[2] == "LTE_NR", NR: f[2] == "NR" || f[2] == "LTE_NR"}
			v := c.status("readonly", "仅核对默认数据卡的系统首选制式。无法确认当前驻留或单独的 5G 许可。", radioReading{})
			v.Check = check
			return v, true
		}
	}
	if len(f) != 4 || f[0] != "HNC-SLOTS-1" || f[1] != "1" && f[1] != "2" {
		return refused(bad)
	}
	check := &radioPreferenceCheck{Typed: true, Idle: true}
	for i, m := range f[2:] {
		switch m {
		case "LTE_NR", "LTE", "NR", "OTHER":
			check.Slots[i] = radioSlotPreference{Slot: i + 1, Known: true, LTE: m == "LTE" || m == "LTE_NR", NR: m == "NR" || m == "LTE_NR"}
		default:
			return refused(bad)
		}
	}
	v := c.status("readonly", "已通过电话服务核对两张卡。可到系统设置调整 5G，返回后再次核对。", radioReading{})
	v.Slot, _ = strconv.Atoi(f[1])
	v.Known, v.NRAllowed, v.Check = true, check.Slots[v.Slot-1].NR, check
	return v, true
}

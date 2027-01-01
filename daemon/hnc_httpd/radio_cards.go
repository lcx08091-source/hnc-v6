package main

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Unlike the older cmd phone/dumpsys combination, the typed bridge addresses
// the USER reason of one specific subscription. Active/default are labels only.
// The binding, full mask and data link never cross the HTTP boundary.
type cardBridge func(context.Context, string) string

type cardSlot struct {
	binding, issue, link string
	mask                 int
}

type cardFrame struct {
	active, preferred int
	guard             string
	slots             [2]cardSlot
}

type cardSession struct {
	frame     cardFrame
	tickets   [2]string
	downSince time.Time
}

type radioCards struct {
	Active  int             `json:"active"`
	Default int             `json:"default"`
	Slots   [2]radioCardRow `json:"slots"`
}

type radioCardRow struct {
	radioSlotPreference
	State    string `json:"state"`
	CanProbe bool   `json:"can_probe,omitempty"`
	Token    string `json:"token,omitempty"`
}

const radioLTECA = 1 << 18

// AOSP may report LTE_CA or fold it into LTE. This normalization is
// exclusively for comparisons. Preserve the complete original on restore.
func radioComparable(m int) int {
	if m&radioLTECA != 0 {
		return m&^radioLTECA | radioLTE
	}
	return m
}

func validCardMask(m int) bool { return m > 0 && m <= radioKnownMask }

func validCardBinding(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func parseCardSlot(raw string) (cardSlot, bool) {
	switch raw {
	case "ABSENT", "AMBIGUOUS", "UNAVAILABLE", "MASK_INVALID", "UNSUPPORTED":
		return cardSlot{issue: raw}, true
	}
	f := strings.Split(raw, ",")
	if len(f) != 3 || !validCardBinding(f[0]) || (f[2] != "UP" && f[2] != "DOWN" && f[2] != "NA") {
		return cardSlot{}, false
	}
	m, err := strconv.Atoi(f[1])
	if err != nil || !validCardMask(m) || strconv.Itoa(m) != f[1] {
		return cardSlot{}, false
	}
	return cardSlot{binding: f[0], mask: m, link: f[2]}, true
}

func parseCardFrame(line string) (cardFrame, bool) {
	f := strings.Split(line, " ")
	if len(f) != 6 || f[0] != "CARDS" || len(f[1]) != 1 || len(f[2]) != 1 ||
		f[1] < "0" || f[1] > "2" || f[2] < "0" || f[2] > "2" {
		return cardFrame{}, false
	}
	v := cardFrame{active: int(f[1][0] - '0'), preferred: int(f[2][0] - '0'), guard: f[3]}
	switch v.guard {
	case "OK", "CALL", "READONLY", "LOCKED":
	default:
		return cardFrame{}, false
	}
	for i := range v.slots {
		s, ok := parseCardSlot(f[4+i])
		if !ok || ((s.issue == "ABSENT" || s.issue == "AMBIGUOUS") && (v.active == i+1 || v.preferred == i+1)) {
			return cardFrame{}, false
		}
		v.slots[i] = s
	}
	if v.slots[0].binding != "" && v.slots[0].binding == v.slots[1].binding {
		return cardFrame{}, false
	}
	return v, true
}

// Physical indices are only used to match a verified modem session. A
// missing or shared physical port must not inhibit the USER-only bridge.
type cardMap struct {
	frame    cardFrame
	physical [2]int
}

func parseCardMap(line string) (cardMap, bool) {
	f := strings.SplitN(line, " ", 4)
	if len(f) != 4 || f[0] != "MAP" || f[1] == f[2] {
		return cardMap{}, false
	}
	frame, ok := parseCardFrame(f[3])
	if !ok {
		return cardMap{}, false
	}
	v := cardMap{frame: frame}
	for i, s := range frame.slots {
		p := f[1+i]
		if len(p) != 1 || p < "0" || p > "2" || (p == "0" && s.issue != "ABSENT") || (p != "0" && s.binding == "") {
			return cardMap{}, false
		}
		v.physical[i] = int(p[0] - '0')
	}
	return v, true
}

func (c *radioTrialController) androidCards(parent context.Context, line string) string {
	writing := strings.HasPrefix(line, "SET ") || strings.HasPrefix(line, "RESTORE ") ||
		strings.HasPrefix(line, "RANGE_SET ") || strings.HasPrefix(line, "RANGE_RESTORE ")
	dex := filepath.Join(c.dir, "bin", "hnc_applabel.dex")
	if runtime.GOOS != "android" || os.Geteuid() != 0 || !usbDexOK(dex) {
		if writing {
			return "NOT_SENT UNSUPPORTED"
		}
		return "UNSUPPORTED"
	}
	ctx, done := context.WithTimeout(parent, 4200*time.Millisecond)
	defer done()
	cmd := hardenCmd(exec.CommandContext(ctx, "/system/bin/app_process", "/", "io.hnc.applabel.RadioCards"))
	cmd.Env = append(hubSanitizedAndroidEnv(), "CLASSPATH="+dex)
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Stdin = strings.NewReader(line + "\n")
	limit := 384
	rangeRead := strings.HasPrefix(line, "RANGES ") || strings.HasPrefix(line, "CHECK_RANGES ")
	if rangeRead {
		limit = 2056
	}
	b, over, err := captureRadioChild(ctx, cmd, limit)
	if writing && cmd.Process == nil {
		return "NOT_SENT UNAVAILABLE"
	}
	if ctx.Err() != nil {
		return "TIMEOUT"
	}
	if over || len(b) < 2 || b[len(b)-1] != '\n' || strings.ContainsAny(string(b[:len(b)-1]), "\r\n") {
		return "UNCONFIRMED"
	}
	out := string(b[:len(b)-1])
	if err == nil && (out == "ACK" || strings.HasPrefix(out, "CARDS ") || strings.HasPrefix(out, "MAP ") || rangeRead && strings.HasPrefix(out, "RANGES ")) {
		return out
	}
	if onlyRadioExit(err, 1) {
		reason, refused := strings.CutPrefix(out, "NOT_SENT ")
		if refused && !writing {
			return "UNCONFIRMED"
		}
		switch reason {
		case "MASK_REPLACED":
			if refused && strings.HasPrefix(line, "RESTORE ") {
				return out
			}
		case "RANGE_REPLACED":
			if refused && strings.HasPrefix(line, "RANGE_RESTORE ") {
				return out
			}
		case "LOCATION_OFF":
			if line == "RF_MAP" || line == "SERVING_MAP" {
				return reason
			}
		case "DENIED", "CALL", "LOCKED", "LEGACY", "UNAVAILABLE", "AMBIGUOUS", "CHANGED", "MASK_INVALID", "UNSUPPORTED", "VOLATILE", "INVALID", "REJECTED", "TOPOLOGY", "TIMEOUT", "EMPTY", "RANGE_WIDE", "RANGE_STATE", "RANGE_FRAMEWORK":
			return out
		}
	}
	return "UNCONFIRMED"
}

// Only the bridge can distinguish a failed GET from a failed SET if
// both throw the same exception. Plain transport errors remain uncertain.
// The unprefixed cases are fixed validation replies from older helpers.
func cardNotSent(code string) bool {
	switch code {
	case "CALL", "LOCKED", "AMBIGUOUS", "CHANGED", "MASK_INVALID", "VOLATILE", "EMPTY", "INVALID", "RANGE_WIDE", "RANGE_STATE", "RANGE_FRAMEWORK":
		return true
	}
	return strings.HasPrefix(code, "NOT_SENT ")
}

func cardReason(code string) string {
	switch strings.TrimPrefix(code, "NOT_SENT ") {
	case "CALL":
		return "正在通话，通话结束后再操作。"
	case "LOCKED":
		return "请解锁手机并切回机主用户。"
	case "READONLY":
		return "未确认写入接口或通话状态，仅可读取。"
	case "DENIED":
		return "系统拒绝访问电话服务，请在系统设置中核对。"
	case "TOPOLOGY":
		return "系统未能核对卡槽和端口。仍可使用按卡制式设置。"
	case "MASK_INVALID":
		return "系统返回了无法完整还原的制式偏好。"
	case "AMBIGUOUS":
		return "卡槽与订阅未能双向核对，请检查 SIM 状态。"
	case "VOLATILE", "CHANGED":
		return "卡槽或偏好已变化，请刷新后重新选择。"
	case "RANGE_WIDE":
		return "系统选网表单行超过 8 个频段，无法保证完整还原。已停用系统选网试用。支持高通接口时，可另查频点与 PCI 组合。"
	case "RANGE_STATE":
		return "电话服务未能从基带取得选网范围，未确认原设置。"
	case "RANGE_FRAMEWORK":
		return "系统选网接口内部异常，未确认原设置。"
	case "TIMEOUT":
		return "电话服务超时，请稍后重试。"
	case "REJECTED":
		return "系统拒绝本次调整。"
	default:
		return "电话服务未返回可核对的结果，请刷新或在系统设置中查看。"
	}
}

func (f cardFrame) reading(slot int) radioReading {
	if slot < 1 || slot > 2 {
		return radioReading{}
	}
	v := f.slots[slot-1]
	return radioReading{id: v.binding, slot: slot, mask: v.mask}
}

func (f cardFrame) peerOK(p *radioPending) bool {
	peer := f.slots[2-p.Slot]
	if p.Peer == "" {
		return peer.issue == "ABSENT"
	}
	return peer.binding == p.Peer && radioComparable(peer.mask) == radioComparable(p.PeerBefore)
}

func (f cardFrame) ready() bool {
	if f.guard != "OK" {
		return false
	}
	for _, s := range f.slots {
		if s.issue != "" && s.issue != "ABSENT" {
			return false
		}
	}
	return true
}

func (c *radioTrialController) readCards(ctx context.Context, check bool) (radioPreferenceStatus, bool) {
	c.cards = cardSession{}
	c.token = ""
	raw := c.bridge(ctx, "READ")
	if raw == "LEGACY" || raw == "UNSUPPORTED" {
		return radioPreferenceStatus{}, false
	}
	f, ok := parseCardFrame(raw)
	if !ok || ctx.Err() != nil {
		return c.status("unavailable", cardReason(raw), radioReading{}), true
	}
	c.offeredAt = time.Now()
	c.cards.frame = f
	v := c.status("readonly", "请检查卡槽和制式偏好，当前不能安全试用。", f.reading(f.active))
	v.Cards = &radioCards{Active: f.active, Default: f.preferred}
	if f.guard != "OK" {
		v.Detail = cardReason(f.guard)
	}
	v.Check = &radioPreferenceCheck{Typed: true, Idle: f.guard == "OK"}
	if check && f.guard == "OK" {
		v.Detail = "本次仅核对双卡。要试用请刷新偏好。"
	}
	for i, s := range f.slots {
		row := &v.Cards.Slots[i]
		row.Slot, row.Known = i+1, s.binding != ""
		row.LTE, row.NR = radioComparable(s.mask)&radioLTE != 0, s.mask&radioNR != 0
		row.State = strings.ToLower(s.issue)
		if row.Known {
			row.State = "known"
		}
		v.Check.Slots[i] = row.radioSlotPreference
		// An NR-only subscription must never lose its only permitted RAT,
		// but can still be inspected for NR selection support.
		row.CanProbe = !check && f.ready() && row.Known && (row.LTE || row.NR)
		if row.CanProbe && row.LTE {
			c.cards.tickets[i] = radioChallenge()
			row.Token = c.cards.tickets[i]
			v.State = "ready"
			v.Detail = "只改所选卡的 5G 许可，保留 4G。"
		} else if row.CanProbe && v.State == "readonly" {
			v.Detail = "未允许 4G，不能在这里关闭 5G。仍可核对选网范围。"
		}
	}
	return v, true
}

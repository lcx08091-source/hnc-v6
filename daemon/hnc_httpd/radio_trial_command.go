package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/safeexec"
)

// Android TelephonyShellCommand.handleAllowedNetworkTypesCommand 的 -s 是从 0
// 开始的逻辑卡槽，写入参数是二进制字符串。即使输出 failed 也可能返回 0。
const (
	radioGetUser   = "get-allowed-network-types-for-users"
	radioSetUser   = "set-allowed-network-types-for-users"
	radioLTE       = 1 << 12
	radioNR        = 1 << 19
	radioKnownMask = (1 << 21) - 1
)

type radioTrialCommand func(context.Context, string, ...string) (string, error)

var errRadioRead = errors.New("未取得可核验的当前数据卡偏好")

func androidRadioCmd(ctx context.Context, name string, args ...string) (string, error) {
	if runtime.GOOS != "android" || os.Geteuid() != 0 {
		return "", errRadioRead
	}
	var limit int
	switch name {
	case "cmd":
		limit = 128 << 10
	case "dumpsys":
		limit = 4 << 20
	case "getprop", "am":
		limit = 4 << 10
	default:
		return "", errRadioRead
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, "/system/bin/"+name, args...))
	cmd.Env = hubSanitizedAndroidEnv()
	cmd.WaitDelay = 250 * time.Millisecond
	b, over, err := safeexec.Capture(ctx, cmd, limit, true)
	return radioCommandResult(ctx, name, args, b, over, err)
}

func radioCommandResult(ctx context.Context, name string, args []string, b []byte, over bool, err error) (string, error) {
	if over || ctx.Err() != nil || len(b) == 0 {
		return "", errRadioRead
	}
	// Android ShellCommand 可在完整打印 help 后返回 -1（进程码 255）。
	// 只兼容这一条命令，Capture 同时发生管道错误或超时也必须拒绝。
	if err != nil && name == "cmd" && len(args) == 2 && args[0] == "phone" && args[1] == "help" &&
		onlyRadioHelpExit(err) {
		if get, _ := radioHelpCapabilities(string(b)); get {
			err = nil
		}
	}
	if name == "am" && err != nil && strings.Contains(string(b), "unable to resolve Intent") {
		return "unable to resolve Intent", errRadioRead
	}
	if err != nil {
		return "", errRadioRead
	}
	return strings.TrimSpace(string(b)), nil
}

// 仅接受 AOSP 公布的 RAT 名称。TelephonyManager.getBitMaskForNetworkType 将
// LTE_CA 也投影为 LTE。显示名称无法恢复原始掩码，不可直接作为写入依据。
var radioTypeNames = []string{
	"GPRS", "EDGE", "UMTS", "CDMA", "CDMA - EvDo rev. 0", "CDMA - EvDo rev. A",
	"CDMA - 1xRTT", "HSDPA", "HSUPA", "HSPA", "iDEN", "CDMA - EvDo rev. B",
	"LTE", "CDMA - eHRPD", "HSPA+", "GSM", "TD_SCDMA", "IWLAN", "LTE_CA", "NR", "NB_IOT_NTN",
}

func radioNamedTypes(s string) (int, bool) {
	if len(s) > 512 {
		return 0, false
	}
	bits := 0
	for _, item := range strings.Split(strings.TrimSpace(s), "|") {
		bit := 0
		for i, n := range radioTypeNames {
			if n == item {
				bit = 1 << i
				break
			}
		}
		if bit == 0 || bits&bit != 0 {
			return 0, false
		}
		bits |= bit
	}
	const ca = 1 << 18
	if bits&ca != 0 && bits&radioLTE == 0 {
		return 0, false
	}
	return bits &^ ca, true
}

// 机型、固件和基带必须逐项通过按卡写入/回读/恢复、断网及重启测试。
// 验收者还需提供该版本可靠的锁定检测。绝不由 Root、帮助文本、处理器
// 型号或用户请求推断具备可逆性，也没有通过 WebUI 添加条目的接口。
type radioFirmware struct{ Model, Build, Baseband string }
type radioPolicyCheck func(context.Context, radioTrialCommand, int) bool

var verifiedRadioFirmware = map[radioFirmware]radioPolicyCheck{}

// 授权验收设备仅可使用 30 秒恢复验证，不因此获得保留偏好权限。
// 初次入表也必须先完成精确机型、固件、基带、卡绑定与外部锁冲突检查。
var validationRadioFirmware = map[radioFirmware]radioPolicyCheck{}

func (c *radioTrialController) firmware(ctx context.Context) (radioFirmware, radioPolicyCheck, bool) {
	if c.trial == nil && len(c.profiles) == 0 && len(c.validation) == 0 {
		return radioFirmware{}, nil, false
	}
	var fw radioFirmware
	for _, kv := range []struct {
		prop string
		dst  *string
	}{
		{"ro.product.model", &fw.Model},
		{"ro.build.fingerprint", &fw.Build},
		{"gsm.version.baseband", &fw.Baseband},
	} {
		v, err := c.run(ctx, "getprop", kv.prop)
		if err != nil || v == "" || strings.ContainsAny(v, "\r\n\x00") {
			return radioFirmware{}, nil, false
		}
		*kv.dst = v
	}
	if check := c.profiles[fw]; check != nil {
		if c.validation[fw] != nil {
			return radioFirmware{}, nil, false
		}
		return fw, check, false
	}
	check := c.validation[fw]
	return fw, check, check != nil
}

type radioPeer struct{ sub, mask int }

type radioReading struct {
	peer                                radioPeer // 只驻内存，不输出订阅或原始位掩码
	validationOnly                      bool
	slot                                int // UI 槽位 1、2
	sub                                 int // 仅驻内存，不写入恢复记录
	exact                               bool
	mask                                int
	id                                  string // 固件、槽位、订阅映射摘要，仅在本机用于二次核对
	idle, connected, active, reversible bool
}

var (
	trialSubEntry   = regexp.MustCompile(`^\[SubscriptionInfoInternal: id=(\d+)\s`)
	trialSubSlot    = regexp.MustCompile(`\bsimSlotIndex=(-?\d+)\b`)
	trialSubUser    = regexp.MustCompile(`\ballowedNetworkTypesForReasons=([^ \t\]]+)`)
	trialDirectSlot = regexp.MustCompile(`^Logical SIM slot ([0-9]+): subId=([0-9]+)$`)
)

func radioRawUser(line string, slot int) int {
	indices := trialSubSlot.FindAllStringSubmatch(line, 2)
	groups := trialSubUser.FindAllStringSubmatch(line, 2)
	if len(indices) != 1 || indices[0][1] != strconv.Itoa(slot-1) || len(groups) != 1 {
		return 0
	}
	result := 0
	for _, pair := range strings.Split(groups[0][1], ",") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			return 0
		}
		if k != "user" {
			continue
		}
		n, err := strconv.Atoi(v)
		// LTE_CA 的旧独立位在新版 Android 可能被重写。无法逐位还原就只读。
		if err != nil || strconv.Itoa(n) != v || result != 0 || n <= 0 || n&^radioKnownMask != 0 || n&(1<<18) != 0 {
			return 0
		}
		result = n
	}
	return result
}

// 只使用当前逻辑槽位映射。拒绝缓存中的旧卡、默认语音卡、同槽多个
// 订阅及历史日志。Android 上 mDefaultSubId 可能是另一张语音卡。
func radioSubscription(raw string, active int, calls [2]bool, registry [2]int) (slot, mask int, peer radioPeer) {
	slots := map[int]int{}
	masks := map[int]string{}
	records, loaded, checked, expected := false, false, false, false
	modems := 0
	var seenDefault, seenLoaded, seenModems bool
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if puIsLocalLogsHeader(line) || line == "All subscriptions:" {
			break
		}
		if line == "Active subscriptions:" {
			if records {
				return 0, 0, radioPeer{}
			}
			records = true
			continue
		}
		if records {
			if m := trialSubEntry.FindStringSubmatch(line); m != nil {
				id := puParseSubID(m[1])
				indices := trialSubSlot.FindAllStringSubmatch(line, 2)
				if !sigValidSubID(id) || masks[id] != "" || !strings.HasSuffix(line, "]") ||
					len(indices) != 1 || slots[radioNumber(indices[0][1])] != id {
					return 0, 0, radioPeer{}
				}
				masks[id] = line
			} else if strings.HasPrefix(line, "[SubscriptionInfoInternal:") {
				return 0, 0, radioPeer{}
			}
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "Active modem count":
			if seenModems {
				return 0, 0, radioPeer{}
			}
			seenModems = true
			modems = radioNumber(value)
		case "activeDataSubId":
			if checked || puParseSubID(value) != active {
				return 0, 0, radioPeer{}
			}
			checked = true
		case "defaultDataSubId":
			if seenDefault {
				return 0, 0, radioPeer{}
			}
			seenDefault = true
			expected = puParseSubID(value) == active
		case "areAllSubscriptionsLoaded":
			if seenLoaded {
				return 0, 0, radioPeer{}
			}
			seenLoaded = true
			loaded = value == "true"
		}
		if m := trialDirectSlot.FindStringSubmatch(line); m != nil {
			idx, err := strconv.Atoi(m[1])
			id := puParseSubID(m[2])
			if err != nil || idx < 0 || idx > 1 || !sigValidSubID(id) || slots[idx] != 0 ||
				registry[idx] != 0 && registry[idx] != id {
				return 0, 0, radioPeer{}
			}
			slots[idx] = id
			if id == active {
				if slot != 0 {
					return 0, 0, radioPeer{}
				}
				slot = idx + 1
			}
		} else if strings.HasPrefix(line, "Logical SIM slot ") {
			return 0, 0, radioPeer{}
		}
	}
	// 临时切卡、通话信息缺失、订阅加载中时，仍可查看偏好但不能生成写入快照。
	if !checked || !expected || !loaded || modems < slot || modems < 1 || modems > 2 || len(slots) > modems || !calls[0] || (modems == 2) != calls[1] {
		return slot, 0, radioPeer{}
	}
	if modems == 2 && slot != 0 && len(slots) == 2 {
		other := slots[2-slot]
		if other != active && sigValidSubID(other) {
			peer = radioPeer{other, radioRawUser(masks[other], 3-slot)}
		}
	}
	return slot, radioRawUser(masks[active], slot), peer
}

func radioRegistry(raw string) (active int, idle bool, calls, data [2]bool, subs [2]int) {
	var seen, states [2]bool
	idx, indent := -1, 0
	idle = true
	for row := range strings.SplitSeq(raw, "\n") {
		line := strings.TrimSpace(row)
		if puIsLocalLogsHeader(line) || strings.HasPrefix(line, "registrations:") || strings.HasPrefix(line, "mRecords:") {
			break
		}
		// 与评估和时延采样使用同一套槽位和活跃订阅解析规则。
		if m := radioPhoneStart.FindStringSubmatch(line); m != nil {
			n := radioNumber(m[1])
			if n < 0 || n >= len(seen) || seen[n] {
				return 0, false, calls, data, subs
			}
			idx, indent = n, sigLineIndent(row)
			seen[n] = true
			continue
		}
		if strings.HasPrefix(line, "Phone Id") || strings.HasPrefix(line, "PhoneId=") {
			return 0, false, calls, data, subs
		}
		if m := radioActiveSub.FindStringSubmatch(line); m != nil {
			id := puParseSubID(m[1])
			if !sigValidSubID(id) || active != 0 {
				return 0, false, calls, data, subs
			}
			active = id
		}
		if line == "" || idx < 0 {
			continue
		}
		if sigIsRegistryTopSection(line) || sigLineIndent(row) <= indent {
			idx = -1
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		switch strings.TrimSpace(key) {
		case "mSubId":
			if subs[idx] != 0 {
				return 0, false, calls, data, subs
			}
			subs[idx] = radioNumber(strings.TrimSpace(value))
			if !sigValidSubID(subs[idx]) {
				subs[idx] = -1
			}
		case "mCallState":
			idle = idle && !calls[idx] && strings.TrimSpace(value) == "0"
			calls[idx] = true
		case "mDataConnectionState":
			data[idx] = strings.TrimSpace(value) == "2" && !states[idx]
			states[idx] = true
		}
	}
	return active, idle && calls == seen && seen[0], calls, data, subs
}

func (c *radioTrialController) userSnapshot(ctx context.Context) (radioReading, string, error) {
	var r radioReading
	raw, err := c.run(ctx, "dumpsys", "telephony.registry")
	if err != nil || radioDumpFailure.MatchString(raw) {
		return r, "", errRadioRead
	}
	active, idle, calls, data, registry := radioRegistry(raw)
	if !sigValidSubID(active) {
		return r, "", errRadioRead
	}
	subs, err := c.run(ctx, "dumpsys", "isub")
	if err != nil || radioDumpFailure.MatchString(subs) {
		return r, "", errRadioRead
	}
	slot, original, peer := radioSubscription(subs, active, calls, registry)
	if slot == 0 || sigValidSubID(registry[2-slot]) && registry[2-slot] != peer.sub {
		return r, "", errRadioRead
	}
	r.slot, r.peer = slot, peer
	parsed := c.slotMask(ctx, slot)
	if parsed == 0 || original != 0 && original != parsed {
		return r, "", errRadioRead
	}
	r.mask = parsed
	r.idle = idle
	r.connected = data[slot-1]
	r.sub, r.exact = active, original == parsed
	return r, raw, nil
}

// 在恢复记录落盘、固件探测等可能慢的操作后，紧邻写入再次核对卡和
// 用户设置。Android 按槽命令没有原子条件写入，故仍须按固件做热插拔验收。
func (c *radioTrialController) sameUser(ctx context.Context, before radioReading, requireLink bool) bool {
	// 落盘期间固件策略、外部锁或命令能力可能变化。先重验授权，
	// 再核对实时卡槽与偏好，恢复时允许失去蜂窝数据链路。
	permission := radioReading{slot: before.slot, sub: before.sub, mask: before.mask}
	c.qualify(ctx, &permission)
	if !permission.reversible || permission.id != before.id || permission.validationOnly != before.validationOnly {
		return false
	}
	var up string
	if requireLink {
		up = c.liveUpstream(ctx)
		if up == "" {
			return false
		}
	}
	if !c.peerConfirmed(ctx, before) {
		return false
	}
	r, raw, err := c.userSnapshot(ctx)
	return err == nil && r.exact && r.sub == before.sub && r.slot == before.slot &&
		r.mask == before.mask && r.peer == before.peer && r.idle &&
		(!requireLink || r.matchesLink(raw, up)) && ctx.Err() == nil
}

func (c *radioTrialController) read(ctx context.Context) (radioReading, error) {
	r, raw, err := c.userSnapshot(ctx)
	if err != nil || !r.exact {
		return r, err
	}
	c.qualify(ctx, &r)
	if c.trial == nil || !c.deadline.IsZero() {
		r.active = r.reversible && r.connected && r.matchesLink(raw, c.liveUpstream(ctx))
	}
	return r, nil
}

func (c *radioTrialController) qualify(ctx context.Context, r *radioReading) {
	fw, check, validation := c.firmware(ctx)
	if fw == (radioFirmware{}) || check == nil && c.trial == nil {
		return
	}
	// 旧版验收表移除后仍可只读核对原卡是否已人工恢复，不能据此写入。
	r.id = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d/%d", fw.Model, fw.Build, fw.Baseband, r.slot, r.sub))))
	r.validationOnly = validation
	if check == nil || r.mask&radioLTE == 0 {
		return
	}
	help, err := c.run(ctx, "cmd", "phone", "help")
	if _, ok := radioHelpCapabilities(help); err != nil || !ok || !check(ctx, c.run, r.slot) {
		return
	}
	r.reversible = ctx.Err() == nil
}

func (c *radioTrialController) liveUpstream(ctx context.Context) string {
	det := readIfaceDetect(c.dir)
	if up, ok := qualityUpstream(det, time.Now().Unix()); ok {
		card := qualityCard{physical: up, tethered: det.UpstreamSource == "tethering"}
		tether, err := c.run(ctx, "dumpsys", "tethering")
		if err == nil && qualityTetherMatch(tether, card) {
			return up
		}
	}
	return ""
}

// 评估、时延测量和控制要求相同的数据卡、连接状态、蜂窝承载及上游证据。
func (r radioReading) matchesLink(raw, up string) bool {
	if !r.connected || up == "" {
		return false
	}
	slot, sub, matched := qualityPhone(raw, up, nil)
	return matched && slot == r.slot && sub == r.sub
}

func (c *radioTrialController) set(ctx context.Context, slot, mask int) bool {
	if slot < 1 || slot > 2 || mask&radioLTE == 0 || mask&^radioKnownMask != 0 || mask&(1<<18) != 0 || ctx.Err() != nil {
		return false
	}
	out, err := c.run(ctx, "cmd", "phone", radioSetUser, "-s", strconv.Itoa(slot-1), strconv.FormatInt(int64(mask), 2))
	return err == nil && out == radioSetUser+" completed"
}

func (c *radioTrialController) openSettings(ctx context.Context) bool {
	for _, action := range []string{"android.settings.NETWORK_OPERATOR_SETTINGS", "android.settings.WIRELESS_SETTINGS"} {
		out, err := c.run(ctx, "am", "start", "-W", "-a", action, "-p", "com.android.settings")
		if err == nil && strings.Contains(out, "Status: ok") && !strings.Contains(out, "Error:") {
			return true
		}
		if !strings.Contains(out, "unable to resolve Intent") {
			break
		}
	}
	return false
}

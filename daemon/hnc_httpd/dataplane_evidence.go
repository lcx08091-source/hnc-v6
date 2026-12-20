package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"hnc_httpd/internal/tcstats"
)

// 一次报告使用一份接口快照。设备换 IP、mark 重新分配、同名接口重建或参数
// 改动后，第一次采样只建立新基线。间隔过大时不能用旧累计值推断当前命中。
const dpSampleLifetime = 2 * time.Minute
const dpSampleMax = 4096

type dpInspection struct {
	rulesUnavailable, devicesUnavailable, appsUnavailable, interfaceChanged bool
	upFilterUnreadable, ingressUnreadable                                   bool
	downLeaves, upLeaves                                                    map[string]string
	downLeafUnreadable, upLeafUnreadable                                    bool
	downIndex, upIndex                                                      int
	policeMatches                                                           func(dpControlledSpec) bool
	redirectMatches                                                         func(dpControlledSpec) bool
	rootMatches                                                             func(dpControlledSpec, bool) (bool, bool)
	windowReady, inWindow                                                   bool
	appUnavailable, appMismatch                                             bool
	qosMissing                                                              bool
}

func (h *dpReadHealth) readLeaves(env *dpVerifyEnv, specs []dpControlledSpec, iface, ifb string) {
	for _, sp := range specs {
		if !sp.blacklisted && sp.online && (sp.sqmEnabled || sp.delayEnabled) {
			read := func(dev string) (map[string]string, bool) {
				text, err := dpRunQuickErr(env, "tc", "qdisc", "show", "dev", dev)
				if err != nil {
					return nil, true
				}
				result := map[string]string{}
				for _, line := range strings.Split(text, "\n") {
					cols := strings.Fields(line)
					if len(cols) < 5 || cols[0] != "qdisc" {
						continue
					}
					for i := 3; i+1 < len(cols); i++ {
						if cols[i] == "parent" {
							class := tcstats.NormalizeClassID(cols[i+1])
							if _, exists := result[class]; exists {
								return nil, true
							}
							result[class] = strings.TrimSpace(line)
							break
						}
					}
				}
				return result, false
			}
			h.downLeaves, h.downLeafUnreadable = read(iface)
			h.upLeaves, h.upLeafUnreadable = read(ifb)
			return
		}
	}
}

// 纯 jitter 的 tc 老版本会省略整个 delay 字段，不能从该文本确认抖动。
func dpCheckNetem(line string, delay int, target delayTarget) string {
	cols := strings.Fields(line)
	if len(cols) < 2 || cols[0] != "qdisc" || cols[1] != "netem" {
		return "netem_missing"
	}
	var ms, jitter, loss float64
	seenDelay, seenLoss := false, false
	for i := 2; i < len(cols); i++ {
		switch cols[i] {
		case "delay":
			if seenDelay || i+1 == len(cols) {
				return "netem_unconfirmed"
			}
			d, err := time.ParseDuration(cols[i+1])
			if err != nil {
				return "netem_unconfirmed"
			}
			ms = float64(d) / float64(time.Millisecond)
			seenDelay = true
			if i+2 < len(cols) {
				if j, e := time.ParseDuration(cols[i+2]); e == nil {
					jitter = float64(j) / float64(time.Millisecond)
				}
			}
		case "loss":
			if seenLoss {
				return "netem_unconfirmed"
			}
			seenLoss = true
			if i+1 < len(cols) && cols[i+1] == "random" {
				i++
			}
			if i+1 >= len(cols) || !strings.HasSuffix(cols[i+1], "%") {
				return "netem_unconfirmed"
			}
			v, err := strconv.ParseFloat(strings.TrimSuffix(cols[i+1], "%"), 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 100 {
				return "netem_unconfirmed"
			}
			loss = v
		}
	}
	near := func(got, want, e float64) bool { return got >= 0 && (got > 0) == (want > 0) && math.Abs(got-want) <= e }
	durationOK := func(v float64, want int) bool {
		e := 0.05
		if want >= 1000 {
			e = 5
		}
		return near(v, float64(want), e)
	}
	if !durationOK(ms, delay) || !netemLossMatches(loss, target.loss) {
		return "netem_mismatch"
	}
	if !seenDelay && target.jitter > 0 {
		return "netem_unconfirmed"
	}
	if !durationOK(jitter, target.jitter) {
		return "netem_mismatch"
	}
	return ""
}

func dpLeafVerdict(sp dpControlledSpec, h dpReadHealth, classID string, redirected bool, upPresent bool, upFiltered bool) (code string, unknown bool) {
	if !sp.delayEnabled && !sp.sqmEnabled {
		return "", false
	}
	if h.downLeafUnreadable {
		return "qdisc_read_failed", true
	}
	if sp.delayEnabled {
		if !sp.delay.active() {
			return "netem_unconfirmed", true
		}
		d := sp.delay.delay
		if sp.egressOnly {
			if c := dpCheckNetem(h.downLeaves[classID], d, sp.delay); c != "" {
				return c, c == "netem_unconfirmed"
			}
			return "netem_down_only", true
		}
		if c := dpCheckNetem(h.downLeaves[classID], (d+1)/2, sp.delay); c != "" {
			return c, c == "netem_unconfirmed"
		}
		// 1ms RTT 且无抖动/丢包时，上行半程为 0，不要求额外的 netem。
		if d == 1 && sp.delay.jitter == 0 && sp.delay.loss == 0 {
			return "", false
		}
		if h.upLeafUnreadable || h.upFilterUnreadable || h.upHTBUnreadable || h.ingressUnreadable {
			return "qdisc_read_failed", true
		}
		if !upPresent || !upFiltered || !redirected {
			return "netem_up_missing", false
		}
		code = dpCheckNetem(h.upLeaves[classID], d/2, sp.delay)
		return code, code == "netem_unconfirmed"
	}
	sqmOK := func(line string) bool {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return false
		}
		switch fields[1] {
		case "cake", "fq_codel", "fq", "sfq":
			return true
		}
		return false
	}
	if !sqmOK(h.downLeaves[classID]) {
		return "sqm_missing", false
	}
	if h.upLeafUnreadable || h.upFilterUnreadable || h.upHTBUnreadable || h.ingressUnreadable {
		return "qdisc_read_failed", true
	}
	if !redirected || !upPresent || !upFiltered || !sqmOK(h.upLeaves[classID]) {
		return "sqm_down_only", true
	}
	return "", false
}

func dpClassRateMatches(v uint64, wantMbps float64) bool {
	return v != 0 && wantMbps > 0 && limitRateMatch(v, uint64(math.Round(wantMbps*1000)))
}

// tc 的 classid 不能单独证明分类目标，还需匹配 mark 或精确方向的 IP。
// 文本降级时逐条分割，防止拼接两个不同 filter 的选择器与 classid。
var dpMatchV4 = regexp.MustCompile(`\bmatch\s+([[:xdigit:]]{8})/ffffffff\s+at\s+(\d+)\b`)
var dpFilterStart = regexp.MustCompile(`(?m)^[ \t]*filter[ \t]+`)

type dpRootEvidence struct {
	marks     map[string]uint32
	addresses map[string]map[string]bool
}

func dpParseRootEvidence(raw string, up bool) dpRootEvidence {
	r := dpRootEvidence{marks: map[string]uint32{}, addresses: map[string]map[string]bool{}}
	for _, block := range dpFilterStart.Split(strings.ToLower(raw), -1) {
		if strings.TrimSpace(block) == "" {
			continue
		}
		if strings.Contains(block, " chain ") && !strings.Contains(" "+strings.Join(strings.Fields(block), " ")+" ", " chain 0 ") {
			continue
		}
		if m := tcFWLineRE.FindStringSubmatch(block); m != nil {
			handle, mask, cid := extractTCFWMatch(m)
			h, err := strconv.ParseUint(handle, 0, 32)
			mk, e := strconv.ParseUint(mask, 0, 32)
			if e == nil && err == nil && uint32(mk) == DefaultDevMarkMask && h > 0 {
				r.marks[tcstats.NormalizeClassID(cid)] = uint32(h)
			}
			continue
		}
		if !strings.Contains(block, " u32 ") {
			continue
		}
		m := tcFlowIDRE.FindStringSubmatch(block)
		if len(m) < 2 {
			continue
		}
		ip := dpMatchV4.FindStringSubmatch(block)
		if len(ip) != 3 || (!up && ip[2] != "16") || (up && ip[2] != "12") {
			continue
		}
		cid := tcstats.NormalizeClassID(m[1])
		if r.addresses[cid] == nil {
			r.addresses[cid] = map[string]bool{}
		}
		r.addresses[cid][ip[1]] = true
	}
	return r
}
func (r dpRootEvidence) matches(sp dpControlledSpec) bool {
	cid := dpClassIDForMark(sp.markID)
	if mark := r.marks[cid]; mark != 0 && mark == dpMarkForDevice(sp.markID, cid, nil) {
		return true
	}
	ip := net.ParseIP(sp.ip).To4()
	return len(ip) == 4 && r.addresses[cid][fmt.Sprintf("%x", []byte(ip))]
}

func dpReadRules(env *dpVerifyEnv, h *dpReadHealth) (rules, devs map[string]any, apps []AppLimitItem) {
	read := func(name string, dst any) error {
		b, err := env.ReadFile(filepath.Join(env.HNCDir, name))
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(b)) == "null" {
			return errors.New("null document")
		}
		return json.Unmarshal(b, dst)
	}
	h.rulesUnavailable = read("data/rules.json", &rules) != nil || !ruleSnapshotAvailable(rules)
	if env.ReadDeviceListing != nil {
		var available bool
		var err error
		devs, available, err = env.ReadDeviceListing(filepath.Join(env.HNCDir, "data", "devices.json"), env.Now().Unix())
		h.devicesUnavailable = err != nil || !available
	} else {
		// 纯内存依赖只读注入的数据，不从宿主目录补查时间。
		h.devicesUnavailable = read("data/devices.json", &devs) != nil || !deviceSnapshotAvailable(devs)
	}
	var f AppLimitFile
	if err := read(appLimitsJSONRelPath, &f); err != nil {
		h.appsUnavailable = !errors.Is(err, os.ErrNotExist)
	} else {
		apps = f.Items
	}
	return
}

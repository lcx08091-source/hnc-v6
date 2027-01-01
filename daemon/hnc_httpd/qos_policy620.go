package main

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// 与 ./bin/tc_manager.sh 的 tc_load_qos 同一优先级。两个字段可单独保存。
// 内核的速率以字节每秒计，规则中的设备目标始终保存原始 Mbps。
type tcQoSConfig struct {
	mode     string
	scale    int
	explicit bool
}

func qosMarker(dir, name string, read func(string) ([]byte, error)) string {
	path := filepath.Join(dir, "run", name)
	if read == nil {
		read = func(path string) ([]byte, error) { return readStatusFile(path, 128) }
	}
	b, err := read(path)
	if err != nil || len(b) > 128 {
		return ""
	}
	v := strings.TrimSuffix(string(b), "\n")
	if strings.ContainsAny(v, "\n\x00") {
		return ""
	}
	return v
}

func normalizeQoSMode(v string) string {
	switch strings.ToLower(strings.Trim(v, " \t")) {
	case "precise", "precision", "strict", "accurate":
		return "precise"
	case "compat", "compatible", "safe", "balance", "balanced":
		return "compat"
	}
	return ""
}

func parseQoSPercent(v string) (int, bool) {
	if len(v) == 0 || strings.Trim(v, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil && n >= 50 && n <= 120
}

func resolveTCQoSMode(dir string, root map[string]any, read func(string) ([]byte, error)) string {
	if mode := normalizeQoSMode(anyToRuleString(root["tc_qos_mode"])); mode != "" {
		return mode
	}
	v := strings.NewReplacer(" ", "", "\r", "").Replace(qosMarker(dir, "tc_qos_mode", read))
	if mode := normalizeQoSMode(v); mode != "" {
		return mode
	}
	return "compat"
}

func explicitQoSScale(root map[string]any) (int, bool) {
	saved := strings.Trim(anyToRuleString(root["tc_qos_scale"]), " \t")
	return parseQoSPercent(strings.TrimRight(strings.TrimSuffix(saved, "%"), " \t"))
}

func resolveTCQoS(dir string, root map[string]any, read func(string) ([]byte, error)) tcQoSConfig {
	q := tcQoSConfig{mode: resolveTCQoSMode(dir, root, read)}
	q.scale, q.explicit = explicitQoSScale(root)
	if !q.explicit {
		// 旧运行缓存允许 50..120 以外的值，沿用脚本的截断规则。
		v := strings.NewReplacer(" ", "", "\r", "", "%", "").Replace(qosMarker(dir, "tc_qos_scale", read))
		if n, err := strconv.Atoi(v); err == nil && len(v) <= 9 && strings.Trim(v, "0123456789") == "" {
			q.scale, q.explicit = min(120, max(50, n)), true
		} else if q.mode == "precise" {
			q.scale = 85
		} else {
			q.scale = 100
		}
	}
	return q
}

// 能力探测只表示可能需要降级。真正的执行需核对这一代接口的运行标记。
// 旧版单值标记必须同时有匹配的接口索引与根队列属主。
func tcFallbackActive(dir, iface string, index int, read func(string) ([]byte, error)) bool {
	if index <= 0 || !isValidHotspotIfaceName(iface) {
		return false
	}
	idx := strconv.Itoa(index)
	v := qosMarker(dir, "tc_qos_fallback", read)
	return v == "root_htb "+iface+" "+idx || v == "root_htb" &&
		qosMarker(dir, "tc_ifindex_"+iface, read) == idx &&
		qosMarker(dir, "tc_root_owned_"+iface, read) == iface
}

// 槽位、目标和全局校准必须来自同一版本的配置。
func readLimitProfile(dir, mac string) (map[string]any, tcQoSConfig, error) {
	root, err := rulesStore.ReadAll(dir)
	if err != nil {
		return nil, tcQoSConfig{}, err
	}
	dm, _, err := inspectDeviceSlots(root, mac)
	return dm, resolveTCQoS(dir, root, nil), err
}

func (q tcQoSConfig) downScale(dir, iface string, index int, read func(string) ([]byte, error)) int {
	if q.scale >= 50 && q.scale <= 120 && q.scale != 100 && tcFallbackActive(dir, iface, index, read) {
		return q.scale
	}
	return 100
}

// 先做整数百分比计算，再四舍五入至 kbit/s。保留 0（撤销或共享默认类）。
// 590 kbit/s × 85% = 501.5 kbit/s，结果须为 502。禁止将校准再次用于已读回的补偿值。
func scaledDownBps(rate uint64, scale int) uint64 {
	if rate == 0 || scale == 100 || scale < 50 || scale > 120 {
		return rate
	}
	kbit := (rate*uint64(scale) + 6250) / 12500
	return max(uint64(1), kbit) * 125
}

func (q tcQoSConfig) burst(rate uint64) uint32 {
	if rate == 0 || q.mode != "precise" {
		return 0
	}
	return hncBurstBytesForRate(rate, true)
}

// 全局 1:1 只使用档位，不套用设备下行校准比例。上下行和修复共用同一份配置。
type globalShaperProfile struct {
	dir     string
	precise bool
}

func readGlobalShaperProfile(dir string) (globalShaperProfile, error) {
	p := globalShaperProfile{dir: dir}
	if dir == "" {
		return p, nil
	}
	// 持 TC 锁时只读当前快照，不能触发规则修复。首装允许仅有旧运行标记。
	root, err := readControlRules(dir, nil)
	if err != nil && !os.IsNotExist(err) {
		return p, err
	}
	p.precise = resolveTCQoSMode(dir, root, nil) == "precise"
	return p, nil
}

func (p globalShaperProfile) burst(rate uint64) uint32 {
	if rate == 0 {
		return DefaultHTBRootBurstB
	}
	return hncBurstBytesForRate(rate, p.precise)
}

// 内核回传的是调度时钟刻度。原生先截断到整微秒，部分 tc 先换算刻度再取整。
// 只接受这一个微秒内的量化差，不能用速率容差掩盖另一档位或单边桶未更新。
func (p globalShaperProfile) matchesBurst(st HTBClassStat, rate uint64) bool {
	if rate == 0 || st.Buffer == 0 || st.CBuffer == 0 {
		return false
	}
	tick := readPschedTickInUsec()
	burst := p.burst(rate)
	lo := tcCalcXmitTime(rate, burst, tick)
	hi := uint32(math.Ceil(pschedTimeUnitsPerSec * (float64(burst) / float64(rate)) * tick))
	return lo <= st.Buffer && st.Buffer <= hi && lo <= st.CBuffer && st.CBuffer <= hi
}

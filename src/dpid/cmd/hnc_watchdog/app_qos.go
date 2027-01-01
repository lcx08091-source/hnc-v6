// app_qos.go — v5.30 T4: 应用感知 QoS 初版的「计划」(默认关, 逐台开)。
//
// 每 30 秒(随 appLimitApplyLoop, 改设置后 dirty 标记即时)读:
//   - data/rules.json  devices[mac].app_qos(缺省 = 关)与 mark_id;
//   - data/devices.json 设备当前 IP;
//   - run/ip_app_map.json dpid 已有的识别结果(IP → 应用 / 类别; 只读, 不改识别)。
//
// 生成 run/app_qos.plan 交给 bin/apply_app_qos.sh 下发(结构、mark 位分配见该脚本头)。
//
// 关闭(没有设备开, 也没有待清理的运行记录)时不写计划、不起脚本 ——
// tc / iptables 一条命令都不多(与 v5.29 一致)。
//
// 类别 → 档位(appQosTier, 纯函数):
//
//	实时 1: game*、*voip*、call(通话 / 游戏)
//	后台 3: download、cloud、p2p*、system / system-* / system_*(系统更新)、
//	        *telemetry*、ads、ad-sdk、sdk*(游戏 SDK 除外)
//	交互 2: 其余(视频、浏览、社交、购物 …)以及认不出的 —— 交互档是默认档,
//	        计划里不列(apply 脚本的兜底过滤器把没打档位的包送进交互档)。
package main

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"hnc.io/dpid/dataplan"
)

var (
	appQosRunDir, appQosDataDir, appQosBinDir = runDir, dataDir, binDir
)

// appQosTier 识别类别 → 档位。
func appQosTier(category string) int { return dataplan.AppQoSTier(category) }

func boolish(v any) bool { return appQosFlagIs(v, true) }

func intish(v interface{}) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	}
	return 0
}

// buildAppQosPlan 三份输入 → 计划文本与开着的设备数。
// 设备: app_qos 为真且 mark_id 在 1..99; IP 取 devices.json(没有就不写, 脚本
// 只建 tc 不加 iptables 选择)。IP 行: 只列实时 / 后台档的 IPv4 和 IPv6, 去重排序。
type appQosRules struct {
	Devices   map[string]map[string]interface{} `json:"devices"`
	Blacklist []json.RawMessage                 `json:"blacklist"`
	Whitelist []json.RawMessage                 `json:"whitelist"`
}

// 与 HTTP 控制面一致，旧空模板允许缺字段。显式 null、容器损坏
// 或重复键不能解释成关闭全部设备并触发撤销。
func decodeAppQosRules(raw []byte) *appQosRules {
	r := &appQosRules{Devices: map[string]map[string]any{}, Blacklist: []json.RawMessage{}, Whitelist: []json.RawMessage{}}
	if !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &r) != nil || r == nil ||
		r.Devices == nil || r.Blacklist == nil || r.Whitelist == nil {
		return nil
	}
	for _, row := range r.Devices {
		if row == nil {
			return nil
		}
		if v, exists := row["app_qos"]; exists {
			on, known := dataplan.AppQoSFlag(v)
			if !known {
				return nil
			}
			if sqm, present := row["sqm_enabled"]; present && on {
				if _, known := dataplan.AppQoSFlag(sqm); !known {
					return nil
				}
			}
		}
	}
	return r
}

func buildAppQosPlan(rules, devices, ipmap []byte, iface string) (string, int) {
	r := decodeAppQosRules(rules)
	if r == nil {
		return "", 0
	}
	now := nowFn().Unix()
	var devs map[string]map[string]any
	if jsonv2.Unmarshal(devices, &devs) != nil {
		devs = nil
	}
	if !validAppQosIface(iface) {
		return "", 0
	}
	plan, n, _ := r.plan(devs, iface, now, true)
	if n > 0 {
		plan += dataplan.AppQoSIPLines(ipmap, now)
	}
	return plan, n
}

func validAppQosIface(iface string) bool {
	return validWDInterface(iface) && iface[0] != '.' && !strings.Contains(iface, ":") && !strings.Contains(iface, "..")
}

func (r *appQosRules) plan(devs map[string]map[string]any, iface string, now int64, allowLegacy bool) (string, int, bool) {
	devIP := map[string]string{}
	ipOwners := make(map[string]string)
	for mac, d := range devs {
		if !wdRealClient(mac) {
			continue
		}
		// 旧格式只有地址时仅使用本轮核实的新鲜文件。单台离线或过期
		// 只撤回它的地址，不改变下面按 rules.json 建立的设备队列。
		if on, known := wdClientPresence(d, now, allowLegacy); known && !on {
			continue
		}
		// 与 ./bin/tc_restore_plan.sh 的归属检查一致，避免旧接口或换主的地址
		// 导致 ./bin/apply_app_qos.sh 拒绝整份计划。
		if bound, exists := d["iface"]; exists && bound != "" && bound != iface {
			continue
		}
		if owner, exists := d["mac"]; exists && owner != "" {
			if id, _ := owner.(string); !strings.EqualFold(id, mac) {
				continue
			}
		}
		ip, _ := d["ip"].(string)
		if parsed := net.ParseIP(ip).To4(); parsed != nil && parsed.String() == ip &&
			parsed[0] != 0 && parsed[0] < 224 && parsed[0] != 127 {
			m, addr := strings.ToLower(mac), parsed.String()
			if prev, exists := ipOwners[addr]; exists && prev != m {
				delete(devIP, prev)
				ipOwners[addr] = ""
				continue
			}
			ipOwners[addr] = m
			devIP[m] = addr
		}
	}
	type dl struct {
		mid     int
		mac, ip string
	}
	var ds []dl
	seenMid := map[int]int{}
	for mac, d := range r.Devices {
		if !boolish(d["app_qos"]) || boolish(d["sqm_enabled"]) || dataplan.DelayActive(d) {
			continue
		}
		mid := intish(d["mark_id"])
		if mid < 1 || mid > 99 {
			continue
		}
		addr, err := net.ParseMAC(mac)
		if err != nil || len(addr) != 6 {
			continue
		}
		m := addr.String()
		if !wdRealClient(m) {
			continue
		}
		seenMid[mid]++
		ds = append(ds, dl{mid, m, devIP[m]})
	}
	filtered := ds[:0]
	for _, dev := range ds {
		if seenMid[dev.mid] == 1 {
			filtered = append(filtered, dev)
		}
	}
	ds = filtered
	if len(ds) == 0 {
		return "", 0, false
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].mid < ds[j].mid })
	hasLocalIP := false
	var b strings.Builder
	fmt.Fprintf(&b, "iface %s\n", iface)
	for _, d := range ds {
		if d.ip != "" {
			hasLocalIP = true
			fmt.Fprintf(&b, "dev %d %s %s\n", d.mid, d.mac, d.ip)
		} else {
			fmt.Fprintf(&b, "dev %d %s\n", d.mid, d.mac)
		}
	}
	return b.String(), len(ds), hasLocalIP
}

// 中断后可能只剩一份记录。ip6 只提示仍需核验残留，不能决定是否关闭策略。
// 调度与空计划收尾必须依据同一组证据。
func appQosNeedsCleanup(runPath string) (bool, error) {
	pending := false
	for _, name := range []string{"app_qos.state", "app_qos.pending", "app_qos.bindings", "app_qos.sig", "app_qos.ip6"} {
		st, err := os.Lstat(filepath.Join(runPath, name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return false, err
		}
		if !st.Mode().IsRegular() {
			return false, fmt.Errorf("invalid QoS marker %s", name)
		}
		pending = true
	}
	return pending, nil
}

// 下发空计划会撤回所有已建队列。兼容旧版开关，同时区分未配置和损坏值。
func appQosFlagIs(raw any, on bool) bool {
	value, known := dataplan.AppQoSFlag(raw)
	return known && value == on
}

// DelayActive 识别弱网占用。仅在准备清空整表时，另核实目标能按
// ./bin/tc_restore_plan.sh 和 HTTP 端的范围接管，越界值不能授权删除。
func appQosDelayTakesOver(d map[string]any) bool {
	if flag, ok := d["delay_enabled"]; ok && !appQosFlagIs(flag, true) {
		return false
	}
	if !dataplan.DelayActive(d) {
		return false
	}
	for _, field := range [...]struct {
		key string
		max float64
	}{{"delay_ms", 10000}, {"jitter_ms", 5000}, {"loss_pct", 100}} {
		raw, ok := d[field.key]
		if !ok {
			continue
		}
		n, numeric := raw.(float64)
		if !numeric {
			s, _ := raw.(string)
			s = strings.TrimSpace(s)
			if len(s) == 0 || len(s) > 32 || s[0] == '.' || s[len(s)-1] == '.' || strings.Trim(s, "0123456789.") != "" ||
				field.key != "loss_pct" && strings.Contains(s, ".") {
				return false
			}
			var err error
			if n, err = strconv.ParseFloat(s, 64); err != nil {
				return false
			}
		}
		if n < 0 || n > field.max || field.key != "loss_pct" && float64(int(n)) != n {
			return false
		}
	}
	return true
}

func (r *appQosRules) canRetire() bool {
	for mac, row := range r.Devices {
		flag, set := row["app_qos"]
		if !set || appQosFlagIs(flag, false) {
			continue
		}
		if addr, err := net.ParseMAC(mac); err == nil && len(addr) == 6 && !wdRealClient(addr.String()) {
			continue // 模拟、全零和广播地址不拥有设备队列。
		}
		if !appQosFlagIs(row["sqm_enabled"], true) && !appQosDelayTakesOver(row) {
			return false
		}
	}
	return true
}

// appQosTick appLimitApplyLoop 每轮调: 关闭 → 什么都不做; 有设备开(或有残留
// 状态要拆)→ 写计划、起 apply_app_qos.sh。
func appQosTick(iface string) error {
	rulePath := filepath.Join(appQosDataDir, "rules.json")
	rules, ruleSource, err := readWDTable(rulePath)
	if err != nil {
		return fmt.Errorf("read QoS config: %w", err)
	}
	r := decodeAppQosRules(rules)
	if r == nil {
		return fmt.Errorf("invalid QoS config")
	}
	devPath := filepath.Join(appQosDataDir, "devices.json")
	raw, source, devErr := readWDTable(devPath)
	var devs map[string]map[string]any
	if devErr == nil && (jsonv2.Unmarshal(raw, &devs) != nil || devs == nil) {
		devErr = fmt.Errorf("invalid QoS device table")
		devs = nil
	}
	for _, row := range devs {
		if row == nil {
			devErr = fmt.Errorf("invalid QoS device row")
			devs = nil
			break
		}
	}
	now := nowFn().Unix()
	current := wdLegacyCurrent(source, now)
	plan, n, hasLocalIP := r.plan(devs, iface, now, current)
	planPath := filepath.Join(appQosRunDir, "app_qos.plan")
	if n > 0 {
		// 热点刚启动尚无设备表时允许只建立队列。读到损坏或换代
		// 则保留原计划并由应用调度器重试，不阻止上面的显式关闭。
		if devErr != nil && (source != nil || !os.IsNotExist(devErr)) {
			return fmt.Errorf("read QoS devices: %w", devErr)
		}
		profile, err := dataplan.ReadAppQoSProfile(appQosRunDir, iface)
		if err != nil {
			return err
		}
		if profile.Targets[0].Index != 0 {
			// 多口未明确绑定的旧地址不能同时发布到两个出口。
			if len(profile.Targets) > 1 {
				for mac, device := range devs {
					if bound, _ := device["iface"].(string); bound == "" {
						delete(devs, mac)
					}
				}
			}
			var sections strings.Builder
			hasLocalIP = false
			for _, target := range profile.Targets {
				part, _, hasIP := r.plan(devs, target.Iface, now, current)
				_, rows, _ := strings.Cut(part, "\n")
				sections.WriteString(target.Header())
				sections.WriteString(rows)
				hasLocalIP = hasLocalIP || hasIP
			}
			sections.WriteString(profile.Weights())
			plan = sections.String()
		}
		// 设备表缺失或过期且没有可核实的本地地址时，生成纯槽位计划。
		// 不能混入旧会话的 epoch 或任何远端 IP，脚本只核对配置并撤回地址。
		if current || hasLocalIP {
			plan += dataplan.CurrentAppQoSIPLines(appQosRunDir, now)
		}
		// 同轮限速脚本可能已执行了很久。接口未知或已切换不能解释为关闭。
		if st := appQosStateFn(); !validAppQosIface(iface) || st.kind != stateActive || st.iface != iface {
			return fmt.Errorf("QoS hotspot unavailable or changed during planning")
		}
	} else if !r.canRetire() {
		// 过滤冲突槽位也可能得到空集合。无法确认关闭时保留原计划和重试通知。
		return fmt.Errorf("cannot confirm all QoS queues are disabled or superseded")
	}
	if !wdTableCurrent(rulePath, ruleSource) || n > 0 && !wdTableCurrent(devPath, source) {
		return fmt.Errorf("QoS inputs changed during planning")
	}
	if n == 0 {
		if pending, err := appQosNeedsCleanup(appQosRunDir); err != nil {
			return err
		} else if !pending {
			if removeErr := os.Remove(planPath); removeErr != nil && !os.IsNotExist(removeErr) {
				return removeErr
			}
			return nil
		}
	}
	if err := wdWriteAtomic(planPath, []byte(plan), 0o644); err != nil {
		return fmt.Errorf("write QoS plan: %w", err)
	}
	return runAppScriptFn(filepath.Join(appQosBinDir, "apply_app_qos.sh"))
}

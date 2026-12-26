package main

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"
)

// 两个入口共用边界。小于一字节的正数经 uint64 转换会变成「未设置」。
func validQuotaSize(day, month float64) bool {
	valid := func(gb, max float64) bool {
		return gb == 0 || gb*bytesPerGB >= 1 && gb <= max
	}
	return valid(day, 1e6) && valid(month, 1e7) && (day > 0 || month > 0)
}

// 旧版允许省略字段，但已写入的计数、限速或开关不能以 null 代替。
// 保持旧的大小写兼容，同时拒绝映射到同一字段的重复值。
func requirePolicyValue[T any](d *jsontext.Decoder, _ *T) error {
	if d.PeekKind() == 'n' {
		return errors.New("策略数值或开关缺失")
	}
	return errors.ErrUnsupported
}

var policyValues = jsonv2.JoinUnmarshalers(
	jsonv2.UnmarshalFromFunc(requirePolicyValue[float64]),
	jsonv2.UnmarshalFromFunc(requirePolicyValue[int]),
	jsonv2.UnmarshalFromFunc(requirePolicyValue[int64]),
	jsonv2.UnmarshalFromFunc(requirePolicyValue[uint64]),
	jsonv2.UnmarshalFromFunc(requirePolicyValue[bool]),
)

var policyJSON = jsonv2.JoinOptions(
	jsonv2.MatchCaseInsensitiveNames(true), json.MatchCaseSensitiveDelimiter(true),
	jsonv2.WithUnmarshalers(policyValues),
)

var scheduleJSON = jsonv2.JoinOptions(policyJSON, jsonv2.RejectUnknownMembers(true),
	jsonv2.WithUnmarshalers(jsonv2.JoinUnmarshalers(policyValues, jsonv2.UnmarshalFromFunc(requirePolicyValue[[]int]))),
)

func decodePolicyFile(raw []byte) (map[string]*devicePolicy, error) {
	var pf policyFile
	if err := jsonv2.Unmarshal(raw, &pf, policyJSON); err != nil {
		return nil, err
	}
	if pf.Version < 0 || pf.Version > 1 || pf.Devices == nil {
		return nil, errors.New("unsupported version or missing devices")
	}
	ret := make(map[string]*devicePolicy, len(pf.Devices))
	for key, p := range pf.Devices {
		mac := strings.ToLower(key)
		if !macRE.MatchString(mac) || protectedSpecialMACs[mac] || p == nil || ret[mac] != nil {
			return nil, fmt.Errorf("invalid or duplicate policy device %q", key)
		}
		if q := p.Quota; q != nil {
			if !validQuotaSize(q.DailyGB, q.MonthlyGB) || q.Action != "block" && q.Action != "throttle" ||
				!validRateMbps(q.ThrottleDownMbps) || !validRateMbps(q.ThrottleUpMbps) {
				return nil, fmt.Errorf("invalid quota for %s", mac)
			}
		}
		if len(p.Schedule) > 0 {
			ws, err := validateWindows(p.Schedule)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", mac, err)
			}
			p.Schedule = ws
		}
		ret[mac] = p
	}
	return ret, nil
}

func decodePolicyState(raw []byte) (ctlStateFile, error) {
	var sf ctlStateFile
	if err := jsonv2.Unmarshal(raw, &sf, policyJSON); err != nil {
		return sf, err
	}
	if sf.Version < 0 || sf.Version > 1 || sf.Devices == nil {
		return sf, errors.New("unsupported version or missing devices")
	}
	if sf.BillingSource != "" && sf.BillingSource != billingPhone && sf.BillingSource != billingRules {
		return sf, errors.New("unknown billing source")
	}
	for mac, s := range sf.Devices {
		if s == nil || !macRE.MatchString(mac) {
			return sf, fmt.Errorf("invalid device state %q", mac)
		}
		if s.Usage.PrevRx < 0 || s.Usage.PrevTx < 0 || s.Usage.HistMonthTx > ^uint64(0)-s.Usage.HistMonthRx {
			return sf, fmt.Errorf("invalid counter state for %s", mac)
		}
		valid := func(k int) bool { return k == 0 || k >= minRateKbit && k <= maxRateKbit }
		if !valid(s.Base.DownKbit) || !valid(s.Base.UpKbit) || !valid(s.LastTargetUpKbit) {
			return sf, fmt.Errorf("invalid manual rates for %s", mac)
		}
	}
	return sf, nil
}

// 同时持 mu 和 viewMu 修改 fileIssue，动作与只读视图可分别在自己的锁下读取。
// 解析失败保留原文件和上次成功的内存状态，禁止空配置接管、解封或覆盖故障文件。
func (c *limitCtl) setFileIssueLocked(issue string) {
	if issue == c.fileIssue {
		return
	}
	if issue != "" {
		log.Printf("limitctl: %s", issue)
	}
	c.viewMu.Lock()
	c.fileIssue = issue
	c.view = map[string]limitView{}
	c.viewMu.Unlock()
}

func (c *limitCtl) load() {
	policies := map[string]*devicePolicy{}
	b, err := readCurrentConfig(c.policyPath(), nil)
	if err == nil {
		policies, err = decodePolicyFile(b)
	}
	if err != nil && !os.IsNotExist(err) {
		c.setFileIssueLocked("limit_policies.json 读取失败，已暂停自动策略：" + err.Error())
		return
	}
	// 热重载只更新策略定义，本机计数器和通知去重必须保留。
	if !c.stateLoaded {
		raw, err := readCurrentConfig(c.statePath(), nil)
		if err == nil {
			var st ctlStateFile
			st, err = decodePolicyState(raw)
			if err == nil {
				for _, s := range st.Devices {
					// 上一进程的成功回执不能证明当前内核仍然保有规则。
					if appliedStatus(s.LastApplyStatus) {
						s.resetAttempt()
					}
					if s.LastSeen == 0 && s.Usage.DayKey != "" {
						if t, parseErr := time.ParseInLocation("2006-01-02", s.Usage.DayKey, time.Local); parseErr == nil {
							s.LastSeen = t.Unix()
						}
					}
				}
				c.st = st
			}
		}
		if err != nil && !os.IsNotExist(err) {
			c.setFileIssueLocked("limit_ctl_state.json 读取失败，已暂停自动策略：" + err.Error())
			return
		}
		c.stateLoaded = true
	}
	c.policies = policies
	c.histAt = time.Time{}
	c.setFileIssueLocked("")

	// 启动时可能因校时等待很久才有首轮调度。只恢复可与规则核对的
	// 编辑值，不从旧进程继承成功结论，也不在读取设备页时阻塞调度。
	c.viewMu.Lock()
	if len(c.view) == 0 {
		for mac, s := range c.st.Devices {
			if !s.Adopted || s.Applying != nil || limitSkipMAC(mac) {
				continue
			}
			base := s.Base
			c.view[mac] = limitView{manual: &base, observation: limitObservation{
				Rule: s.LastObserved, TargetUpKbit: s.LastTargetUpKbit,
			}}
		}
	}
	c.viewMu.Unlock()
}

// 初次加载后路径也可能发生变化。拒绝覆盖未由控制器创建的特殊文件。
func (c *limitCtl) checkPolicyWrite(path string) error {
	if err := checkConfigWriteTarget(c.hncDir); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("策略文件不是普通文件，已保留原件")
	}
	return nil
}

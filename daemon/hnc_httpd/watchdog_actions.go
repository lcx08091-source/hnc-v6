// watchdog_actions.go — v5.28 A2: 看门狗动作记账的转出与判读。
//
// 数据来源: Go 看门狗(src/dpid/cmd/hnc_watchdog/actionstats.go)每分钟原子写
// run/watchdog_actions.json:
//
//	{schema:1, generated_at, order:[...按 calls_1h 降序...],
//	 actions:{name:{calls_1h, fails_1h, last_rc, last_fail_at, avg_ms, max_ms}}}
//
// 本文件:
//   - readWatchdogActionsRaw: /api/power 的 watchdog_actions 段(原样转出,
//     文件 > 3 分钟没更新 → stale:true);
//   - scWatchdogActionsItem: 自检「进程与资源」的「看门狗动作」行 —— 有动作
//     1 小时内失败(126/127/超时等, 分类在看门狗侧)→ 警告并列名(v5.26 的
//     tc_uplink_healthy exit 127 几个版本没人发现, 就是这行的靶子); 所有动作
//     外部进程合计 > 400 次/小时 → 警告「看门狗调用偏多」; 否则正常, 显示
//     「N 次 / 小时 · 平均 x 毫秒」。
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// wdActionsStale 记账文件多久没刷新就算不新鲜(看门狗每分钟写一次)。
const wdActionsStale = 3 * time.Minute

// scWatchdogActionsMaxCalls1H 自检的「看门狗调用偏多」阈值(次 / 小时)。
// 预算测试(看门狗侧 budget_test)的 ACTIVE 健康场景外部进程合计 ≤ 300,
// 400 是留了余量的告警线。
const scWatchdogActionsMaxCalls1H = 400

// scNativeUnknownWarn 规则健康检查「判不了」累计到这个次数标黄(主循环 60 秒一轮,
// 10 次 ≈ 10 分钟没检查成; 偶发一两次是网卡刚消失之类的竞态, 不报)。
const scNativeUnknownWarn = 10

// 自检、功耗面板和健康卡共用时效判定。只信任最近一次有效的记账快照。
func freshWatchdogActions(m map[string]any, now time.Time) map[string]any {
	gen, ok := toInt64(m["generated_at"])
	if !ok || gen <= 0 || gen > now.Unix() || now.Unix()-gen > int64(wdActionsStale/time.Second) {
		return nil
	}
	acts, _ := m["actions"].(map[string]any)
	return acts
}

// 记录缺失或损坏时返回 nil。时间或动作表无效时仍保留原始数据并标记 stale。
func readWatchdogActionsRaw(hncDir string, now time.Time) map[string]interface{} {
	p := filepath.Join(hncDir, "run", "watchdog_actions.json")
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) == 0 || len(b) > limit {
		return nil
	}
	var m map[string]interface{}
	if json.Unmarshal(b, &m) != nil || m == nil {
		return nil
	}
	m["stale"] = freshWatchdogActions(m, now) == nil
	return m
}

// 最后一次调用可能已经成功。只有新快照的失败回执可以说明当时的原因，
// 旧版只显示能确定的事实，不从后来的成功或业务返回码推断超时。
func watchdogFailureDetail(a map[string]any) string {
	rc, ok := toInt64(a["last_fail_rc"])
	if !ok {
		if last, has := toInt64(a["last_rc"]); has && last != 0 {
			return fmt.Sprintf("未记录失败原因，最近一次调用返回码 %d", last)
		}
		return "未记录失败原因"
	}
	reason, _ := a["last_fail_reason"].(string)
	var detail string
	switch reason {
	case "timeout":
		detail = "执行超时"
	case "canceled":
		detail = "执行已取消"
	case "execution":
		detail = "执行异常"
	case "pending":
		detail = "待办仍在或无法确认已清除"
	case "generation":
		detail = "接口代次或活动状态未确认"
	case "activation":
		detail = "未收到激活确认"
	case "exit":
		switch rc {
		case 126:
			detail = "命令无法执行"
		case 127:
			detail = "未找到命令"
		}
	}
	if detail != "" {
		return fmt.Sprintf("%s，返回码 %d", detail, rc)
	}
	return fmt.Sprintf("返回码 %d", rc)
}

// scWatchdogActionsItem 自检「进程与资源 → 看门狗动作」(v5.28 A2)。
func scWatchdogActionsItem(c *scCtx) scItem {
	it := scItem{ID: "watchdog_actions", Label: "看门狗动作"}
	m := c.readJSON(c.hnc("run", "watchdog_actions.json"))
	if m == nil {
		it.Status, it.Value = scInfo, "暂无数据"
		it.Detail = "Go 看门狗每分钟写一次 run/watchdog_actions.json; 看门狗未运行时无数据"
		return it
	}
	acts := freshWatchdogActions(m, c.env.Now())
	if acts == nil {
		it.Status, it.Value = scInfo, "暂无有效数据"
		it.Detail = "记账未刷新或数据无效，暂不判断近期调用次数和失败情况"
		return it
	}
	// 规则健康检查判不了(那一轮跳过)的累计次数(看门狗启动以来)。v5.33 起检查
	// 只有 Go 一份, 判不了不再退回 shell 版 —— 次数一直涨说明本机 netlink / iptables
	// 跑不起来, 规则丢了不会自动恢复, 达到阈值标黄。不遮蔽失败判定(有失败动作时
	// 仍以失败为准, 这条追加在 Detail)。v5.29–v5.32 的 native_mismatch(shell 对照)已删。
	nmm, _ := m["native_unknown"].(float64)
	mmNote := ""
	if nmm > 0 {
		mmNote = fmt.Sprintf("; 规则健康检查判不了 %d 次(那几轮跳过)", int(nmm))
	}
	// 设备发现写者(v5.31 起 Go 看门狗; v5.33 起唯一一份)的写出 / 失败次数。只观察,
	// 不影响状态。v5.30–v5.32 的影子比对(m4_checks)与写者开关(m4_owner)已删。
	if w, ok := m["m4_go_writes"].(float64); ok {
		f, _ := m["m4_go_write_fails"].(float64)
		mmNote += fmt.Sprintf("; 设备发现(Go 看门狗): 写 %d 次 / 失败 %d 次", int(w), int(f))
	}

	var totalCalls, totalFails, totalDegraded float64
	var weightedMS float64
	var failedNames []string
	names := make([]string, 0, len(acts))
	for name, raw := range acts {
		a, _ := raw.(map[string]interface{})
		if a == nil {
			continue
		}
		names = append(names, name)
		calls, _ := a["calls_1h"].(float64)
		fails, _ := a["fails_1h"].(float64)
		avg, _ := a["avg_ms"].(float64)
		totalCalls += calls
		totalFails += fails
		if n, ok := a["degraded_1h"].(float64); ok && n > 0 {
			totalDegraded += n
		}
		weightedMS += avg * calls
		if fails > 0 {
			failedNames = append(failedNames, name+"（"+watchdogFailureDetail(a)+"）")
		}
	}
	sort.Strings(failedNames)

	switch {
	case len(failedNames) > 0:
		it.Status = scWarn
		it.Value = fmt.Sprintf("%d 个动作失败", len(failedNames))
		it.Detail = "近一小时失败的动作及最近一次失败记录为 " + strings.Join(failedNames, " / ")
		it.Fix = "查看 logs/watchdog.log 中对应动作的恢复步骤和返回码"
	case totalCalls > scWatchdogActionsMaxCalls1H:
		it.Status = scWarn
		it.Value = fmt.Sprintf("%.0f 次 / 小时", totalCalls)
		it.Detail = "看门狗调用偏多(阈值 " + fmt.Sprint(scWatchdogActionsMaxCalls1H) + " 次 / 小时)"
		it.Fix = "打开「功耗」详情(/api/power)看 watchdog_actions 各动作的次数与耗时"
	default:
		it.Status = scOK
		avg := 0.0
		if totalCalls > 0 {
			avg = weightedMS / totalCalls
		}
		it.Value = fmt.Sprintf("%.0f 次 / 小时 · 平均 %.0f 毫秒", totalCalls, avg)
		if nmm >= scNativeUnknownWarn {
			it.Status = scWarn
			it.Fix = "规则健康检查一直判不了: 把 logs/watchdog.log 发给维护者(本机 netlink 或 iptables 跑不起来)"
		}
		it.Detail = fmt.Sprintf("%d 个动作, 失败 %d 次%s", len(names), int64(totalFails), mmNote)
	}
	if totalDegraded > 0 {
		it.Detail += fmt.Sprintf("，已完成降级 %.0f 次", totalDegraded)
	}
	return it
}

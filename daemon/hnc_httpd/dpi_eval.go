// dpi_eval.go — v5.24 T4 识别自评。
//
// 干什么: 拿 dpid 落下的「本机带标签样本」(data/self_studio/label_samples.*.jsonl, T1) 当
// 标准答案, 逐条算 HNC 现有几种识别方法的预测, 统计覆盖率 / 准确率 / 最容易认错
// 的应用, 结果写 data/self_studio/dpi_eval.json 并由 GET /api/dpi_eval 返回。
//
// 边界(工作文档 §2): 纯只读评估旁路。不改任何识别 / 限速 / 封锁行为, 不碰
// tc/iptables, 不上传数据, 不新增第三方依赖。样本本身只含本机自己的流量。
//
// 四种方法(每条样本都算一遍):
//   - rule:     样本里的 rule_id(dpid 当时靠规则库认出来的结果)。
//   - fp:       用 ja4 + alpn + fpPortClass(dport) 查指纹学习表, Usable && !Generic
//     时预测为 verdict.Top。
//   - owner:    目的 IP 归属是 app 类时预测为 _org:<key>(只认「哪家公司」)。
//     真值是「应用」, 拿不到 应用→公司 的可靠映射, 所以按 §8 降级:
//     owner 只算覆盖率, 不算准确率, 并在 note 里说明。
//   - combined: 优先用户 IP / 域名纠正和采集时规则，缺少可用域名时才尝试指纹。
//
// 真值(T3): truth = pkg_app_map[pkg]; 包名不在表里记 "pkg:"+pkg, 这样仍能统计
// 「这个包从来没被认出来」。
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
	"hnc.io/dpid/tzlocal"
)

const (
	// dpiEvalCacheTTL 接口不带 refresh 时, 缓存结果多久内直接复用。
	dpiEvalCacheTTL = 10 * time.Minute
	// dpiEvalTopN 「最常认错」「最常认不出」各取前几条。
	dpiEvalTopN = 10
	// dpiEvalMaxSamples 单次评估最多读多少条样本(防极端大文件把内存吃满)。
	dpiEvalMaxSamples = 200000
	// labelSamplesMinUID 系统 / 内核 UID 下限, 与 T1 dpid 侧一致(评估兜底再滤一次)。
	dpiEvalMinUID = 10000
)

// ─── 样本 / 结果 结构 ────────────────────────────────────────────────

// evalSample 对应 T1 落盘的一行(字段名与 output.LabelSample 一致)。
type evalSample struct {
	Ts     int64  `json:"ts"`
	Pkg    string `json:"pkg"`
	UID    int    `json:"uid"`
	SNI    string `json:"sni"`
	JA4    string `json:"ja4"`
	ALPN   string `json:"alpn"`
	DPort  int    `json:"dport"`
	RIP    string `json:"rip"`
	RuleID string `json:"rule_id"`
	QUIC   bool   `json:"quic"`
	QTP    string `json:"qtp"` // v5.27 T2, 旧样本没有
}

// dpiEvalQUICMethod v5.27 T2: QUIC 样本上的指纹指标。
type dpiEvalQUICMethod struct {
	Coverage   float64 `json:"coverage"`
	Accuracy   float64 `json:"accuracy"`
	Judged     int     `json:"judged"`
	AccuracyNA bool    `json:"accuracy_na,omitempty"`
}

// dpiEvalQUIC v5.27 T2: 只统计 quic=true 的样本, 对比「仅 JA4」与「JA4 + 传输参数」。
type dpiEvalQUIC struct {
	Samples int               `json:"samples"`
	JA4Only dpiEvalQUICMethod `json:"fp_ja4_only"`
	WithQTP dpiEvalQUICMethod `json:"fp_with_qtp"`
	QTPSeen int               `json:"qtp_samples"` // 其中带 qtp 的样本数
}

// dpiEvalMethod 单一方法的指标。accuracy_na 为真时前端显示「—」(见 owner)。
type dpiEvalMethod struct {
	Samples    int     `json:"samples"`
	Predicted  int     `json:"predicted"`
	Correct    int     `json:"correct"`
	Judged     int     `json:"judged"` // v5.25: 有标准答案(包名在对照表里)且有预测的样本, 准确率的分母
	Coverage   float64 `json:"coverage"`
	Accuracy   float64 `json:"accuracy"`
	AccuracyNA bool    `json:"accuracy_na,omitempty"`
}

// dpiEvalByApp 单个真值应用的汇总(combined 口径)。
type dpiEvalByApp struct {
	Truth      string  `json:"truth"`
	Name       string  `json:"name"`
	Samples    int     `json:"samples"`
	Judged     int     `json:"judged"`
	Coverage   float64 `json:"coverage"`
	Accuracy   float64 `json:"accuracy"`
	AccuracyNA bool    `json:"accuracy_na,omitempty"` // 没有标准答案(包名不在对照表), 只算覆盖率
}

// dpiEvalWrong 最常认错: 真值被认成 pred 的次数。
type dpiEvalWrong struct {
	Truth    string `json:"truth"`
	Name     string `json:"name"` // 真值的显示名`
	Pred     string `json:"pred"`
	PredName string `json:"pred_name"`
	N        int    `json:"n"`
}

// dpiEvalUnknown 最常认不出: 真值 + 样本数 + 最常见的 3 个 SNI。
type dpiEvalUnknown struct {
	Truth string   `json:"truth"`
	Name  string   `json:"name"`
	N     int      `json:"n"`
	SNIs  []string `json:"snis"`
}

// dpiEvalResult 就是 GET /api/dpi_eval 的返回体, 也是 data/self_studio/dpi_eval.json 的内容。
type dpiEvalResult struct {
	HistoryStatus      string                   `json:"history_status,omitempty"`
	HistoryReason      string                   `json:"history_reason,omitempty"`
	source             string                   // 仅内存缓存使用，不向 API 序列化来源指纹。
	OK                 bool                     `json:"ok"`
	GeneratedAt        int64                    `json:"generated_at"`
	Days               int                      `json:"days"`
	Enabled            bool                     `json:"enabled"`
	Samples            int                      `json:"samples"`
	Apps               int                      `json:"apps"`
	Capped             bool                     `json:"capped"`
	SkippedSystem      int                      `json:"skipped_system"`
	SDKSamples         int                      `json:"sdk_samples"`
	Unlabeled          int                      `json:"unlabeled"` // v5.25: 包名不在对照表(多为系统应用)的样本, 只算覆盖率不算准确率 // 规则库认成广告 / SDK / CDN 类的样本(不计入规则预测)
	Methods            map[string]dpiEvalMethod `json:"methods"`
	ByApp              []dpiEvalByApp           `json:"by_app"`
	TopWrong           []dpiEvalWrong           `json:"top_wrong"`
	TopUnknown         []dpiEvalUnknown         `json:"top_unknown"`
	FGTruth            selfFGSummary            `json:"fg_truth"`
	QUIC               dpiEvalQUIC              `json:"quic"`                           // v5.27 T2
	Startup            *dpiEvalStartup          `json:"startup,omitempty"`              // v5.27 T3
	Discover           *dpiEvalDiscover         `json:"discover,omitempty"`             // v5.28 B1: 新应用发现自评
	FlowCls            *dpiEvalFlowCls          `json:"flow_cls,omitempty"`             // v5.28 B3: 流量形状猜类别
	LANSelfConsistency *dpiLANSelfConsistency   `json:"lan_self_consistency,omitempty"` // v5.34: 外部设备无真值双栈与跨模态自检
	Note               string                   `json:"note"`
}

func emptyEvalResult(days int, enabled bool, note string, now time.Time) dpiEvalResult {
	return dpiEvalResult{
		OK: true, GeneratedAt: now.Unix(), Days: days, Enabled: enabled,
		Methods:    map[string]dpiEvalMethod{},
		ByApp:      []dpiEvalByApp{},
		TopWrong:   []dpiEvalWrong{},
		TopUnknown: []dpiEvalUnknown{},
		FGTruth:    selfFGSummary{Source: "none"},
		Note:       note,
	}
}

// ─── 对照表 / 名称表 加载 ────────────────────────────────────────────

// pkgAppMap 读 data/pkg_app_map.json(T3 生成), 返回 包名→应用id。
// 文件缺失 / 损坏返回空 map(不 panic), 此时所有真值都退化成 "pkg:"+pkg。
func pkgAppMap(hncDir string) map[string]string {
	return new(evalHistory).pkgAppMap(hncDir)
}

func (h *evalHistory) pkgAppMap(hncDir string) map[string]string {
	var b []byte
	var err error
	for _, cand := range dataCandidates(hncDir, "pkg_app_map.json") {
		b, err = readEvalFile(cand, 4<<20)
		h.fileError(err)
		if err == nil {
			break
		}
	}
	if err != nil {
		return map[string]string{}
	}
	var f struct {
		Schema int               `json:"schema"`
		Map    map[string]string `json:"map"`
	}
	if json.Unmarshal(b, &f) != nil || f.Map == nil {
		h.mark("invalid_record")
		return map[string]string{}
	}
	return f.Map
}

// ruleNameMap 读与 dpid 同源的规则目录(hnc_paths.go dpiRuleFiles),
// 返回 规则id→中文应用名, 只用于展示(top_wrong 的 pred_name / by_app 的 name)。
// 评估只读, 绝不改规则库。
func ruleNameMap(hncDir string) map[string]string {
	names, _ := ruleMeta(hncDir)
	return names
}

// ruleMeta 同时返回 规则id→名字 与「广告 / 统计 SDK / CDN 等隐藏类」规则集合。
// 隐藏类规则认出的是第三方 SDK / 基础设施, 不是「这个连接属于哪个 App」——
// 抖音里的广告 SDK 连接被认成「穿山甲」并不是认错, 评估时不算这类预测。
func ruleMeta(hncDir string) (map[string]string, map[string]bool) {
	return new(evalHistory).ruleMeta(hncDir)
}

func (h *evalHistory) ruleMeta(hncDir string) (map[string]string, map[string]bool) {
	out := map[string]string{}
	hidden := map[string]bool{}
	add := func(b []byte) {
		var f struct {
			Rules []struct {
				ID       string `json:"id"`
				App      string `json:"app"`
				Category string `json:"category"`
			} `json:"rules"`
		}
		if json.Unmarshal(b, &f) != nil || f.Rules == nil {
			h.mark("invalid_record")
			return
		}
		for _, r := range f.Rules {
			if r.ID != "" && r.App != "" {
				if _, ok := out[r.ID]; !ok {
					out[r.ID] = r.App
					if appTier(r.Category) != tierApp {
						hidden[r.ID] = true
					}
				}
			}
		}
	}
	// v5.25: dpid 运行时读的是 etc/dpi_rules.d, data/ 下是出厂副本(旧版只读 data/,
	// 真机上读不到 → 名字全显示成 ID、广告/系统类没被排除, 准确率 0%)。
	for _, f := range dpiRuleFiles(hncDir) {
		if b, err := readEvalFile(f, 4<<20); err == nil {
			add(b)
		} else if os.IsNotExist(err) {
			h.mark("changed")
		} else {
			h.fileError(err)
		}
	}
	return out, hidden
}

// ─── 预测 ────────────────────────────────────────────────────────────

// fpPredict 查指纹学习表得到 fp 预测(空串=无预测)。
// 直接在 fpStore 上加锁读, 不改指纹逻辑本身。
// v5.27 T2: qtp 非空时与识别一样「先 QTP 后回落」(fpStore.verdictForKeysLocked)。
func fpPredict(hncDir, ja4, alpn string, dport int, qtp string, now time.Time) (id, name string) {
	if ja4 == "" {
		return "", ""
	}
	st := fpFor(hncDir)
	port := fpPortClass(dport)
	qKey := ""
	if q := fpCleanQTP(qtp); q != "" {
		qKey = fpKeyQ(ja4, alpn, port, q)
	}
	fpKey := fpKeyOf(ja4, alpn, port)
	nowUnix := now.Unix()
	st.mu.Lock()
	st.loadLocked()
	v, _, qGeneric := st.verdictForKeysLocked(qKey, fpKey, nowUnix)
	var impID, impName string
	if !v.Usable && !v.Generic && !qGeneric {
		if ie, ok := st.importedForKeysLocked(ja4, qKey, fpKey, nowUnix); ok && ie.AppID != "" &&
			(ie.MatchScope == "ja4" || qKey != "" || !st.ja4GenericLocked(ja4, ie.AppID, nowUnix)) {
			impID, impName = ie.AppID, ie.App
			if impName == "" {
				impName = ie.AppID
			}
		}
	}
	st.mu.Unlock()
	if v.Usable && !v.Generic && v.Top != "" && v.Top != fpOtherApp {
		return v.Top, v.TopName
	}
	if impID != "" {
		return impID, impName
	}
	return "", ""
}

// 一批历史样本共用同一份纠正快照。只按回算时刻过滤过期规则，
// 不依赖当前在线连接的全局指针，也不使用其他设备专属的 IP 纠正。
type evalCorrections struct {
	rules []dpiUserRule
	err   error
}

func readEvalCorrections(dir string, now time.Time) evalCorrections {
	if _, err := output.HistoryFileInfo(dpiUserRulesPath(dir)); err != nil {
		if os.IsNotExist(err) {
			return evalCorrections{}
		}
		return evalCorrections{err: err}
	}
	rules, err := loadDPIUserRules(dir)
	if err != nil {
		return evalCorrections{err: err}
	}
	live := rules[:0]
	for i := range rules {
		if rules[i].live(now.Unix()) {
			live = append(live, rules[i])
		}
	}
	return evalCorrections{rules: live}
}

func userJA4PredictFiltered(hncDir string, rules *dpiUserRuleSet, ja4 string, now time.Time) (id, name string) {
	r, ok := rules.matchJA4(ja4)
	if !ok || r.AppID == "" {
		return "", ""
	}
	if generic, _ := fpFor(hncDir).ja4Generic(ja4, r.AppID, now); generic {
		return "", ""
	}
	a := r.app()
	return a.ID, a.Name
}

// ownerPredict IP 归属为 app 类时的伪应用(_org:<key>)。
func ownerPredict(rip string) (id, name string) {
	if a, ok := orgAppForIP(rip); ok && a.ID != "" {
		return a.ID, a.Name
	}
	return "", ""
}

// ─── 主计算 ──────────────────────────────────────────────────────────

// evalDPI 读最近 days 天的样本, 算四种方法的指标 + 按应用汇总 + top 榜。
// 纯函数式: 不写文件, 不改任何全局识别状态。
func evalDPI(hncDir string, days int, now time.Time) dpiEvalResult {
	return evalDPIWithCorrections(hncDir, days, now, readEvalCorrections(hncDir, now))
}

func evalDPIWithCorrections(hncDir string, days int, now time.Time, corrections evalCorrections) dpiEvalResult {
	enabled := selfFGEnabled(hncDir)
	if !enabled {
		res := emptyEvalResult(days, false, "需要在设置里开启本机流量归因, 才会采集样本并评估", now)
		res.LANSelfConsistency = evalLANSelfConsistency(hncDir, now)
		return res
	}

	var history evalHistory
	history.fileError(corrections.err)
	userRules := buildDPIUserRuleSet(corrections.rules)
	pmap := history.pkgAppMap(hncDir)
	rnames, hiddenRules := history.ruleMeta(hncDir)
	names := map[string]string{} // 评估过程中动态收集的 预测id→显示名
	lookup := func(id string) string {
		if id == "" {
			return ""
		}
		if n, ok := names[id]; ok && n != "" {
			return n
		}
		if n, ok := rnames[id]; ok && n != "" {
			return n
		}
		if strings.HasPrefix(id, orgAppPrefix) {
			return id
		}
		if strings.HasPrefix(id, "pkg:") {
			return strings.TrimPrefix(id, "pkg:")
		}
		return id
	}

	cutoff := now.Add(-time.Duration(days) * 24 * time.Hour).Unix()
	samples, capped, skippedSystem := history.loadEvalSamples(hncDir, days, cutoff, now)

	res := emptyEvalResult(days, true, "", now)
	res.SkippedSystem = skippedSystem + history.labelStatsSkippedSystem(hncDir)
	res.Capped = capped
	res.FGTruth = summarizeSelfFG(hncDir, now)

	methods := []string{"rule", "fp", "owner", "combined"}
	stat := map[string]*dpiEvalMethod{}
	for _, m := range methods {
		stat[m] = &dpiEvalMethod{Samples: len(samples)}
	}

	// 按真值汇总
	type appAgg struct {
		n, predicted, judged, correct int
		sniCount                      map[string]int
	}
	byTruth := map[string]*appAgg{}
	// top_wrong: (truth|pred) → n
	type wpair struct{ truth, pred string }
	wrongN := map[wpair]int{}

	res.Samples = len(samples)
	res.HistoryStatus, res.HistoryReason = history.status(len(samples)), history.reason
	ownerAccuracyNA := false
	var qJA4, qQTP quicAgg

	for _, s := range samples {
		truth := pmap[s.Pkg]
		labeled := truth != ""
		if !labeled {
			// 没有标准答案(系统应用 / 未登记的包): 认成什么都无法判对错, 只算覆盖率。
			// v5.24 把它们一律算错, 真机上系统应用一多准确率就成了 0%。
			truth = "pkg:" + s.Pkg
			res.Unlabeled++
		}

		// 四种预测
		ruleID, ruleName := s.RuleID, ""
		if hiddenRules[ruleID] {
			res.SDKSamples++ // 认出的是广告 / SDK / CDN, 不代表 App 本身
			ruleID = ""
		}
		if ruleID != "" {
			ruleName = rnames[ruleID]
			if ruleName == "" {
				ruleName = lookup(ruleID)
			}
			names[ruleID] = ruleName
		}
		fpID, fpName := fpPredict(hncDir, s.JA4, s.ALPN, s.DPort, s.QTP, now)
		if fpID != "" {
			names[fpID] = fpName
		}
		if s.QUIC {
			// v5.27 T2: QUIC 样本上对比「仅 JA4」与「JA4 + 传输参数」
			res.QUIC.Samples++
			if s.QTP != "" {
				res.QUIC.QTPSeen++
			}
			ja4ID, _ := fpPredict(hncDir, s.JA4, s.ALPN, s.DPort, "", now)
			quicTally(&qJA4, ja4ID, truth, labeled)
			quicTally(&qQTP, fpID, truth, labeled)
		}
		ownID, ownName := ownerPredict(s.RIP)
		if ownID != "" {
			names[ownID] = ownName
		}
		// 单项 fp 保留全部样本上的能力统计。综合项的普通域名限制与在线一致。
		var combID string
		if a, ok := userRules.matchIP(s.RIP, s.DPort, now); ok && a.ID != "" {
			combID = a.ID
			names[combID] = a.Name
		} else if a, ok := userRules.matchName(s.SNI); ok && a.ID != "" {
			combID = a.ID
			names[combID] = a.Name
		} else if ruleID != "" {
			combID = ruleID
		} else if allowFingerprintFallback(s.SNI, output.IsECHPublicName(s.SNI)) {
			combID = fpID
			if id, name := userJA4PredictFiltered(hncDir, userRules, s.JA4, now); id != "" {
				combID = id
				names[id] = name
			}
		}

		preds := map[string]string{"rule": ruleID, "fp": fpID, "owner": ownID, "combined": combID}
		for _, m := range methods {
			st := stat[m]
			if preds[m] == "" {
				continue
			}
			st.Predicted++
			if m == "owner" {
				// owner 只算覆盖率: 真值是应用, 预测是公司, 无法可靠比较(§8 降级)。
				ownerAccuracyNA = true
				continue
			}
			if !labeled {
				continue
			}
			st.Judged++
			if preds[m] == truth {
				st.Correct++
			}
		}

		// by_app(combined 口径)
		ag := byTruth[truth]
		if ag == nil {
			ag = &appAgg{sniCount: map[string]int{}}
			byTruth[truth] = ag
		}
		ag.n++
		if s.SNI != "" {
			ag.sniCount[s.SNI]++
		}
		if combID != "" {
			ag.predicted++
			if labeled {
				ag.judged++
				if combID == truth {
					ag.correct++
				} else {
					wrongN[wpair{truth, combID}]++
				}
			}
		}
	}

	// 指标定型
	res.Methods = map[string]dpiEvalMethod{}
	for _, m := range methods {
		st := *stat[m]
		st.Coverage = ratio(st.Predicted, st.Samples)
		st.Accuracy = ratio(st.Correct, st.Judged)
		st.AccuracyNA = st.Judged == 0
		if m == "owner" && ownerAccuracyNA {
			st.AccuracyNA = true
			st.Accuracy = 0
			st.Correct = 0
		}
		res.Methods[m] = st
	}

	// v5.27 T3: 启动指纹按天交叉验证(用全部 ≤ 7 天样本, 与 days 无关: 交叉验证至少要 2 天)
	res.Startup = evalStartup(hncDir, now)
	// v5.28 B1: 新发现应用(共现聚类)的量化准确率(影子, 只展示)
	res.Discover = evalDiscover(samples, loadSharedInfra(hncDir)) // v5.30 T1c: 与线上一样排除共享基础设施
	// v5.28 B3: 流量形状猜类别(影子; 时间切分评估, 见 flow_cls.go)
	res.FlowCls = evalFlowCls(now)
	res.LANSelfConsistency = evalLANSelfConsistency(hncDir, now)
	res.QUIC.JA4Only = qJA4.method(res.QUIC.Samples)
	res.QUIC.WithQTP = qQTP.method(res.QUIC.Samples)

	// by_app 列表
	res.Apps = len(byTruth)
	for truth, ag := range byTruth {
		res.ByApp = append(res.ByApp, dpiEvalByApp{
			Truth:      truth,
			Name:       lookup(truth),
			Samples:    ag.n,
			Judged:     ag.judged,
			Coverage:   ratio(ag.predicted, ag.n),
			Accuracy:   ratio(ag.correct, ag.judged),
			AccuracyNA: ag.judged == 0 || strings.HasPrefix(truth, "pkg:"),
		})
	}
	sort.Slice(res.ByApp, func(i, j int) bool {
		if res.ByApp[i].Samples != res.ByApp[j].Samples {
			return res.ByApp[i].Samples > res.ByApp[j].Samples
		}
		return res.ByApp[i].Truth < res.ByApp[j].Truth
	})

	// top_wrong
	type wkv struct {
		p wpair
		n int
	}
	wl := make([]wkv, 0, len(wrongN))
	for p, n := range wrongN {
		wl = append(wl, wkv{p, n})
	}
	sort.Slice(wl, func(i, j int) bool {
		if wl[i].n != wl[j].n {
			return wl[i].n > wl[j].n
		}
		if wl[i].p.truth != wl[j].p.truth {
			return wl[i].p.truth < wl[j].p.truth
		}
		return wl[i].p.pred < wl[j].p.pred
	})
	for i := 0; i < len(wl) && i < dpiEvalTopN; i++ {
		res.TopWrong = append(res.TopWrong, dpiEvalWrong{
			Truth: wl[i].p.truth, Name: lookup(wl[i].p.truth), Pred: wl[i].p.pred,
			PredName: lookup(wl[i].p.pred), N: wl[i].n,
		})
	}

	// top_unknown: combined 认不出的真值, 按样本数降序
	ul := make([]dpiEvalUnknown, 0, len(byTruth))
	for truth, ag := range byTruth {
		if ag.predicted > 0 {
			continue // 只要能认出一部分就不算「认不出」; 这里统计从没被认出的
		}
		snis := topSNIs(ag.sniCount, 3)
		ul = append(ul, dpiEvalUnknown{Truth: truth, Name: lookup(truth), N: ag.n, SNIs: snis})
	}
	sort.Slice(ul, func(i, j int) bool {
		if ul[i].N != ul[j].N {
			return ul[i].N > ul[j].N
		}
		return ul[i].Truth < ul[j].Truth
	})
	if len(ul) > dpiEvalTopN {
		ul = ul[:dpiEvalTopN]
	}
	res.TopUnknown = ul

	if ownerAccuracyNA {
		res.Note = "IP 归属(owner)只统计覆盖率: 真值是具体应用, owner 只能认出是哪家公司, 两者无法可靠对应, 故不算准确率。"
	}
	if res.Unlabeled > 0 {
		if res.Note != "" {
			res.Note += " "
		}
		res.Note += strconv.Itoa(res.Unlabeled) + " 条样本来自没有标准答案的应用(多为系统应用, 包名不在对照表里), 只算覆盖率, 不算准确率。"
	}
	if res.SDKSamples > 0 {
		if res.Note != "" {
			res.Note += " "
		}
		res.Note += "规则库认成广告 / 统计 SDK / CDN 的 " + strconv.Itoa(res.SDKSamples) + " 条样本不算规则预测(那是第三方服务, 不代表 App 本身)。"
	}
	res.Note = strings.TrimSpace("综合结果按采集时的规则命中和回算时的纠正、指纹计算。样本未保留全部在线上下文。 " + res.Note)
	if corrections.err != nil {
		res.Note = "用户纠正规则无法读取，本次回算未使用纠正。 " + res.Note
	}
	if res.HistoryReason != "" || res.FGTruth.HistoryReason != "" {
		res.Note = strings.TrimSpace("部分评估历史无法核实，结果只反映已读记录。 " + res.Note)
	}
	return res
}

// quicAgg v5.27 T2 QUIC 段的计数
type quicAgg struct{ predicted, judged, correct int }

func quicTally(a *quicAgg, pred, truth string, labeled bool) {
	if pred == "" {
		return
	}
	a.predicted++
	if !labeled {
		return
	}
	a.judged++
	if pred == truth {
		a.correct++
	}
}

func (a quicAgg) method(samples int) dpiEvalQUICMethod {
	return dpiEvalQUICMethod{Coverage: ratio(a.predicted, samples), Accuracy: ratio(a.correct, a.judged), Judged: a.judged, AccuracyNA: a.judged == 0}
}

// labelStatsSkippedSystem 读 dpid 写的 label_samples.stats.json(优先 data/self_studio/, 回退 run/)。
// 系统 UID 在采集端就被跳过、不会进样本文件, 只能从这里拿到数量。读不到返回 0。
func (h *evalHistory) labelStatsSkippedSystem(hncDir string) int {
	b, err := readLabelSamplesStatsRaw(hncDir)
	if err != nil {
		h.fileError(err)
		return 0
	}
	var st struct {
		SkippedSystem int `json:"skipped_system"`
	}
	if json.Unmarshal(b, &st) != nil || st.SkippedSystem < 0 {
		h.mark("invalid_record")
		return 0
	}
	return st.SkippedSystem
}

// ratio 安全除法 + 保留两位(与 traffic_ident.go 的 round2 同风格)。
func ratio(num, den int) float64 {
	if den <= 0 {
		return 0
	}
	return round2(float64(num) / float64(den))
}

func topSNIs(m map[string]int, n int) []string {
	type kv struct {
		s string
		c int
	}
	l := make([]kv, 0, len(m))
	for s, c := range m {
		l = append(l, kv{s, c})
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].c != l[j].c {
			return l[i].c > l[j].c
		}
		return l[i].s < l[j].s
	})
	out := make([]string, 0, n)
	for i := 0; i < len(l) && i < n; i++ {
		out = append(out, l[i].s)
	}
	return out
}

// evalHistory 只记录该来源的首个异常。前台记录与标签分别统计，避免一个坏文件
// 让另一个来源的有效结果被误当成零。可选文件从未创建视为正常空历史。
type evalHistory struct{ reason string }

func (h *evalHistory) mark(reason string) {
	if h.reason == "" {
		h.reason = reason
	}
}

func (h evalHistory) status(count int) string {
	if h.reason != "" {
		if count > 0 {
			return "partial"
		}
		return "unavailable"
	}
	if count == 0 {
		return "empty"
	}
	return "available"
}

var errEvalTooLarge = errors.New("评估文件超出读取上限")

func (h *evalHistory) fileError(err error) {
	if err == nil || os.IsNotExist(err) {
		return
	}
	if errors.Is(err, errEvalTooLarge) {
		h.mark("too_large")
		return
	}
	h.mark("read_failed")
}

// 历史目录可能正被升级或切换。检查所有父目录和文件身份，读取同一代完整快照。
func readEvalFile(path string, limit int64) ([]byte, error) {
	st, err := output.HistoryFileInfo(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > limit {
		return nil, errEvalTooLarge
	}
	return runfs.ReadRegularTail(path, st, limit)
}

// scan 固定读取开始时的提交长度。返回文件是否存在及本次记录能否采用。
// 只要新目录已有文件，即使损坏也不能静默退回旧 run/ 中同名的标签文件。
func (h *evalHistory) scan(path string, limit int64, accept func([]byte) bool) (present, usable bool) {
	f, n, err := output.OpenHistorySnapshot(path)
	if err != nil {
		h.fileError(err)
		return !os.IsNotExist(err), false
	}
	defer f.Close()
	if n < 0 || n > limit {
		h.mark("too_large")
		return true, false
	}
	before, err := f.Stat()
	if err != nil || before.Size() != n {
		h.mark("changed")
		return true, false
	}
	reader := &io.LimitedReader{R: f, N: n}
	sc := bufio.NewScanner(reader)
	sc.Buffer(make([]byte, 8192), 64<<10)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) > 0 && !accept(line) {
			h.mark("limit_reached")
			break
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		h.mark("too_large")
	} else if sc.Err() != nil || reader.N != 0 {
		h.mark("read_failed")
	}
	if !runfs.StillSource(path, before) {
		h.mark("changed")
		return true, false
	}
	return true, true
}

// 实际截止时间是连续 days×24h 前。仅枚举窗口相交的日文件，避免扫描整个运行目录。
func evalDates(cutoff int64, now time.Time) []string {
	last := tzlocal.CivilDate(now.Local(), 0)
	var out []string
	for d := tzlocal.CivilDate(time.Unix(cutoff, 0).Local(), 0); !d.After(last); d = d.AddDate(0, 0, 1) {
		out = append(out, d.Format("20060102"))
	}
	return out
}

func loadEvalSamples(hncDir string, days int, cutoff int64, now time.Time) ([]evalSample, bool, int) {
	return new(evalHistory).loadEvalSamples(hncDir, days, cutoff, now)
}

func (h *evalHistory) loadEvalSamples(hncDir string, days int, cutoff int64, now time.Time) ([]evalSample, bool, int) {
	var out []evalSample
	capped, skipped := false, 0
	if days <= 0 {
		return nil, false, 0
	}
	for _, day := range evalDates(cutoff, now) {
		found := false
		for _, dir := range selfStudioScanDirs(hncDir) {
			prefix := filepath.Join(dir, "label_samples."+day)
			if _, err := output.HistoryFileInfo(prefix + ".capped"); err == nil {
				capped = true
			} else {
				h.fileError(err)
			}
			if found {
				continue
			}
			start, oldSkipped := len(out), skipped
			var ok bool
			found, ok = h.scan(prefix+".jsonl", maxLabelSampleBytes, func(line []byte) bool {
				// 缺失或 null 的 UID 不能当成明确记录的系统 UID 0。
				s := evalSample{UID: -1}
				if json.Unmarshal(line, &s) != nil || s.Ts <= 0 || s.UID < 0 {
					h.mark("invalid_record")
					return true
				}
				if s.Ts < cutoff || s.Ts > now.Unix() {
					return true
				}
				if s.UID < dpiEvalMinUID {
					skipped++
					return true
				}
				if strings.TrimSpace(s.Pkg) == "" {
					h.mark("invalid_record")
					return true
				}
				if len(out) >= dpiEvalMaxSamples {
					return false
				}
				out = append(out, s)
				return true
			})
			if !ok {
				out, skipped = out[:start], oldSkipped
			}
		}
	}
	return out, capped, skipped
}

// ─── 缓存 / 文件 / 循环 ──────────────────────────────────────────────

func dpiEvalPath(hncDir string) string {
	return filepath.Join(selfStudioDir(hncDir), "dpi_eval.json")
}

// dpiEvalCache 保存最近一次计算结果, 供不带 refresh 的请求复用。
var dpiEvalCache atomic.Value // dpiEvalResult

// 10 分钟缓存只适用于同一数据目录、采集开关和未换代的证据文件。
// 缓存文件不记录设备标识、路径或样本内容，目录和文件元数据只参与本机摘要。
func evalSourceTag(dir string, days int, now time.Time) string {
	return evalSourceTagWithCorrections(dir, days, now, readEvalCorrections(dir, now))
}

func evalSourceTagWithCorrections(dir string, days int, now time.Time, corrections evalCorrections) string {
	if corrections.err != nil || days != 1 && days != 7 {
		return ""
	}
	paths := []string{filepath.Join(dir, "run", "self_capture.enabled"), dpiUserRulesPath(dir)}
	paths = append(paths, dataCandidates(dir, "pkg_app_map.json")...)
	paths = append(paths, dpiRuleFiles(dir)...)
	labels := evalDates(now.Add(-time.Duration(days)*24*time.Hour).Unix(), now)
	foreground := evalDates(now.Add(-24*time.Hour).Unix(), now)
	for _, base := range selfStudioScanDirs(dir) {
		paths = append(paths, filepath.Join(base, "label_samples.stats.json"))
		for _, day := range labels {
			prefix := filepath.Join(base, "label_samples."+day)
			paths = append(paths, prefix+".jsonl", prefix+".capped")
		}
		for _, day := range foreground {
			paths = append(paths, filepath.Join(base, "self_fg."+day+".jsonl"))
		}
	}
	sum := sha256.New()
	// 文件未改写时 IP 纠正也会自然过期。将本次实际生效的规则参与摘要，
	// 同时使旧版综合口径的缓存失效。摘要中没有明文纠正规则。
	if err := json.NewEncoder(sum).Encode(corrections.rules); err != nil {
		return ""
	}
	for _, p := range paths {
		fmt.Fprintf(sum, "%q ", p)
		st, err := output.HistoryFileInfo(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return ""
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return ""
		}
		fmt.Fprintf(sum, "%d:%d:%d:%d ", sys.Dev, sys.Ino, st.Size(), st.ModTime().UnixNano())
	}
	return fmt.Sprintf("%x", sum.Sum(nil))
}

func (r dpiEvalResult) ready(days int, now time.Time) bool {
	if !r.OK || r.Days != days || r.GeneratedAt <= 0 || r.GeneratedAt > now.Unix() || now.Unix()-r.GeneratedAt > int64(dpiEvalCacheTTL/time.Second) {
		return false
	}
	if !r.Enabled {
		return false
	}
	return r.HistoryReason == "" && r.FGTruth.HistoryReason == "" &&
		r.Samples >= 0 && r.Samples <= dpiEvalMaxSamples && r.FGTruth.Switches24h >= 0 &&
		r.HistoryStatus == (evalHistory{}).status(r.Samples) && r.FGTruth.HistoryStatus == (evalHistory{}).status(r.FGTruth.Switches24h)
}

type evalDiskCache struct {
	dpiEvalResult
	Tag string `json:"snapshot_tag"`
}

// 计算期间发生文件轮换时不覆盖上次可核实的快照。失败结果也不占用内存缓存。
func evalCompute(hncDir string, days int, now time.Time) dpiEvalResult {
	corrections := readEvalCorrections(hncDir, now)
	tag := evalSourceTagWithCorrections(hncDir, days, now, corrections)
	r := evalDPIWithCorrections(hncDir, days, now, corrections)
	if tag == "" || !r.ready(days, now) || tag != evalSourceTag(hncDir, days, now) {
		// 锁忙或临时权限失败并不一定改变文件身份。清除当前代次的可用标记，
		// 下次应重试读取，不得立即回到出错前的同代磁盘缓存。
		dpiEvalCache.Store(dpiEvalResult{source: tag})
		return r
	}
	r.source = tag
	// 本机历史可以复用十分钟。热点自检受瞬时会话、地址和名称过期时间约束。
	history := r
	history.LANSelfConsistency = nil
	dpiEvalCache.Store(history)
	path := dpiEvalPath(hncDir)
	if _, err := output.HistoryFileInfo(path); err == nil || os.IsNotExist(err) {
		if raw, err := json.Marshal(evalDiskCache{history, tag}); err == nil {
			_ = writeFileAtomicWithPerm(path, raw, 0600)
		}
	}
	return r
}

// 旧缓存没有来源摘要，按旧输入格式重新计算，防止跨设备恢复把旧结果当作当前记录。
func evalGet(hncDir string, days int, refresh bool, now time.Time) dpiEvalResult {
	evalRequests.RLock()
	defer evalRequests.RUnlock()

	if !refresh && selfFGEnabled(hncDir) {
		if tag := evalSourceTag(hncDir, days, now); tag != "" {
			cached, _ := dpiEvalCache.Load().(dpiEvalResult)
			if cached.source == tag {
				if cached.ready(days, now) {
					cached.LANSelfConsistency = evalLANSelfConsistency(hncDir, now)
					return cached
				}
				return evalCompute(hncDir, days, now)
			}
			for _, p := range []string{dpiEvalPath(hncDir), filepath.Join(hncDir, "run", "dpi_eval.json")} {
				raw, err := readEvalFile(p, 4<<20)
				if os.IsNotExist(err) {
					continue
				}
				var c evalDiskCache
				if err == nil && json.Unmarshal(raw, &c) == nil && c.Tag == tag && c.ready(days, now) {
					c.source = tag
					c.LANSelfConsistency = nil
					dpiEvalCache.Store(c.dpiEvalResult)
					c.LANSelfConsistency = evalLANSelfConsistency(hncDir, now)
					return c.dpiEvalResult
				}
				break
			}
		}
	}
	return evalCompute(hncDir, days, now)
}

// ─── HTTP ────────────────────────────────────────────────────────────

// apiDPIEval GET /api/dpi_eval[?days=1|7][&refresh=1]
func (s *server) apiDPIEval(w http.ResponseWriter, r *http.Request) {
	days := 1
	if d := r.URL.Query().Get("days"); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || (n != 1 && n != 7) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"ok": false, "error": "days must be 1 or 7",
			})
			return
		}
		days = n
	}
	refresh := r.URL.Query().Get("refresh") == "1"
	res := evalGet(s.hncDir, days, refresh, time.Now())
	res.OK = true
	writeJSON(w, http.StatusOK, res)
}

// 避免清理后仍有上一轮请求将内存或磁盘评估结果写回。清理只尝试一次，
// 不在串行写队列内等待尚未结束的评估。
var evalRequests sync.RWMutex

func actionDPIEvalClear(hncDir string) actionResp {
	if !evalRequests.TryLock() {
		return actionResp{Error: "conflict", Detail: "自评正在读取样本，请稍后重试。", Status: actionStatusFailed,
			Steps: map[string]string{"data": actionStepSkipped, "run": actionStepSkipped, "cache": actionStepSkipped}}
	}
	defer evalRequests.Unlock()
	data, n := clearEvalDir(selfStudioDir(hncDir))
	run, m := clearEvalDir(filepath.Join(hncDir, "run"))
	dpiEvalCache.Store(dpiEvalResult{})
	result := actionResp{Steps: map[string]string{"data": data, "run": run, "cache": actionStepVerified}}
	if data == actionStepVerified && run == actionStepVerified {
		result.OK = true
		result.Status = actionStatusVerified
		result.Detail = "removed " + strconv.Itoa(n+m) + " file(s)"
	} else {
		result.Error = "dpi_eval_clear_incomplete"
		result.Status = actionStatusFailed
		if n+m > 0 {
			result.Status = actionStatusPartial
		}
		result.Detail = fmt.Sprintf("已移除 %d 个文件，仍有记录无法确认。请检查样本目录或等待写入结束后再试。", n+m)
	}
	return result
}

// 只识别本机自评当前及旧版的确切文件名。日期不合法的同前缀文件不属于本操作。
func evalOwnedName(name string) bool {
	if name == "dpi_eval.json" || name == "label_samples.stats.json" {
		return true
	}
	kind, rest, ok := strings.Cut(name, ".")
	if !ok {
		return false
	}
	day, ext, ok := strings.Cut(rest, ".")
	return ok && validSampleDate(day) && (kind == "self_fg" && ext == "jsonl" ||
		kind == "label_samples" && (ext == "jsonl" || ext == "capped"))
}

func clearEvalDir(dir string) (string, int) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return actionStepFailed, 0
	}
	for p := dir; p != "/"; p = filepath.Dir(p) {
		if err := backupDirCheck(p, false); err != nil && !os.IsNotExist(err) {
			return actionStepFailed, 0
		}
	}
	root, err := os.OpenRoot(dir)
	if os.IsNotExist(err) {
		return actionStepVerified, 0
	}
	if err != nil {
		return actionStepFailed, 0
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil {
		return actionStepFailed, 0
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return actionStepFailed, 0
	}
	count := 0
	failed := false
	for _, e := range entries {
		if !evalOwnedName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || !runfs.ValidRegular(info) || !removeEvalFile(root, dir, info) {
			failed = true
			continue
		}
		count++
	}
	current, err := os.Lstat(dir)
	if failed || err != nil || !os.SameFile(opened, current) {
		if count > 0 {
			return actionStepPartial, count
		}
		return actionStepFailed, 0
	}
	return actionStepVerified, count
}

// 使用与样本写者相同的文件锁。正在追加、已有别名、名称被替换都保留并报告。
// 删除只针对本批次的文件。如果采集已产生同名新文件，不追着清理新一代。
func removeEvalFile(root *os.Root, dir string, before os.FileInfo) bool {
	name := before.Name()
	f, _, err := output.OpenHistorySnapshot(filepath.Join(dir, name))
	if err != nil {
		return false
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false
	}
	locked, err := f.Stat()
	if err != nil || !runfs.ValidRegular(locked) || !sameStatusFile(before, locked) {
		return false
	}
	current, err := root.Lstat(name)
	if err != nil || !sameStatusFile(locked, current) || root.Remove(name) != nil {
		return false
	}
	after, err := root.Lstat(name)
	return os.IsNotExist(err) || err == nil && !os.SameFile(locked, after)
}

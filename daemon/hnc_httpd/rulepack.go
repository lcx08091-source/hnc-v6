// rulepack.go — v5.27 T6 导出 / 导入「我的规则包」(hnc-rulepack, schema 1)
//
// 把这台手机自己学到的 / 用户自己加的高可信规则打包导出(不含模块自带规则), 可备份、
// 可分享给另一台 HNC。导入后按目录容量和重载结果给流量贴应用标签。
//
// 「我的」规则从哪来(导出时汇总, 全部只读):
//
//	etc/dpi_rules.d/_auto_expanded.json  自动扩展的子域名        全部
//	etc/dpi_rules.d/_auto_promoted.json  新应用晋升              全部
//	etc/dpi_rules.d/99-user-custom.json  用户自定义 / 新发现确认  全部; 与出厂规则同 id 时只导出出厂没有的后缀
//	data/dpi_user_rules.json             用户纠正                kind=domain / ja4(ip 不导出: 会过期、与网络环境有关)
//	data/fp_learned.json                 学到的 JA4(+QTP)指纹   可用、非通用、置信度 ≥ 0.8、支持度 ≥ 50
//	data/startup_fp.json                 启动指纹(T3)           可用的应用, 只导出特征 token 及频率
//	_imported.json / fp_imported.json / startup_fp_imported.json  已导入的别人的包: 默认不导出
//
// 隐私: 包里不出现 MAC、IP、UID、包名、设备散列(fp_learned 的 devs)、_evidence 的任何字段、
// 精确到秒的时间(只有日期)。导出时按白名单字段逐个拷贝, 不整条转存原始记录。
//
// 导入(包可能来自别人, 当不可信输入处理):
//
//	校验  format / schema 必须匹配; 未知顶层字段忽略; 条数上限(后缀 ≤ 5000、指纹 ≤ 2000、
//	      启动指纹 ≤ 500), 超了整包拒绝; id ^[a-z0-9_-]{1,64}$; 后缀: 合法主机名、≥ 2 段、
//	      ≤ 253、不是公共后缀本身、不是 auto_expand_blocklist 里的共享 apex 本身; 类别必须是
//	      本机已有类别、发现页选项或生成器保留类别。 JA4 用 dpiJA4RE; qtp ^qtp1_[0-9a-f]{12}$。
//	冲突  后缀在本机规则(不含已导入的)里按最长后缀匹配已归给别的应用 → 跳过; 本机别的应用
//	      的子域名落在这个后缀下面(会被它「盖住」)→ 也跳过。防止别人的包把关键域名(如微信)
//	      挂到被限时的应用上。
//	落地  按 id / key 幂等合并，校验三类完整结果后统一发布。
//	      域名规则 → etc/dpi_rules.d/_imported.json, id 添加 imp_ 前缀，长名保留 _origin_id，attach_to 写成
//	      _parent_rule_id(T1 挂靠: 后缀并进本机同名应用), _source = "rulepack:<note>@<created>" (超限时引用 _sources);
//	      指纹 → data/fp_imported.json(fp_learn.go 在学习表之后、种子表之前查);
//	      启动指纹 → data/startup_fp_imported.json(startup_fp.go 识别时并入, 本机学到的优先)。
//	生效  dpid 收到通知或到达刷新间隔后核对分包内容，再切换完整快照。
//	      导入报告只说明已保存数量及当前目录的编译结果，实际生效待运行进程重载。
//
// 接口:
//
//	GET  /api/dpi_rulepack[?summary=1] → 各来源可导出条数、已导入条数及预编译状态
//	GET  /api/dpi_rulepack?recover=domains|fingerprints|startup → 只读下载指定原件
//	POST /api/dpi_rulepack {pack: "<json 文本>"} → 导入报告
//	action dpi_rulepack_export {note?, include_imported?} → exports/hnc-rulepack-YYYYMMDD-HHMMSS.json
//	action dpi_rulepack_clear → 删除全部已导入内容
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"hnc.io/dpid/output"
)

const (
	rulepackFormat        = "hnc-rulepack"
	rulepackSchema        = 1
	rulepackMaxBody       = 1258291 // 1.2 MB
	rulepackMaxSuffixes   = 5000
	rulepackMaxFP         = 2000
	rulepackMaxStartup    = 500
	rulepackMinFPConf     = 0.8
	rulepackMinFPSupport  = 50.0
	rulepackMaxStartupTok = 64
	rulepackImportedFile  = "_imported.json"
	autoExpandedFileName  = "_auto_expanded.json" // dpid output/auto_expand.go
	autoPromotedFileName  = "_auto_promoted.json" // dpid output/candidate.go
	rulepackIDPrefix      = "imp_"
)

var (
	rulepackIDRE   = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	rulepackDateRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	rulepackTokRE  = regexp.MustCompile(`^[a-z0-9#_-]+(\.[a-z0-9#_-]+)+$`)
	rulepackMu     sync.RWMutex // 防止摘要、分享包跨越一次提交
)

// 多租户托管后缀: 子域属于各不相同的用户, 后缀本身不能归给任何一个应用
var rulepackSharedSuffixes = map[string]bool{
	"github.io": true, "githubusercontent.com": true, "blogspot.com": true, "appspot.com": true,
	"herokuapp.com": true, "netlify.app": true, "vercel.app": true, "pages.dev": true, "workers.dev": true,
	"azurewebsites.net": true, "cloudfront.net": true, "amazonaws.com": true, "fastly.net": true,
	"akamaized.net": true, "akamaihd.net": true, "web.app": true, "firebaseapp.com": true,
	// 国内主流多租户云存储 / 公共 CDN 底座保护集(防止外部规则包劫持公共底座连坐误封)
	"myqcloud.com": true, "qcloudcdn.com": true, "dnsv1.com": true, "smtcdns.net": true,
	"aliyuncs.com": true, "alicdn.com": true, "alikunlun.com": true, "kunlunca.com": true, "kunlunar.com": true,
	"bdydns.com": true, "bcebos.com": true, "baidubce.com": true, "jomodns.com": true,
	"cdnhwc1.com": true, "cdnhwc2.com": true, "cdnhwc3.com": true, "myhuaweicloud.com": true,
	"volces.com": true, "bytecdn.cn": true, "ksyuncdn.com": true, "qiniudns.com": true,
	"clouddn.com": true, "upaiyun.com": true, "chinanetcenter.com": true, "wsglb0.com": true, "ovscdns.com": true,
}

// ─── 包格式 ───────────────────────────────────────────────────────────

type rulepackCounts struct {
	DomainRules  int `json:"domain_rules"`
	Suffixes     int `json:"suffixes"`
	Fingerprints int `json:"fingerprints"`
	Startup      int `json:"startup"`
}

type rulepackDomain struct {
	ID        string                     `json:"id"`
	App       string                     `json:"app"`
	Category  string                     `json:"category"`
	AttachTo  string                     `json:"attach_to,omitempty"`
	Suffixes  []string                   `json:"suffixes"`
	Source    string                     `json:"source"`
	Matchers  []output.RuleDomainMatcher `json:"matchers,omitempty"`
	NoApp     bool                       `json:"do_not_attribute_to_app,omitempty"`
	NoUserApp bool                       `json:"do_not_attribute_to_user_app,omitempty"`
}

type rulepackFP struct {
	MatchScope string  `json:"match_scope,omitempty"` // ja4 只匹配指纹，其余精确匹配传输参数
	OriginID   string  `json:"_origin_id,omitempty"`  // 仅本地持久化，转发时还原来源 ID
	JA4        string  `json:"ja4"`
	ALPN       string  `json:"alpn"`
	Port       string  `json:"port"`
	QTP        string  `json:"qtp,omitempty"`
	AppID      string  `json:"app_id"`
	App        string  `json:"app"`
	Category   string  `json:"category"`
	Purity     float64 `json:"purity"`
	Support    float64 `json:"support"`
	Source     string  `json:"source"`
}

type rulepack struct {
	Format       string             `json:"format"`
	Schema       int                `json:"schema"`
	Created      string             `json:"created"`
	HNCVersion   string             `json:"hnc_version"`
	Note         string             `json:"note"`
	Counts       rulepackCounts     `json:"counts"`
	DomainRules  []rulepackDomain   `json:"domain_rules"`
	Fingerprints []rulepackFP       `json:"fingerprints"`
	Startup      []startupPackEntry `json:"startup"`
}

// ─── 本机规则 ─────────────────────────────────────────────────────────

type rpRawRule struct {
	OriginID  string                     `json:"_origin_id,omitempty"`
	ID        string                     `json:"id"`
	App       string                     `json:"app"`
	Name      string                     `json:"name"`
	Category  string                     `json:"category"`
	Suffixes  []string                   `json:"suffixes"`
	Domains   []string                   `json:"domains"`
	Parent    string                     `json:"_parent_rule_id"`
	Matchers  []output.RuleDomainMatcher `json:"matchers,omitempty"`
	NoApp     bool                       `json:"do_not_attribute_to_app,omitempty"`
	NoUserApp bool                       `json:"do_not_attribute_to_user_app,omitempty"`
}

func (r rpRawRule) appName() string {
	if n := strings.TrimSpace(r.App); n != "" {
		return n
	}
	if n := strings.TrimSpace(r.Name); n != "" {
		return n
	}
	return r.ID
}

func (r rpRawRule) domains() ([]string, []string) {
	return output.NormalizeRuleDomains(r.Suffixes, r.Domains, r.Matchers)
}

func (d rulepackDomain) count() int {
	return len(d.Suffixes) + len(d.Matchers)
}

func rpSource(note, created string) string {
	note = strings.NewReplacer("@", "_", ":", "_").Replace(note)
	return "rulepack:" + rpCleanText(note, 64) + "@" + created
}

func rpAppName(name, id string) string {
	if name = rpCleanText(name, 64); name != "" {
		return name
	}
	return id
}

func rpCategory(s string) string {
	if s == "" {
		return "other"
	}
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "-", "_")
}

func rpNormHost(s string) string {
	h := strings.ToLower(strings.TrimSpace(s))
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimPrefix(h, ".")
	return strings.TrimSuffix(h, ".")
}

// rpReadRuleFile 读一个规则文件({"rules":[...]} 或裸数组), 上限 2 MB
func rpReadRuleFile(path string) ([]rpRawRule, bool) {
	b, _, err := readBackupRegular(path, 2<<20)
	if err != nil {
		return nil, false
	}
	var wrap struct {
		Rules []rpRawRule `json:"rules"`
	}
	if json.Unmarshal(b, &wrap) == nil && wrap.Rules != nil {
		return wrap.Rules, true
	}
	var arr []rpRawRule
	if json.Unmarshal(b, &arr) == nil && arr != nil {
		return arr, true
	}
	return nil, false
}

func rpRulesDir(hncDir string) string { return filepath.Join(hncDir, "etc", "dpi_rules.d") }

// rpIsFactoryFile 运行目录里的出厂 bucket: 数字开头, 不是 97(在线更新)/ 99(用户自定义)
func rpIsFactoryFile(base string) bool {
	if base == "" || base[0] < '0' || base[0] > '9' || !strings.HasSuffix(base, ".json") {
		return false
	}
	return !strings.HasPrefix(base, "97-") && !strings.HasPrefix(base, "99-")
}

// rpLocal 本机规则视图(不含已导入的 _imported.json)
type rpLocal struct {
	byID       map[string]rpRawRule // 同 id 后写覆盖
	factory    map[string]map[string]bool
	owner      map[string]string   // 后缀 → 根应用 id
	exactOwner map[string]string   // 精确域 → 根应用 id
	childOwner map[string][]string // 后缀 p → 本机落在 p 下面(真子域)的后缀的根应用 id
	cats       map[string]bool
	blocked    map[string]bool
}

func (l *rpLocal) root(id string) string {
	seen := map[string]bool{}
	for {
		r, ok := l.byID[id]
		if !ok || r.Parent == "" || seen[id] {
			return id
		}
		p := strings.ToLower(strings.TrimSpace(r.Parent))
		if _, ok := l.byID[p]; !ok {
			return id
		}
		seen[id] = true
		id = p
	}
}

func rpLoadLocal(hncDir string) *rpLocal {
	l := &rpLocal{byID: map[string]rpRawRule{}, factory: map[string]map[string]bool{}, owner: map[string]string{},
		exactOwner: map[string]string{}, childOwner: map[string][]string{}, cats: map[string]bool{"auto_identified": true, "other": true}, blocked: map[string]bool{}}
	maps.Copy(l.cats, validCategories)
	files := dpiRuleFiles(hncDir)
	sort.Strings(files)
	order := []string{}
	for _, f := range files {
		base := filepath.Base(f)
		if base == rulepackImportedFile {
			continue
		}
		rules, ok := rpReadRuleFile(f)
		if !ok {
			continue
		}
		for _, r := range rules {
			id := strings.ToLower(strings.TrimSpace(r.ID))
			if id == "" {
				continue
			}
			r.ID = id
			if _, seen := l.byID[id]; !seen {
				order = append(order, id)
			}
			l.byID[id] = r
			if c := rpCategory(r.Category); c != "" {
				l.cats[c] = true
			}
			if rpIsFactoryFile(base) {
				set := l.factory[id]
				if set == nil {
					set = map[string]bool{}
					l.factory[id] = set
				}
				suffixes, exact := r.domains()
				for _, s := range suffixes {
					set[s] = true
				}
				for _, h := range exact {
					set["="+h] = true
				}
			}
		}
	}
	for _, id := range order {
		owner := l.root(id)
		suffixes, exact := l.byID[id].domains()
		for i, s := range append(suffixes, exact...) {
			index := l.owner
			if i >= len(suffixes) {
				index = l.exactOwner
			}
			if _, ok := index[s]; !ok {
				index[s] = owner
			}
			// 父域 → 子域归属(「盖住别的应用」检查用)
			for p := s; ; {
				i := strings.IndexByte(p, '.')
				if i < 0 {
					break
				}
				p = p[i+1:]
				if !strings.Contains(p, ".") {
					break
				}
				l.childOwner[p] = append(l.childOwner[p], owner)
			}
		}
	}
	for k := range loadMergedAutoExpandBlockSet(hncDir) {
		l.blocked[k] = true
	}
	return l
}

// loadMergedAutoExpandBlockSet 累加合并 etc/auto_expand_blocklist.json 与 data/auto_expand_blocklist.json 全部黑名单域名。
func loadMergedAutoExpandBlockSet(hncDir string) map[string]bool {
	out := map[string]bool{}
	for _, p := range dataCandidates(hncDir, "auto_expand_blocklist.json") {
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		var f struct {
			Blocked []string `json:"blocked_apex"`
		}
		if json.Unmarshal(b, &f) == nil {
			for _, x := range f.Blocked {
				if nh := rpNormHost(x); nh != "" {
					out[nh] = true
				}
			}
		}
	}
	return out
}

// longestOwner h 自身或父域在本机规则里的最长匹配 → 根应用 id
func (l *rpLocal) longestOwner(h string) (string, bool) {
	if owner, ok := l.exactOwner[h]; ok {
		return owner, true
	}
	for cur := h; ; {
		if o, ok := l.owner[cur]; ok {
			return o, true
		}
		i := strings.IndexByte(cur, '.')
		if i < 0 {
			return "", false
		}
		cur = cur[i+1:]
	}
}

func rpPublicSuffix(h string) bool {
	return !strings.Contains(h, ".") || dpiNameTooBroad(h) || rulepackSharedSuffixes[h] ||
		h == "com.cn" || h == "net.cn" || h == "org.cn" || h == "gov.cn" || h == "edu.cn"
}

func rpValidHost(h string) bool {
	if len(h) > 253 || !dpiDomainRE.MatchString(h) || !strings.Contains(h, ".") {
		return false
	}
	for _, lab := range strings.Split(h, ".") {
		if lab == "" || len(lab) > 63 {
			return false
		}
	}
	return true
}

// rpCleanText 备注 / 应用名: 去控制字符、截断
func rpCleanText(s string, maxRunes int) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsControl(r) {
			continue
		}
		if n >= maxRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// ─── 导出 ─────────────────────────────────────────────────────────────

type rpSources struct {
	sourceErr                                          string
	storageErrors                                      map[string]string
	autoExpanded, autoPromoted, userCustom, userDomain []rulepackDomain
	fps, userJA4                                       []rulepackFP
	startup                                            []startupPackEntry
	impDomain                                          []rulepackDomain
	impFP                                              []rulepackFP
	imported                                           rulepackCounts
	impOrigins, relayConflicts, impTargets             map[string]string
	impStartup                                         []startupPackEntry
}

func rpDomainFromRule(r rpRawRule, source string, suffixes, exact []string, attach string, l *rpLocal) rulepackDomain {
	cat := strings.ToLower(strings.TrimSpace(r.Category))
	app := r.appName()
	if r.NoApp || r.NoUserApp {
		attach = ""
	} else if attach != "" {
		if p, ok := l.byID[attach]; ok {
			r.NoApp, r.NoUserApp = p.NoApp, p.NoUserApp
			app = p.appName() // 用父应用的名字(自动扩展规则名带「(自动扩展: …)」)
			if cat == "" {
				cat = strings.ToLower(strings.TrimSpace(p.Category))
			}
		}
	}
	sort.Strings(suffixes)
	sort.Strings(exact)
	d := rulepackDomain{ID: r.ID, App: app, Category: rpCategory(cat), AttachTo: attach, Source: source,
		NoApp: r.NoApp, NoUserApp: r.NoUserApp}
	// 老版 schema 1 只读 suffixes。排除项用 matchers 携带，防止旧版当成普通应用。
	if d.NoApp || d.NoUserApp {
		d.AttachTo = ""
		for _, h := range suffixes {
			d.Matchers = append(d.Matchers, output.RuleDomainMatcher{Type: "domain_suffix", Value: h})
		}
	} else {
		d.Suffixes = suffixes
	}
	for _, h := range exact {
		d.Matchers = append(d.Matchers, output.RuleDomainMatcher{Type: "exact_domain", Value: h})
	}
	return d
}

// 实时编译与分享包共用手工指纹过滤。编译不需要读取整个域名库。
func rpUserFingerprints(corrections []dpiUserRule, now int64) []rulepackFP {
	var out []rulepackFP
	for _, u := range corrections {
		if u.Kind != "ja4" || !u.live(now) || !rpExportableApp(u.AppID) || !dpiJA4RE.MatchString(u.Value) {
			continue
		}
		out = append(out, rulepackFP{JA4: u.Value, AppID: u.AppID, App: u.app().Name, Category: rpCategory(u.Category),
			Purity: 1, Source: "user_correction", MatchScope: "ja4"})
	}
	return out
}

// 合并同一应用的多条域名纠正，保留首条的名称、类别和应用顺序。按应用一次排序去重。
func (l *rpLocal) userDomains(corrections []dpiUserRule, now int64) []rulepackDomain {
	idx := map[string]int{}
	var out []rulepackDomain
	for _, u := range corrections {
		if u.Kind != "domain" || !u.live(now) || !rpExportableApp(u.AppID) {
			continue
		}
		h := rpNormHost(u.Value)
		if !rpValidHost(h) {
			continue
		}
		if i, ok := idx[u.AppID]; ok {
			out[i].Suffixes = append(out[i].Suffixes, h)
			continue
		}
		idx[u.AppID] = len(out)
		attach := ""
		if _, ok := l.byID[u.AppID]; ok {
			attach = u.AppID
		}
		out = append(out, rulepackDomain{ID: u.AppID, App: u.app().Name, Category: rpCategory(u.Category), AttachTo: attach,
			Suffixes: []string{h}, Source: "user_correction"})
	}
	for i, d := range out {
		sort.Strings(d.Suffixes)
		out[i].Suffixes = slices.Compact(d.Suffixes)
	}
	return out
}

func rpCollect(hncDir string, now time.Time) rpSources {
	var src rpSources
	dir := rpRulesDir(hncDir)
	release, err := output.ReadRuleDirectory(dir)
	if err != nil {
		src.sourceErr = err.Error()
		return src
	}
	defer release()
	l := rpLoadLocal(hncDir)
	var sourceErrors []string
	now64 := now.Unix()
	corrections, err := loadDPIUserRules(hncDir)
	if err != nil {
		sourceErrors = append(sourceErrors, err.Error())
	}
	src.userDomain = l.userDomains(corrections, now64)
	// 分享后普通规则与纠正进入同一分包。纠正覆盖的精确域和子域不能再被旧声明抢走。
	corrected := map[string]string{}
	for _, d := range src.userDomain {
		for _, h := range d.Suffixes {
			if old := corrected[h]; old != "" && old != d.ID {
				sourceErrors = append(sourceErrors, "域名纠正归属冲突 "+h)
			}
			corrected[h] = d.ID
		}
	}
	uncovered := func(hosts []string) []string {
		if len(corrected) == 0 {
			return hosts
		}
		return slices.DeleteFunc(hosts, func(h string) bool {
			_, ok := closestDomain(corrected, h)
			return ok
		})
	}
	readOwn := func(file, source string) []rulepackDomain {
		path := filepath.Join(dir, file)
		rules, ok := rpReadRuleFile(path)
		if !ok {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				sourceErrors = append(sourceErrors, file+" 无法读取，请先检查原件")
			}
			return nil
		}
		var out []rulepackDomain
		for _, r := range rules {
			id := strings.ToLower(strings.TrimSpace(r.ID))
			if !rulepackIDRE.MatchString(id) {
				continue
			}
			r.ID = id
			sufs, exact := r.domains()
			sufs, exact = uncovered(sufs), uncovered(exact)
			attach := strings.ToLower(strings.TrimSpace(r.Parent))
			if source == "user_custom" {
				if fs, ok := l.factory[id]; ok && !r.NoApp && !r.NoUserApp {
					// 与出厂规则同 id: 只导出出厂没有的后缀, 挂靠到出厂规则
					var extra []string
					for _, s := range sufs {
						if !fs[s] {
							extra = append(extra, s)
						}
					}
					sufs, attach = extra, id
					extra = nil
					for _, h := range exact {
						if !fs["="+h] {
							extra = append(extra, h)
						}
					}
					exact = extra
				}
			}
			if len(sufs)+len(exact) == 0 {
				continue
			}
			out = append(out, rpDomainFromRule(r, source, sufs, exact, attach, l))
		}
		return out
	}
	src.autoExpanded = readOwn(autoExpandedFileName, "auto_expanded")
	src.autoPromoted = readOwn(autoPromotedFileName, "auto_promoted")
	src.userCustom = readOwn("99-user-custom.json", "user_custom")

	// 转发后所有指纹都进入导入表。按本机归属顺序保留有效的人工纠正和未被覆盖的学习项。
	localFP := map[string]bool{}
	st := fpFor(hncDir)
	st.mu.Lock()
	if st.loadErr != nil {
		st.loaded = false
	}
	st.loadLocked()
	if st.loadErr != nil {
		sourceErrors = append(sourceErrors, st.loadErr.Error())
	}
	for _, f := range rpUserFingerprints(corrections, now64) {
		if !st.ja4GenericLocked(f.JA4, f.AppID, now64) {
			src.userJA4 = append(src.userJA4, f)
			localFP[f.JA4] = true
		}
	}
	for key, e := range st.m {
		if localFP[e.JA4] {
			continue
		}
		v := e.verdict(now64)
		if !v.Usable || v.Generic || v.Conf < rulepackMinFPConf || v.Support < rulepackMinFPSupport ||
			!rpExportableApp(v.Top) || appTier(v.TopCat) == tierHidden {
			continue
		}
		name := v.TopName
		if name == "" {
			name = v.Top
		}
		localFP[key] = true
		src.fps = append(src.fps, rulepackFP{JA4: e.JA4, ALPN: e.ALPN, Port: e.Port, QTP: e.QTP, AppID: v.Top, App: name,
			Category: rpCategory(v.TopCat), Purity: round2(v.Purity), Support: math.Round(v.Support), Source: "learned"})
	}
	st.mu.Unlock()
	sort.Slice(src.fps, func(i, j int) bool { return rpFPKey(src.fps[i]) < rpFPKey(src.fps[j]) })

	// 启动指纹: 可用的应用, 只导出特征 token 及频率
	starts := startupFor(hncDir)
	starts.mu.Lock()
	if starts.loadErr != nil {
		starts.loaded = false
	}
	starts.loadLocked()
	if starts.loadErr != nil {
		sourceErrors = append(sourceErrors, starts.loadErr.Error())
	}
	learned, _ := starts.learnedViewLocked(now)
	starts.mu.Unlock()
	src.sourceErr = strings.Join(sourceErrors, "。")
	cat := loadAppCatalog(hncDir)
	for _, a := range learned {
		if !a.Usable || a.Starts < startupMinStarts || !rpExportableApp(a.AppID) {
			continue
		}
		e := startupPackEntry{AppID: a.AppID, App: a.Name, Starts: int(math.Round(a.Starts))}
		if c := cat.apps[a.AppID]; c != nil {
			e.Category = c.Category
		}
		for _, t := range a.Tokens {
			if t.Feat {
				e.Tokens = append(e.Tokens, startupPackTok{T: t.T, F: t.F})
			}
		}
		if len(e.Tokens) > 0 {
			src.startup = append(src.startup, e)
		}
	}

	// 已导入的(默认不导出)。超限旧件可以只读查看，但不得视为正常分包。
	src.storageErrors = map[string]string{}
	src.impTargets = map[string]string{}
	domainPath := filepath.Join(dir, rulepackImportedFile)
	if err := rpReadPart(domainPath, output.RuleSubsetMaxBytes, &rpImportedDomainFile{}); err != nil {
		src.storageErrors["domains"] = err.Error()
	}
	if rules, ok := rpReadRuleFile(domainPath); ok {
		src.impOrigins = make(map[string]string, len(rules))
		src.relayConflicts = map[string]string{}
		for _, r := range rules {
			id := rpOriginalID(r.ID, r.OriginID)
			if !rulepackIDRE.MatchString(id) {
				continue
			}
			sufs, exact := r.domains()
			if len(sufs)+len(exact) == 0 {
				continue
			}
			src.imported.DomainRules++
			src.imported.Suffixes += len(sufs) + len(exact)
			if _, local := l.byID[r.ID]; !local && !r.NoApp && !r.NoUserApp {
				src.impOrigins[r.ID] = id
			}
			src.impTargets[id] = l.importTarget(r.ID, r.Parent)
			if local, ok := l.byID[id]; ok && src.impTargets[id] != l.root(id) {
				// 同名短 ID 仍可代表两个独立应用。用未过滤的本机首域来稳定区分。
				suffixes, exact := local.domains()
				if len(suffixes) > 0 {
					src.relayConflicts[id] = suffixes[0]
				} else if len(exact) > 0 {
					src.relayConflicts[id] = "=" + exact[0]
				}
			}
			sufs, exact = uncovered(sufs), uncovered(exact)
			if len(sufs)+len(exact) == 0 {
				continue
			}
			r.ID = id
			src.impDomain = append(src.impDomain, rpDomainFromRule(r, "imported", sufs, exact, r.Parent, l))
		}
	}
	var fp rpImportedFPFile
	if err := rpReadPart(fpImportedPath(hncDir), rpFPMaxBytes, &fp); err != nil {
		src.storageErrors["fingerprints"] = err.Error()
		fp.Entries = nil
	}
	src.imported.Fingerprints = len(fp.Entries)
	for _, f := range fp.Entries {
		// 本机学习会先试带 QTP 的键，再回落普通键，两者都排在导入项之前。
		if localFP[f.JA4] || localFP[rpFPKey(f)] || f.QTP != "" && localFP[fpKeyOf(f.JA4, f.ALPN, f.Port)] {
			continue
		}
		if f.OriginID != "" {
			src.impTargets[f.OriginID] = f.AppID
			f.AppID, f.OriginID = f.OriginID, ""
		}
		f.Source = "imported"
		src.impFP = append(src.impFP, f)
	}
	var startup rpImportedStartupFile
	if err := rpReadPart(startupImportedPath(hncDir), startupFileMaxBytes, &startup); err != nil {
		src.storageErrors["startup"] = err.Error()
	} else {
		src.imported.Startup = len(startup.Startup)
		for _, e := range startup.Startup {
			if e.OriginID != "" {
				src.impTargets[e.OriginID] = e.AppID
				e.AppID, e.OriginID = e.OriginID, ""
			}
			src.impStartup = append(src.impStartup, e)
		}
	}
	return src
}

func rpFPKey(f rulepackFP) string {
	if f.MatchScope == "ja4" {
		return f.JA4
	}
	return fpKeyQ(f.JA4, f.ALPN, f.Port, f.QTP)
}

// buildRulepack 生成规则包(纯读)
func buildRulepack(hncDir, note string, includeImported bool, version string, now time.Time) rulepack {
	return rpAssemble(rpCollect(hncDir, now), note, includeImported, version, now)
}

func rpAssemble(src rpSources, note string, includeImported bool, version string, now time.Time) rulepack {
	p := rulepack{Format: rulepackFormat, Schema: rulepackSchema, Created: now.Format("2006-01-02"),
		HNCVersion: version, Note: rpCleanText(note, 200),
		DomainRules: []rulepackDomain{}, Fingerprints: []rulepackFP{}, Startup: []startupPackEntry{}}
	p.DomainRules = append(p.DomainRules, src.autoExpanded...)
	p.DomainRules = append(p.DomainRules, src.autoPromoted...)
	p.DomainRules = append(p.DomainRules, src.userCustom...)
	p.DomainRules = append(p.DomainRules, src.userDomain...)
	p.Fingerprints = append(p.Fingerprints, src.userJA4...)
	p.Fingerprints = append(p.Fingerprints, src.fps...)
	p.Startup = append(p.Startup, src.startup...)
	// 只分享本机纠正时也要沿用完整转发的来源 ID，避免切换导出范围后拆分同一应用。
	p.restoreRelayIDs(src)
	if includeImported {
		p.DomainRules = append(p.DomainRules, src.impDomain...)
		p.Fingerprints = append(p.Fingerprints, src.impFP...)
		have := map[string]bool{}
		for _, s := range p.Startup {
			have[s.AppID] = true
		}
		for _, s := range src.impStartup {
			if !have[s.AppID] {
				p.Startup = append(p.Startup, s)
			}
		}
	}
	rpMapExportIDs(&p)
	p.Counts.DomainRules = len(p.DomainRules)
	p.Counts.Suffixes = rpSuffixCount(p.DomainRules)
	p.Counts.Fingerprints = len(p.Fingerprints)
	p.Counts.Startup = len(p.Startup)
	return p
}

func rpSuffixCount(l []rulepackDomain) int {
	n := 0
	for _, d := range l {
		n += d.count()
	}
	return n
}

// rulepackSummary 各来源可导出条数(给前端显示)
func rulepackSummary(hncDir string, now time.Time) map[string]interface{} {
	rulepackMu.RLock()
	defer rulepackMu.RUnlock()
	src := rpCollect(hncDir, now)
	part := func(l []rulepackDomain) map[string]int {
		return map[string]int{"rules": len(l), "suffixes": rpSuffixCount(l)}
	}
	domain := len(src.autoExpanded) + len(src.autoPromoted) + len(src.userCustom) + len(src.userDomain)
	result := map[string]interface{}{
		"ok":             true,
		"version":        ServerVersion(hncDir),
		"storage_errors": src.storageErrors,
		"source_error":   src.sourceErr,
		"sources": map[string]interface{}{
			"auto_expanded":    part(src.autoExpanded),
			"auto_promoted":    part(src.autoPromoted),
			"user_custom":      part(src.userCustom),
			"user_corrections": map[string]int{"domain": len(src.userDomain), "ja4": len(src.userJA4)},
			"fingerprints":     len(src.fps),
			"startup":          len(src.startup),
		},
		"exportable": rulepackCounts{DomainRules: domain,
			Suffixes:     rpSuffixCount(src.autoExpanded) + rpSuffixCount(src.autoPromoted) + rpSuffixCount(src.userCustom) + rpSuffixCount(src.userDomain),
			Fingerprints: len(src.fps) + len(src.userJA4), Startup: len(src.startup)},
		"imported": src.imported,
	}
	if _, bad := src.storageErrors["domains"]; !bad && src.imported.DomainRules > 0 {
		dir := rpRulesDir(hncDir)
		plan, err := output.PreviewRuleDir(dir, "", nil)
		if err != nil {
			result["activation_error"] = err.Error()
		} else if len(plan.Invalid) > 0 {
			result["activation_error"] = "存在无法编译的分包，当前重载状态无法确认"
		} else {
			domains, _ := rpReadRuleFile(filepath.Join(dir, rulepackImportedFile))
			ids := make([]string, 0, len(domains))
			for _, d := range domains {
				ids = append(ids, d.ID)
			}
			result["activation"] = rpActivationFor(plan, ids)
		}
	}
	return result
}

func rulepackExportName(now time.Time) string {
	return "hnc-rulepack-" + now.Format("20060102-150405") + ".json"
}

func isRulepackExport(n string) bool {
	return strings.HasPrefix(n, "hnc-rulepack-") && strings.HasSuffix(n, ".json") && !strings.ContainsAny(n, "/\\")
}

// actionDPIRulepackExport 生成规则包到 exports/, 返回文件名(前端照抄 debugBundle 的下载方式)
func actionDPIRulepackExport(s *server, p map[string]string) actionResp {
	now := time.Now()
	inc := p["include_imported"] == "1" || p["include_imported"] == "true"
	rulepackMu.RLock()
	src := rpCollect(s.hncDir, now)
	rulepackMu.RUnlock()
	if src.sourceErr != "" {
		return actionResp{OK: false, Error: src.sourceErr, Detail: "未生成不完整的规则包"}
	}
	if inc && len(src.storageErrors) > 0 {
		return actionResp{OK: false, Error: "已导入分包读取失败，请先下载原件", Detail: "未生成不完整的规则包"}
	}
	pack := rpAssemble(src, p["note"], inc, s.serverVersion(), now)
	if err := rpCheckCounts(pack.Counts); err != nil {
		return actionResp{OK: false, Error: err.Error(), Detail: err.Error()}
	}
	b, err := rpMarshalBounded(pack, rulepackMaxBody, true)
	if err != nil {
		return actionResp{OK: false, Error: "无法生成可回导的规则包", Detail: err.Error()}
	}
	if err := rpCheckExportDomains(pack); err != nil {
		return actionResp{OK: false, Error: err.Error(), Detail: err.Error()}
	}
	dir := filepath.Join(s.hncDir, "exports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return actionResp{OK: false, Error: "mkdir failed", Detail: err.Error()}
	}
	// 同秒重复导出也要能按各自的回执下载。名称选择和发布由同一把锁保护。
	rulepackMu.Lock()
	defer rulepackMu.Unlock()
	name := rulepackExportName(now)
	base := strings.TrimSuffix(name, ".json")
	path := filepath.Join(dir, name)
	for n := 2; ; n++ {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			break
		} else if err != nil {
			return actionResp{Error: "write failed", Detail: err.Error()}
		}
		name = fmt.Sprintf("%s-%d.json", base, n)
		path = filepath.Join(dir, name)
	}
	if err := writeFileAtomicWithPerm(path, b, 0600); err != nil {
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	d, _ := json.Marshal(map[string]interface{}{"name": name, "path": path, "counts": pack.Counts, "bytes": len(b)})
	return actionResp{OK: true, Detail: string(d)}
}

// ─── 导入 ─────────────────────────────────────────────────────────────

type rulepackReport struct {
	Warning   string         `json:"warning,omitempty"`
	Preview   *rpActivation  `json:"preview,omitempty"`
	OK        bool           `json:"ok"`
	Added     rulepackCounts `json:"added"`     // 新增(域名规则 = 新的 imp_ id)
	Merged    rulepackCounts `json:"merged"`    // 并进已导入的同 id / 同 key
	Unchanged rulepackCounts `json:"unchanged"` // 已有, 没有变化(重复导入)
	Skipped   map[string]int `json:"skipped"`
	Conflicts []string       `json:"conflicts,omitempty"` // 前 20 条「后缀 → 已归 应用」
	Source    string         `json:"source"`
}

func (r *rulepackReport) skip(reason string, n int) {
	if n > 0 {
		r.Skipped[reason] += n
	}
}

type impRule struct {
	OriginID  string                     `json:"_origin_id,omitempty"`
	ID        string                     `json:"id"`
	App       string                     `json:"app"`
	Category  string                     `json:"category"`
	Suffixes  []string                   `json:"suffixes"`
	Parent    string                     `json:"_parent_rule_id,omitempty"`
	Source    string                     `json:"_source,omitempty"`
	Matchers  []output.RuleDomainMatcher `json:"matchers,omitempty"`
	NoApp     bool                       `json:"do_not_attribute_to_app,omitempty"`
	NoUserApp bool                       `json:"do_not_attribute_to_user_app,omitempty"`
}

type rpImportedFPFile struct {
	Schema  int          `json:"schema"`
	Entries []rulepackFP `json:"entries"`
}

func fpImportedPath(hncDir string) string { return filepath.Join(hncDir, "data", "fp_imported.json") }

func rpReadImportedFP(hncDir string) []rulepackFP {
	var f rpImportedFPFile
	if err := rpReadPart(fpImportedPath(hncDir), rpFPMaxBytes, &f); err != nil {
		return nil
	}
	return f.Entries
}

func rpReadImportedStartup(hncDir string) []startupPackEntry {
	var f rpImportedStartupFile
	if err := rpReadPart(startupImportedPath(hncDir), startupFileMaxBytes, &f); err != nil {
		return nil
	}
	return f.Startup
}

var errRulepackFormat = errors.New("不是 HNC 规则包(format / schema 不匹配)")

// importRulepack 校验并落地一个规则包(不可信输入)
func importRulepack(hncDir string, body []byte, now time.Time) (rep rulepackReport, err error) {
	rep = rulepackReport{Skipped: map[string]int{}}
	defer func() {
		if err != nil {
			// 失败时不得把预计落盘数量当成已保存结果。
			rep.Added, rep.Merged = rulepackCounts{}, rulepackCounts{}
		}
	}()
	pack, err := rpDecodeImport(body, &rep)
	if err != nil {
		return rep, err
	}

	rulepackMu.Lock()
	defer rulepackMu.Unlock()
	release, err := rpLock(hncDir)
	if err != nil {
		return rep, err
	}
	defer release()
	l := rpLoadLocal(hncDir)
	var files rpImportFiles
	if err := files.read(hncDir); err != nil {
		return rep, err
	}
	apps, err := files.mergeDomains(pack.domains, l, &rep)
	if err != nil {
		return rep, err
	}
	files.mergeFingerprints(pack.fingerprints, apps, &rep)
	files.mergeStartup(pack.startup, apps, &rep)
	if err := files.publish(hncDir, now, &rep); err != nil {
		return rep, err
	}
	rep.OK = true
	return rep, nil
}

// 容量校验需要先数清域名匹配项。其余两类待旧件读完再逐条解析，保留失败回执的跳过顺序。
type rpIncoming struct {
	domains               []rulepackDomain
	fingerprints, startup []json.RawMessage
}

func rpDecodeImport(body []byte, rep *rulepackReport) (rpIncoming, error) {
	if len(body) > rulepackMaxBody {
		return rpIncoming{}, errors.New("规则包超过 1.2 MiB")
	}
	var pack struct {
		Format       string            `json:"format"`
		Schema       int               `json:"schema"`
		Created      string            `json:"created"`
		Note         string            `json:"note"`
		DomainRules  []json.RawMessage `json:"domain_rules"`
		Fingerprints []json.RawMessage `json:"fingerprints"`
		Startup      []json.RawMessage `json:"startup"`
	}
	if err := json.Unmarshal(body, &pack); err != nil {
		return rpIncoming{}, errors.New("JSON 解析失败")
	}
	if pack.Format != rulepackFormat || pack.Schema != rulepackSchema {
		return rpIncoming{}, errRulepackFormat
	}
	doms := make([]rulepackDomain, 0, len(pack.DomainRules))
	// 原始条数含解码失败的行。后缀和精确域在去重、过滤前合计。
	counts := rulepackCounts{
		DomainRules: len(pack.DomainRules), Fingerprints: len(pack.Fingerprints), Startup: len(pack.Startup),
	}
	for _, raw := range pack.DomainRules {
		var d rulepackDomain
		if json.Unmarshal(raw, &d) != nil {
			rep.skip("bad_entry", 1)
			continue
		}
		counts.Suffixes += d.count()
		doms = append(doms, d)
	}
	if err := rpCheckCounts(counts); err != nil {
		return rpIncoming{}, err
	}
	if !rulepackDateRE.MatchString(pack.Created) {
		pack.Created = ""
	}
	rep.Source = rpSource(pack.Note, pack.Created)
	return rpIncoming{domains: doms, fingerprints: pack.Fingerprints, startup: pack.Startup}, nil
}

// 普通指纹按传输参数精确匹配。手工纠正允许仅指定 JA4，输入的来源要在覆盖前判定。
func (apps rpImportApps) decodeFP(raw json.RawMessage, f *rulepackFP, source string) string {
	if json.Unmarshal(raw, f) != nil {
		return "bad_entry"
	}
	f.Port = strings.TrimSpace(f.Port)
	// 早期手工纠正的来源可辨认，仅靠空端口则无法区分损坏的普通指纹。
	if f.MatchScope == "" && f.Source == "user_correction" && f.Port == "" {
		f.MatchScope = "ja4"
	}
	f.Category = rpCategory(f.Category)
	switch {
	case !dpiJA4RE.MatchString(f.JA4):
		return "bad_ja4"
	case f.QTP != "" && !fpQTPRE.MatchString(f.QTP):
		return "bad_qtp"
	case !rulepackIDRE.MatchString(f.AppID):
		return "bad_id"
	case !apps.local.cats[f.Category] || appTier(f.Category) == tierHidden:
		return "bad_category"
	case f.MatchScope == "ja4" && (f.Port != "" || f.ALPN != "" || f.QTP != "") ||
		f.MatchScope != "ja4" && (f.MatchScope != "" || f.Port == ""):
		return "bad_fp_scope"
	case f.MatchScope == "" && f.Port != "443" && f.Port != "80" && f.Port != "other":
		return "bad_port"
	case len(f.ALPN) > 32 || strings.ContainsAny(f.ALPN, "|\"\\") || rpCleanText(f.ALPN, 32) != f.ALPN:
		return "bad_alpn"
	case math.IsNaN(f.Purity) || f.Purity < 0 || f.Purity > 1 || math.IsNaN(f.Support) || f.Support < 0 || f.Support > 1e9:
		return "bad_value"
	}
	f.AppID, f.OriginID = apps.resolve(f.AppID)
	if f.AppID == "" {
		return "no_app"
	}
	f.App = rpAppName(f.App, f.AppID)
	f.Source = source
	f.Support = math.Round(f.Support)
	f.Purity = round2(f.Purity)
	return ""
}

func (p *rpImportFiles) mergeFingerprints(rows []json.RawMessage, apps rpImportApps, rep *rulepackReport) {
	fpList := p.fp.Entries[:0]
	fpIdx := map[string]int{}
	for _, f := range p.fp.Entries {
		if id, change := apps.relink(f.AppID, f.OriginID); change {
			p.fpChanged = true
			if id == "" {
				continue
			}
			f.AppID, f.OriginID = id, f.AppID
		}
		fpIdx[rpFPKey(f)] = len(fpList)
		fpList = append(fpList, f)
	}
	for _, raw := range rows {
		var f rulepackFP
		if reason := apps.decodeFP(raw, &f, rep.Source); reason != "" {
			rep.skip(reason, 1)
			continue
		}
		k := rpFPKey(f)
		if i, ok := fpIdx[k]; ok {
			old := fpList[i]
			// 同一指纹只改来源时沿用旧件。
			if old.AppID == f.AppID && old.OriginID == f.OriginID && old.App == f.App &&
				old.Category == f.Category && old.Purity == f.Purity && old.Support == f.Support {
				rep.Unchanged.Fingerprints++
				continue
			}
			fpList[i] = f
			rep.Merged.Fingerprints++
		} else {
			fpIdx[k] = len(fpList)
			fpList = append(fpList, f)
			rep.Added.Fingerprints++
		}
		p.fpChanged = true
	}
	p.fp.Entries = fpList
}

// 启动指纹允许空类别。先逐项统计坏 token，至少保留足够特征后再核对应用归属。
func (apps rpImportApps) decodeStartup(raw json.RawMessage, s *startupPackEntry, rep *rulepackReport) string {
	if json.Unmarshal(raw, s) != nil {
		return "bad_entry"
	}
	s.Category = strings.ToLower(strings.TrimSpace(s.Category))
	if !rulepackIDRE.MatchString(s.AppID) {
		return "bad_id"
	}
	if s.Category != "" && !apps.local.cats[s.Category] {
		return "bad_category"
	}
	if s.Starts < 0 || s.Starts > 1e6 {
		return "bad_value"
	}
	var toks []startupPackTok
	seen := map[string]bool{}
	for _, t := range s.Tokens {
		tt := strings.ToLower(strings.TrimSpace(t.T))
		if len(tt) > 253 || !rulepackTokRE.MatchString(tt) || seen[tt] || math.IsNaN(t.F) || t.F <= 0 || t.F > 1 {
			rep.skip("bad_token", 1)
			continue
		}
		seen[tt] = true
		toks = append(toks, startupPackTok{T: tt, F: round2(t.F)})
		if len(toks) >= rulepackMaxStartupTok {
			break
		}
	}
	if len(toks) < startupMinFeat {
		return "too_few_tokens"
	}
	s.AppID, s.OriginID = apps.resolve(s.AppID)
	if s.AppID == "" {
		return "no_app"
	}
	s.App = rpAppName(s.App, s.AppID)
	s.Tokens = toks
	return ""
}

// 两边均来自 JSON，新项已满足最少特征数。逐项比较保留顺序及旧件中 -0 与 0 的区别。
func rpSameStartup(a, b startupPackEntry) bool {
	return a.AppID == b.AppID && a.OriginID == b.OriginID && a.App == b.App &&
		a.Category == b.Category && a.Starts == b.Starts &&
		slices.EqualFunc(a.Tokens, b.Tokens, func(x, y startupPackTok) bool {
			return x.T == y.T && math.Float64bits(x.F) == math.Float64bits(y.F)
		})
}

func (p *rpImportFiles) mergeStartup(rows []json.RawMessage, apps rpImportApps, rep *rulepackReport) {
	suList := p.startup.Startup[:0]
	suIdx := map[string]int{}
	for i, s := range p.startup.Startup {
		suIdx[s.AppID] = i
	}
	for _, s := range p.startup.Startup {
		id, change := apps.relink(s.AppID, s.OriginID)
		if _, taken := suIdx[id]; change && (id == "" || !taken) {
			p.startupChanged = true
			delete(suIdx, s.AppID)
			if id == "" {
				continue
			}
			s.AppID, s.OriginID = id, s.AppID
		}
		suIdx[s.AppID] = len(suList)
		suList = append(suList, s)
	}
	for _, raw := range rows {
		var s startupPackEntry
		if reason := apps.decodeStartup(raw, &s, rep); reason != "" {
			rep.skip(reason, 1)
			continue
		}
		if i, ok := suIdx[s.AppID]; ok {
			if rpSameStartup(suList[i], s) {
				rep.Unchanged.Startup++
				continue
			}
			suList[i] = s
			rep.Merged.Startup++
		} else {
			suIdx[s.AppID] = len(suList)
			suList = append(suList, s)
			rep.Added.Startup++
		}
		p.startupChanged = true
	}
	p.startup.Startup = suList
}

// rpOtherOwner 子域名归属里第一个不是 target 的应用
func rpOtherOwner(owners []string, target string) string {
	for _, o := range owners {
		if o != target {
			return o
		}
	}
	return ""
}

// actionDPIRulepackClear 删除全部已导入内容
func actionDPIRulepackClear(hncDir string) actionResp {
	rulepackMu.Lock()
	defer rulepackMu.Unlock()
	release, err := rpLock(hncDir)
	if err != nil {
		return actionResp{OK: false, Error: err.Error()}
	}
	defer release()
	updates := map[string][]byte{}
	for key, path := range rpTargets(hncDir) {
		if st, err := rpRegular(path); err != nil {
			return actionResp{OK: false, Error: "remove failed", Detail: err.Error()}
		} else if st != nil {
			updates[key] = nil
		}
	}
	if err := rpCommit(hncDir, updates); err != nil {
		return actionResp{OK: false, Error: "remove failed", Detail: err.Error()}
	}
	if _, changed := updates["fingerprints"]; changed {
		if note := refreshCompiledFPIfPresent(hncDir); note != "" {
			return savedFPChange("已清除导入的规则", note)
		}
	}
	return actionResp{OK: true, Detail: "removed " + strconv.Itoa(len(updates)) + " file(s)"}
}

// ─── HTTP ─────────────────────────────────────────────────────────────

// apiDPIRulepack GET → 摘要; POST {pack} → 导入
func (s *server) apiDPIRulepack(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if key := r.URL.Query().Get("recover"); key != "" {
			s.rpRecoverDownload(w, r, key)
			return
		}
		writeJSON(w, http.StatusOK, rulepackSummary(s.hncDir, time.Now()))
		return
	}
	s.requireMutationN(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Pack json.RawMessage `json:"pack"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Pack) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "bad json"})
			return
		}
		body := []byte(req.Pack)
		// pack 可以是 JSON 文本(字符串)或直接是对象
		var txt string
		if json.Unmarshal(body, &txt) == nil {
			body = []byte(strings.TrimSpace(txt))
		}
		if len(body) == 0 || len(body) > rulepackMaxBody || !json.Valid(body) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "pack must be valid JSON ≤ 1.2 MB"})
			return
		}
		rep, err := importRulepack(s.hncDir, body, time.Now())
		res := "ok"
		detail := "added " + strconv.Itoa(rep.Added.Suffixes) + " suffixes, " + strconv.Itoa(rep.Added.Fingerprints) + " fp, " + strconv.Itoa(rep.Added.Startup) + " startup"
		if err != nil {
			res, detail = "error", err.Error()
		}
		auditLog(s.hncDir, writeRateKey(r), "dpi_rulepack_import", map[string]string{"bytes": strconv.Itoa(len(body))}, res, detail)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error(), "report": rep})
			return
		}
		writeJSON(w, http.StatusOK, rep)
	}, rulepackMaxRequest)(w, r)
}

// rulepackMaxRequest 请求体上限: pack 作为 JSON 字符串传时引号 / 反斜杠 / 非 ASCII 都会被转义
// (最坏 \uXXXX 六倍), 按 6 倍 + 余量放行, 解出来的规则包本身仍按 1.2 MB 校验。
const rulepackMaxRequest = 6*rulepackMaxBody + 64*1024

package output

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
)

// RuleSubsetMaxBytes 是分类器、分享包和自定义库共同的分包上限。
const RuleSubsetMaxBytes = externalRulesSubsetMaxBytes

// RulePreview 是指定目录在下一次成功加载时的结果，不代表采集器已经收到通知。
type RulePreview struct {
	forCatalog bool // 已安装目录沿用分类器的原始条目上限，导入预演则报告超限
	// 供应用目录判断是否换代。仅保存来源与在用分包，避免重复保留已编译的规则。
	dir      string
	manifest ruleManifest
	active   map[string]bool

	InformationalIDs []string // 无匹配器的说明条目，不参与应用归属和类别控制
	Active           []RulePreviewEntry
	SourceByID       map[string]string // 去重胜出的实际分包名，包含被挂靠的子规则
	Attached         map[string]string // 已挂靠的 ID → 最终独立 ID
	Excluded         []string          // 挂靠后因独立规则数量限制落选的 ID
	Invalid          map[string]string // 冷启动会忽略的不可读或格式错误的分包
}

type RulePreviewEntry struct {
	priority               PriorityClass
	userCustom             bool
	ID, Name, Category     string
	Suffixes, ExactDomains []string
	NoApp, Verified        bool
}

func newRulePreview() RulePreview {
	return RulePreview{SourceByID: make(map[string]string), Attached: make(map[string]string), Invalid: make(map[string]string)}
}

// PreviewRuleDir 使用运行期的排序、去重、挂靠、容量限制和内置补全逻辑。
// name 为空时只检查现有目录。替换预演在内存中完成，不会创建暂存规则或改变运行快照。
func PreviewRuleDir(dir, name string, replacement []byte) (RulePreview, error) {
	p := newRulePreview()
	if name != "" {
		if filepath.Base(name) != name || !strings.HasSuffix(name, ".json") {
			return p, errors.New("分包名无效")
		}
		if err := ValidateRuleSubset(replacement); err != nil {
			return p, fmt.Errorf("%s: %w", name, err)
		}
	}
	before, err := scanRuleDir(dir, nil)
	if err != nil {
		return p, err
	}
	err = p.compile(dir, before, name, replacement, nil)
	return p, err
}

// Refresh 从同一分包目录更新只读预览。未发生内容变化时复用已有目录，
// 曾经启用的分包损坏时沿用采集器的失败处理，不启用半套新规则。
func (p *RulePreview) Refresh(dir string) (*RulePreview, error) {
	before, err := scanRuleDir(dir, nil)
	if err != nil {
		return nil, err
	}
	var active map[string]bool
	if p != nil && p.dir == dir {
		if maps.Equal(before.digests, p.manifest.digests) {
			return p, nil
		}
		active = p.active
	}
	next := newRulePreview()
	next.forCatalog = true
	err = next.compile(dir, before, "", nil, active)
	return &next, err
}

func (p *RulePreview) compile(dir string, before ruleManifest, name string, replacement []byte, active map[string]bool) error {
	src := ruleSource{dir: dir}
	snapshot := ruleSnapshot{active: active}
	if err := src.compileWithPreview(before, &snapshot, p, name, replacement); err != nil {
		return err
	}
	if name == "" {
		p.dir, p.manifest, p.active = dir, before, snapshot.active
	}
	p.setRules(snapshot.rules)
	return nil
}

// BuiltinRulePreview 与采集器冷启动时缺少规则目录的结果一致。
func BuiltinRulePreview() *RulePreview {
	p := &RulePreview{}
	p.setRules(fallbackRules.rules)
	return p
}

// AppSignal 只列出能作为应用归属的规则。其余规则仍保留在预览里参与匹配。
func (r RulePreviewEntry) AppSignal() bool {
	return (l3Rule{ID: r.ID, Category: r.Category, noApp: r.NoApp}).appSignal()
}

func (p *RulePreview) setRules(rules []l3Rule) {
	known := make(map[string]bool, len(rules))
	for _, rule := range rules {
		known[rule.ID] = true
		p.Active = append(p.Active, RulePreviewEntry{
			priority: rule.Priority, userCustom: rule.userCustom,
			ID: rule.ID, Name: rule.Name, Category: rule.Category, NoApp: rule.noApp, Verified: rule.Verified,
			Suffixes: append([]string(nil), rule.Suffixes...), ExactDomains: append([]string(nil), rule.ExactDomains...),
		})
	}

	ids := p.InformationalIDs[:0]
	for _, id := range p.InformationalIDs {
		if !known[id] && p.SourceByID[id] == "" {
			ids = append(ids, id)
			known[id] = true
		}
	}
	p.InformationalIDs = ids
}

// 单列无匹配器的说明，不能将挂靠、容量落选或无效匹配器误作说明。
func (p *RulePreview) noteMetadata(rules []externalRule) {
	for _, r := range rules {
		if len(p.InformationalIDs) >= maxCompiledRules {
			return
		}
		if len(r.Suffixes)+len(r.Domains)+len(r.Matchers)+len(r.IPMatchers)+len(r.IPv6Matchers) == 0 {
			if id := normalizeRuleID(r.ID); id != "" {
				p.InformationalIDs = append(p.InformationalIDs, id)
			}
		}
	}
}

// DomainOwners 只在控制目录中使用。按运行期索引的精确、后缀、优先级
// 与同名覆盖规则选取归属，保留非应用域名作为父后缀的例外。
func (p *RulePreview) DomainOwners() (suffix, exact map[string]string) {
	rules := make([]l3Rule, len(p.Active))
	for i, r := range p.Active {
		rules[i] = l3Rule{ID: r.ID, Suffixes: r.Suffixes, ExactDomains: r.ExactDomains, Priority: r.priority, userCustom: r.userCustom}
	}
	idx := buildHostIndex(rules, 0)
	collect := func(keys map[string][2]int32, withExact bool) map[string]string {
		out := make(map[string]string, len(keys))
		for host := range keys {
			if i, _, ok := idx.matchDomain(host, withExact); ok {
				out[host] = rules[i].ID
			}
		}
		return out
	}
	return collect(idx.bySuffix, false), collect(idx.byExact, true)
}

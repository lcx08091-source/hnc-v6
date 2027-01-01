package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/output"
)

const rpFPMaxBytes = 4 << 20

type rpImportedDomainFile struct {
	Rules   []impRule `json:"rules"`
	Sources []string  `json:"_sources,omitempty"`
}
type rpImportedStartupFile struct {
	Schema  int                `json:"schema"`
	Startup []startupPackEntry `json:"startup"`
}

// 一次导入在原有锁内独占这三份旧件。指纹可能仅改挂应用，不计入新增或合并。
type rpImportFiles struct {
	domains                   rpImportedDomainFile
	fp                        rpImportedFPFile
	startup                   rpImportedStartupFile
	fpChanged, startupChanged bool
}

func (p *rpImportFiles) read(hncDir string) error {
	if err := rpReadPart(filepath.Join(rpRulesDir(hncDir), rulepackImportedFile), output.RuleSubsetMaxBytes, &p.domains); err != nil {
		return err
	}
	if err := rpReadPart(fpImportedPath(hncDir), rpFPMaxBytes, &p.fp); err != nil {
		return err
	}
	return rpReadPart(startupImportedPath(hncDir), startupFileMaxBytes, &p.startup)
}

// 在任何分包写入前，先验证三类合并结果。提交后的采集器刷新失败只记警告。
func (p *rpImportFiles) publish(hncDir string, now time.Time, rep *rulepackReport) error {
	// 完整合并结果要同时满足分类器、冷热重载与指纹读取器的容量。
	updates := map[string][]byte{}
	var preview *rpActivation
	if rep.Added.DomainRules+rep.Merged.DomainRules > 0 {
		existing := p.domains.Rules
		sort.Slice(existing, func(i, j int) bool { return existing[i].ID < existing[j].ID })
		b, err := rpMarshalDomainFile(existing, now.Format("20060102"))
		if err != nil {
			return fmt.Errorf("合并后的域名分包不能保存: %w", err)
		}
		dir := rpRulesDir(hncDir)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		preview, err = rpCheckDomainPlan(dir, b, existing)
		if err != nil {
			return err
		}
		updates["domains"] = b
	}
	if p.fpChanged {
		fpList := p.fp.Entries
		sort.Slice(fpList, func(i, j int) bool { return rpFPKey(fpList[i]) < rpFPKey(fpList[j]) })
		p.fp.Schema = 1
		b, err := rpMarshalBounded(p.fp, rpFPMaxBytes, false)
		if err != nil {
			return fmt.Errorf("合并后的指纹不能保存: %w", err)
		}
		updates["fingerprints"] = b
	}
	if p.startupChanged {
		suList := p.startup.Startup
		sort.Slice(suList, func(i, j int) bool { return suList[i].AppID < suList[j].AppID })
		p.startup.Schema = 1
		b, err := rpMarshalBounded(p.startup, startupFileMaxBytes, false)
		if err != nil {
			return fmt.Errorf("合并后的启动指纹不能保存: %w", err)
		}
		updates["startup"] = b
	}
	if err := rpCommit(hncDir, updates); err != nil {
		return err
	}
	rep.Preview = preview
	if p.fpChanged {
		rep.Warning = refreshCompiledFPIfPresent(hncDir)
	}
	return nil
}

func rpImportedID(id string) string { return rpImportAlias(id, 0) }

func rpImportAlias(id string, attempt int) string {
	if attempt == 0 && len(rulepackIDPrefix)+len(id) <= 64 {
		return rulepackIDPrefix + id
	}
	digest := sha256.Sum256([]byte(id + "\x00" + strconv.Itoa(attempt)))
	return fmt.Sprintf("%s%s_%x", rulepackIDPrefix, id[:min(len(id), 27)], digest[:16])
}

func rpOriginalID(stored, origin string) string {
	if origin != "" {
		return origin
	}
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(stored)), rulepackIDPrefix)
}

// 旧件只有在确认不存在时才能从空表开始。空内容、null、缺少数组和无法解析的文件一律保留。
func rpReadPart(path string, maxBytes int64, out any) error {
	raw, _, err := readBackupRegular(path, maxBytes)
	if os.IsNotExist(err) {
		if _, check := os.Lstat(path); os.IsNotExist(check) {
			return nil
		}
	}
	if err != nil {
		return fmt.Errorf("%s 无法读取或超过 %d 字节，保留原件: %w", filepath.Base(path), maxBytes, err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s 无法解析，保留原件: %w", filepath.Base(path), err)
	}
	valid := false
	switch f := out.(type) {
	case *rpImportedDomainFile:
		valid = f.Rules != nil
		if len(f.Rules) > 0 {
			if err := output.ValidateRuleSubset(raw); err != nil {
				return fmt.Errorf("%s 无法编译: %w", rulepackImportedFile, err)
			}
			for i, r := range f.Rules {
				if strings.HasPrefix(r.Source, "@") {
					n, err := strconv.Atoi(r.Source[1:])
					// 来源只由 64 字备注、前缀和日期组成，限制引用展开后的内存用量。
					if err != nil || n < 0 || n >= len(f.Sources) || len(f.Sources[n]) > 512 || !strings.HasPrefix(f.Sources[n], "rulepack:") {
						valid = false
						break
					}
					f.Rules[i].Source = f.Sources[n]
				}
				if !rulepackIDRE.MatchString(r.ID) || !rulepackIDRE.MatchString(rpOriginalID(r.ID, r.OriginID)) {
					valid = false
					break
				}
			}
		}
	case *rpImportedFPFile:
		valid = f.Entries != nil && (f.Schema == 0 || f.Schema == 1)
	case *rpImportedStartupFile:
		valid = f.Startup != nil && (f.Schema == 0 || f.Schema == 1)
	}
	if !valid {
		return fmt.Errorf("%s 缺少数据或版本不受支持，保留原件", filepath.Base(path))
	}
	return nil
}

// 只读识别可暂用旧快照，重新发布时必须向调用方报告原件的读取错误。
type rpPartState struct {
	file os.FileInfo
	err  error
}

func (p *rpPartState) reload(root, path string, limit int64, dst any) bool {
	rpPublishMu.RLock()
	defer rpPublishMu.RUnlock()
	st, err := rpRegular(path)
	if err == nil && sameStatusFile(st, p.file) && (st != nil || p.err == nil) {
		return false
	}
	if err == nil && !rpReady(root) {
		err = errors.New("规则包尚未完成发布")
	}
	if err != nil {
		*p = rpPartState{err: err}
		return false
	}
	if st != nil {
		err = rpReadPart(path, limit, dst)
		// 暂时打不开新文件时下次重试。格式错误只解析一次，等文件换代再读。
		var readErr *os.PathError
		if errors.As(err, &readErr) {
			st = nil
		}
	}
	*p = rpPartState{file: st, err: err}
	return err == nil
}

func rpCheckCounts(c rulepackCounts) error {
	switch {
	case c.Suffixes > rulepackMaxSuffixes || c.DomainRules > rulepackMaxSuffixes:
		return fmt.Errorf("域名规则或后缀超过 %d 条，请减少条目后重试", rulepackMaxSuffixes)
	case c.Fingerprints > rulepackMaxFP:
		return fmt.Errorf("指纹超过 %d 条，请减少条目后重试", rulepackMaxFP)
	case c.Startup > rulepackMaxStartup:
		return fmt.Errorf("启动指纹超过 %d 个应用，请减少条目后重试", rulepackMaxStartup)
	}
	return nil
}

func rpMarshalBounded(v any, limit int, pretty bool) ([]byte, error) {
	if pretty {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil || len(raw) <= limit {
			return raw, err
		}
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, fmt.Errorf("需要 %d 字节，超过 %d 字节上限，请减少条目或备注", len(raw), limit)
	}
	return raw, nil
}

// 小分包沿用原有格式。超限时把同一来源保留一份，规则按序号引用。
// _source 和 _sources 只供 httpd 合并与追溯，分类器仍直接读取完整的 rules。
func rpMarshalDomainFile(rules []impRule, date string) ([]byte, error) {
	doc := map[string]any{
		"schema_version": "2.0", "subset": "_imported",
		"rules_version": "imported-" + date, "rules": rules,
	}
	raw, err := rpMarshalBounded(doc, output.RuleSubsetMaxBytes, true)
	if err == nil {
		return raw, nil
	}
	count := make(map[string]int)
	for _, r := range rules {
		count[r.Source]++
	}
	index := make(map[string]string)
	var sources []string
	compact := append([]impRule(nil), rules...)
	for i, r := range compact {
		if count[r.Source] <= 1 || !strings.HasPrefix(r.Source, "rulepack:") || len(r.Source) > 512 {
			continue
		}
		if index[r.Source] == "" {
			index[r.Source] = "@" + strconv.Itoa(len(sources))
			sources = append(sources, r.Source)
		}
		compact[i].Source = index[r.Source]
	}
	if len(sources) == 0 {
		return nil, err
	}
	doc["_sources"], doc["rules"] = sources, compact
	return rpMarshalBounded(doc, output.RuleSubsetMaxBytes, false)
}

// 即使传输体可以下载，长 ID 的本地别名和来源字段也可能超出分类器分包上限。
// 按空库完整接收的目标格式估算，JSON 同名字段（含精确匹配器、归属标志）一并保留。
func rpCheckExportDomains(pack rulepack) error {
	if len(pack.DomainRules) == 0 {
		return nil
	}
	source := rpSource(pack.Note, pack.Created)
	rows := make([]impRule, len(pack.DomainRules))
	for i, d := range pack.DomainRules {
		rows[i] = d.importedRule(rpImportedID(d.ID), source)
	}
	if _, err := rpMarshalDomainFile(rows, strings.ReplaceAll(pack.Created, "-", "")); err != nil {
		return fmt.Errorf("回导后的域名分包可能超过 1 MiB，请减少条目: %w", err)
	}
	return nil
}

type rpActivation struct {
	Stored    int      `json:"stored"`
	Active    int      `json:"active"`
	Inactive  []string `json:"inactive,omitempty"`
	Shadowed  []string `json:"shadowed,omitempty"`
	Excluded  []string `json:"excluded,omitempty"`
	Displaced []string `json:"displaced,omitempty"`
}

// 已挂靠规则按最终目标统计，根规则被挤掉时它的所有子规则也不能算作可用。
func rpActivationFor(plan output.RulePreview, ids []string) rpActivation {
	active := make(map[string]bool, len(plan.Active))
	for _, r := range plan.Active {
		active[r.ID] = true
	}
	res := rpActivation{Stored: len(ids), Excluded: plan.Excluded}
	for _, id := range ids {
		if plan.SourceByID[id] != rulepackImportedFile {
			res.Inactive = append(res.Inactive, id)
			res.Shadowed = append(res.Shadowed, id)
			continue
		}
		root := id
		if parent := plan.Attached[id]; parent != "" {
			root = parent
		}
		if active[root] {
			res.Active++
		} else {
			res.Inactive = append(res.Inactive, id)
		}
	}
	return res
}

func rpCheckDomainPlan(dir string, raw []byte, existing []impRule) (*rpActivation, error) {
	plan, err := output.PreviewRuleDir(dir, rulepackImportedFile, raw)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(existing))
	for _, r := range existing {
		ids = append(ids, r.ID)
	}
	a := rpActivationFor(plan, ids)
	if len(a.Shadowed) > 0 {
		return nil, fmt.Errorf("导入规则 %s 无效或与其他分包同名，原库已保留", a.Shadowed[0])
	}
	if a.Stored > 0 && a.Active == 0 {
		return nil, errors.New("合并后无任何可生效的导入规则，原库已保留")
	}
	if len(a.Inactive) > 0 {
		dropped := make(map[string]bool, len(a.Excluded))
		for _, id := range a.Excluded {
			dropped[id] = true
		}
		for _, id := range a.Inactive {
			if !dropped[id] && !dropped[plan.Attached[id]] {
				return nil, fmt.Errorf("导入规则 %s 无法编译，原库已保留", id)
			}
		}
	}
	if len(a.Excluded) > 0 {
		// 允许完整保存合法的大包。已保存、下次加载可用和被挤出的应用必须分别报告。
		old, err := output.PreviewRuleDir(dir, "", nil)
		if err != nil {
			return nil, err
		}
		oldActive := make(map[string]bool, len(old.Active))
		for _, r := range old.Active {
			oldActive[r.ID] = true
		}
		for _, id := range a.Excluded {
			if oldActive[id] {
				a.Displaced = append(a.Displaced, id)
			}
		}
	}
	return &a, nil
}

// 救回入口仅转送固定映射中的原始普通文件。即使旧件已损坏或超限也不解析、不重写。
func (s *server) rpRecoverDownload(w http.ResponseWriter, r *http.Request, key string) {
	setNoStore(w)
	path := rpTargets(s.hncDir)[key]
	if path == "" {
		http.Error(w, "invalid file", http.StatusBadRequest)
		return
	}
	st, err := rpRegular(path)
	if err != nil || st == nil {
		http.Error(w, "原件不存在或无法读取", http.StatusNotFound)
		return
	}
	f, err := openRulepackRecovery(path, st)
	if err != nil {
		http.Error(w, "无法读取规则包原件", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Disposition", `attachment; filename="hnc-recovery-`+filepath.Base(path)+`"`)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, filepath.Base(path), st.ModTime(), f)
}

func openRulepackRecovery(path string, st os.FileInfo) (*os.File, error) {
	if err := backupDirCheck(filepath.Dir(path), false); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(st, info) {
		_ = f.Close()
		return nil, errors.New("原件已变化")
	}
	return f, nil
}

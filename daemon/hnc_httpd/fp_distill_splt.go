// fp_distill_splt.go — HNC v5.37.0: 导出编译态指纹包 run/dpi_fp_compiled.json 供 dpid 实时分类与 QoS 联动
package main

import (
	"encoding/json"
	"errors"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/output"
)

type compiledFPRuleOut struct {
	AppID      string  `json:"app_id"`
	AppName    string  `json:"app_name"`
	Category   string  `json:"category"`
	JA4        string  `json:"ja4,omitempty"`
	ALPN       string  `json:"alpn,omitempty"`
	Port       string  `json:"port,omitempty"`
	UDPSig     string  `json:"udp_sig,omitempty"`
	IPPrefix24 string  `json:"ip24,omitempty"`
	PrefixKey  string  `json:"prefix_key,omitempty"`
	ProtoSig64 uint64  `json:"proto_sig64,omitempty"`
	Conf       float64 `json:"conf"`
}

type compiledFPBundleOut struct {
	Version   int                          `json:"version"`
	ExactFP   map[string]compiledFPRuleOut `json:"exact_fp,omitempty"`
	ExactSPLT map[string]compiledFPRuleOut `json:"exact_splt,omitempty"`
	SoftSPLT  []compiledFPRuleOut          `json:"soft_splt,omitempty"`
}

func parseStoredFPKeyParts(key string) (ja4, alpn, port, qtp string, ok bool) {
	parts := strings.Split(key, "|")
	if len(parts) < 2 || parts[0] == "" {
		return "", "", "", "", false
	}
	ja4 = parts[0]
	alpn = parts[1]
	port = "443"
	if len(parts) >= 3 && parts[2] != "" {
		port = parts[2]
	}
	if len(parts) >= 4 {
		qtp = parts[3]
	}
	return ja4, alpn, port, qtp, true
}

func buildNoPortFPKey(ja4, alpn, qtp string) string {
	if qtp != "" {
		return ja4 + "|" + alpn + "|" + qtp
	}
	return ja4 + "|" + alpn
}

// 手工蒸馏和来源变更共用发布锁，防止先开始的旧快照最后覆盖新文件。
var compiledFPPublishMu sync.Mutex

type compiledFPMode uint8

const (
	fpManual compiledFPMode = iota
	fpSourceChanged
	fpAtStartup
)

func exportCompiledFPForDPID(hncDir string, now time.Time) error {
	return publishCompiledFP(hncDir, now, fpManual)
}

func savedFPChange(detail, note string) actionResp {
	r := actionResp{OK: true, Detail: detail}
	if note != "" {
		r.Status = actionStatusPartial
		if detail != "" {
			r.Detail += "。"
		}
		r.Detail += note
	}
	return r
}

func refreshCorrectedFP(hncDir string, before, after []dpiUserRule) string {
	ts := time.Now().Unix()
	if slices.Equal(rpUserFingerprints(before, ts), rpUserFingerprints(after, ts)) {
		return ""
	}
	return refreshCompiledFPIfPresent(hncDir)
}

func refreshCompiledFPIfPresent(hncDir string) string {
	if err := publishCompiledFP(hncDir, time.Now(), fpSourceChanged); err != nil {
		note := "变更已保存，采集器仍可能使用旧指纹。请处理以下问题后点击「立即蒸馏并同步热点」：" + err.Error()
		log.Print(note)
		return note
	}
	return ""
}

func publishCompiledFP(hncDir string, now time.Time, mode compiledFPMode) error {
	compiledFPPublishMu.Lock()
	defer compiledFPPublishMu.Unlock()
	path := filepath.Join(hncDir, "run", "dpi_fp_compiled.json")
	var bundle compiledFPBundleOut
	if mode != fpManual {
		// 自动更新只改 JA4，不覆盖旧版的 SPLT 或未知版本的编译文件。
		raw, _, err := readBackupRegular(path, output.CompiledFPMaxBytes)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if json.Unmarshal(raw, &bundle) != nil || bundle.Version != 1 {
			return errors.New("采集器指纹文件格式或版本异常，已保留原件")
		}
	}
	nowUnix := now.Unix()
	exactFP := make(map[string]compiledFPRuleOut)

	// 1. 聚合本机蒸馏合格的专属 JA4/ALPN/Port/QTP 指纹
	fpSt := fpFor(hncDir)
	fpSt.mu.Lock()
	fpSt.loadLocked()
	imported := fpSt.importedLocked()
	if err := errors.Join(fpSt.loadErr, fpSt.impFile.err); err != nil {
		fpSt.mu.Unlock()
		return err
	}
	if mode == fpAtStartup && fpSt.revision == nil {
		fpSt.mu.Unlock()
		return nil
	}
	haveImports := fpSt.impFile.file != nil
	for key, e := range fpSt.m {
		if e == nil {
			continue
		}
		ja4, alpn, port, qtp, ok := parseStoredFPKeyParts(key)
		if !ok {
			continue
		}
		fullKey := fpKeyQ(ja4, alpn, port, qtp)
		noPortKey := buildNoPortFPKey(ja4, alpn, qtp)
		v := e.verdict(nowUnix)
		if v.Generic {
			// 普通学习项可接管通用 QTP。只有会回落到导入项时，才需要给采集器保留该键的拒绝结果。
			legacy := fpKeyOf(ja4, alpn, port)
			if port == "443" && (imported[ja4].AppID != "" || qtp != "" && imported[legacy].AppID != "") {
				if fallback, _, _ := fpSt.verdictForKeysLocked("", legacy, nowUnix); !fallback.Usable {
					exactFP[noPortKey] = compiledFPRuleOut{AppID: output.CompiledFPGeneric, JA4: ja4}
				}
			}
			continue
		}
		if !v.Usable || v.Top == "" || v.Top == fpOtherApp {
			continue
		}
		appName := v.TopName
		if appName == "" {
			appName = v.Top
		}
		rule := compiledFPRuleOut{
			AppID:    v.Top,
			AppName:  appName,
			Category: v.TopCat,
			JA4:      ja4,
			ALPN:     alpn,
			Port:     port,
			Conf:     v.Conf,
		}
		exactFP[fullKey] = rule
		// 仅标准 443 端口在非通用前提下同步写入无端口兼容键, 防止 other/80 非标端口规则污染标准 HTTPS
		if port == "443" {
			exactFP[noPortKey] = rule
		}
	}
	// 仅不含传输参数的指纹按整个 JA4 判断通用性。带参数的条目按对应键判断。
	for key, imp := range imported {
		if imp.AppID == "" {
			continue
		}
		if imp.MatchScope == "ja4" {
			if !fpSt.ja4GenericLocked(imp.JA4, imp.AppID, nowUnix) {
				exactFP[imp.JA4] = compiledFPRuleOut{AppID: imp.AppID, AppName: imp.App, Category: imp.Category, JA4: imp.JA4, Conf: 0.9}
			}
			continue
		}
		ja4, alpn, port, qtp, ok := parseStoredFPKeyParts(key)
		if !ok {
			continue
		}
		fullKey := fpKeyQ(ja4, alpn, port, qtp)
		// 采集器先查细分键。导入前先按连接页的顺序核对本机细分键和普通键。
		qKey := ""
		if qtp != "" {
			qKey = fullKey
		}
		v, _, qGeneric := fpSt.verdictForKeysLocked(qKey, fpKeyOf(ja4, alpn, port), nowUnix)
		if v.Usable || v.Generic || qGeneric {
			continue
		}
		appName := imp.App
		if appName == "" {
			appName = imp.AppID
		}
		rule := compiledFPRuleOut{
			AppID:    imp.AppID,
			AppName:  appName,
			Category: imp.Category,
			JA4:      ja4,
			ALPN:     alpn,
			Port:     port,
			Conf:     0.90,
		}
		if _, exists := exactFP[fullKey]; !exists {
			exactFP[fullKey] = rule
		}
		if port == "443" {
			noPortKey := buildNoPortFPKey(ja4, alpn, qtp)
			if _, exists := exactFP[noPortKey]; !exists {
				exactFP[noPortKey] = rule
			}
		}
	}
	fpSt.mu.Unlock()

	// 3. 覆盖用户手工指定的非通用 JA4 纠正规则(对齐 fp_learn.go:689 过滤 ja4Generic)
	corrections, err := loadDPIUserRules(hncDir)
	if err != nil {
		return err
	}
	manual := map[string]bool{}
	for _, ur := range rpUserFingerprints(corrections, nowUnix) {
		if generic, _ := fpSt.ja4Generic(ur.JA4, ur.AppID, now); generic {
			continue
		}
		manual[ur.JA4] = true
		exactFP[ur.JA4] = compiledFPRuleOut{
			AppID:    ur.AppID,
			AppName:  ur.App,
			Category: ur.Category,
			JA4:      ur.JA4,
			Conf:     1.0,
		}
	}

	// 采集器先查带传输参数的键，不能让旧学习或导入项抢先命中本机纠正。
	if len(manual) > 0 {
		for key, r := range exactFP {
			if key != r.JA4 && manual[r.JA4] {
				delete(exactFP, key)
			}
		}
	}

	if mode == fpAtStartup {
		// 导入和纠正文件均可选。旧归属失去对应来源时，升级不能代用户清除它。
		for key, old := range bundle.ExactFP {
			if old.AppID == exactFP[key].AppID {
				continue
			}
			if !haveImports || key == old.JA4 && corrections == nil && imported[key].AppID != old.AppID {
				return errors.New("指纹来源不完整，请核对导入和纠正记录")
			}
		}
	}
	previous := bundle.ExactFP
	bundle.Version, bundle.ExactFP = 1, exactFP
	raw, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	if len(raw) > output.CompiledFPMaxBytes {
		// dpid 查无端口键并检查规则里的端口类。只精简与该键内容完全一致的 443 副本。
		for key, r := range exactFP {
			ja4, alpn, port, qtp, ok := parseStoredFPKeyParts(key)
			if ok && port == "443" && r.Port == "443" {
				short := buildNoPortFPKey(ja4, alpn, qtp)
				if short != key && exactFP[short] == r {
					delete(exactFP, key)
				}
			}
		}
		raw, err = rpMarshalBounded(bundle, output.CompiledFPMaxBytes, false)
		if err != nil {
			return err
		}
	}
	if mode != fpManual && maps.Equal(previous, exactFP) {
		return nil
	}
	return discoverWriteAtomic(path, raw)
}

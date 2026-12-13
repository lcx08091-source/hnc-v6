// fp_proto.go — HNC v5.38.0: 极少样本 (1~3 条真值即可生效) 多模态原型匹配器 (IDF-Jaccard + 对数归一化 SPLT 余弦)
//
// 解决痛点:
//
//	旧 fp_learn.go 要求 support >= 50 且 purity >= 90%, 个人手机日常亮屏仅采集几百条样本时大量 App 只有 1~5 条冷启动记录,
//	长期处于 0 条可用指纹死锁状态; 而 flow_cls.go 分箱朴素贝叶斯在少样本下退化为平滑噪声且只能分大类。
//	本模块为每个应用构建轻量多模态原型(<400B/App):
//	  1) 离散上下文特征词 (TLSFP / JA4 / QTP / ASN / /24 子网) 采用全局逆应用频率 (IDF) 加权广义 Jaccard,
//	     自动压低 20 个应用共用的系统 WebView/通用栈权重, 放大专属栈与专属网段区分度;
//	  2) 连续行为序列采用对数压缩 L2 归一化 8 包有向 SPLT 质心余弦相似度, 区分共享同一 TTNet/Cronet 栈的短视频 vs 小说图文。
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	protoSPLTDim       = 8
	protoMinScore      = 0.50
	protoMinMargin     = 0.08
	protoMaxTokens     = 32
	protoStoreMaxBytes = 4 << 20
)

type AppPrototype struct {
	AppID        string                `json:"app_id"`
	AppName      string                `json:"app_name"`
	Category     string                `json:"category,omitempty"`
	SampleCount  uint32                `json:"sample_count"`
	Tokens       map[string]float32    `json:"tokens"`
	SPLTCentroid [protoSPLTDim]float32 `json:"splt_centroid,omitempty"`
	UpdatedAt    int64                 `json:"updated_at"`
}

type protoStoreFile struct {
	Version   int                      `json:"version"`
	UpdatedAt int64                    `json:"updated_at"`
	TokenDF   map[string]uint32        `json:"token_df"`
	Apps      map[string]*AppPrototype `json:"apps"`
}

type PrototypeStore struct {
	mu      sync.RWMutex
	apps    map[string]*AppPrototype
	tokenDF map[string]uint32
}

func newPrototypeStore() *PrototypeStore {
	return &PrototypeStore{
		apps:    make(map[string]*AppPrototype, 64),
		tokenDF: make(map[string]uint32, 256),
	}
}

func protoStorePath(hncDir string) string {
	return filepath.Join(hncDir, "data", "dpi_fp_prototypes.json")
}

func loadPrototypeStore(hncDir string) *PrototypeStore {
	ps, _, err := readPrototypeStore(hncDir)
	if err != nil {
		return newPrototypeStore()
	}
	return ps
}

func readPrototypeStore(hncDir string) (*PrototypeStore, os.FileInfo, error) {
	ps := newPrototypeStore()
	b, rev, err := readLearningFile(protoStorePath(hncDir), protoStoreMaxBytes)
	if os.IsNotExist(err) {
		return ps, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var f protoStoreFile
	if json.Unmarshal(b, &f) != nil || (f.Version != 1 && !(f.Version == 0 && f.Apps != nil)) {
		return nil, nil, fmt.Errorf("dpi_fp_prototypes.json 版本或内容异常")
	}
	if f.Apps != nil {
		for _, p := range f.Apps {
			if p == nil {
				return nil, nil, fmt.Errorf("dpi_fp_prototypes.json 存在空条目")
			}
			if p.Tokens == nil {
				p.Tokens = make(map[string]float32)
			}
		}
		ps.apps = f.Apps
	}
	if f.TokenDF != nil {
		ps.tokenDF = f.TokenDF
	}
	return ps, rev, nil
}

func (s *PrototypeStore) save(hncDir string, revision os.FileInfo) error {
	s.mu.RLock()
	f := protoStoreFile{
		Version:   1,
		UpdatedAt: time.Now().Unix(),
		TokenDF:   s.tokenDF,
		Apps:      s.apps,
	}
	b, err := json.Marshal(f)
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	if len(b) > protoStoreMaxBytes {
		return fmt.Errorf("dpi_fp_prototypes.json 超过大小限制")
	}
	return commitLearningFile(hncDir, protoStorePath(hncDir), b, &revision)
}

func (s *PrototypeStore) AppCount() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.apps)
}

func (s *PrototypeStore) ObserveSample(appID, appName, cat string, tokens []string, rawSPLT [protoSPLTDim]int16, nowUnix int64) {
	if appID == "" || len(tokens) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	p, ok := s.apps[appID]
	if !ok {
		p = &AppPrototype{
			AppID:    appID,
			AppName:  appName,
			Category: cat,
			Tokens:   make(map[string]float32, 12),
		}
		s.apps[appID] = p
	}
	if appName != "" {
		p.AppName = appName
	}
	if cat != "" {
		p.Category = cat
	}
	p.SampleCount++
	p.UpdatedAt = nowUnix
	denom := p.SampleCount
	if denom > 32 {
		denom = 32
	}
	alpha := float32(1.0 / float64(denom))

	seen := make(map[string]struct{}, len(tokens))
	for _, tk := range tokens {
		if tk == "" {
			continue
		}
		seen[tk] = struct{}{}
	}
	for tk := range p.Tokens {
		obs := float32(0)
		if _, hit := seen[tk]; hit {
			obs = 1
		}
		p.Tokens[tk] = (1-alpha)*p.Tokens[tk] + alpha*obs
	}
	// 只统计真正纳入原型的特征，去重且按输入顺序截断。
	for _, tk := range tokens {
		if tk == "" {
			continue
		}
		if _, ex := p.Tokens[tk]; !ex && len(p.Tokens) < protoMaxTokens {
			p.Tokens[tk] = alpha
			s.tokenDF[tk]++
		}
	}

	nv, hasSPLT := logNormSPLT8(rawSPLT)
	if hasSPLT {
		var sq float64
		for i := 0; i < protoSPLTDim; i++ {
			p.SPLTCentroid[i] = (1-alpha)*p.SPLTCentroid[i] + alpha*nv[i]
			sq += float64(p.SPLTCentroid[i] * p.SPLTCentroid[i])
		}
		inv := float32(1.0 / (math.Sqrt(sq) + 1e-7))
		for i := 0; i < protoSPLTDim; i++ {
			p.SPLTCentroid[i] *= inv
		}
	}
}

func (s *PrototypeStore) Match(queryTokens []string, rawSPLT [protoSPLTDim]int16) (appID, appName, cat string, conf float32, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	nApps := float64(len(s.apps))
	if nApps == 0 || len(queryTokens) == 0 {
		return "", "", "", 0, false
	}
	qVec, qHasSPLT := logNormSPLT8(rawSPLT)
	qSet := make(map[string]struct{}, len(queryTokens))
	for _, t := range queryTokens {
		if t != "" {
			qSet[t] = struct{}{}
		}
	}

	var best *AppPrototype
	var bestScore, secondScore float32

	for _, p := range s.apps {
		var numSum, denSum float64
		for tk, freq := range p.Tokens {
			idf := math.Log(1.0+nApps/(1.0+float64(s.tokenDF[tk]))) + 0.25
			wa := idf * float64(freq)
			wq := 0.0
			if _, hit := qSet[tk]; hit {
				wq = idf
			}
			numSum += math.Min(wq, wa)
			denSum += math.Max(wq, wa)
		}
		for tk := range qSet {
			if _, inP := p.Tokens[tk]; !inP {
				idf := math.Log(1.0+nApps/(1.0+float64(s.tokenDF[tk]))) + 0.25
				denSum += idf
			}
		}
		jacc := float32(numSum / (denSum + 1e-7))

		var pHasSPLT bool
		for i := 0; i < protoSPLTDim; i++ {
			if p.SPLTCentroid[i] != 0 {
				pHasSPLT = true
				break
			}
		}
		var score float32
		if qHasSPLT && pHasSPLT {
			var dot float32
			for i := 0; i < protoSPLTDim; i++ {
				dot += qVec[i] * p.SPLTCentroid[i]
			}
			if dot < 0 {
				dot = 0
			}
			score = 0.65*jacc + 0.35*dot
		} else {
			score = jacc
		}
		sampleFactor := float32(float64(p.SampleCount) / (float64(p.SampleCount) + 0.15))
		score *= sampleFactor

		if score > bestScore {
			secondScore = bestScore
			bestScore = score
			best = p
		} else if score > secondScore {
			secondScore = score
		}
	}

	if best != nil && bestScore >= protoMinScore && (bestScore-secondScore) >= protoMinMargin {
		return best.AppID, best.AppName, best.Category, bestScore, true
	}
	return "", "", "", 0, false
}

func logNormSPLT8(raw [protoSPLTDim]int16) ([protoSPLTDim]float32, bool) {
	var out [protoSPLTDim]float32
	var sq float64
	nonZero := 0
	for i, v := range raw {
		if v == 0 {
			continue
		}
		nonZero++
		sign := 1.0
		if v < 0 {
			sign = -1.0
			v = -v
		}
		lv := sign * math.Log1p(float64(v))
		out[i] = float32(lv)
		sq += lv * lv
	}
	if nonZero == 0 {
		return out, false
	}
	inv := float32(1.0 / (math.Sqrt(sq) + 1e-7))
	for i := range out {
		out[i] *= inv
	}
	return out, true
}

// 复用本次自训练扫描的完整七天窗口，不按增量截取。当前样本仅含
// JA4、QTP 与 ALPN，原型用于离线实验，不参与在线设备归属。
func distillFewShotPrototypes(hncDir string, now time.Time, allSamples []distillSample, resolver map[string]resolvedPkgApp, conduitPkgs, hiddenRules map[string]bool) (int, error) {
	old, revision, err := readPrototypeStore(hncDir)
	if err != nil {
		return 0, err
	}
	if len(allSamples) == 0 {
		return old.AppCount(), nil
	}
	ps := newPrototypeStore()
	nowU := now.Unix()
	for _, sm := range allSamples {
		if distillBrowserWebViewPkgs[sm.Pkg] || conduitPkgs[sm.Pkg] || hiddenRules[sm.RuleID] {
			continue
		}
		rp, ok := resolver[sm.Pkg]
		if !ok || rp.ID == "" {
			continue
		}
		var toks []string
		if sm.JA4 != "" {
			toks = append(toks, "ja4:"+sm.JA4)
		}
		if sm.QTP != "" {
			toks = append(toks, "qtp:"+sm.QTP)
		}
		if sm.ALPN != "" {
			toks = append(toks, "alpn:"+sm.ALPN)
		}
		if len(toks) > 0 {
			ps.ObserveSample(rp.ID, rp.Name, rp.Category, toks, [protoSPLTDim]int16{}, nowU)
		}
	}
	if ps.AppCount() == 0 {
		return old.AppCount(), nil
	}
	if err := ps.save(hncDir, revision); err != nil {
		return 0, err
	}
	return ps.AppCount(), nil
}

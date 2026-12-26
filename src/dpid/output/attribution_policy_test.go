package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const compiledTestJA4 = "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb"

func compiledTestFixture(t *testing.T) string {
	t.Helper()
	old := defaultCompiledFP
	path := filepath.Join(t.TempDir(), "dpi_fp_compiled.json")
	defaultCompiledFP = &compiledFPCache{path: path}
	t.Cleanup(func() { defaultCompiledFP = old })
	b, _ := json.Marshal(CompiledFPBundle{Version: 1, ExactFP: map[string]CompiledSPLTRule{compiledTestJA4: {AppID: "app_fp", AppName: "personal", Category: "video", JA4: compiledTestJA4, Conf: 0.84}}})
	if err := os.WriteFile(path, b, 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDPICompiledAttributionNeverBecomesVerified(t *testing.T) {
	compiledTestFixture(t)
	w := NewWriter(filepath.Join(t.TempDir(), "dpi_state.json"), "test")
	now := time.Now()
	mac := "aa:bb:cc:dd:ee:01"
	for i := 0; i < 6; i++ {
		w.RecordTLS(mac, "192.168.43.2", "203.0.113.88", "unrecognized.example", compiledTestJA4, now.Add(time.Duration(i)*time.Millisecond))
	}
	hit := w.clients[mac].Apps["app_fp"]
	if hit == nil || hit.verifiedHits != 0 || confidenceFor(hit) == "high" {
		t.Fatalf("fingerprint became verified: %+v", hit)
	}
	if len(w.evidence.Snapshot()) > 0 || len(w.causal.clients) > 0 {
		t.Fatalf("inference fed back as direct TLS evidence: %v", w.evidence.Snapshot())
	}
}

func TestDPICompiledRetiresInvalidAndRemoved(t *testing.T) {
	for _, op := range []string{"delete", "corrupt", "symlink", "unsupported"} {
		t.Run(op, func(t *testing.T) {
			path := compiledTestFixture(t)
			match := func() bool { _, ok := MatchCompiledEncrypted(compiledTestJA4, "", "", "", nil, "", 0); return ok }
			if !match() {
				t.Fatal("compiled rule unavailable")
			}
			var err error
			switch op {
			case "delete":
				err = os.Remove(path)
			case "corrupt":
				err = os.WriteFile(path, []byte("{"), 0644)
			case "symlink":
				if err = os.Rename(path, path+".old"); err == nil {
					err = os.Symlink(path+".old", path)
				}
			case "unsupported":
				b, _ := json.Marshal(CompiledFPBundle{Version: 99, ExactFP: map[string]CompiledSPLTRule{compiledTestJA4: {AppID: "invalid", Conf: 1}}})
				err = os.WriteFile(path, b, 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			BumpCompiledFPGen()
			if match() {
				t.Fatalf("stale compiled fingerprint retained after %s", op)
			}
		})
	}
}

func TestDPIExplicitNoAttributionSurvivesParentAndVerified(t *testing.T) {
	var file externalRuleFile
	raw := `{"rules":[
        {"id":"app","category":"video","domains":["app.example"],"ground_truth":{"verified":true}},
        {"id":"telemetry","category":"video","domains":["sdk.example"],"do_not_attribute_to_app":true,"_parent_rule_id":"app","ground_truth":{"verified":true}},
        {"id":"system_secret","category":"game","domains":["system.example"],"do_not_attribute_to_user_app":true,"ground_truth":{"verified":true}}
    ]}`
	if err := json.Unmarshal([]byte(raw), &file); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rules := indexedRules("test", compileExternalRules(file.Rules))
	prev := systemRules.current.Swap(&ruleSnapshot{loadedRules: rules, generation: currentRuleReloadGen(), refreshAt: now.Add(time.Minute)})
	t.Cleanup(func() { systemRules.current.Store(prev) })
	w := NewWriter(filepath.Join(t.TempDir(), "dpi_state.json"), "test")
	mac, cip := "aa:bb:cc:dd:ee:01", "192.168.43.2"
	for _, domain := range []string{"sdk.example", "system.example"} {
		w.RecordDNS(mac, cip, "203.0.113.1", domain, now)
		w.RecordTLS(mac, cip, "203.0.113.2", domain, "", now)
	}
	if len(w.clients[mac].Apps) != 0 || len(w.evidence.Snapshot()) > 0 || w.IPAppMapSize() > 0 || len(w.causal.clients) > 0 {
		t.Fatalf("explicit exclusion leaked into application data: %+v", w.clients[mac].Apps)
	}
	if len(w.clients[mac].Categories) == 0 {
		t.Fatal("diagnostic categories must remain available")
	}
	w.RecordTLS(mac, cip, "203.0.113.3", "app.example", "", now)
	if w.clients[mac].Apps["app"] == nil || w.IPAppMapSize() != 1 {
		t.Fatal("normal parent rule suppressed")
	}
}

// 一个已验证的握手可以关联同一突发内的其他连接，但推断结果不能凑够高置信门槛。
func TestDPIHighConfidenceNeedsVerifiedHits(t *testing.T) {
	now := time.Now()
	rules := indexedRules("test", []l3Rule{{ID: "direct", Name: "测试应用", Category: "video", Suffixes: []string{"app.example"}, Verified: true}})
	prev := systemRules.current.Swap(&ruleSnapshot{loadedRules: rules, generation: currentRuleReloadGen(), refreshAt: now.Add(time.Minute)})
	t.Cleanup(func() { systemRules.current.Store(prev) })
	w := NewWriter(filepath.Join(t.TempDir(), "state.json"), "test")
	const mac, client = "aa:bb:cc:dd:ee:01", "192.168.43.2"
	w.RecordTLS(mac, client, "192.0.2.1", "a.app.example", "", now)
	for i, remote := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"} {
		w.RecordFlow(mac, client, remote, false, 443, 1200, false, now.Add(time.Duration(i+1)*time.Millisecond))
	}
	if w.causal.Hits() != 4 {
		t.Fatalf("应产生四次推断命中，实际 %d", w.causal.Hits())
	}
	check := func(want string, count uint64) {
		t.Helper()
		c := w.clients[mac]
		for _, m := range []map[string]*labelStat{c.Apps, c.Categories, w.globalApps, w.globalCategories} {
			got := topLabels(m, 1)
			if len(got) != 1 || got[0].Confidence != want || got[0].Count != count || got[0].Bytes != 4800 {
				t.Errorf("期望置信度 %s，次数 %d，字节 4800，实际 %+v", want, count, got)
			}
		}
	}
	check("medium", 5)
	for _, host := range []string{"b.app.example", "c.app.example", "d.app.example", "e.app.example"} {
		w.RecordDNS(mac, client, "192.0.2.53", host, now.Add(time.Second))
	}
	check("high", 9)
}

package output

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func candidateRejectFixture(t *testing.T) (string, string) {
	t.Helper()
	dir, _, _ := controlRulesFixture(t)
	run := t.TempDir()
	oldDir, oldAccum, oldDecisions := candPromotedRulesDir, candidateAccumFile, candidateDecisionsFile
	oldBlock, oldData := blocklistFile, dataBlocklistFile
	t.Cleanup(func() {
		candPromotedRulesDir, candidateAccumFile, candidateDecisionsFile = oldDir, oldAccum, oldDecisions
		blocklistFile, dataBlocklistFile = oldBlock, oldData
	})
	candPromotedRulesDir, candidateAccumFile, candidateDecisionsFile = dir, filepath.Join(run, "acc.json"), filepath.Join(run, "decisions.json")
	blocklistFile, dataBlocklistFile = filepath.Join(run, "etc", "auto_expand_blocklist.json"), filepath.Join(run, "data", "auto_expand_blocklist.json")
	return dir, run
}

func TestCandidateRejectReload(t *testing.T) {
	for _, tc := range []struct {
		name              string
		expire, keepOther bool
	}{{"last", false, false}, {"expired", true, true}, {"another", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir, run := candidateRejectFixture(t)
			const host = "rejected.example"
			const uid = 10200
			now := time.Unix(1800000000, 0)
			acc := newCandidateAccumulator()
			acc.observe(host, host, uid, now.Unix())
			build := func(h string) autoExpandedRule {
				return buildPromotedRule(h, uid, "com.example", "阅读", &apexCandidate{SampleSNI: h, TotalHits: 10}, now.Unix(), "manual_promoted")
			}
			promoted := map[string]autoExpandedRule{host: build(host)}
			if tc.keepOther {
				promoted["keep.example"] = build("keep.example")
			}
			if err := writePromotedRules(promoted); err != nil {
				t.Fatal(err)
			}
			InvalidateRuleCache()
			assertRule650(t, loadL3Rules(), host, "autopromo_rejected_example")
			var plan *RulePreview
			plan, err := plan.Refresh(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := MergeAutoExpandBlocklist(blocklistFile, nil, host); err != nil {
				t.Fatal(err)
			}
			if tc.expire {
				now = now.Add((candMaxAgeSec + 1) * time.Second)
			}
			agg := NewSelfAttribAggregator("")
			agg.pkgCache[uid] = "com.example"
			agg.processCandidates(nil, acc, promoted, run, now.Unix())
			assertRule650(t, loadL3Rules(), host, "")
			writeRule650(t, dir, "99-user-custom.json", ruleBody650("new_app", "new.example"))
			InvalidateRuleCache()
			live := loadL3Rules()
			updated, err := plan.Refresh(dir)
			if err != nil {
				t.Errorf("拒绝后应用目录未刷新 %v", err)
			} else if owners, _ := updated.DomainOwners(); owners[host] != "" || owners["new.example"] != "new_app" {
				t.Errorf("拒绝后目录仍为 %q，新增项为 %q", owners[host], owners["new.example"])
			}
			assertRule650(t, live, host, "")
			assertRule650(t, live, "new.example", "new_app")
			if tc.keepOther {
				assertRule650(t, live, "keep.example", "autopromo_keep_example")
			}
		})
	}
}

func TestCandidateRejectRecovery(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"truncated", "{"},
		{"missing", `{"comment":"临时文件"}`},
		{"null", `{"blocked_apex":null}`},
		{"duplicate", `{"blocked_apex":["rejected.example"],"blocked_apex":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, run := candidateRejectFixture(t)
			const host = "rejected.example"
			const uid = 10200
			const now = 1800000000
			agg := NewSelfAttribAggregator("")
			agg.pkgCache[uid] = "com.example"
			acc := newCandidateAccumulator()
			promoted := map[string]autoExpandedRule{}
			observe := func(name string, at int64) {
				agg.processCandidates(map[string]map[int]struct{}{name: {uid: {}}}, acc, promoted, run, at)
			}
			// 手工拒绝另写拒绝清单，原来批准晋级的记录仍在。
			writeFile := func(path, body string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			writeFile(candidateDecisionsFile, `{"promote":["rejected.example","keep.example","later.example"]}`)
			observe("keep.example", now)
			observe(host, now+1)
			assertRule650(t, loadL3Rules(), host, "autopromo_rejected_example")
			if _, err := MergeAutoExpandBlocklist(blocklistFile, nil, host); err != nil {
				t.Fatal(err)
			}
			observe(host, now+2)
			assertRule650(t, loadL3Rules(), host, "")
			writeFile(blocklistFile, tc.body)
			observe(host, now+3)
			live := loadL3Rules()
			if r, ok := live.classifyHost(host); ok {
				t.Errorf("清单损坏后，已拒绝域名又命中 %q", r.ID)
			}
			assertRule650(t, live, "keep.example", "autopromo_keep_example")
			writeFile(blocklistFile, `{"blocked_apex":["rejected.example"]}`)
			observe("later.example", now+4)
			assertRule650(t, loadL3Rules(), host, "")
			assertRule650(t, loadL3Rules(), "later.example", "autopromo_later_example")
		})
	}
}

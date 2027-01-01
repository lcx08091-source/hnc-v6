package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readControlPair(t *testing.T, w *Writer, names *IPNameTable) (ipNameFile, ipAppMapFile, string) {
	t.Helper()
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var nf ipNameFile
	var af ipAppMapFile
	if err := json.Unmarshal(read(names.path), &nf); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(read(w.IPAppMap.path), &af); err != nil {
		t.Fatal(err)
	}
	if nf.RulesSeq == 0 || nf.RulesSeq != af.RulesSeq || nf.RulesSeq != loadL3Rules().seq {
		t.Fatalf("反查、地址和分类代次不一致 %d %d %d", nf.RulesSeq, af.RulesSeq, loadL3Rules().seq)
	}
	for _, e := range af.Entries {
		if e.RuleSeq != af.RulesSeq || e.RuleID == "" {
			t.Fatalf("缺少命中来源 %+v", e)
		}
	}
	return nf, af, string(read(appFlatPath(w.IPAppMap.path)))
}

func TestRuleControlIndependentVerification(t *testing.T) {
	dir, w, names := controlRulesFixture(t)
	const client = "192.168.43.11"
	const alias, host, ip = "edge.client.example", "exact.child.example", "203.0.113.70"
	const v4, v6 = "203.0.113.71", "2001:db8::71"
	load := func(verified bool, port int, override string) {
		t.Helper()
		body := fmt.Sprintf(`{"rules":[
            {"id":"parent","category":"video","ground_truth":{"verified":true},"suffixes":["parent.example"]},
            {"id":"child","category":"video","_parent_rule_id":"parent","ground_truth":{"verified":%t},
             "matchers":[{"type":"exact_domain","value":"exact.child.example"}],
             "ip_matchers":[{"cidr":"203.0.113.71/32","proto":"udp","ports":[%d]}],
             "ipv6_matchers":[{"cidr":"2001:db8::71/128","proto":"udp","ports":[%d]}]},
            {"id":"ambiguous","category":"video","_parent_rule_id":"parent","ground_truth":{"verified":true},
             "requires_disambiguation":true,"suffixes":["shared.example"]}%s
        ]}`, verified, port, port, override)
		if err := os.WriteFile(filepath.Join(dir, "40-test.json"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		InvalidateRuleCache()
	}
	load(false, 443, "")
	now := time.Now().Add(-time.Minute)
	names.RecordDNS(alias, []string{ip, "CNAME:" + host}, 1800, now, oldClient)
	names.RecordConnName("203.0.113.72", "shared.example", IPNameSrcSNI, now, oldClient)
	w.RecordTLS(oldClient, client, "203.0.113.72", "shared.example", "", now)
	for _, addr := range []string{ip, v4, v6, "203.0.113.72"} {
		w.RecordFlow(oldClient, client, addr, true, 443, 712, true, now)
	}
	if err := errors.Join(names.Flush(now), w.IPAppMap.Flush(now)); err != nil {
		t.Fatal(err)
	}
	nf, af, flat := readControlPair(t, w, names)
	if nf.Entries[ip].App != "parent" || len(af.Entries) != 0 || flat != "" {
		t.Fatalf("验证前 %+v %+v %q", nf, af, flat)
	}

	// 只升级子项的独立验证。父项一直为真，明确需要消歧的匹配器仍不能下发。
	load(true, 443, "")
	if err := names.Flush(now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_, af, flat = readControlPair(t, w, names)
	if len(af.Entries) != 3 || strings.Count(flat, "\n") != 3 {
		t.Fatalf("独立验证后 %+v %q", af, flat)
	}
	for _, e := range af.Entries {
		if e.AppID != "parent" || e.RuleID != "child" || e.LastSeen != now.Unix() || !strings.Contains(flat, e.IP+"\tparent\t"+oldClient+"\n") {
			t.Fatalf("换代误改观察 %+v", e)
		}
	}
	previous, ok := classifyHost(host)
	if !ok || !previous.addressEligible() {
		t.Fatal("子项未独立通过验证")
	}

	// 原始查询名优先于 CNAME，原端口不再满足地址规则时旧候选必须一并撤销。
	load(true, 444, `,{"id":"new_owner","category":"ai","suffixes":["client.example"],"ground_truth":{"verified":true}}`)
	if err := w.IPAppMap.Flush(now.Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	w.IPAppMap.recordMatched(ip, previous, now.Unix()+9, "tls", oldClient, addressMatch{host: host})
	if err := w.IPAppMap.Flush(now.Add(300 * time.Second)); err != nil {
		t.Fatal(err)
	}
	nf, af, flat = readControlPair(t, w, names)
	if nf.Entries[ip].App != "new_owner" || len(af.Entries) != 1 || af.Entries[0].LastSeen != now.Unix() || flat != ip+"\tnew_owner\t"+oldClient+"\n" {
		t.Fatalf("重载或迟到证据改变归属/续期 %+v %+v %q", nf, af, flat)
	}
	if err := w.IPAppMap.Flush(now.Add(301 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, af, flat = readControlPair(t, w, names)
	if len(af.Entries) != 0 || flat != "" {
		t.Fatalf("过期仍可下发 %+v %q", af, flat)
	}
}

func TestRuleControlReloadPreservesIndependentHit(t *testing.T) {
	dir, w, names := controlRulesFixture(t)
	path := filepath.Join(dir, "40-test.json")
	body := []byte(`{"rules":[
		{"id":"app","category":"ai","suffixes":["direct.example"],"ground_truth":{"verified":true}},
		{"id":"weak","category":"ai","_parent_rule_id":"app","suffixes":["weak.example"]}
	]}`)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	InvalidateRuleCache()
	now := time.Now()
	w.RecordTLS(oldClient, "192.168.43.11", oldRemote, "direct.example", "", now)
	names.RecordDNS("weak.example", []string{oldRemote}, 300, now, oldClient)
	if err := errors.Join(names.Flush(now), w.IPAppMap.Flush(now)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(body, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	InvalidateRuleCache()
	w.RecordFlow(oldClient, "192.168.43.11", oldRemote, true, 443, 712, true, now.Add(2*time.Second))
	if err := names.Flush(now.Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, af, flat := readControlPair(t, w, names)
	if len(af.Entries) != 1 || af.Entries[0].RuleID != "app" || af.Entries[0].LastSeen != now.Unix() || flat != oldRemote+"\tapp\t"+oldClient+"\n" {
		t.Fatalf("弱反查覆盖或延长了有效的独立握手 %+v %q", af, flat)
	}
}

func TestRuleControlReloadWriteFailure(t *testing.T) {
	for _, file := range []string{"dpi_ipname.json", "ip_app_map.json", "ip_app_map.flat"} {
		t.Run(file, func(t *testing.T) {
			dir, w, names := controlRulesFixture(t)
			path := filepath.Join(dir, "40-test.json")
			if err := os.WriteFile(path, []byte(`{"rules":[{"id":"old_owner","category":"weather","suffixes":["initial.example"],"ground_truth":{"verified":true}}]}`), 0600); err != nil {
				t.Fatal(err)
			}
			InvalidateRuleCache()
			now := time.Now()
			w.RecordTLS(oldClient, "192.168.43.11", oldRemote, "initial.example", "", now)
			names.RecordDNS("initial.example", []string{oldRemote}, 300, now, oldClient)
			if err := errors.Join(names.Flush(now), w.IPAppMap.Flush(now)); err != nil {
				t.Fatal(err)
			}
			_, _, flat := readControlPair(t, w, names)
			if !strings.Contains(flat, "old_owner") {
				t.Fatal("缺少重载前的候选")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			InvalidateRuleCache()
			t.Run("拒绝写入", func(t *testing.T) {
				blockSnapshotWrite(t, filepath.Join(filepath.Dir(names.path), file))
				if err := names.Flush(now.Add(time.Second)); !errors.Is(err, os.ErrExist) {
					t.Fatalf("未传递错误 %v", err)
				}
				for _, p := range []string{names.path, w.IPAppMap.path, appFlatPath(w.IPAppMap.path)} {
					b, err := os.ReadFile(p)
					if err != nil || bytes.Contains(b, []byte("old_owner")) {
						t.Fatalf("旧证据可读 %s %q %v", p, b, err)
					}
				}
			})
			if err := w.IPAppMap.Flush(now.Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			nf, af, flat := readControlPair(t, w, names)
			if nf.Entries[oldRemote].App != "" || nf.Entries[oldRemote].Name != "initial.example" || len(af.Entries) != 0 || flat != "" {
				t.Fatalf("重试未恢复 %+v %+v %q", nf, af, flat)
			}
		})
	}
}

// 只有发现页写入的本机确认可以替代独立验证。带同样字段的外部分包
// 仍可分类，不能借文件优先级获得地址控制资格。
func TestRuleControlLocalConfirmation(t *testing.T) {
	dir, _, _ := controlRulesFixture(t)
	for i, file := range []string{"40-updated.json", "99-extra.json", "99-user-custom.json"} {
		rule := fmt.Sprintf(`{"rules":[{"id":"source%d","category":"ai","suffixes":["case%d.example"],"confidence":"user"}]}`, i, i)
		if err := os.WriteFile(filepath.Join(dir, file), []byte(rule), 0600); err != nil {
			t.Fatal(err)
		}
	}
	InvalidateRuleCache()
	for i := 0; i < 3; i++ {
		r, ok := classifyHost(fmt.Sprintf("case%d.example", i))
		if !ok || r.Verified || r.addressEligible() != (i == 2) {
			t.Errorf("来源 %d 命中=%v 验证=%v 可控=%v", i, ok, r.Verified, r.addressEligible())
		}
	}
}

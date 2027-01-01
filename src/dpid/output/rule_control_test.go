package output

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 只换规则根目录。缓存、分类、采集和快照发布都走生产路径。
func controlRulesFixture(t *testing.T) (string, *Writer, *IPNameTable) {
	t.Helper()
	dir := t.TempDir()
	oldDir, oldRules := systemRules.dir, systemRules.current.Swap(nil)
	systemRules.dir = dir
	t.Cleanup(func() { systemRules.dir = oldDir; systemRules.current.Store(oldRules) })
	run := t.TempDir()
	w := NewWriter(filepath.Join(run, "dpi_state.json"), "test")
	names := NewIPNameTable()
	names.SetPath(filepath.Join(run, "dpi_ipname.json"))
	w.SetIPNameTable(names)
	return dir, w, names
}

func TestRuleControlFactoryEvidence(t *testing.T) {
	dir, w, names := controlRulesFixture(t)
	for _, name := range []string{"30-bytedance-kuaishou.json", "42-caiyun.json"} {
		p, err := os.ReadFile(filepath.Join("..", "..", "..", "data", "dpi_rules.d", name))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), p, 0600); err != nil {
			t.Fatal(err)
		}
	}
	InvalidateRuleCache()
	const mac, client, other = "aa:bb:cc:00:00:01", "192.168.43.11", "aa:bb:cc:00:00:02"
	now := time.Now()
	w.RecordTLS(other, "192.168.43.12", "203.0.113.80", "other.example", "", now)
	for i, c := range []struct {
		host, id string
		eligible bool
	}{
		{"cdn.ixigua.com", "douyin", false},
		{"demo.bytedance.com", "bytedance_group", false},
		{"forecast.caiyunapp.com", "caiyun_tech", true},
		{"sdk.pangolin-sdk-toutiao.com", "bytedance_ads_extra", false},
		{"api.douyin.com", "douyin", true},
	} {
		remote := fmt.Sprintf("203.0.113.%d", i+1)
		r, hit := classifyHost(c.host)
		if !hit || r.ID != c.id || r.Verified != c.eligible {
			t.Errorf("%s 分类命中=%v ID=%s 验证=%v", c.host, hit, r.ID, r.Verified)
		}
		w.RecordTLS(mac, client, remote, c.host, "", now)
		names.RecordConnName(remote, c.host, IPNameSrcSNI, now, mac)
		check := func(ts time.Time, phase string) {
			t.Helper()
			if err := names.Flush(ts); err != nil {
				t.Fatal(err)
			}
			if err := w.IPAppMap.Flush(ts); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(appFlatPath(w.IPAppMap.path))
			if err != nil {
				t.Fatal(err)
			}
			expected := remote + "\t" + c.id + "\t" + mac + "\n"
			if strings.Contains(string(b), expected) != c.eligible || strings.Contains(string(b), remote+"\t"+c.id+"\t"+other+"\n") {
				t.Errorf("%s %s 资格=%v, 地址表 %q", c.host, phase, c.eligible, b)
			}
		}
		check(now, "握手")
		w.RecordFlow(other, "192.168.43.12", remote, true, 443, 712, true, now.Add(time.Second))
		check(now.Add(time.Second), "不同客户端")
		w.RecordFlow(mac, client, remote, true, 443, 712, true, now.Add(2*time.Second))
		check(now.Add(2*time.Second), "同客户端数据")
	}
}

func TestRuleControlReload(t *testing.T) {
	const mac, client, remote, host = "aa:bb:cc:00:00:01", "192.168.43.11", "203.0.113.1", "api.brand.example"
	for _, mode := range []string{"delete", "replace", "unverify", "corrupt", "confirmed"} {
		t.Run(mode, func(t *testing.T) {
			dir, w, names := controlRulesFixture(t)
			path := filepath.Join(dir, "99-user-custom.json")
			write := func(body string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
				InvalidateRuleCache()
			}
			makeRule := func(id, proof string) string {
				return fmt.Sprintf(`{"rules":[{"id":%q,"category":"video","suffixes":["brand.example"],%s}]}`, id, proof)
			}
			proof := `"ground_truth":{"verified":true}`
			if mode == "confirmed" {
				proof = `"confidence":"user"`
			}
			write(makeRule("before", proof))
			now := time.Now().Add(-15 * time.Second)
			w.RecordTLS(mac, client, remote, host, "", now)
			names.RecordConnName(remote, host, IPNameSrcSNI, now, mac)
			w.RecordFlow(mac, client, remote, false, 443, 960, true, now.Add(time.Second))
			if err := names.Flush(now.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := w.IPAppMap.Flush(now.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			check := func(wantName, wantLimit string) {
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
				if err := json.Unmarshal(read(names.path), &nf); err != nil {
					t.Fatal(err)
				}
				if n := nf.Entries[remote]; n.App != wantName || n.Name != host {
					t.Fatalf("反查结果 %+v，预期应用 %q", n, wantName)
				}
				var af ipAppMapFile
				if err := json.Unmarshal(read(w.IPAppMap.path), &af); err != nil {
					t.Fatal(err)
				}
				expected := ""
				if wantLimit != "" {
					expected = remote + "\t" + wantLimit + "\t" + mac + "\n"
				}
				if got := string(read(appFlatPath(w.IPAppMap.path))); got != expected || len(af.Entries) != map[bool]int{false: 0, true: 1}[wantLimit != ""] || len(af.Entries) > 0 && af.Entries[0].AppID != wantLimit {
					t.Fatalf("限速快照 %q, 归属 %+v, 预期 %q", got, af.Entries, expected)
				}
			}
			check("before", "before")
			wantName, wantLimit := "", ""
			switch mode {
			case "delete":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				InvalidateRuleCache()
			case "confirmed":
				write(`{"rules":[]}`)
			case "replace":
				write(makeRule("after", proof))
				wantName = "after"
				wantLimit = "after"
			case "unverify":
				write(makeRule("before", `"confidence":"low"`))
				wantName = "before"
			case "corrupt":
				write("{")
				wantName = "before"
				wantLimit = "before"
			}
			// 定时写反查表也必须撤销旧候选，不能等到下一次数据包或 300 秒过期。
			if err := names.Flush(now.Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			check(wantName, wantLimit)
			if mode == "corrupt" {
				write(`{"rules":[]}`)
				if err := w.IPAppMap.Flush(now.Add(12 * time.Second)); err != nil {
					t.Fatal(err)
				}
				check("", "")
			}
		})
	}
}

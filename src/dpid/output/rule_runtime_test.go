package output

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestRealRuleRestrictionsDoNotBroaden(t *testing.T) {
	addr := net.ParseIP("192.0.2.1")
	const cidr = "192.0.2.0/24"
	for _, m := range []externalIPMatcher{
		{CIDR: cidr, Proto: "typo"}, {CIDR: cidr, Ports: []int{0, -5, 65536}},
		{CIDR: cidr, PortsPattern: "invalid"},
	} {
		if got := compileIPMatchers([]externalIPMatcher{m}, false); len(got) != 0 {
			t.Errorf("错误的限定被扩张为通配条件: %+v", m)
		}
	}
	rules := compileExternalRules([]externalRule{{
		ID: "only", Category: "test", Matchers: []externalMatcher{{Type: "exact_domain", Value: "safe.example"}},
		IPMatchers: []externalIPMatcher{{CIDR: cidr, Proto: "tcp+udp", PortsPattern: "dynamic_high"}},
	}})
	if len(rules) != 1 || len(rules[0].IPMatchers) != 1 {
		t.Fatalf("缺少规则 %+v", rules)
	}
	index := buildHostIndex(rules, 516)
	if _, ok := index.lookup("safe.example"); !ok {
		t.Error("精确域名未命中")
	}
	if _, ok := index.lookup("a.safe.example"); ok {
		t.Error("精确域名误命中子域")
	}
	m := rules[0].IPMatchers[0]
	for _, tc := range []struct {
		proto matchProto
		port  uint16
		yes   bool
	}{
		{protoAny, 49152, false}, {protoTCP, 0, false}, {protoUDP, 443, false},
		{protoTCP, 49151, false}, {protoUDP, 49152, true}, {protoTCP, 65535, true},
	} {
		if m.matches(addr, tc.proto, tc.port) != tc.yes {
			t.Errorf("动态端口或协议约束未生效: %+v", tc)
		}
	}
}

// 直接使用生产加载器，覆盖真实的缓存失效、文件优先级与原子替换。
func TestRealRuleSourceCacheAndReload(t *testing.T) {
	dir := t.TempDir()
	src := &ruleSource{dir: dir}
	now := time.Now()
	write := func(name, id string) {
		t.Helper()
		dst := filepath.Join(dir, name)
		if err := os.WriteFile(dst+".tmp", []byte(fmt.Sprintf(`{"rules":[{"id":%q,"suffixes":["owned.example"]}]}`, id)), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(dst+".tmp", now, now); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(dst+".tmp", dst); err != nil {
			t.Fatal(err)
		}
	}
	assert := func(s loadedRules, want string) {
		t.Helper()
		r, ok := s.classifyHost("a.owned.example")
		if (want != "") != ok || r.ID != want {
			t.Fatalf("期望 %q，得到 %q", want, r.ID)
		}
	}
	empty := src.load(now)
	assert(empty, "")
	if empty.index == nil || empty.seq == 0 {
		t.Fatal("内置规则无可复用索引")
	}
	write("10-vendor.json", "base")
	assert(src.load(now.Add(time.Second)), "")
	first := src.load(now.Add(ruleRefreshEvery))
	assert(first, "base")
	write("10-vendor.json", "next")
	now = now.Add(2 * ruleRefreshEvery)
	second := src.load(now)
	assert(first, "base")
	assert(second, "next")
	if first.seq == second.seq {
		t.Fatal("同大小同时间替换未刷新")
	}
	stable := src.load(now.Add(ruleRefreshEvery))
	if stable.seq != second.seq || stable.index != second.index {
		t.Fatal("规则未变化却重复编译")
	}
	write("_auto_expanded.json", "auto")
	write("99-user-custom.json", "user")
	InvalidateRuleCache()
	assert(src.load(now), "user")
	var g sync.WaitGroup
	for i := 0; i < 8; i++ {
		g.Add(1)
		go func() {
			defer g.Done()
			for j := 0; j < 100; j++ {
				got, ok := src.load(now).classifyHost("owned.example")
				if !ok || got.ID != "user" {
					t.Errorf("并发刷新读到不完整快照 %+v", got)
					return
				}
			}
		}()
	}
	for i := 0; i < 10; i++ {
		InvalidateRuleCache()
	}
	g.Wait()
}

func TestRealRuleIPPrioritiesBothFamilies(t *testing.T) {
	m4 := []externalIPMatcher{{CIDR: "192.0.2.0/24", Proto: "tcp", Ports: []int{443}}}
	m6 := []externalIPMatcher{{CIDR: "2001:db8::/32", Proto: "udp", Ports: []int{8443}}}
	rules := indexedRules("test", compileExternalRules([]externalRule{
		{ID: "fallback", Priority: "fallback", IPMatchers: m4, IPv6Matchers: m6, userCustom: true},
		{ID: "vendor", IPMatchers: m4, IPv6Matchers: m6},
		{ID: "user", IPMatchers: m4, IPv6Matchers: m6, userCustom: true},
	}))
	for _, tc := range []struct {
		ip    string
		proto matchProto
		port  uint16
		v6    bool
		want  string
	}{
		{"192.0.2.1", protoTCP, 443, false, "user"}, {"192.0.2.1", protoUDP, 443, false, ""},
		{"2001:db8::1", protoUDP, 8443, true, "user"}, {"2001:db8::1", protoUDP, 443, true, ""},
	} {
		r, _ := rules.classifyIP(net.ParseIP(tc.ip), tc.proto, tc.port, tc.v6)
		if r.ID != tc.want {
			t.Errorf("规则优先级或约束错误，输入 %+v，结果 %q", tc, r.ID)
		}
	}
}

func TestRealRuleReloadReclassifiesCleanIPNames(t *testing.T) {
	table := NewIPNameTable()
	path := filepath.Join(t.TempDir(), "dpi_ipname.json")
	table.SetPath(path)
	now := time.Now()
	table.RecordSNI("192.0.2.1", "a.owned.example", now)
	for _, id := range []string{"old", "new", ""} {
		var data []l3Rule
		if id != "" {
			data = []l3Rule{{ID: id, Suffixes: []string{"owned.example"}}}
		}
		if err := table.flushWithRules(now, indexedRules(id, data)); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var snapshot ipNameFile
		if err := json.Unmarshal(b, &snapshot); err != nil {
			t.Fatal(err)
		}
		if e := snapshot.Entries["192.0.2.1"]; e.App != id || e.Name != "a.owned.example" {
			t.Fatalf("规则变更却沿用旧分类: 期望 %q，得到 %+v", id, e)
		}
	}
}

func TestShippedDynamicHighIsEnforced(t *testing.T) {
	src := &ruleSource{dir: filepath.Join("..", "..", "..", "data", "dpi_rules.d")}
	rules := src.load(time.Now())
	ip := net.ParseIP("2409:8963:e08::1")
	high, found := rules.classifyIP(ip, protoTCP, 55555, true)
	if !found || high.ID == "" {
		t.Fatal("未加载抖音 IPv6 动态端口规则")
	}
	low, _ := rules.classifyIP(ip, protoUDP, 53, true)
	if low.ID == high.ID {
		t.Fatal("普通 DNS 流量误归抖音")
	}
}

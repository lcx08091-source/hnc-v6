package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// 同一条派生策略在 DNS 接管、按设备展开的 IPv4/IPv6 计划上必须一致。
func TestCategoryControlDomainOwnership(t *testing.T) {
	root := fptDir(t)
	dpiUserRulesReset()
	t.Cleanup(dpiUserRulesReset)
	now := time.Now()
	writeFile(t, filepath.Join(rpRulesDir(root), "99-user-custom.json"), `{"rules":[
        {"id":"weather","app":"天气","category":"weather","suffixes":["weather.example","parent.example"],"matchers":[{"type":"exact_domain","value":"only.example"}]},
        {"id":"assistant","app":"助手","category":"ai","suffixes":["child.only.example","chat.parent.example"],"matchers":[{"type":"exact_domain","value":"exact.parent.example"}]},
        {"id":"sdk","category":"weather","suffixes":["sdk.parent.example"],"do_not_attribute_to_app":true}
    ]}`)
	const mac, other = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
	hosts := []struct{ domain, ip, app, category string }{
		{"weather.example", "203.0.113.17", "weather", "weather"},
		{"rain.weather.example", "2001:db8:1::22", "weather", "weather"},
		{"images.weather.example", "203.0.113.19", "weather", "weather"},
		{"api.rain.weather.example", "203.0.113.20", "weather", "weather"},
		{"only.example", "203.0.113.21", "weather", "weather"},
		{"child.only.example", "2001:db8:1::31", "assistant", "ai"},
		{"unknown.only.example", "203.0.113.23", "", ""},
		{"exact.parent.example", "203.0.113.24", "assistant", "ai"},
		{"foo.exact.parent.example", "203.0.113.25", "weather", "weather"},
		{"chat.parent.example", "203.0.113.26", "assistant", "ai"},
		{"sdk.parent.example", "203.0.113.27", "", ""},
		{"alias.example", "203.0.113.28", "weather", "weather"},
		{"other.alias.example", "203.0.113.29", "", ""},
	}
	names := map[string]any{}
	apps := []any{}
	for _, v := range hosts {
		names[v.ip] = map[string]any{"name": v.domain, "app": v.app, "category": v.category, "ts": now.Unix(), "client": mac, "exp": now.Unix() + 300}
		if v.app != "" {
			apps = append(apps, map[string]any{"ip": v.ip, "app_id": v.app, "category": v.category, "client": mac, "last_seen": now.Unix()})
		}
	}
	save := func(file string, v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(root, "run", file), string(b))
	}
	save("dpi_ipname.json", map[string]any{"entries": names})
	save("ip_app_map.json", map[string]any{"entries": apps, "generated_ts": now.Unix()})
	s := newServer(root)
	check := func(phase string, cats string, want string, manual string) {
		t.Helper()
		var x connSources
		for _, c := range strings.Fields(cats) {
			x.apps.CategoryBlocks = append(x.apps.CategoryBlocks, categoryBlock{MAC: mac, Category: c})
		}
		if manual != "" {
			x.blocks.Items = []connBlock{{Kind: "domain", Value: manual, MAC: mac}}
		}
		f, err := s.effectiveBlocks(x, now)
		if err != nil {
			t.Fatal(err)
		}
		ips, _ := s.expandConnBlockTargets(f)
		lines := expandConnBlockDomains(f)
		dns := buildDNSBlockSet(lines, encdnsConf{}, nil)
		if len(hosts) != len(want) {
			t.Fatalf("测试期望有误 %s", want)
		}
		for i, v := range hosts {
			hit := want[i] == '1'
			if d, a := dns.match(mac, strings.ToUpper(v.domain)+"."), slices.Contains(ips, mac+" "+v.ip); d != hit || a != hit {
				t.Errorf("%s %s %s DNS=%v IP=%v，预期 %v，规则 %q", phase, cats, v.domain, d, a, hit, lines)
			}
			if dns.match(other, v.domain) || slices.Contains(ips, other+" "+v.ip) {
				t.Errorf("%s 跨设备命中 %s", phase, v.domain)
			}
		}
		if dns.match(mac, "new.only.example") || dns.match(mac, "new.alias.example") || dns.match(mac, "unrelated.example") {
			t.Error("精确域名误扩展到未观察子域或无关域")
		}
	}
	correct := func(i int, id string) {
		t.Helper()
		r := actionDPICorrect(s, map[string]string{"name": hosts[i].domain, "mac": mac, "app_id": id, "dst_ip": hosts[i].ip, "dst_port": "443"})
		if !r.OK {
			t.Fatal(r)
		}
	}
	undo := func() {
		t.Helper()
		if r := actionDPICorrectDel(s, map[string]string{"all": "true"}); !r.OK {
			t.Fatal(r)
		}
	}
	check("初始", "weather", "1111100010010", "")
	check("初始", "ai", "0000010101000", "")
	correct(1, "assistant")
	check("转移子域", "weather", "1010100010010", "")
	check("转移子域", "ai", "0101010101000", "")
	check("独立手工后缀", "weather", "1111100010010", "rain.weather.example")
	check("两类同时启用", "weather ai", "1111110111010", "")
	correct(3, "weather")
	check("更长纠正覆盖", "weather", "1011100010010", "")
	check("更长纠正覆盖", "ai", "0100010101000", "")
	undo()
	correct(0, "assistant")
	check("整域转移", "weather", "0000100010010", "")
	check("整域转移", "ai", "1111010101000", "")
	undo()
	check("撤销", "weather", "1111100010010", "")
	check("撤销", "ai", "0000010101000", "")
}

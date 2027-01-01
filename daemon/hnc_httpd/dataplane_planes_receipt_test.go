//go:build linux || android

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLimitIFBDownlinkReadback(t *testing.T) {
	for _, tc := range []struct {
		name, down     string
		removeDown, ok bool
	}{
		{"dual", "10", false, true},
		{"missing-down", "10", true, false},
		{"up-only", "0", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, dir := limitDownFixture620(t, true)
			installLimitScriptFixture(t, dir, hnc08Down, hnc08Up)
			if err := os.Remove(filepath.Join(dir, "run", "native_dp.disabled")); err != nil {
				t.Fatal(err)
			}
			minor := hnc08Minor(t, hnc08Seed(t, dir, "8", "1"))
			k.put(hnc08Up, minor, hnc08Bps(t, "2"))
			k.uplinkV4[minor] = hnc08IP
			k.uplinkV6[minor] = []string{limitTestIPv6}
			if tc.down != "0" {
				k.put(hnc08Down, minor, hnc08Bps(t, tc.down))
				if !tc.removeDown {
					k.downlinkV6[minor] = []string{limitTestIPv6}
				}
			}
			r := scriptSetLimit(dir, hnc08MAC, tc.down, "2", "", tc.down != "0", true, false, nil)
			if r.OK != tc.ok || (r.Steps["readback"] == actionStepVerified) != tc.ok {
				t.Fatalf("脚本回读与 IPv6 分类不符，结果=%+v 下行=%v 上行=%v", r, k.downlinkV6, k.uplinkV6)
			}
			if !tc.ok {
				if dn, up := hnc08Cfg(t, dir); dn != "8" || up != "1" || r.Steps["repair"] != actionStepVerified {
					t.Fatalf("未恢复原限速 %s/%s %+v", dn, up, r)
				}
			}
		})
	}
}

func TestLimitIFBRedirectConflict(t *testing.T) {
	all := tcIngressFilter{kind: "matchall", priority: 2, protocol: rtnlEthPAll, redirect: 7}
	earlier := all
	earlier.priority, earlier.redirect = 1, 8
	later := earlier
	later.priority = 3
	v4 := tcIngressFilter{kind: "u32", priority: 2, protocol: rtnlEthPIP, redirect: 7, matchAny: true}
	v6 := tcIngressFilter{kind: "u32", priority: 3, protocol: rtnlEthPIPv6, redirect: 7, matchAny: true}
	narrow := v4
	narrow.redirect, narrow.matchAny = 8, false
	for _, tc := range []struct {
		name  string
		rules []tcIngressFilter
		valid bool
	}{
		{"earlier", []tcIngressFilter{earlier, all}, false},
		{"same-priority", []tcIngressFilter{narrow, v4, v6}, false},
		{"later", []tcIngressFilter{all, later}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := ""
			for _, f := range tc.rules {
				lines += f.summary(7) + "\n"
			}
			_, summary := parseIngressPrioLayout(lines)
			native := limitIFBRedirect(tc.rules, 7, true)
			if summary != tc.valid || native != tc.valid {
				t.Fatalf("原生=%v 摘要=%v 预期=%v：%s", native, summary, tc.valid, lines)
			}
		})
	}
}

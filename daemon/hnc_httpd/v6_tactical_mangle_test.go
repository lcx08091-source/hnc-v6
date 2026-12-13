//go:build linux || android

package main

import (
	"strings"
	"testing"
)

func TestTactical620ActualMarkHooksAndReconcile(t *testing.T) {
	for _, mode := range []string{"ok", "foreign", "ambiguous", "lost-hook", "silent"} {
		t.Run(mode, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			w := installFWLab(t)
			ip6, stack := ifaceHasIPv6AddrFn, ipv6StackStateFn
			t.Cleanup(func() { ifaceHasIPv6AddrFn, ipv6StackStateFn = ip6, stack })
			ifaceHasIPv6AddrFn = func(string) (bool, bool) { return true, true }
			ipv6StackStateFn = func() string { return fwStackEnabled }
			e := newVectorExpressEngine(&server{hncDir: dir})
			const chain = expressMangleChainName
			if mode == "silent" {
				w.mode = "silent"
			}
			if mode == "foreign" {
				w.tables["iptables mangle"] += "-N " + chain + "\n-A " + chain + " -j ACCEPT\n"
			}
			if mode == "ambiguous" {
				w.tables["iptables mangle"] += "-N " + chain + "\n-N FOREIGN\n-A FOREIGN -j " + chain + "\n"
			}
			orig := w.tables["iptables mangle"]
			apply := func(on bool) { e.syncExpressMangleDataplane(dir, on, []string{hnc01MAC}) }
			apply(true)
			if mode == "foreign" || mode == "ambiguous" {
				if orig != w.tables["iptables mangle"] {
					t.Error("replaced a chain of unknown ownership")
				}
				return
			}
			if mode == "lost-hook" {
				w.tables["iptables mangle"] = strings.ReplaceAll(w.tables["iptables mangle"], "-A FORWARD -j "+chain+"\n", "")
			}
			w.mode = ""
			apply(true)
			for _, bin := range []string{"iptables", "ip6tables"} {
				image := w.tables[bin+" mangle"]
				for _, parent := range []string{"FORWARD", "POSTROUTING"} {
					if strings.Count(image, "-A "+parent+" -j "+chain+"\n") != 1 {
						t.Errorf("missing or duplicate %s %s hook: %s", bin, parent, image)
					}
				}
				if !strings.Contains(image, "--mac-source "+hnc01MAC) {
					t.Errorf("missing actual %s rule after retry", bin)
				}
			}
			apply(false)
			for _, bin := range []string{"iptables", "ip6tables"} {
				image := w.tables[bin+" mangle"]
				if strings.Contains(image, "-j "+chain+"\n") || strings.Contains(image, "-A "+chain+" ") {
					t.Errorf("active hooks after disabling %s", bin)
				}
				if !strings.Contains(image, "-A POSTROUTING -j HNC_SAVE\n") {
					t.Error("lost unrelated postrouting")
				}
			}
		})
	}
}

//go:build linux || android

package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// 测试只使用独立临时目录和有状态的命令替身，绝不访问宿主路由或防火墙。
type tun0Fixture struct {
	t      *testing.T
	dir    string
	active bool
	routes []string
	chains map[string][]string
	hooks  []string
	writes []string
	fault  func(string) (drop bool, err error)
}

func (k *tun0Fixture) snapshot() string {
	b := []string{"-P PREROUTING ACCEPT", "-P INPUT ACCEPT", "-P FORWARD ACCEPT", "-P OUTPUT ACCEPT", "-P POSTROUTING ACCEPT"}
	for name := range k.chains {
		b = append(b, "-N "+name)
	}
	b = append(b, k.hooks...)
	for _, rows := range k.chains {
		b = append(b, rows...)
	}
	return strings.Join(b, "\n")
}
func (k *tun0Fixture) writesOrFails(line string) (bool, error) {
	k.writes = append(k.writes, line)
	if k.fault != nil {
		return k.fault(line)
	}
	return false, nil
}
func (k *tun0Fixture) route(args ...string) (string, error) {
	line := strings.Join(args, " ")
	if drop, e := k.writesOrFails(line); drop || e != nil {
		return "", e
	}
	if len(args) != 9 || args[0] != "-4" || args[1] != "rule" || args[3] != "pref" || args[5] != "to" || args[7] != "lookup" || args[8] != "main" {
		k.t.Fatalf("invalid ip arguments: %v", args)
	}
	record := args[4] + ": from all to " + args[6] + " lookup main"
	if args[2] == "add" {
		k.routes = append(k.routes, record)
		return "", nil
	}
	i := slices.Index(k.routes, record)
	if args[2] != "del" || i < 0 {
		return "", syscall.ENOENT
	}
	k.routes = slices.Delete(k.routes, i, i+1)
	return "", nil
}
func (k *tun0Fixture) restore(b []byte) error {
	if drop, e := k.writesOrFails("restore"); drop || e != nil {
		return e
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch {
		case strings.HasPrefix(f[0], ":"):
			k.chains[f[0][1:]] = nil
		case f[0] == "-F":
			k.chains[f[1]] = nil
		case f[0] == "-A":
			k.chains[f[1]] = append(k.chains[f[1]], strings.Replace(line, "-p tcp --tcp-flags", "-p tcp -m tcp --tcp-flags", 1))
		default:
			k.t.Fatalf("unexpected restore rule %q", line)
		}
	}
	return nil
}
func (k *tun0Fixture) ipt(a ...string) (string, error) {
	line := strings.Join(a, " ")
	if line == "-t mangle -S" {
		return k.snapshot(), nil
	}
	if len(a) < 4 {
		return "", errors.New("short command")
	}
	parent := a[3]
	switch a[2] {
	case "-L":
		if _, ok := k.chains[parent]; !ok {
			return "", syscall.ENOENT
		}
		return "chain " + parent, nil
	case "-C":
		if !slices.Contains(k.hooks, "-A "+parent+" -j "+a[len(a)-1]) {
			return "", syscall.ENOENT
		}
		return "", nil
	}
	if drop, e := k.writesOrFails(line); drop || e != nil {
		return "", e
	}
	switch a[2] {
	case "-N":
		if _, ok := k.chains[parent]; ok {
			return "", syscall.EEXIST
		}
		k.chains[parent] = nil
	case "-I", "-A", "-D":
		chain := a[len(a)-1]
		entry := "-A " + parent + " -j " + chain
		if a[2] == "-D" {
			i := slices.Index(k.hooks, entry)
			if i < 0 {
				return "", syscall.ENOENT
			}
			k.hooks = slices.Delete(k.hooks, i, i+1)
		} else {
			if parent == "PREROUTING" && strings.Contains(strings.Join(k.chains[chain], " "), "TCPMSS") {
				return "", syscall.EINVAL
			}
			k.hooks = append(k.hooks, entry)
		}
	case "-F":
		k.chains[parent] = nil
	case "-X":
		if len(k.chains[parent]) > 0 || strings.Contains(strings.Join(k.hooks, " "), " -j "+parent) {
			return "", syscall.EBUSY
		}
		delete(k.chains, parent)
	default:
		k.t.Fatalf("unexpected iptables %s", line)
	}
	return "", nil
}

func newTun0Fixture(t *testing.T) *tun0Fixture {
	t.Helper()
	k := &tun0Fixture{t: t, dir: t.TempDir(), routes: []string{"0: from all lookup local", "13000: from all uidrange 0-99999 lookup tun0"}, chains: map[string][]string{}}
	for _, sub := range []string{"run", "data"} {
		if e := os.Mkdir(filepath.Join(k.dir, sub), 0700); e != nil {
			t.Fatal(e)
		}
	}
	probe, read, ip, restore, ipt := v6CollectProbeInputsFn, v6ReadLiveIPRulesFn, v6ExecTun0IPCmdFn, v6ExecTun0IptRestoreFn, v6ExecTun0IptCmdFn
	force, engine := v6Tun0ForceDataplane, globalV6MultiIface
	t.Cleanup(func() {
		v6CollectProbeInputsFn, v6ReadLiveIPRulesFn, v6ExecTun0IPCmdFn, v6ExecTun0IptRestoreFn, v6ExecTun0IptCmdFn = probe, read, ip, restore, ipt
		v6Tun0ForceDataplane, globalV6MultiIface = force, engine
	})
	v6Tun0ForceDataplane, globalV6MultiIface = true, &v6MultiIfaceEngine{}
	v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput {
		var out []V6IfaceProbeInput
		if k.active {
			out = append(out, V6IfaceProbeInput{Name: "tun0", Ifindex: 31, OperUp: true, Carrier: true, MTU: 1400})
		}
		return append(out, V6IfaceProbeInput{Name: "wlan2", OperUp: true, Carrier: true, MTU: 1500, IPv4CIDRs: []string{"192.168.43.1/24"}})
	}
	v6ReadLiveIPRulesFn = func() ([]string, string, bool) { return slices.Clone(k.routes), "", true }
	v6ExecTun0IPCmdFn, v6ExecTun0IptRestoreFn, v6ExecTun0IptCmdFn = k.route, k.restore, k.ipt
	return k
}
func (k *tun0Fixture) run(active bool) (V6Tun0GuardPlan, error) {
	k.active = active
	s, err := (&server{hncDir: k.dir}).ReconcileMultiDownstreamV6()
	return s.Tun0Guard, err
}

func TestTun0NeverDeletesByPriorityAlone(t *testing.T) {
	k := newTun0Fixture(t)
	k.routes = append(k.routes, "8960: from all to 10.0.0.0/24 lookup main", "8961: from 10.1.0.0/16 to 192.168.44.0/24 table main")
	before := slices.Clone(k.routes)
	k.run(false)
	if !slices.Equal(k.routes, before) || len(k.writes) != 0 {
		t.Fatalf("touched external ip rule: %v", k.writes)
	}
}
func TestTun0RestrictedRulesNotProof(t *testing.T) {
	k := newTun0Fixture(t)
	k.active = true
	for i, rule := range []string{"from all iif wlan2 to 192.168.43.0/24 lookup main", "from 10.0.0.0/8 to 192.168.43.0/24 lookup main", "from all to 192.168.43.0/24 lookup main suppress_prefixlength 0", "from all to 192.168.43.0/24 lookup main_other"} {
		s := AnalyzeMultiInterfaces(v6CollectProbeInputsFn(k.dir), "wlan2", append(slices.Clone(k.routes), strconv.Itoa(8960+i)+": "+rule))
		if !s.Tun0Guard.LoopRiskDetected {
			t.Errorf("accepted restricted rule %q", rule)
		}
	}
}
func TestTun0HooksSeparateAndNoRepeatedWrites(t *testing.T) {
	k := newTun0Fixture(t)
	p, e := k.run(true)
	if e != nil || p.LoopRiskDetected || len(k.hooks) != 2 {
		t.Fatalf("mixed PREROUTING and TCPMSS %v %v %v", e, p, k.writes)
	}
	n := len(k.writes)
	globalV6MultiIface = &v6MultiIfaceEngine{}
	if _, err := k.run(true); err != nil || len(k.writes) != n {
		t.Fatalf("reinstalled after restart: %v %v", k.writes, err)
	}
	k.hooks = k.hooks[1:]
	if _, err := k.run(true); err != nil || len(k.hooks) != 2 || len(k.writes) != n+1 {
		t.Errorf("missing hook not repaired: %v err=%v", k.writes, err)
	}
	if _, err := k.run(false); err != nil || len(k.hooks) != 0 || len(k.routes) != 2 || len(k.chains) != 0 {
		t.Errorf("cleanup failed: %s %v %v", k.snapshot(), k.routes, err)
	}
}
func TestTun0FalseRouteAcknowledgment(t *testing.T) {
	k := newTun0Fixture(t)
	k.fault = func(line string) (bool, error) { return strings.Contains(line, "rule add"), nil }
	p, e := k.run(true)
	if e == nil || !p.LoopRiskDetected {
		t.Fatalf("false route ACK reported success: %v %v", p, e)
	}
}

func TestTun0RecoverAtEachWrite(t *testing.T) {
	for _, test := range []struct {
		match    string
		removing bool
	}{
		{"-N HNC_TUN_LOCAL", false}, {"restore", false}, {"-I FORWARD", false}, {"-I PREROUTING", false}, {"rule add", false},
		{"-D FORWARD", true}, {"-F HNC_TUN_LOCAL", true}, {"-X HNC_TUN_GUARD", true}, {"rule del", true},
	} {
		for _, fail := range []error{syscall.EPERM, syscall.ETIMEDOUT, nil} {
			name := "silent_ack"
			if fail != nil {
				name = fail.Error()
			}
			t.Run(test.match+"/"+name, func(t *testing.T) {
				k := newTun0Fixture(t)
				if test.removing {
					if _, e := k.run(true); e != nil {
						t.Fatal(e)
					}
				}
				fired := false
				k.fault = func(line string) (bool, error) {
					if !fired && strings.Contains(line, test.match) {
						fired = true
						return true, fail
					}
					return false, nil
				}
				if test.removing {
					if e := cleanupTun0(k.dir); e == nil || !tun0Pending(k.dir) {
						t.Fatalf("cleanup false success: %v %v", k.writes, e)
					}
				} else if p, e := k.run(true); e == nil || !errors.Is(e, errTun0Partial) || !p.LoopRiskDetected {
					t.Fatalf("application false success %v: %v %v", k.writes, p, e)
				}
				if !fired {
					t.Fatalf("fault at %s not exercised: %v", test.match, k.writes)
				}
				k.fault = nil
				globalV6MultiIface = &v6MultiIfaceEngine{} // 重启，只有磁盘和模拟内核仍保留状态。
				if !test.removing {
					p, e := k.run(true)
					if e != nil || p.LoopRiskDetected || len(k.hooks) != 2 || len(k.chains) != 2 || len(k.routes) != 3 {
						t.Fatalf("recovery after %s failed: %v %v %v", test.match, k.writes, p, e)
					}
				}
				if _, e := k.run(false); e != nil || len(k.hooks) != 0 || len(k.chains) != 0 || len(k.routes) != 2 || tun0Pending(k.dir) {
					t.Fatalf("cleanup after %s failed: %s %v %v", test.match, k.snapshot(), k.routes, e)
				}
				if _, e := os.Lstat(filepath.Join(k.dir, "run", tun0OwnershipName)); !os.IsNotExist(e) {
					t.Fatalf("ownership ledger not retired: %v", e)
				}
			})
		}
	}
}

func TestTun0ExternalBypassAndPriority(t *testing.T) {
	for _, existing := range []string{"lookup main", "table 254", "lookup local_network"} {
		t.Run(existing, func(t *testing.T) {
			k := newTun0Fixture(t)
			k.routes = append(k.routes, "8958: from all to 192.168.43.0/24 "+existing)
			before := slices.Clone(k.routes)
			p, e := k.run(true)
			if e != nil || p.LoopRiskDetected || !slices.Equal(k.routes, before) || len(p.IPRuleSpecs) != 1 || !strings.Contains(p.IPRuleSpecs[0], "pref 8958 ") {
				t.Fatalf("external route not reused accurately: %v %v %v", k.routes, p, e)
			}
			if e := cleanupTun0(k.dir); e != nil || !slices.Equal(k.routes, before) {
				t.Fatalf("external route touched: %v %v", k.routes, e)
			}
		})
	}
	t.Run("skip occupied", func(t *testing.T) {
		k := newTun0Fixture(t)
		k.routes = append(k.routes, "8960: from all fwmark 0x2/0xffff lookup 201")
		p, e := k.run(true)
		if e != nil || len(p.IPRuleSpecs) != 1 || !strings.Contains(p.IPRuleSpecs[0], "pref 8961 ") {
			t.Fatalf("occupied priority not respected: %v %v", p, e)
		}
		k.routes = append(k.routes, "8961: from all iif wlan2 to 192.168.43.0/24 lookup main")
		before := slices.Clone(k.routes)
		if err := cleanupTun0(k.dir); err == nil || !slices.Equal(k.routes, before) {
			t.Fatalf("ambiguous priority touched: %v %v", k.routes, err)
		}
		k.routes = k.routes[:len(k.routes)-1]
		if err := cleanupTun0(k.dir); err != nil || len(k.routes) != 3 || !strings.Contains(k.routes[2], "fwmark") {
			t.Fatalf("retry failed: %v %v", k.routes, err)
		}
	})
	t.Run("all occupied", func(t *testing.T) {
		k := newTun0Fixture(t)
		for i := 8960; i <= 8975; i++ {
			k.routes = append(k.routes, strconv.Itoa(i)+": from all fwmark 0x2/0xffff lookup 201")
		}
		if p, e := k.run(true); e == nil || !p.LoopRiskDetected || len(k.writes) > 0 || len(p.IPRuleSpecs) != 0 {
			t.Fatalf("unsafe partial change with no slot: %v %v %v", k.writes, p, e)
		}
	})
}

func TestTun0InvalidClaimsAndGuards(t *testing.T) {
	for _, defect := range []string{"different_digest", "unknown_rule", "hook_twice", "conditional", "boot_changed", "lost", "corrupt", "symlink", "legacy_no_proof"} {
		t.Run(defect, func(t *testing.T) {
			k := newTun0Fixture(t)
			if _, e := k.run(true); e != nil {
				t.Fatal(e)
			}
			ledger := filepath.Join(k.dir, "run", tun0OwnershipName)
			switch defect {
			case "different_digest":
				k.chains[v6Tun0GuardChainName] = k.chains[v6Tun0GuardChainName][:1]
			case "unknown_rule":
				k.chains[v6Tun0LocalChainName] = append(k.chains[v6Tun0LocalChainName], "-A HNC_TUN_LOCAL -j RETURN")
			case "hook_twice":
				k.hooks = append(k.hooks, k.hooks[0])
			case "conditional":
				k.hooks[1] = "-A PREROUTING -i wlan2 -j HNC_TUN_LOCAL"
			case "boot_changed":
				s, e := loadTun0Claims(k.dir)
				if e != nil {
					t.Fatal(e)
				}
				s.Boot = strings.Repeat("0", 36)
				if e := s.save(); e != nil {
					t.Fatal(e)
				}
			case "corrupt":
				if e := os.WriteFile(ledger, []byte("{"), 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Rename(ledger, ledger+".old"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(ledger+".old", ledger); e != nil {
					t.Fatal(e)
				}
			case "legacy_no_proof":
				k.chains[v6Tun0GuardChainName] = append(k.chains[v6Tun0GuardChainName], strings.ReplaceAll(k.chains[v6Tun0LocalChainName][0], v6Tun0LocalChainName, v6Tun0GuardChainName))
				delete(k.chains, v6Tun0LocalChainName)
				k.hooks = k.hooks[:1]
				fallthrough
			case "lost":
				if e := os.Remove(ledger); e != nil {
					t.Fatal(e)
				}
			}
			k.writes = nil
			if p, e := k.run(true); e == nil || !p.LoopRiskDetected || len(k.writes) != 0 {
				t.Fatalf("unsafe adoption %s: %v %v %v", defect, k.writes, p, e)
			}
			if e := cleanupTun0(k.dir); e == nil || !tun0Pending(k.dir) {
				t.Fatalf("cleanup falsely verified: %v %v", k.writes, e)
			}
			for _, line := range k.writes {
				if !strings.Contains(line, "rule del") || !slices.Contains([]string{"different_digest", "unknown_rule", "hook_twice", "conditional"}, defect) {
					t.Fatalf("unproved cleanup %s: %v", defect, k.writes)
				}
			}
		})
	}
}

func TestTun0RollbackOnLedgerWriteFailure(t *testing.T) {
	for _, match := range []string{"-N HNC_TUN_LOCAL", "-I PREROUTING", "rule add"} {
		t.Run(match, func(t *testing.T) {
			k := newTun0Fixture(t)
			ledger := filepath.Join(k.dir, "run", tun0OwnershipName)
			fired := false
			k.fault = func(line string) (bool, error) {
				if !fired && strings.Contains(line, match) {
					fired = true
					if e := os.Rename(ledger, ledger+".bak"); e != nil {
						t.Fatal(e)
					}
					if e := os.Mkdir(ledger, 0700); e != nil {
						t.Fatal(e)
					}
				}
				return false, nil
			}
			p, e := k.run(true)
			if !fired || e == nil || !p.LoopRiskDetected || len(k.routes) != 2 {
				t.Fatalf("missing ledger failure: %v %v %v", p, e, k.writes)
			}
			if _, found := k.chains[v6Tun0LocalChainName]; match == "-N HNC_TUN_LOCAL" && found {
				t.Fatalf("orphaned local chain: %v", k.writes)
			}
			if match == "-I PREROUTING" && slices.Contains(k.hooks, "-A PREROUTING -j HNC_TUN_LOCAL") {
				t.Fatalf("orphaned local hook: %v", k.writes)
			}
			if e := os.Remove(ledger); e != nil {
				t.Fatal(e)
			}
			if e := os.Rename(ledger+".bak", ledger); e != nil {
				t.Fatal(e)
			}
			if e := cleanupTun0(k.dir); e != nil || len(k.hooks)+len(k.chains) != 0 {
				t.Fatalf("cleanup failed: %v %v", k.writes, e)
			}
		})
	}
}

func TestTun0ReadOnlySnapshot(t *testing.T) {
	k := newTun0Fixture(t)
	if _, e := k.run(true); e != nil {
		t.Fatal(e)
	}
	n := len(k.writes)
	check := func(risk bool) {
		t.Helper()
		p := analyzeMultiInterfacesWithLiveRules(v6CollectProbeInputsFn(k.dir), "wlan2").Tun0Guard
		verifyTun0Snapshot(k.dir, &p, k.routes)
		if p.LoopRiskDetected != risk || len(k.writes) != n {
			t.Fatalf("inspection state %v wanted risk=%t, writes=%v", p, risk, k.writes[n:])
		}
	}
	check(false)
	k.hooks = k.hooks[:1]
	check(true)
	k.hooks = append(k.hooks, "-A PREROUTING -j HNC_TUN_LOCAL")
	if e := markTun0Cleanup(k.dir); e != nil {
		t.Fatal(e)
	}
	check(true)
}

func TestTun0RPDBRecheckedAfterMangle(t *testing.T) {
	k := newTun0Fixture(t)
	k.fault = func(line string) (bool, error) {
		if line == "restore" {
			k.routes = append(k.routes, "8960: from all iif wlan2 to 192.168.43.0/24 lookup main")
		}
		return false, nil
	}
	p, e := k.run(true)
	if e != nil || p.LoopRiskDetected || len(k.routes) != 4 || !strings.HasPrefix(k.routes[3], "8961:") || len(p.IPRuleSpecs) != 1 || !strings.Contains(p.IPRuleSpecs[0], "pref 8961 ") {
		t.Fatalf("stale route view: %v %v %v", p, k.routes, e)
	}
	if e := cleanupTun0(k.dir); e != nil || len(k.routes) != 3 || !strings.Contains(k.routes[2], "iif wlan2") {
		t.Fatalf("cleanup reaped foreign rule: %v %v", k.routes, e)
	}
}

func TestTun0MissingSnapshots(t *testing.T) {
	for _, mode := range []string{"rule empty", "rule malformed", "mangle incomplete", "mangle denied"} {
		t.Run(mode, func(t *testing.T) {
			k := newTun0Fixture(t)
			switch mode {
			case "rule empty":
				k.routes = nil
			case "rule malformed":
				k.routes = []string{"warning: interrupted"}
			case "mangle incomplete":
				v6ExecTun0IptCmdFn = func(...string) (string, error) { return "-P PREROUTING ACCEPT", nil }
			case "mangle denied":
				v6ExecTun0IptCmdFn = func(...string) (string, error) { return "", syscall.EACCES }
			}
			p, e := k.run(true)
			if e == nil || !p.LoopRiskDetected || len(k.writes) > 0 || strings.HasPrefix(mode, "rule") && p.IPRulesKnown {
				t.Fatalf("incomplete view treated as valid: %v %v %v", p, e, k.writes)
			}
		})
	}
}

func TestTun0CleanupAPIRequiresBothReceipts(t *testing.T) {
	for _, tt := range []struct {
		name, receipt             string
		rc                        int
		marker, drop, ok, pending bool
	}{
		{"daemon verified", "HNC_TUN0=daemon_pending", 0, true, false, true, false},
		{"shell error", "HNC_TUN0=daemon_pending", 1, true, false, false, false},
		{"false ack", "HNC_TUN0=daemon_pending", 0, true, true, false, true},
		{"missing marker", "HNC_TUN0=daemon_pending", 0, false, false, false, true},
		{"legacy receipt", "HNC_CLEANUP=verified", 0, false, false, false, true},
		{"conflicting receipt", "HNC_CLEANUP=verified", 0, true, false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			k := newTun0Fixture(t)
			if _, e := k.run(true); e != nil {
				t.Fatal(e)
			}
			if e := os.Mkdir(filepath.Join(k.dir, "bin"), 0700); e != nil {
				t.Fatal(e)
			}
			script := "[ \"$1\" = rules ] && [ \"$2\" = --daemon ] || exit 5\numask 077\n"
			if tt.marker {
				script += "echo pending > \"$HNC_DIR/run/tun0_cleanup.pending\"\n"
			}
			script += "echo " + tt.receipt + "\nexit " + strconv.Itoa(tt.rc) + "\n"
			if e := os.WriteFile(filepath.Join(k.dir, "bin", "cleanup.sh"), []byte(script), 0700); e != nil {
				t.Fatal(e)
			}
			if tt.drop {
				k.fault = func(line string) (bool, error) { return strings.Contains(line, "rule del"), nil }
			}
			r := actionCleanupRules(k.dir)
			if r.OK != tt.ok || tun0Pending(k.dir) != tt.pending || tt.ok && (r.Status != actionStatusVerified || r.Steps["cleanup"] != actionStepVerified) || !tt.ok && (r.Status != actionStatusPartial || r.Steps["cleanup"] != actionStepFailed) {
				t.Fatalf("inconsistent response %+v, pending=%v writes=%v", r, tun0Pending(k.dir), k.writes)
			}
			if tt.pending {
				k.fault = nil
				if _, e := k.run(false); e != nil || tun0Pending(k.dir) {
					t.Fatalf("retry pending cleanup: %v", e)
				}
			}
			if len(k.routes) != 2 || len(k.chains) > 0 || len(k.hooks) > 0 {
				t.Fatalf("leftovers: %s %v", k.snapshot(), k.routes)
			}
		})
	}
}

func TestTun0ChangedGuardDuringTeardown(t *testing.T) {
	k := newTun0Fixture(t)
	k.routes = append(k.routes, "8958: from all to 192.168.43.0/24 lookup main")
	if _, e := k.run(true); e != nil {
		t.Fatal(e)
	}
	k.writes = nil
	k.fault = func(line string) (bool, error) {
		if strings.Contains(line, "-X HNC_TUN_GUARD") {
			k.chains[v6Tun0LocalChainName] = []string{"-A HNC_TUN_LOCAL -i wlan2 -d 192.168.43.2/32 -j ACCEPT"}
		}
		return false, nil
	}
	if e := cleanupTun0(k.dir); e == nil || !tun0Pending(k.dir) || !slices.Contains(k.hooks, "-A PREROUTING -j HNC_TUN_LOCAL") {
		t.Fatalf("changed owner lost its hook: %v %s %v", k.writes, k.snapshot(), e)
	}
	// 即便整轮失败，也不能在重启后根据已删除的空链台账认领一个新建的同名空链。
	s, e := loadTun0Claims(k.dir)
	if e != nil {
		t.Fatal(e)
	}
	if _, still := s.Chains[v6Tun0GuardChainName]; still {
		t.Fatalf("already removed guard still claimed: %+v", s.Chains)
	}
}

func TestTun0SnapshotDuplicatePriority(t *testing.T) {
	k := newTun0Fixture(t)
	if _, e := k.run(true); e != nil {
		t.Fatal(e)
	}
	k.routes = append(k.routes, "8960: from all fwmark 0xc9 lookup 201")
	p := analyzeMultiInterfacesWithLiveRules(v6CollectProbeInputsFn(k.dir), "wlan2").Tun0Guard
	verifyTun0Snapshot(k.dir, &p, k.routes)
	if !p.LoopRiskDetected {
		t.Fatalf("ambiguous ownership presented as healthy: %v", p)
	}
}

func TestTun0FailedInterfaceProbePreservesState(t *testing.T) {
	k := newTun0Fixture(t)
	if _, e := k.run(true); e != nil {
		t.Fatal(e)
	}
	k.writes = nil
	v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput { return nil }
	if p, e := k.run(false); e == nil || !p.LoopRiskDetected || len(k.writes) > 0 || len(k.chains) != 2 || len(k.routes) != 3 {
		t.Fatalf("failed observation caused teardown: %v %v %v", k.writes, p, e)
	}
}

func TestTun0DuplicateLedgerKeysRejected(t *testing.T) {
	k := newTun0Fixture(t)
	if _, e := k.run(true); e != nil {
		t.Fatal(e)
	}
	k.writes = nil
	ledger := filepath.Join(k.dir, "run", tun0OwnershipName)
	raw, e := os.ReadFile(ledger)
	if e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(ledger, append([]byte("{\"Chains\":{},"), raw[1:]...), 0600); e != nil {
		t.Fatal(e)
	}
	if e := cleanupTun0(k.dir); e == nil || len(k.writes) != 0 {
		t.Fatalf("ambiguous ledger trusted: %v %v", k.writes, e)
	}
}

func TestTun0APIAndSharedSnapshotAgree(t *testing.T) {
	k := newTun0Fixture(t)
	if _, e := k.run(true); e != nil {
		t.Fatal(e)
	}
	server := &server{hncDir: k.dir}
	// 注入测试拓扑，禁用宿主接口探测。
	live := v6LiveInterfacesFn
	v6LiveInterfacesFn = func() ([]net.Interface, error) { return nil, syscall.EPERM }
	t.Cleanup(func() { v6LiveInterfacesFn = live })
	probe := func(wantRisk bool) {
		t.Helper()
		n := globalV6MultiIface.tun0GuardChecks.Load()
		rec := httptest.NewRecorder()
		server.apiV6MultiIface(rec, httptest.NewRequest("GET", "/api/v6/multi_iface", nil))
		var got struct{ Snapshot V6MultiIfaceSnapshot }
		if e := json.Unmarshal(rec.Body.Bytes(), &got); e != nil {
			t.Fatal(e)
		}
		globalV6MultiIface.mu.RLock()
		shared := globalV6MultiIface.lastSnap
		globalV6MultiIface.mu.RUnlock()
		if rec.Code != 200 || !got.Snapshot.Tun0Guard.VPNActive || got.Snapshot.Tun0Guard.LoopRiskDetected != wantRisk || shared.Tun0Guard.LoopRiskDetected != wantRisk || globalV6MultiIface.tun0GuardChecks.Load() != n+1 {
			t.Fatalf("snapshot divergence or duplicate planning. status %d expected risk=%v shared=%v response=%s", rec.Code, wantRisk, shared.Tun0Guard, rec.Body.String())
		}
	}
	probe(false)
	k.hooks = k.hooks[:1]
	probe(true)
	if err := cleanupTun0(k.dir); err != nil {
		t.Fatal(err)
	}
	if globalV6MultiIface.lastSnap.UpdatedAt != 0 {
		t.Fatal("cached an obsolete snapshot after cleanup")
	}
}

func TestTun0LateObservationCannotReplaceNewerState(t *testing.T) {
	k := newTun0Fixture(t)
	k.active = true
	older, _ := analyzeMultiInterfacesWithLiveRulesDetail(v6CollectProbeInputsFn(k.dir), "wlan2")
	if !older.Tun0Guard.LoopRiskDetected || globalV6MultiIface.lastSnap.UpdatedAt != 0 {
		t.Fatalf("unverified initial snapshot leaked: %+v", globalV6MultiIface.lastSnap)
	}
	if _, e := k.run(true); e != nil {
		t.Fatal(e)
	}
	publishV6Snapshot(older, false)
	if !globalV6MultiIface.lastSnap.Tun0Guard.VPNActive || globalV6MultiIface.lastSnap.Tun0Guard.LoopRiskDetected {
		t.Fatalf("outdated request replaced installed guard: %+v", globalV6MultiIface.lastSnap)
	}
	if e := cleanupTun0(k.dir); e != nil {
		t.Fatal(e)
	}
	publishV6Snapshot(older, false)
	if globalV6MultiIface.lastSnap.UpdatedAt != 0 {
		t.Fatal("outdated request replaced invalidation")
	}
}

// 复用策略与硬件分级夹具，故意保留过期 ACTIVE:wlan2。
// 设备表确认为空时，API 必须返回 []，WebUI 才能移除上一轮的整形目标。
func TestV6MultiIfaceConfirmedEmptyAndUnknown(t *testing.T) {
	dir := tierActivityFixture(t)
	k := newTun0Fixture(t)
	k.dir = dir
	srv := &server{hncDir: dir}
	probes := 0
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(name string) (int, error) { return 11, nil }
		h.probeKernel = func(int) (bool, bool, bool) { probes++; return true, true, true }
		h.offloadValidUntil = func(string, string) time.Time { return time.Now().Add(offloadSampleTTL) }
		h.clsactPinnedReady = func(string, string) bool { return true }
	})
	defer WaitDataplaneTierRefreshIdle()
	actual := v6CollectProbeInputsFn
	for _, tt := range []struct {
		name   string
		inputs []V6IfaceProbeInput
		want   string
	}{
		{"empty", []V6IfaceProbeInput{}, "[]"},
		{"down", []V6IfaceProbeInput{{Name: "wlan2", OperUp: false, IPv4CIDRs: []string{"192.168.43.1/24"}}}, "[]"},
		{"sta", []V6IfaceProbeInput{{Name: "wlan2", IsDefaultWAN: true, OperUp: true, IPv4CIDRs: []string{"192.168.43.1/24"}}}, "[]"},
		{"unavailable", nil, "null"},
	} {
		v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput { return tt.inputs }
		rec := httptest.NewRecorder()
		srv.apiV6MultiIface(rec, httptest.NewRequest("GET", "/api/v6/multi_iface", nil))
		var view struct{ Snapshot map[string]json.RawMessage }
		if e := json.Unmarshal(rec.Body.Bytes(), &view); e != nil {
			t.Fatal(e)
		}
		if string(view.Snapshot["shape_targets"]) != tt.want || string(view.Snapshot["managed_downstreams"]) != tt.want || string(view.Snapshot["primary_downstream"]) != "\"\"" {
			t.Errorf("stale or ambiguous %s response: %s", tt.name, rec.Body.String())
		}
		snap, err := srv.ReconcileMultiDownstreamV6()
		WaitDataplaneTierRefreshIdle()
		if (err != nil) != (tt.inputs == nil) || snap.PrimaryDownstream != "" || probes != 0 {
			t.Errorf("stale %s target used by tier probe: %q probes=%d err=%v", tt.name, snap.PrimaryDownstream, probes, err)
		}
	}
	v6CollectProbeInputsFn = actual
	snap, e := srv.ReconcileMultiDownstreamV6()
	WaitDataplaneTierRefreshIdle()
	if e != nil || snap.PrimaryDownstream != "wlan2" || !slices.Equal(snap.ShapeTargets, []string{"wlan2"}) || probes != 1 || CurrentDataplaneTierStatus().ProbeStale {
		t.Fatalf("confirmed return did not refresh tier: %v %d %v", snap, probes, e)
	}
	v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput { return []V6IfaceProbeInput{} }
	if _, e := srv.ReconcileMultiDownstreamV6(); e != nil {
		t.Fatal(e)
	}
	WaitDataplaneTierRefreshIdle()
	if st := CurrentDataplaneTierStatus(); !st.ProbeStale || st.OffloadControlled || probes != 1 {
		t.Fatalf("retained stale tier or reprobed retired target: %+v count=%d", st, probes)
	}
}

//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 只模拟 xtables 的命令边界。表中保留无关规则，恢复命令可以部分接受、
// 全部接受但丢写、仅缺一个协议栈、错过后续接口变化。覆盖命令与实际表不一致。
type fwLab struct {
	tables map[string]string
	calls  []string
	mode   string
}

func installFWLab(t *testing.T) *fwLab {
	t.Helper()
	w := &fwLab{tables: map[string]string{}}
	for _, bin := range []string{"iptables", "ip6tables"} {
		w.tables[bin+" mangle"] = "-P FORWARD ACCEPT\n-P POSTROUTING ACCEPT\n-N HNC_MARK\n-N HNC_STATS\n-N HNC_SAVE\n-N HNC_AL_FOREIGN\n-A FORWARD -j HNC_MARK\n-A FORWARD -j HNC_STATS\n-A POSTROUTING -j HNC_SAVE\n"
		w.tables[bin+" filter"] = "-P FORWARD ACCEPT\n-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n"
	}
	resolve, run, restore := v6ResolveRestoreBinFn, nativeIptCmdRunner, nativePipeRestoreExecFn
	t.Cleanup(func() {
		v6ResolveRestoreBinFn, nativeIptCmdRunner, nativePipeRestoreExecFn = resolve, run, restore
	})
	v6ResolveRestoreBinFn = func(name string) string {
		if w.mode == "missing-v6" && strings.HasPrefix(name, "ip6") {
			return ""
		}
		return name
	}
	nativeIptCmdRunner = w.run
	nativePipeRestoreExecFn = w.apply
	return w
}
func (w *fwLab) run(bin string, args ...string) (string, error) {
	bin = filepath.Base(bin)
	for len(args) > 0 && args[0] != "-t" {
		args = args[1:]
	}
	if len(args) < 3 {
		return "", errors.New("empty command")
	}
	key := bin + " " + args[1]
	cmd := args[2:]
	w.calls = append(w.calls, key+" "+strings.Join(cmd, " "))
	rows, ok := w.tables[key]
	if !ok {
		return "", errors.New("bad table")
	}
	switch cmd[0] {
	case "-S":
		if w.mode == "unreadable" && key == "iptables filter" {
			return "", errors.New("permission denied")
		}
		return rows, nil
	case "-C":
		if cmd[1] == "HNC_STATS" {
			return "", nil
		}
		if strings.Contains(rows, "-A "+strings.Join(cmd[1:], " ")+"\n") {
			return "", nil
		}
	case "-I":
		pos, err := strconv.Atoi(cmd[2])
		if err != nil || pos < 1 {
			return "", errors.New("bad position")
		}
		lines := strings.Split(strings.TrimSpace(rows), "\n")
		insertAt := len(lines)
		for i, s := range lines {
			if strings.HasPrefix(s, "-A "+cmd[1]+" ") {
				pos--
				if pos == 0 {
					insertAt = i
					break
				}
			}
		}
		if pos > 1 {
			return "", errors.New("bad position")
		}
		lines = append(lines, "")
		copy(lines[insertAt+1:], lines[insertAt:])
		lines[insertAt] = "-A " + cmd[1] + " " + strings.Join(cmd[3:], " ")
		w.tables[key] = strings.Join(lines, "\n") + "\n"
		return "", nil
	case "-D":
		old := "-A " + strings.Join(cmd[1:], " ") + "\n"
		if !strings.Contains(rows, old) {
			return "", errors.New("missing hook")
		}
		w.tables[key] = strings.Replace(rows, old, "", 1)
		return "", nil
	case "-F", "-X":
		if w.mode == "failed-cleanup" && cmd[1] == "HNC_AL_C1" {
			return "", errors.New("busy")
		}
		if !strings.Contains(rows, "-N "+cmd[1]+"\n") {
			return "", errors.New("unknown chain")
		}
		var kept []string
		for _, line := range strings.Split(rows, "\n") {
			if cmd[0] == "-F" && strings.HasPrefix(line, "-A "+cmd[1]+" ") || cmd[0] == "-X" && line == "-N "+cmd[1] {
				continue
			}
			kept = append(kept, line)
		}
		w.tables[key] = strings.Join(kept, "\n")
		return "", nil
	}
	return "", errors.New("unhandled " + strings.Join(cmd, " "))
}
func (w *fwLab) apply(bin string, _ []string, b []byte, _ time.Duration) error {
	bin = strings.TrimSuffix(filepath.Base(bin), "-restore")
	w.calls = append(w.calls, bin+" restore")
	for _, part := range splitRestorePayloadByTable(b) {
		lines := strings.Split(strings.TrimSpace(string(part)), "\n")
		key := bin + " " + strings.TrimPrefix(lines[0], "*")
		if w.mode == "v4-filter" && key == "iptables filter" || w.mode == "v6-mark" && key == "ip6tables mangle" {
			return errors.New("denied")
		}
		if w.mode == "silent" && key == "iptables mangle" {
			continue
		}
		table := w.tables[key]
		for _, line := range lines {
			if strings.HasPrefix(line, ":") {
				name := strings.Fields(line)[0][1:]
				if !strings.Contains(table, "-N "+name+"\n") {
					table += "-N " + name + "\n"
				}
				var keep []string
				for _, before := range strings.Split(table, "\n") {
					if !strings.HasPrefix(before, "-A "+name+" ") {
						keep = append(keep, before)
					}
				}
				table = strings.Join(keep, "\n")
			} else if strings.HasPrefix(line, "-A ") {
				table += line + "\n"
			}
		}
		if w.mode == "lost-hook" && key == "ip6tables filter" {
			table = strings.ReplaceAll(table, "-A FORWARD -j HNC_CTRL\n", "")
		}
		w.tables[key] = table
	}
	return nil
}

func TestFullRestoreFirewallEvidence(t *testing.T) {
	for _, mode := range []string{"v4-filter", "v6-mark", "silent", "missing-v6", "lost-hook", "unreadable", "failed-cleanup", "external-reference", "prefix", "conditional", "duplicate", "broken-config", "ambiguous-slot", "ok"} {
		t.Run(mode, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "ap0")
			probe := v6CollectProbeInputsFn
			t.Cleanup(func() { v6CollectProbeInputsFn = probe })
			v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput {
				return []V6IfaceProbeInput{{Name: "ap0", Ifindex: 99, OperUp: true, IPv4CIDRs: []string{"192.168.43.1/24"}}}
			}
			config := `{"devices":{"aa:bb:cc:dd:ee:11":{"limit_enabled":true,"mark_id":2,"down_mbps":20,"up_mbps":0}},"blacklist":["aa:bb:cc:dd:ee:11"]}`
			if mode == "ambiguous-slot" {
				config = strings.Replace(config, `"devices":{`, `"devices":{"aa:bb:cc:dd:ee:22":{"mark_id":2},`, 1)
			}
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), config)
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"aa:bb:cc:dd:ee:11":{"ip":"192.168.43.21","online":true}}`)
			if mode == "broken-config" {
				writeFileT(t, filepath.Join(dir, "data", "app_limits.json"), "{")
			}
			s := &server{hncDir: dir}
			newMockPoliceKernel(t)
			installLimitRestoreKernel(t, s)
			w := installFWLab(t)
			w.mode = mode
			key := "iptables mangle"
			switch mode {
			case "failed-cleanup", "external-reference":
				w.tables[key] += "-N HNC_AL_C1\n"
				if mode == "external-reference" {
					w.tables[key] += "-A HNC_AL_FOREIGN -j HNC_AL_C1\n"
				}
			case "prefix":
				w.tables[key] = strings.ReplaceAll(w.tables[key], "HNC_MARK", "HNC_MARK_OTHER")
			case "conditional":
				w.tables[key] = strings.ReplaceAll(w.tables[key], "FORWARD -j HNC_MARK", "FORWARD -p tcp -j HNC_MARK")
			case "duplicate":
				w.tables[key] += "-A FORWARD -j HNC_MARK\n"
			}
			rep, err := s.NativeFullRestoreV6()
			commands := strings.Join(w.calls, "\n")
			if strings.Contains(commands, "-F HNC_AL_FOREIGN") || strings.Contains(commands, "-X HNC_AL_FOREIGN") {
				t.Error("modified unrelated chain")
			}
			if mode == "ok" {
				if err != nil || !rep.Complete || rep.DevicesRestored != 1 || !rep.FirewallUpdated {
					t.Fatalf("restore=%+v %v\n%s", rep, err, commands)
				}
				for _, bin := range []string{"iptables", "ip6tables"} {
					if !strings.Contains(w.tables[bin+" filter"], "-j DROP") || !strings.Contains(w.tables[bin+" mangle"], "--set-xmark") {
						t.Errorf("lost %s rules", bin)
					}
				}
				return
			}
			if err == nil || rep.Complete || rep.FirewallUpdated || rep.DevicesRestored != 0 || len(rep.Warnings) == 0 {
				t.Errorf("false success complete=%t fw=%t count=%d err=%v", rep.Complete, rep.FirewallUpdated, rep.DevicesRestored, err)
			}
			if _, e := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); e != nil {
				t.Errorf("missing retry %v", e)
			}
			switch mode {
			case "broken-config", "prefix", "unreadable", "ambiguous-slot", "external-reference", "conditional", "duplicate", "missing-v6":
				for _, call := range w.calls {
					if !strings.HasSuffix(call, " -S") {
						t.Errorf("mutation before ownership check: %s", call)
						break
					}
				}
			}
		})
	}
}

func TestFirewallReadbackAppBoundaries(t *testing.T) {
	w := installFWLab(t)
	mac := oldLeaseMAC
	cfg := []V6AppLimitSlotAssignment{
		{Slot: 1, MAC: mac, IPv4Targets: []string{"203.0.113.1", "1.2.3.4\n-A FORWARD -j ACCEPT", "invalid"}, IPv6Targets: []string{"2001:db8::1", "::1", "fe80::1"}},
		{Slot: 2, MAC: "invalid\n-A FORWARD", IPv4Targets: []string{"203.0.113.2"}},
		{Slot: 0, MAC: mac, IPv6Targets: []string{"2001:db8::3"}},
	}
	a, b := BuildAppLimitFirewallPayloads(cfg, map[string]string{mac: oldLeaseIP}, map[string][]string{mac: {"fd42::5"}})
	if strings.Contains(string(a), "ACCEPT") || strings.Contains(string(a), "203.0.113.2") || strings.Contains(string(b), "fe80") || strings.Contains(string(b), "2001:db8::3") {
		t.Fatal("invalid selector included")
	}
	d4, d6 := renderDeviceFirewall(t.TempDir(), nil, []fwDevSnapshot{{mac, oldLeaseIP, 0}}, map[string][]string{mac: {"fd42::5"}}, false)
	w.tables["iptables mangle"] += "-N HNC_AL_C1\n-N HNC_AL_C01\n-N HNC_AL_C100\n-N HNC_APP_LIMIT\n-A FORWARD -j HNC_APP_LIMIT\n-A HNC_APP_LIMIT -j HNC_AL_C1\n"
	for twice := 0; twice < 2; twice++ {
		ff, e := prepareFirewallFamilies(d4, d6, a, b, true)
		if e != nil {
			t.Fatal(e)
		}
		for _, f := range ff {
			if e = f.apply(); e != nil {
				t.Fatalf("apply %v\n%s", e, strings.Join(w.calls, "\n"))
			}
			if e = f.verify(); e != nil {
				t.Fatal(e)
			}
		}
	}
	key := "iptables mangle"
	for _, name := range []string{"HNC_AL_C01", "HNC_AL_C100", "HNC_AL_FOREIGN"} {
		if !strings.Contains(w.tables[key], "-N "+name+"\n") {
			t.Errorf("foreign chain %s was removed", name)
		}
	}
	if strings.Contains(w.tables[key], "-N HNC_AL_C1\n") || strings.Contains(w.tables[key], "-N HNC_APP_LIMIT\n") {
		t.Fatal("retained old chain")
	}
	ff, e := prepareFirewallFamilies(d4, d6, nil, nil, true)
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range ff {
		if e = f.apply(); e != nil {
			t.Fatal(e)
		}
		if e = f.verify(); e != nil {
			t.Fatal(e)
		}
	}
	if strings.Contains(w.tables[key], "HNC_APP_LIMIT_UP") || strings.Contains(w.tables["ip6tables filter"], "HNC_QUIC_APPLIM") {
		t.Fatal("active app hook after clear")
	}
}

func TestFirewallReadbackActualForms(t *testing.T) {
	for _, tc := range []struct {
		want, got string
		ok        bool
	}{
		{"-m mac --mac-source aa:bb:cc:dd:ee:01 -p udp --dport 443 -j DROP", "-p udp -m mac --mac-source AA:BB:CC:DD:EE:01 -m udp --dport 443 -j DROP", true},
		{"-s 192.0.2.1/32 -j MARK --set-xmark 0x00820000/0x00ff0000", "-s 192.0.2.1 -j MARK --set-xmark 0x820000/0xff0000", true},
		{"-s 192.0.2.1/32 -j DROP", "-s 192.0.2.1/24 -j DROP", false},
		{"-s 192.0.2.1/32 -j DROP", "-s 192.0.2.1 -m comment --comment other -j DROP", false},
		{"-m mark ! --mark 0x0/0x00010000 -j CONNMARK --save-mark --nfmask 0x10000 --ctmask 0x10000", "-m mark ! --mark 0x0/0x10000 -j CONNMARK --save-mark --mask 0x10000", true},
		{"-m mark ! --mark 0x0/0x00010000 -j DROP", "-m mark --mark 0x0/0x10000 -j DROP", false},
		{"-d 2001:db8:0:0::1/128 -p tcp -j REJECT --reject-with tcp-reset", "-d 2001:db8::1/128 -p tcp -j DROP", true},
		{"-d 2001:db8::1/128 -p tcp -j DROP", "-d 2001:db8::1 -p tcp -j REJECT --reject-with tcp-reset", false},
		{"-d 2001:db8::1/128 -p tcp -j REJECT --reject-with tcp-reset", "-d 2001:db8::1/128 -p tcp -j REJECT", false},
		{"-d 2001:db8::1/128 -p tcp -j REJECT --reject-with tcp-reset", "-d 2001:db8::1/128 -p tcp -j ACCEPT", false},
	} {
		payload := []byte("*filter\n:HNC_CTRL - [0:0]\n-A HNC_CTRL " + tc.want + "\nCOMMIT\n")
		img, e := fwParseImage("filter", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL "+tc.got+"\n")
		if e != nil {
			t.Fatal(e)
		}
		if e := img.verifyPayload(payload); (e == nil) != tc.ok {
			t.Errorf("row=%+v got %v", tc, e)
		}
	}
}

func TestFirewallReadbackRestoreSources(t *testing.T) {
	dir := t.TempDir()
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{}}`)
	flat := filepath.Join(dir, "data", "app_limits.flat")
	writeFileT(t, flat, oldLeaseMAC+" app 8\n"+newLeaseMAC+" app 12\n")
	root, file, macs, e := readRestoreInputs(dir)
	if e != nil || len(file.Items) != 2 || len(macs) != 2 {
		t.Fatalf("legacy input not restored: %v %+v", e, root)
	}
	mids := map[string]int{}
	for _, mac := range []string{oldLeaseMAC, newLeaseMAC} {
		dm, _, err := inspectDeviceSlots(root, mac)
		if err != nil || anyToRuleBool(dm["limit_enabled"]) {
			t.Fatalf("bad slot %v %+v", err, dm)
		}
		mids[mac] = anyToRuleInt(dm["mark_id"])
	}
	if mids[oldLeaseMAC] == mids[newLeaseMAC] {
		t.Fatal(mids)
	}
	srv := newServer(dir)
	active, pending, e := srv.restoreActiveAppLimits(file, mids, map[string]string{newLeaseMAC: oldLeaseIP}, nil)
	if len(active) != 0 || pending != 2 || e != nil {
		t.Fatalf("missing targets reported active: %+v pending=%d %v", active, pending, e)
	}
	writeFileT(t, filepath.Join(dir, "data", "app_limits.json"), `{"version":1,"items":[]}`)
	if _, _, _, e = readRestoreInputs(dir); e == nil {
		t.Fatal("divergent snapshots accepted")
	}
	writeFileT(t, flat, "")
	writeFileT(t, filepath.Join(dir, "data", "app_limits.json"), `{"version":2,"items":[]}`)
	if _, _, _, e = readRestoreInputs(dir); e == nil {
		t.Fatal("unknown schema accepted")
	}
}

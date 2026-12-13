//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// 记录 tc 参数并从假内核独立读回，允许注入拒绝、假 ACK、缺失协议和同优先级冲突。
// 所有命令、Netlink 查询与接口查询均在本进程内截获。
type mockPoliceKernel struct {
	filters []tcIngressFilter
	calls   []string
	result  func(string) (bool, error)
	dumpErr error
}

func newMockPoliceKernel(t *testing.T) *mockPoliceKernel {
	t.Helper()
	k := new(mockPoliceKernel)
	res, read := nlResolveIfaceIndexFn, nlReadIngressFiltersFn
	lookup, show, collect, exec := nativeResolveSystemBinFn, nativeTCQdiscShowFn, nativeCollectDevIPv6Fn, nativeTCExecFn
	t.Cleanup(func() {
		nlResolveIfaceIndexFn, nlReadIngressFiltersFn = res, read
		nativeResolveSystemBinFn, nativeTCQdiscShowFn, nativeCollectDevIPv6Fn, nativeTCExecFn = lookup, show, collect, exec
	})
	nlResolveIfaceIndexFn = func(iface string) (int, error) {
		switch iface {
		case "wlan2", "ap0":
			return 99, nil
		}
		return 0, errors.New("interface not found")
	}
	nlReadIngressFiltersFn = func(int) ([]tcIngressFilter, error) { return append([]tcIngressFilter(nil), k.filters...), k.dumpErr }
	nativeResolveSystemBinFn = func(_ string) string { return "/mock/tc" }
	nativeTCQdiscShowFn = func(_, _ string) string { return "qdisc ingress ffff: parent ffff:fff1" }
	nativeCollectDevIPv6Fn = func(_, _, _ string) []string { return nil }
	nativeTCExecFn = k.run
	return k
}

func (k *mockPoliceKernel) run(_ string, args ...string) error {
	cmd := strings.Join(args, " ")
	k.calls = append(k.calls, cmd)
	if k.result != nil {
		if handled, err := k.result(cmd); handled {
			return err
		}
	}
	if !strings.HasPrefix(cmd, "filter ") {
		return nil
	}
	get := func(field string) string {
		for i, key := range args {
			if field == key && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	prio, _ := strconv.Atoi(get("prio"))
	proto := map[string]uint16{"ip": rtnlEthPIP, "ipv6": rtnlEthPIPv6, "all": rtnlEthPAll}[get("protocol")]
	if args[1] == "del" {
		keep := k.filters[:0]
		for _, f := range k.filters {
			if (proto != rtnlEthPAll && proto != f.protocol) || int(f.priority) != prio {
				keep = append(keep, f)
			}
		}
		k.filters = keep
		return nil
	}
	f := tcIngressFilter{priority: uint16(prio), protocol: proto, police: true, drop: true, kind: "u32"}
	f.source, _, _ = strings.Cut(get("src"), "/")
	rate, _ := strconv.ParseUint(strings.TrimSuffix(get("rate"), "kbit"), 10, 64)
	f.rate = rate * 125
	if s := get("handle"); s != "" {
		v, m, _ := strings.Cut(s, "/")
		val, _ := strconv.ParseUint(v, 0, 32)
		mask, _ := strconv.ParseUint(m, 0, 32)
		f.kind, f.handle, f.markMask = "fw", uint32(val), uint32(mask)
	}
	k.filters = append(k.filters, f)
	return nil
}

func (k *mockPoliceKernel) apply(dir string) error {
	return applyNativeIngressPolice(dir, "wlan2", 2, "aa:bb:cc:dd:ee:02", "192.168.43.20", 1250000, 0x820000, 0xff0000)
}

func TestLimitPoliceRequiresDeviceAndFamilyReadback(t *testing.T) {
	for _, challenge := range []string{"v6-only", "fw-without-mark", "ignore-add", "wrong-ip", "wrong-rate", "no-drop", "read-error", "delete-rejected", "ignore-delete", "foreign-pref"} {
		t.Run(challenge, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			k := newMockPoliceKernel(t)
			switch challenge {
			case "read-error":
				k.dumpErr = errors.New("dump interrupted")
			case "delete-rejected", "ignore-delete":
				k.filters = []tcIngressFilter{{priority: 6302, kind: "fw", protocol: rtnlEthPIP, police: true, drop: true, rate: 78000, handle: 0x820000, markMask: 0xff0000}}
			case "foreign-pref":
				k.filters = []tcIngressFilter{{priority: 302, kind: "flower", protocol: rtnlEthPIP}}
			}
			k.result = func(cmd string) (bool, error) {
				switch challenge {
				case "v6-only":
					if strings.Contains(cmd, "filter add") && strings.Contains(cmd, "protocol ip ") {
						return true, errors.New("IPv4 disabled")
					}
				case "fw-without-mark":
					if strings.Contains(cmd, "u32") {
						return true, errors.New("u32 disabled")
					}
				case "ignore-add":
					if strings.Contains(cmd, "filter add") {
						return true, nil
					}
				case "ignore-delete":
					if strings.Contains(cmd, "filter del") {
						return true, nil
					}
				case "delete-rejected":
					if strings.Contains(cmd, "filter del") {
						return true, errors.New("permission denied")
					}
				}
				return false, nil
			}
			if challenge == "wrong-ip" || challenge == "wrong-rate" || challenge == "no-drop" {
				read := nlReadIngressFiltersFn
				nlReadIngressFiltersFn = func(idx int) ([]tcIngressFilter, error) {
					filters, err := read(idx)
					for i := range filters {
						switch challenge {
						case "wrong-ip":
							filters[i].source = "192.168.43.21"
						case "wrong-rate":
							filters[i].rate /= 2
						case "no-drop":
							filters[i].drop = false
						}
					}
					return filters, err
				}
			}
			if err := k.apply(dir); err == nil {
				t.Fatalf("unsafe success: %s", strings.Join(k.calls, "\n"))
			}
			if (challenge == "read-error" || challenge == "foreign-pref") && len(k.calls) != 0 {
				t.Fatalf("mutated before ownership verified: %v", k.calls)
			}
			if (challenge == "delete-rejected" || challenge == "ignore-delete") && strings.Contains(strings.Join(k.calls, "\n"), "filter add") {
				t.Errorf("new filters after failed cleanup: %v", k.calls)
			}
		})
	}
}

func TestLimitPoliceOwnsOnlyRecordedFilters(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	k := newMockPoliceKernel(t)
	k.filters = []tcIngressFilter{{priority: 303, kind: "u32", protocol: rtnlEthPIP, police: true, drop: true, source: "192.168.43.21", rate: 18000}}
	k.result = func(cmd string) (bool, error) {
		if strings.Contains(cmd, " fw police") {
			return true, errors.New("fw unsupported")
		}
		return false, nil
	}
	if err := k.apply(dir); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "run", "tc_police_wlan2.99.2")
	if data, err := os.ReadFile(marker); err != nil || string(data) != "302 ip u32\n" {
		t.Fatalf("marker=%q err=%v", data, err)
	}
	if err := k.apply(dir); err != nil {
		t.Fatal(err)
	}
	if len(k.filters) != 2 || k.filters[0].priority != 303 {
		t.Fatalf("other client lost or duplicate: %+v", k.filters)
	}
	for _, cmd := range k.calls {
		if strings.Contains(cmd, "filter del") && !strings.HasSuffix(cmd, "protocol ip prio 302") {
			t.Fatalf("unowned removal %s", cmd)
		}
	}
}

// 旧版命令序列测试在具备真实冲突与残留的替身上运行。单独补齐读回，不改变原有断言。
func installCompatPoliceFixture(t *testing.T, legacy bool) func(string, ...string) error {
	t.Helper()
	k := newMockPoliceKernel(t)
	if legacy {
		k.filters = []tcIngressFilter{{priority: 1, protocol: rtnlEthPAll, kind: "bpf", hncBPF: true}}
		for _, base := range []uint16{302, 20002} {
			k.filters = append(k.filters,
				tcIngressFilter{priority: base, protocol: rtnlEthPIP, kind: "u32", source: "192.168.43.20", police: true, drop: true, rate: 125000},
				tcIngressFilter{priority: base + 5000, protocol: rtnlEthPIPv6, kind: "u32", source: "2409:8a00:1234::88", police: true, drop: true, rate: 125000},
				tcIngressFilter{priority: base + 6000, protocol: rtnlEthPIP, kind: "fw", handle: 0x820000, markMask: 0xff0000, police: true, drop: true, rate: 125000},
				tcIngressFilter{priority: base + 7000, protocol: rtnlEthPIPv6, kind: "fw", handle: 0x820000, markMask: 0xff0000, police: true, drop: true, rate: 125000})
		}
	}
	return k.run
}

func TestLimitPoliceDualStackInterrupted(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	k := newMockPoliceKernel(t)
	nativeTCQdiscShowFn = func(string, string) string { return "qdisc clsact ffff: parent ffff:fff1" }
	nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{"2001:db8::1", "2001:db8::2"} }
	if err := os.WriteFile(filepath.Join(dir, "run", "clsact.state"), []byte("active\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// 只有状态文件，缺少实际挂载，必须在改动前切换兼容实现。
	if err := k.apply(dir); !errors.Is(err, errLimitPolicePreflight) || len(k.calls) > 0 {
		t.Fatalf("expected safe fallback, err=%v calls=%v", err, k.calls)
	}
	k.filters = []tcIngressFilter{{priority: 1, protocol: rtnlEthPAll, kind: "bpf", hncBPF: true}}
	// 只看到入站过滤器，无法核实出站程序、固定的映射或接口代次。
	for _, id := range []int{0, 100} {
		writeProbeController(t, dir, "wlan2", id)
		if err := k.apply(dir); !errors.Is(err, errLimitPolicePreflight) || len(k.calls) != 0 {
			t.Fatalf("accepted unverified clsact generation %d: %v calls=%v", id, err, k.calls)
		}
	}
	writeProbeController(t, dir, "wlan2", 99)
	k.result = func(cmd string) (bool, error) {
		if strings.Contains(cmd, "2001:db8::2/128") {
			return true, errors.New("permission denied")
		}
		return false, nil
	}
	if err := k.apply(dir); err == nil || errors.Is(err, errLimitPolicePreflight) {
		t.Fatalf("partial IPv6 not recognized: %v", err)
	}
	marker := filepath.Join(dir, "run", "tc_police_wlan2.99.2")
	if b, err := os.ReadFile(marker); err != nil || string(b) != "302 ip u32\n5302 ipv6 u32\n" {
		t.Fatalf("partial evidence: %q %v", b, err)
	}
	k.result = nil
	if err := k.apply(dir); err != nil {
		t.Fatal(err)
	}
	if len(k.filters) != 6 {
		t.Fatalf("expected five police filters plus clsact: %+v", k.filters)
	}
	if err := clearNativeIngressPolice(dir, "wlan2", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) || len(k.filters) != 1 || !k.filters[0].hncBPF {
		t.Fatalf("cleanup failed: %+v %v", k.filters, err)
	}
}

func TestLimitPoliceRefusesUnverifiedDelete(t *testing.T) {
	for _, mode := range []string{"same-pref-non-police", "stale-ifindex", "wrong-mark", "wrong-mask", "false-enoent", "prior-client"} {
		t.Run(mode, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			k := newMockPoliceKernel(t)
			if err := k.apply(dir); err != nil {
				t.Fatal(err)
			}
			k.calls = nil
			switch mode {
			case "same-pref-non-police":
				k.filters = append(k.filters, tcIngressFilter{priority: 302, kind: "u32", protocol: rtnlEthPIP})
			case "stale-ifindex":
				k.filters = k.filters[:1]
				nlResolveIfaceIndexFn = func(string) (int, error) { return 100, nil }
			case "wrong-mark":
				k.filters[1].handle = 0x830000
			case "wrong-mask":
				k.filters[1].markMask = 0xffffffff
			case "false-enoent":
				k.result = func(string) (bool, error) { return true, errors.New("RTNETLINK answers: No such file or directory") }
			case "prior-client":
				k.filters = k.filters[:1]
				if err := os.Remove(filepath.Join(dir, "run", "tc_police_wlan2.99.2")); err != nil {
					t.Fatal(err)
				}
			}
			if err := clearNativeIngressPolice(dir, "wlan2", 2); err == nil {
				t.Fatalf("false successful delete: %q", k.calls)
			}
			if mode != "false-enoent" && len(k.calls) > 0 {
				t.Fatalf("removed before proving ownership: %v", k.calls)
			}
		})
	}
}

// Netlink 返回确实存在的 u32，但仅靠不可信的标记不能认领它。
// 所有文件、命令、表和接口均隔离在测试目录或进程内。
func TestLimitPolice620Marker(t *testing.T) {
	for _, mode := range []string{"link", "dangling", "oversize", "run_link", "foreign_row", "fifo", "whitespace", "valid"} {
		t.Run(mode, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			k := newMockPoliceKernel(t)
			k.filters = []tcIngressFilter{{priority: 302, kind: "u32", protocol: rtnlEthPIP, police: true, drop: true, source: "192.168.43.23", rate: 18000}}
			marker := filepath.Join(dir, "run", "tc_police_wlan2.99.2")
			target := filepath.Join(dir, "other")
			const line = "302 ip u32\n"
			switch mode {
			case "link", "dangling":
				if mode == "link" {
					writeFileT(t, target, line)
				}
				if err := os.Symlink(target, marker); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				writeFileT(t, marker, strings.Repeat(line, 4096/len(line)+1))
			case "run_link":
				if err := os.Rename(filepath.Dir(marker), target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Dir(marker)); err != nil {
					t.Fatal(err)
				}
				writeFileT(t, filepath.Join(target, filepath.Base(marker)), line)
			case "fifo":
				if err := syscall.Mkfifo(marker, 0600); err != nil {
					t.Fatal(err)
				}
			case "whitespace":
				writeFileT(t, marker, " "+line)
			case "foreign_row":
				writeFileT(t, marker, line+"303 ip u32\n")
			case "valid":
				writeFileT(t, marker, line+"5302 ipv6 u32\n")
			}
			err := clearNativeIngressPolice(dir, "wlan2", 2)
			if mode == "valid" {
				if err != nil || len(k.filters) != 0 || len(k.calls) != 1 {
					t.Errorf("有效多行标记未撤回自己的规则 %v %v", err, k.calls)
				}
				return
			}
			if err == nil || len(k.calls) != 0 || len(k.filters) != 1 {
				t.Errorf("不可信标记改变了规则 %v %v", err, k.calls)
			}
			if _, e := os.Lstat(marker); e != nil {
				t.Errorf("未保留现场 %v", e)
			}
			scope, e := devicePoliceScope(dir, "wlan2", 2, 0x820000, 0xff0000)
			if e != nil {
				t.Fatal(e)
			}
			if scope.save(nil) == nil {
				t.Error("清除标记前未复核路径和内容")
			}
		})
	}
}

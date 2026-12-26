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
	nextID  uint32
}

func newMockPoliceKernel(t *testing.T) *mockPoliceKernel {
	t.Helper()
	k := &mockPoliceKernel{nextID: 17}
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
	if ref := get("index"); ref != "" {
		id, err := strconv.ParseUint(ref, 10, 32)
		if err != nil {
			return err
		}
		for _, existing := range k.filters {
			if existing.police && existing.policeIndex == uint32(id) {
				f.policeIndex, f.rate = existing.policeIndex, existing.rate
				break
			}
		}
		if f.policeIndex == 0 {
			return errors.New("unknown police action")
		}
	} else {
		f.policeIndex = k.nextID
		k.nextID++
	}
	if s := get("handle"); s != "" {
		v, m, _ := strings.Cut(s, "/")
		val, _ := strconv.ParseUint(v, 0, 32)
		mask, _ := strconv.ParseUint(m, 0, 32)
		f.kind, f.handle, f.markMask = "fw", uint32(val), uint32(mask)
	}
	k.filters = append(k.filters, f)
	return nil
}

// 按真实优先级选取故障注入目标，不依赖 tc 命令的先后顺序。
func (k *mockPoliceKernel) filterAt(t *testing.T, priority uint16) *tcIngressFilter {
	t.Helper()
	for i := range k.filters {
		if k.filters[i].priority == priority {
			return &k.filters[i]
		}
	}
	t.Fatalf("missing filter %d: %+v", priority, k.filters)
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
	if data, err := os.ReadFile(marker); err != nil || string(data) != "302 ip u32\nindex 17\n" {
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
	if b, err := os.ReadFile(marker); err != nil || string(b) != "302 ip u32\n5302 ipv6 u32\n6302 ip fw\n7302 ipv6 fw\nindex 17\n" {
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
				k.filters = []tcIngressFilter{*k.filterAt(t, 302)}
				nlResolveIfaceIndexFn = func(string) (int, error) { return 100, nil }
			case "wrong-mark":
				k.filterAt(t, 6302).handle = 0x830000
			case "wrong-mask":
				k.filterAt(t, 6302).markMask = 0xffffffff
			case "false-enoent":
				k.result = func(string) (bool, error) { return true, errors.New("RTNETLINK answers: No such file or directory") }
			case "prior-client":
				k.filters = []tcIngressFilter{*k.filterAt(t, 302)}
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
			if scope.save(nil, 0) == nil {
				t.Error("清除标记前未复核路径和内容")
			}
		})
	}
}

func TestLimitPolicePerDeviceBudget(t *testing.T) {
	for _, scenario := range []string{"dual", "ipv6", "split", "foreign"} {
		t.Run(scenario, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			k := newMockPoliceKernel(t)
			nativeTCQdiscShowFn = func(string, string) string { return "qdisc clsact ffff: parent ffff:fff1" }
			nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{"2001:db8::1", "2001:db8::2"} }
			writeFileT(t, filepath.Join(dir, "run", "clsact.state"), "active\n")
			k.filters = []tcIngressFilter{{priority: 1, protocol: rtnlEthPAll, kind: "bpf", hncBPF: true}}
			writeProbeController(t, dir, "wlan2", 99)
			ip := "192.168.43.20"
			want := 5
			if scenario == "ipv6" {
				ip = ""
				want = 4
			}
			if scenario == "split" {
				read := nlReadIngressFiltersFn
				nlReadIngressFiltersFn = func(idx int) ([]tcIngressFilter, error) {
					fs, err := read(idx)
					if len(fs) > 2 {
						fs[2].policeIndex++
					}
					return fs, err
				}
			}
			err := applyNativeIngressPolice(dir, "wlan2", 2, "aa:bb:cc:dd:ee:02", ip, 187500, 0x820000, 0xff0000)
			if scenario == "split" {
				if err == nil {
					t.Fatal("accepted two independent police actions")
				}
				return
			}
			if err != nil || len(k.filters) != want+1 {
				t.Fatalf("install %v: %+v", err, k.filters)
			}
			if scenario == "foreign" {
				outsider := *k.filterAt(t, 5302)
				if outsider.kind != "u32" || outsider.protocol != rtnlEthPIPv6 {
					t.Fatal("missing IPv6 selector for conflict test")
				}
				outsider.source = "2001:db8::99"
				outsider.policeIndex = 50
				k.filters = append(k.filters, outsider)
				k.calls = nil
				if err := clearNativeIngressPolice(dir, "wlan2", 2); err == nil || len(k.calls) != 0 {
					t.Fatalf("deleted shared priority: %v %v", err, k.calls)
				}
				return
			}
			for _, f := range k.filters[1:] {
				if f.policeIndex != 17 || f.rate != 187500 {
					t.Fatalf("separate budget: %+v", k.filters)
				}
			}
			nativeCollectDevIPv6Fn = func(string, string, string) []string { return nil }
			if err := applyNativeIngressPolice(dir, "wlan2", 3, "aa:bb:cc:dd:ee:03", "192.168.43.21", 125000, 0x830000, 0xff0000); err != nil {
				t.Fatal(err)
			}
			if err := clearNativeIngressPolice(dir, "wlan2", 2); err != nil || len(k.filters) != 4 {
				t.Fatalf("cleanup %v %+v", err, k.filters)
			}
			for _, f := range k.filters[1:] {
				if f.policeIndex != 18 || f.rate != 125000 {
					t.Fatalf("different clients share a budget: %+v", k.filters)
				}
			}
		})
	}
}

// 第二族已进入内核，但进程在记录下一次回执前消失。恢复只能清理同一动作。
func TestLimitPoliceInterruptedFamily630(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	k := newMockPoliceKernel(t)
	nativeTCQdiscShowFn = func(string, string) string { return "qdisc clsact ffff: parent ffff:fff1" }
	nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{"2001:db8::1"} }
	writeFileT(t, filepath.Join(dir, "run", "clsact.state"), "active\n")
	k.filters = []tcIngressFilter{{priority: 1, protocol: rtnlEthPAll, kind: "bpf", hncBPF: true}}
	writeProbeController(t, dir, "wlan2", 99)
	marker := filepath.Join(dir, "run", "tc_police_wlan2.99.2")
	var saved []byte
	k.result = func(cmd string) (bool, error) {
		if strings.Contains(cmd, " fw police") {
			return true, errors.New("fw unsupported")
		}
		if strings.Contains(cmd, "2001:db8::1/128") {
			var err error
			saved, err = os.ReadFile(marker)
			if err != nil {
				t.Fatal(err)
			}
		}
		return false, nil
	}
	if err := k.apply(dir); err != nil || len(saved) == 0 || len(k.filters) != 3 {
		t.Fatalf("安装或捕获凭据失败 %v %+v", err, k.filters)
	}
	k.result = nil
	k.filters = k.filters[:3]
	writeFileT(t, marker, string(saved))
	k.filters[2].policeIndex++
	k.calls = nil
	if clearNativeIngressPolice(dir, "wlan2", 2) == nil || len(k.calls) != 0 {
		t.Fatal("误认另一动作")
	}
	k.filters[2].policeIndex--
	if err := clearNativeIngressPolice(dir, "wlan2", 2); err != nil || len(k.filters) != 1 || !k.filters[0].hncBPF {
		t.Fatalf("无法清理已中断的双栈操作 %v，凭据 %q", err, saved)
	}
}

// 第一个地址已经写入内核，tc 未能向调用方返回。恢复不借用其他动作。
func TestLimitPoliceInterruptedFirstSource630(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	k := newMockPoliceKernel(t)
	marker := filepath.Join(dir, "run", "tc_police_wlan2.99.2")
	k.filters = []tcIngressFilter{{priority: 303, protocol: rtnlEthPIP, kind: "flower"}}
	var before []byte
	var cut int
	k.result = func(cmd string) (bool, error) {
		if strings.Contains(cmd, "match ip src") {
			cut = len(k.filters) + 1
			data, err := os.ReadFile(marker)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			before = data
		}
		return false, nil
	}
	if err := k.apply(dir); err != nil || cut < 2 || cut > len(k.filters) || k.filters[cut-1].kind != "u32" {
		t.Fatalf("no primary source %v %+v", err, k.filters)
	}
	k.filters = k.filters[:cut]
	k.result, k.calls = nil, nil
	if len(before) > 0 {
		writeFileT(t, marker, string(before))
	} else if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	k.filters[cut-1].policeIndex++
	if clearNativeIngressPolice(dir, "wlan2", 2) == nil || len(k.calls) > 0 {
		t.Fatal("changed action removed")
	}
	k.filters[cut-1].policeIndex--
	if err := clearNativeIngressPolice(dir, "wlan2", 2); err != nil || len(k.filters) != 1 || k.filters[0].priority != 303 {
		t.Fatalf("interrupted first address %v %+v", err, k.filters)
	}
}

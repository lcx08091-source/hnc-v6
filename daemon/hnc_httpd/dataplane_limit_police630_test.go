//go:build linux || android

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// 查询入口与源地址期间发生的错误必须在删除旧规则前暴露。测试替换所有
// 网卡、邻居、栈状态、命令与内核读回，不使用宿主的真实网络接口。
func TestLimitPoliceSource630(t *testing.T) {
	for _, fault := range []string{"empty", "denied", "disabled", "switch", "redirect", "nondrop", "class", "taken", "late_redirect", "wrong_rate"} {
		t.Run(fault, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			k := newMockPoliceKernel(t)
			dump, resolve, stack := nativeDumpIPv6NeighFn, v6ResolveIfaceIndexFn, ipv6StackStateFn
			t.Cleanup(func() {
				nativeDumpIPv6NeighFn, v6ResolveIfaceIndexFn, ipv6StackStateFn = dump, resolve, stack
			})
			nativeCollectDevIPv6Fn = nil
			v6ResolveIfaceIndexFn = nlResolveIfaceIndexFn
			ipv6StackStateFn = func() string {
				if fault == "disabled" {
					return fwStackDisabled
				}
				return fwStackEnabled
			}
			marker := filepath.Join(dir, "run", "tc_police_wlan2.99.2")
			const old = "5302 ipv6 u32\n"
			writeFileT(t, marker, old)
			k.filters = []tcIngressFilter{{
				priority: 5302, kind: "u32", protocol: rtnlEthPIPv6, police: true, drop: true,
				source: "2408:8000::5", rate: 125000,
			}}
			redirect := tcIngressFilter{priority: 2, protocol: rtnlEthPAll, kind: "matchall", redirect: 6}
			switch fault {
			case "redirect":
				k.filters = append(k.filters, redirect)
			case "nondrop":
				k.filters[0].drop = false
			case "class":
				k.filters[0].classID = 0x10007
			}
			nativeDumpIPv6NeighFn = func(allow map[int]bool) (map[string][]net.IP, error) {
				if len(allow) != 1 || !allow[99] {
					t.Fatalf("邻居接口范围错误 %+v", allow)
				}
				switch fault {
				case "denied", "disabled":
					return nil, syscall.EACCES
				case "switch":
					nlResolveIfaceIndexFn = func(string) (int, error) { return 107, nil }
				case "taken":
					k.filters[0].kind = "flower"
				}
				return nil, nil
			}
			k.result = func(cmd string) (bool, error) {
				if fault == "late_redirect" && strings.HasPrefix(cmd, "filter add") && len(k.filters) == 0 {
					k.filters = append(k.filters, redirect)
				}
				return false, nil
			}
			if fault == "wrong_rate" {
				read := nlReadIngressFiltersFn
				nlReadIngressFiltersFn = func(idx int) ([]tcIngressFilter, error) {
					fs, err := read(idx)
					for i := range fs {
						if fs[i].priority == 302 {
							fs[i].rate -= 125
						}
					}
					return fs, err
				}
			}
			err := k.apply(dir)
			data, readErr := os.ReadFile(marker)
			switch fault {
			case "disabled", "empty":
				if err != nil || readErr != nil || !strings.Contains(string(data), "302 ip u32\n") || strings.Contains(string(data), old) {
					t.Fatalf("明确无 IPv6 地址应完成单栈切换 %v %q %+v", err, data, k.calls)
				}
			case "late_redirect", "wrong_rate":
				if err == nil || errors.Is(err, errLimitPolicePreflight) || len(k.calls) == 0 {
					t.Fatalf("覆盖范围或速率不符仍确认成功 err=%v calls=%v", err, k.calls)
				}
			default:
				if err == nil || len(k.calls) > 0 || readErr != nil || string(data) != old {
					t.Fatalf("预检异常仍改写或删除已有规则 err=%v marker=%q calls=%v", err, data, k.calls)
				}
			}
		})
	}
}

func TestLimitPoliceRenew630(t *testing.T) {
	for _, fault := range []string{"source", "selector", "guard", "retry", "same"} {
		t.Run(fault, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			k := newMockPoliceKernel(t)
			nativeTCQdiscShowFn = func(string, string) string { return "qdisc clsact ffff: parent ffff:fff1" }
			if err := k.apply(dir); err != nil {
				t.Fatal(err)
			}
			k.calls = nil
			p, err := planNativePolice(dir, "wlan2", 2, "aa:bb:cc:dd:ee:02", "192.168.43.20", 0x820000, 0xff0000)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "source":
				nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{"2408:8000::1"} }
			case "selector":
				k.filterAt(t, 302).source = "192.168.43.88"
			case "guard":
				p.guard = func() error {
					if len(k.calls) > 0 {
						return errors.New("lost lease")
					}
					return nil
				}
			case "retry":
				k.result = func(cmd string) (bool, error) {
					if strings.Contains(cmd, "ingress") {
						k.filterAt(t, 302).kind = "flower"
						return true, errors.New("busy")
					}
					return false, nil
				}
			}
			err = p.apply(62_688)
			switch fault {
			case "source", "selector":
				if !errors.Is(err, errLimitPolicePreflight) || len(k.calls) > 0 {
					t.Fatalf("预检后来源或选择器变化仍写入 %v %v", err, k.calls)
				}
			case "retry", "guard":
				if err == nil || len(k.calls) != 1 {
					t.Fatalf("兼容重试或后续命令越权 %v %v", err, k.calls)
				}
			case "same":
				if err != nil || len(k.filters) != 3 || k.filterAt(t, 302).rate != 62_750 || !strings.Contains(strings.Join(k.calls, "\n"), "rate 502kbit burst 65536b") {
					t.Fatalf("0.5015 Mbps 应与脚本一致舍入至 502 kbit/s %v %+v %v", err, k.filters, k.calls)
				}
			}
		})
	}
}

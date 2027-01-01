package dataplan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"hnc.io/dpid/runfs"
)

// 一次原生恢复只发布一份出口代次和配比。守护进程重算设备与地址时沿用它，
// 防止两次恢复的比例、接口交叉。旧版本仅有应用限速目标，或只有主口名。
type AppQoSTarget struct {
	Iface string
	Index int
}

func (t AppQoSTarget) Header() string {
	if t.Index == 0 {
		return "iface " + t.Iface + "\n"
	}
	return fmt.Sprintf("iface %s %d\n", t.Iface, t.Index)
}

type AppQoSProfile struct {
	Targets []AppQoSTarget
	Ratios  [3]int
}

func (p AppQoSProfile) Weights() string {
	if p.Ratios == [3]int{} {
		return ""
	}
	return fmt.Sprintf("ratios %d %d %d\n", p.Ratios[0], p.Ratios[1], p.Ratios[2])
}

var appQoSName = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$")
var errQoSProfile = errors.New("invalid application QoS target or ratios")

func (p AppQoSProfile) Encode() ([]byte, error) {
	a, b, c := p.Ratios[0], p.Ratios[1], p.Ratios[2]
	if len(p.Targets) == 0 || len(p.Targets) > 64 || a < 50 || a > 70 || b < 20 || b > 35 || c < 10 || c > 15 || a+b+c != 100 {
		return nil, errQoSProfile
	}
	names, indexes := map[string]bool{}, map[int]bool{}
	var out strings.Builder
	for _, t := range p.Targets {
		n, i := t.Iface, t.Index
		if !appQoSName.MatchString(n) || strings.Contains(n, "..") || n == "lo" || n == "ifb0" || i < 1 || i > 2147483647 || names[n] || indexes[i] {
			return nil, errQoSProfile
		}
		names[n], indexes[i] = true, true
		out.WriteString(t.Header())
	}
	out.WriteString(p.Weights())
	return []byte(out.String()), nil
}

// 仅在没有本版快照时兼容旧清单。清单本身不授权改队列，执行脚本还要
// 在持锁后核实实际 ifindex、归属和原始快照，切主时不得代用旧接口。
func ReadAppQoSProfile(dir, primary string) (AppQoSProfile, error) {
	var p AppQoSProfile
	data, err := runfs.ReadRegular(filepath.Join(dir, "app_qos.profile"), 4096)
	legacy := os.IsNotExist(err)
	if legacy {
		data, err = runfs.ReadRegular(filepath.Join(dir, "app_limits.targets"), 4096)
		if os.IsNotExist(err) {
			return AppQoSProfile{Targets: []AppQoSTarget{{Iface: primary}}}, nil
		}
	}
	if err != nil {
		return p, err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) > 65 {
		return p, errQoSProfile
	}
	var active []AppQoSTarget
	for _, line := range lines {
		f := strings.Split(line, " ")
		if !legacy && len(f) == 4 && f[0] == "ratios" {
			for i, x := range f[1:] {
				p.Ratios[i], err = strconv.Atoi(x)
				if err != nil {
					return p, errQoSProfile
				}
			}
			continue
		}
		if len(f) != 3 || (!legacy && f[0] != "iface") || (legacy && f[2] != "active" && f[2] != "retire") {
			return p, errQoSProfile
		}
		if !legacy {
			f = f[1:]
		}
		n, e := strconv.Atoi(f[1])
		if e != nil || strconv.Itoa(n) != f[1] {
			return p, errQoSProfile
		}
		t := AppQoSTarget{f[0], n}
		p.Targets = append(p.Targets, t)
		if legacy && f[2] == "active" {
			if t.Iface == primary {
				active = append([]AppQoSTarget{t}, active...)
			} else {
				active = append(active, t)
			}
		}
	}
	if legacy {
		p.Ratios = [3]int{50, 35, 15}
	}
	encoded, err := p.Encode()
	if err != nil || !legacy && string(encoded) != string(data) {
		return p, errQoSProfile
	}
	if legacy {
		p.Targets, p.Ratios = active, [3]int{}
		if len(active) == 0 {
			return AppQoSProfile{Targets: []AppQoSTarget{{Iface: primary}}}, nil
		}
	}
	if p.Targets[0].Iface != primary {
		return p, errQoSProfile
	}
	return p, nil
}

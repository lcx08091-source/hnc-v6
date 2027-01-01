package main

import (
	"context"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/runfs"
	"hnc.io/dpid/safeexec"
)

const m4PortProbeDelay = 5 * time.Second

// 仅完整补扫的写者生成此快照。发布后不再修改，订阅读者只按已核实的编号过滤。
type m4WiFiPorts struct {
	primary        int
	markers, peers map[int]string
	checked        time.Time
	hint           os.FileInfo
	probeErr       error
}

func (p *m4WiFiPorts) hasPeer(primary, idx int) bool {
	return p != nil && p.primary == primary && p.peers[idx] != ""
}

func (p *m4WiFiPorts) samePeer(name string, current *m4WiFiPorts) bool {
	if p != nil {
		for idx, n := range p.peers {
			if name == n {
				return current.hasPeer(p.primary, idx)
			}
		}
	}
	return false
}

func m4OwnedMarker(dir, name string) int {
	read := func(prefix string) string {
		b, err := runfs.ReadRegular(filepath.Join(dir, prefix+name), 128)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	raw := read("tc_ifindex_")
	idx, err := strconv.Atoi(raw)
	if err != nil || idx <= 0 || strconv.Itoa(idx) != raw {
		return 0
	}
	if read("tc_root_owned_") == name {
		return idx
	}
	if m := read("tc_mq_child_"); m == name+" parent=:1" || m == name+" parent=0:1" {
		return idx
	}
	return 0
}

// 同代队列记录仅用来筛选候选口。单口系统不额外启动探测脚本。
func m4PortMarkers(dir, primary string) (map[int]string, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out map[int]string
	for _, f := range files {
		name, ok := strings.CutPrefix(f.Name(), "tc_ifindex_")
		if !ok || name == primary || !validWDInterface(name) {
			continue
		}
		idx := m4OwnedMarker(dir, name)
		if idx == 0 {
			continue
		}
		if out == nil {
			out = make(map[int]string)
		}
		if _, exists := out[idx]; exists {
			return nil, errors.New("附加热点接口编号重复")
		}
		out[idx] = name
	}
	return out, nil
}

// 现有只读 targets 入口核验 AP 身份、上游和桥成员。不依赖接口名猜角色。
func (r *m4GoRunner) wifiPorts(now time.Time, idx int) (*m4WiFiPorts, error) {
	dir := filepath.Dir(m4DevicesFlat)
	markers, err := m4PortMarkers(dir, r.iface)
	if err != nil || len(markers) == 0 {
		r.portCache = nil
		return nil, err
	}
	hint := filepath.Join(dir, "iface_detect.json")
	if p := r.portCache; p != nil && p.primary == idx && maps.Equal(markers, p.markers) && wdTableCurrent(hint, p.hint) {
		// 角色不变时复用一分钟。失败只短暂退避，接口或探测记录变化则立即复核。
		if age := now.Sub(p.checked); age >= 0 && (age < m4PortProbeDelay || p.probeErr == nil && age < time.Minute) {
			return p, p.probeErr
		}
	}
	p := &m4WiFiPorts{primary: idx, markers: markers, peers: make(map[int]string), checked: now}
	p.hint, _ = os.Lstat(hint)
	p.probeErr = p.readTargets(r.stopCtx, dir, r.iface)
	r.portCache = p
	return p, p.probeErr
}

func (p *m4WiFiPorts) readTargets(stop context.Context, dir, primary string) error {
	root := filepath.Dir(dir)
	ctx, cancel := context.WithTimeout(stop, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, resolveM4ShellPath(), filepath.Join(root, "bin", "hnc_iface.sh"), "targets")
	cmd.Env = append(os.Environ(), "HNC_DIR="+root, "HNC="+root, "HNC_IFACE_LIB=0")
	safeexec.Harden(cmd, 500*time.Millisecond)
	out, _, err := watchdogCapture(ctx, cmd, 4096, false)
	if err != nil {
		return err
	}
	names, ids := map[string]int{}, map[int]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || !validWDInterface(fields[0]) {
			return errors.New("无效热点接口清单")
		}
		name := fields[0]
		n, e := strconv.Atoi(fields[1])
		if e != nil || n <= 0 || strconv.Itoa(n) != fields[1] || ids[n] || names[name] != 0 {
			return errors.New("无效热点接口编号")
		}
		names[name], ids[n] = n, true
		if p.markers[n] == name {
			p.peers[n] = name
		}
	}
	if names[primary] != p.primary || !wdTableCurrent(filepath.Join(dir, "iface_detect.json"), p.hint) {
		return errors.New("热点探测期间主口已变化")
	}
	return nil
}

func (r *m4GoRunner) portsCurrent(p *m4WiFiPorts) bool {
	dir := filepath.Dir(m4DevicesFlat)
	if idx, e := r.ifIndexFn(r.iface); e != nil || idx != p.primary || !wdTableCurrent(filepath.Join(dir, "iface_detect.json"), p.hint) {
		return false
	}
	for idx, name := range p.peers {
		if cur, e := r.ifIndexFn(name); e != nil || cur != idx || m4OwnedMarker(dir, name) != idx {
			return false
		}
	}
	return true
}

package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// 每条独立 Wi-Fi 下行各有一棵 HTB 树，桥成员在拓扑采集时已合并。
// 上传共享同一个 IFB 根，但每个下游的入口都必须独立核对。
type shaperPort struct {
	name      string
	idx       int
	down      rootShaperSide
	kbps      int
	missingUp bool
}

type shaperRoot struct {
	idx, kbps int
	iface     string
}

func (r htbShaperRequest) roots() []shaperRoot {
	roots := make([]shaperRoot, 0, len(r.ports)+1)
	if len(r.ports) == 0 {
		roots = append(roots, shaperRoot{r.downIdx, r.downKbps, r.iface})
	} else {
		for _, p := range r.ports {
			if p.down.idx > 0 {
				roots = append(roots, shaperRoot{p.down.idx, p.kbps, p.name})
			}
		}
	}
	return append(roots, shaperRoot{r.ifbIdx, r.upKbps, "ifb0"})
}

func (r htbShaperRequest) mainRate() int {
	if len(r.ports) > 0 {
		return r.ports[0].kbps
	}
	return r.downKbps
}

func shaperPorts(h dpTierHooks, dir, primary string, idx, down int) ([]shaperPort, error) {
	targets := h.shaperTargets(dir, primary)
	if targets == nil {
		return nil, errors.New("无法读取 Wi-Fi 下游拓扑")
	}
	if len(targets) == 0 || targets[0].Name != primary || targets[0].Ifindex != idx {
		return nil, errors.New("当前主口已不在三层 Wi-Fi 热点列表中")
	}
	n := len(targets)
	if down > 0 && down < n {
		return nil, errors.New("当前总带宽无法按整 kbit 分配给所有热点")
	}
	ports := make([]shaperPort, 0, n)
	for i, d := range targets {
		if !isPossibleWiFiHotspotIface(d.Name) || !d.ShapeEnabled || d.Ifindex <= 0 {
			return nil, fmt.Errorf("无效的整形接口 %q", d.Name)
		}
		// 预算余数按拓扑顺序逐口补 1 kbit，总和严格等于仲裁上限。
		kbps := down / n
		if i < down%n {
			kbps++
		}
		ports = append(ports, shaperPort{name: d.Name, idx: d.Ifindex, kbps: kbps})
	}
	return ports, nil
}

func (s rootShaperScope) matchesTopology(h dpTierHooks, dir, iface string) bool {
	if len(s.ports) == 0 {
		return true
	}
	targets := h.shaperTargets(dir, iface)
	if len(targets) != len(s.ports) {
		return false
	}
	for i, d := range targets {
		if s.ports[i].idx != d.Ifindex || s.ports[i].name != d.Name {
			return false
		}
	}
	return true
}

func (s rootShaperScope) hasDownRoot() bool {
	if s.down.idx != 0 {
		return true
	}
	for _, p := range s.ports {
		if p.down.idx != 0 {
			return true
		}
	}
	return false
}

func (s *rootShaperScope) confirmCoveredRoots(iface string) {
	s.confirmed = map[string]int{iface: s.down.idx, "ifb0": s.up.idx}
	for _, p := range s.ports {
		s.confirmed[p.name] = p.down.idx
	}
}

// 只检查已确认的活动方向。热点同名重建会丢失原上传入口，IFB 单独
// 重建则不影响下行。仅在失配时复制确认表，避免修改其他读者的快照。
func (s *rootShaperScope) checkPortIdentity(iface string, down, up int) {
	if len(s.confirmed) == 0 || down == 0 && up == 0 {
		return
	}
	var filtered map[string]int
	check := func(name string, ingressIdx int, ingress bool) {
		idx := s.confirmed[name]
		if idx <= 0 {
			if !ingress {
				return
			}
			idx = ingressIdx
		}
		if current, err := resolveIfaceIndexForRestore(name); err == nil && current > 0 && current == idx {
			return
		}
		if filtered == nil {
			filtered = maps.Clone(s.confirmed)
		}
		delete(filtered, name)
		if ingress {
			delete(filtered, "ifb0")
		}
	}
	upload := up > 0 && s.confirmed["ifb0"] > 0
	if upload {
		check("ifb0", 0, false)
	}
	if len(s.ports) == 0 {
		check(iface, s.down.idx, upload)
	} else {
		for _, p := range s.ports {
			check(p.name, p.idx, upload && !p.missingUp)
		}
	}
	if filtered != nil {
		s.portUnverified = true
		s.confirmed = filtered
	}
}

// 主口上的护航和默认类只分享本口预算；仲裁快照仍展示整组的总上限。
func (s rootShaperScope) primaryRate(total int) int {
	if len(s.ports) == 0 || total <= 0 {
		return total
	}
	if s.ports[0].down.idx <= 0 {
		return 0
	}
	return s.ports[0].kbps
}

func (s rootShaperScope) gaps() (down, up []string) {
	for _, p := range s.ports {
		if p.kbps > 0 && p.down.idx == 0 {
			down = append(down, p.name)
		}
		if p.missingUp {
			up = append(up, p.name)
		}
	}
	return
}

func (s rootShaperScope) incomplete() bool {
	ds, us := s.gaps()
	return len(ds)+len(us) > 0
}

func (s rootShaperScope) detail() string {
	var lines []string
	ds, us := s.gaps()
	if len(ds) > 0 {
		lines = append(lines, "下行未覆盖 "+strings.Join(ds, "、"))
	}
	if len(us) > 0 {
		lines = append(lines, "上行未覆盖 "+strings.Join(us, "、"))
	}
	if len(s.ports) > 1 {
		var limits []string
		for _, p := range s.ports {
			if p.kbps > 0 && p.down.idx > 0 && (s.confirmed == nil || s.confirmed[p.name] > 0) {
				limits = append(limits, p.name+" "+strconv.Itoa(p.kbps)+" kbit/s")
			}
		}
		if len(limits) > 0 {
			lines = append(lines, "下行按独立热点分配总预算（"+strings.Join(limits, "，")+"）")
		}
	}
	return strings.Join(lines, "。")
}

// 活动凭据只约束撤限。根的写权限仍由同代内核读回和原归属标记共同决定。
func readShaperMarker(path string) (int, error) {
	data, _, err := readBackupRegular(path, 64)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	value := strings.TrimSuffix(string(data), "\n")
	idx, err := strconv.ParseInt(value, 10, 32)
	if err != nil || idx <= 0 || strconv.FormatInt(idx, 10) != value {
		return 0, fmt.Errorf("无法识别整形接口代次 %s", filepath.Base(path))
	}
	return int(idx), nil
}

func shaperParticipated(dir, name string, idx int) bool {
	if idx <= 0 || !isValidHotspotIfaceName(name) {
		return false
	}
	old, err := readShaperMarker(filepath.Join(dir, "run", "tc_shaper_active_"+name))
	return err != nil || old == idx
}

// HTTPD 热重启会清空仲裁缓存。只有当前下游或共享 IFB 留有活动凭据时才需要撤限。
func shaperNeedsReset(dir, iface string) bool {
	if dir == "" || iface == "" {
		return false
	}
	h := getDPTierHooks()
	if idx, err := h.ifaceIndex("ifb0"); err == nil && shaperParticipated(dir, "ifb0", idx) {
		return true
	}
	for _, d := range h.shaperTargets(dir, iface) {
		if shaperParticipated(dir, d.Name, d.Ifindex) {
			return true
		}
	}
	return false
}

// 凭据随根类一起提交。记录失败时沿用预算事务的内核回滚，读回失败时还原凭据。
type shaperMarkerChange struct {
	path          string
	before, after int
}

func (m shaperMarkerChange) write(from, to int) error {
	cur, err := readShaperMarker(m.path)
	if err != nil {
		return err
	}
	if cur != from {
		return fmt.Errorf("整形凭据已改变 %s", filepath.Base(m.path))
	}
	if to == 0 {
		return os.Remove(m.path)
	}
	return writeFileAtomicWithPerm(m.path, []byte(strconv.Itoa(to)+"\n"), 0600)
}

func (r htbShaperRequest) withShaperMarkers(commit func(record func() error) error) error {
	var changes []shaperMarkerChange
	for _, root := range r.roots() {
		if root.idx <= 0 {
			continue
		}
		path := filepath.Join(r.profile.dir, "run", "tc_shaper_active_"+root.iface)
		prev, err := readShaperMarker(path)
		if err != nil {
			return err
		}
		next := root.idx
		if root.kbps <= 0 {
			if prev != root.idx {
				continue
			}
			next = 0
		}
		if prev != next {
			changes = append(changes, shaperMarkerChange{path, prev, next})
		}
	}
	done := 0
	err := commit(func() error {
		for _, m := range changes {
			if e := m.write(m.before, m.after); e != nil {
				return e
			}
			done++
		}
		return nil
	})
	if err != nil {
		for i := done - 1; i >= 0; i-- {
			m := changes[i]
			if e := m.write(m.after, m.before); e != nil {
				err = errors.Join(err, errHTBIncompleteRollback, e)
			}
		}
	}
	return err
}

// 动态调速也要核验写后的入口。这里仍在预算事务内，失败时可以还原整组根和保底。
func (r htbShaperRequest) checkIngress(h dpTierHooks) error {
	if r.upKbps <= 0 {
		return nil
	}
	return checkShaperIngress(h, r.ports, r.ifbIdx)
}

func checkShaperIngress(h dpTierHooks, ports []shaperPort, ifbIdx int) error {
	if idx, err := h.ifaceIndex("ifb0"); err != nil || idx != ifbIdx {
		return errors.New("整形写入时 IFB 已换代")
	}
	for _, p := range ports {
		if p.missingUp {
			continue
		}
		if idx, err := h.ifaceIndex(p.name); err != nil || idx != p.idx || !h.ifbPathReady(p.idx, ifbIdx) {
			return fmt.Errorf("整形写入时 %s 上行导流改变", p.name)
		}
	}
	return nil
}

func (r *htbShaperRequest) bindPorts(h dpTierHooks, apIdx int) error {
	dir := r.profile.dir
	ports, err := shaperPorts(h, dir, r.iface, apIdx, r.downKbps)
	if err != nil {
		return err
	}
	ports[0].down = rootShaperSide{r.downIdx, r.downIdx > 0}
	coveredDown, coveredUp := false, false
	for i := range ports {
		p := &ports[i]
		cur, err := h.ifaceIndex(p.name)
		if err != nil || cur != p.idx {
			return fmt.Errorf("整形下游 %s 已换代", p.name)
		}
		if i > 0 {
			if h.ownedRoot(dir, p.name, p.idx) {
				p.down = rootShaperSide{p.idx, true}
			} else if shaperResetMarker(dir, p.name, p.idx) || shaperParticipated(dir, p.name, p.idx) {
				return fmt.Errorf("不能确认 %s 的原下行归属", p.name)
			}
		}
		p.missingUp = r.upKbps > 0 && !h.ifbPathReady(p.idx, r.ifbIdx)
		coveredDown = coveredDown || p.kbps > 0 && p.down.idx > 0
		coveredUp = coveredUp || r.upKbps > 0 && !p.missingUp
		if p.kbps > 0 && p.down.idx == 0 || p.missingUp {
			// 交给同样会逐口检查代次和归属的初始化入口。外部根不会被接管。
			if _, e := os.Stat(filepath.Join(dir, "bin", "tc_manager.sh")); e == nil {
				return errGlobalShaperNeedIFBInit
			}
		}
	}
	if r.upKbps > 0 && !coveredUp {
		return errGlobalShaperNeedIFBInit
	}
	if r.downKbps > 0 && !coveredDown && (!coveredUp || len(ports) == 1) {
		return errors.New("热点根队列归属不明确")
	}
	r.ports = ports
	return nil
}

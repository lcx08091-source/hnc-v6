package main

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// 整轮恢复必须在所有需要的协议栈上核验实际表。仅提交成功、链名子串、
// 注释中出现目标，或只有单条规则存在，都不足以确认整轮生效。
type fwTableImage struct {
	table    string
	declared map[string]bool
	rows     map[string][][]string
	policies map[string]bool
}

func fwReadImage(bin, table string) (fwTableImage, error) {
	if bin == "" {
		return fwTableImage{}, errors.New("iptables binary unavailable")
	}
	raw, e := runIptWithWaitFallback(bin, "-t", table, "-S")
	if e != nil {
		return fwTableImage{}, fmt.Errorf("%s %s -S: %w", bin, table, e)
	}
	return fwParseImage(table, raw)
}
func fwParseImage(table, raw string) (fwTableImage, error) {
	t := fwTableImage{table: table, declared: make(map[string]bool), rows: make(map[string][][]string), policies: make(map[string]bool)}
	if len(raw) > 16<<20 || strings.TrimSpace(raw) == "" {
		return t, fmt.Errorf("%s 表为空或超限", table)
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := splitFWFields(line)
		if len(f) < 2 {
			return t, fmt.Errorf("%s 规则截断", table)
		}
		switch f[0] {
		case "-P":
			if len(f) != 3 || (f[2] != "ACCEPT" && f[2] != "DROP") || t.policies[f[1]] || t.declared[f[1]] {
				return t, fmt.Errorf("%s 默认策略重复或无效", table)
			}
			t.policies[f[1]] = true
		case "-N":
			if len(f) != 2 || t.declared[f[1]] || t.policies[f[1]] {
				return t, fmt.Errorf("%s 链重复或无效", table)
			}
			t.declared[f[1]] = true
		case "-A":
			t.rows[f[1]] = append(t.rows[f[1]], f[2:])
		default:
			return t, fmt.Errorf("%s 表不可解析", table)
		}
	}
	return t, nil
}
func fwJumpTarget(row []string) string {
	for i := 0; i+1 < len(row); i++ {
		switch row[i] {
		case "--comment":
			i++
		case "-j", "--jump", "-g", "--goto":
			return row[i+1]
		}
	}
	return ""
}
func fwExactHook(row []string, target string) bool {
	return len(row) == 2 && row[0] == "-j" && row[1] == target
}
func (t fwTableImage) verifyDeviceHook() error {
	name := "HNC_MARK"
	if t.table == "filter" {
		name = "HNC_CTRL"
	}
	n := 0
	if !t.declared[name] {
		return fmt.Errorf("缺少 %s 链", name)
	}
	for parent, rows := range t.rows {
		for _, row := range rows {
			target := fwJumpTarget(row)
			if parent == "FORWARD" && n == 0 && (target == "ACCEPT" || target == "DROP" || target == "RETURN" || target == "REJECT") && fwExactHook(row, target) {
				return fmt.Errorf("%s 入口被无条件 %s 遮挡", name, target)
			}
			if target != name {
				continue
			}
			if parent != "FORWARD" || !fwExactHook(row, name) {
				return fmt.Errorf("%s 入口带条件或有其他引用", name)
			}
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("%s 顶层入口数量为 %d", name, n)
	}
	return nil
}

func fwNormMark(s string) (string, bool) {
	fields := strings.Split(s, "/")
	if len(fields) > 2 {
		return "", false
	}
	for i, v := range fields {
		n, e := strconv.ParseUint(v, 0, 32)
		if e != nil {
			return "", false
		}
		fields[i] = strconv.FormatUint(n, 16)
	}
	return strings.Join(fields, "/"), true
}

// -S 可调整 IP、协议与模块的打印顺序、大小写、主机前缀和掩码的表示。
// 只归一化本模块生成的语法，未知条件、取反位置或跳转一律不按相同处理。
// 比较时保持整条链的规则顺序，拒绝额外、残留或重复规则。
func fwNormRow(row []string) (string, bool) {
	var atoms []string
	target := ""
	for i := 0; i < len(row); {
		k := row[i]
		i++
		neg := ""
		if k == "!" && i < len(row) {
			neg = "!"
			k = row[i]
			i++
		}
		if k == "--restore-mark" || k == "--save-mark" {
			if target != "CONNMARK" || neg != "" {
				return "", false
			}
			atoms = append(atoms, k)
			continue
		}
		if i >= len(row) {
			return "", false
		}
		v := row[i]
		i++
		switch k {
		case "-m":
			if neg != "" || target != "" {
				return "", false
			}
			if v == "tcp" || v == "udp" {
				continue
			}
			if v != "mac" && v != "mark" && v != "connmark" {
				return "", false
			}
		case "-p", "--dport":
			if target != "" {
				return "", false
			}
		case "-o":
			if target != "" || !isValidHotspotIfaceName(v) {
				return "", false
			}
		case "-s", "-d":
			if target != "" {
				return "", false
			}
			addr, e := netip.ParseAddr(v)
			if e != nil {
				p, e := netip.ParsePrefix(v)
				if e != nil || p.Bits() != p.Addr().BitLen() {
					return "", false
				}
				addr = p.Addr()
			}
			if addr.Zone() != "" {
				return "", false
			}
			v = addr.String()
		case "--mac-source":
			if target != "" || !macRE.MatchString(strings.ToLower(v)) {
				return "", false
			}
			v = strings.ToLower(v)
		case "-j":
			if target != "" || neg != "" {
				return "", false
			}
			target = v

		case "--reject-with":
			if neg != "" || target != "REJECT" || (v != "tcp-reset" && v != "icmp-port-unreachable" && v != "icmp6-port-unreachable") {
				return "", false
			}
			if v == "tcp-reset" && !strings.Contains(" "+strings.Join(row, " ")+" ", " -p tcp ") {
				return "", false
			}
			if v != "tcp-reset" && !strings.Contains(" "+strings.Join(row, " ")+" ", " -p udp ") {
				return "", false
			}
			if v == "tcp-reset" {
				atoms = append(atoms, "tcp-reset")
			}
			continue
		case "--mark", "--set-xmark", "--set-mark", "--nfmask", "--ctmask", "--mask":
			var ok bool
			if v, ok = fwNormMark(v); !ok {
				return "", false
			}
			switch k {
			case "--mark":
				if target != "" {
					return "", false
				}
			case "--set-mark", "--set-xmark":
				if target != "MARK" {
					return "", false
				}
				k = "--set-xmark"
			default:
				if target != "CONNMARK" {
					return "", false
				}
				if k == "--mask" {
					atoms = append(atoms, "--nfmask="+v)
					k = "--ctmask"
				}
			}
		default:
			return "", false
		}
		atoms = append(atoms, neg+k+"="+v)
	}
	if target == "" {
		return "", false
	}
	sort.Strings(atoms)
	return strings.Join(atoms, " "), true
}
func (t fwTableImage) verifyPayload(payload []byte) error {
	want := map[string][][]string{}
	active := false
	for _, line := range strings.Split(string(payload), "\n") {
		if strings.HasPrefix(line, "*") {
			active = line == "*"+t.table
			continue
		}
		if !active {
			continue
		}
		if line == "COMMIT" {
			active = false
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if strings.HasPrefix(f[0], ":") {
			name := f[0][1:]
			if !t.declared[name] {
				return fmt.Errorf("%s 表未创建 %s", t.table, name)
			}
			want[name] = nil
		} else if len(f) >= 4 && f[0] == "-A" {
			if _, ok := want[f[1]]; !ok {
				return fmt.Errorf("未声明目标链 %s", f[1])
			}
			want[f[1]] = append(want[f[1]], f[2:])
		} else {
			return errors.New("无效的恢复载荷")
		}
	}
	if active || len(want) == 0 {
		return fmt.Errorf("%s 目标表不完整", t.table)
	}
	for chain, rows := range want {
		got := t.rows[chain]
		if len(rows) != len(got) {
			return fmt.Errorf("%s 规则数 %d，预期 %d", chain, len(got), len(rows))
		}
		for i, row := range rows {
			a, okA := fwNormRow(row)
			b, okB := fwNormRow(got[i])
			if !okA || !okB || a != b {
				// 仅允许预期 REJECT 因缺模块而退到同选择器的 DROP，反向和放宽选择器均拒绝。
				if okA && okB && fwJumpTarget(row) == "REJECT" && fwJumpTarget(got[i]) == "DROP" {
					drop := strings.Fields(replaceRejectWithDropInRestorePayload("-A " + chain + " " + strings.Join(row, " ")))
					if len(drop) >= 4 {
						if d, ok := fwNormRow(drop[2:]); ok && d == b {
							continue
						}
					}
				}
				return fmt.Errorf("%s 第 %d 项未按目标写入", chain, i+1)
			}
		}
	}
	return nil
}

func fwOwnedAppChain(table, name string) bool {
	if table == "filter" {
		return name == "HNC_QUIC_APPLIM"
	}
	if table != "mangle" {
		return false
	}
	switch name {
	case "HNC_APP_LIMIT", "HNC_APP_LIMIT_UP", "HNC_APP_LIMIT_DOWN":
		return true
	}
	if !strings.HasPrefix(name, "HNC_AL_C") {
		return false
	}
	id := strings.TrimPrefix(name, "HNC_AL_C")
	n, err := strconv.Atoi(id)
	return err == nil && n >= 1 && n <= 99 && strconv.Itoa(n) == id
}
func fwActiveAppParent(target string) string {
	switch target {
	case "HNC_APP_LIMIT_UP", "HNC_QUIC_APPLIM":
		return "FORWARD"
	case "HNC_APP_LIMIT_DOWN":
		return "POSTROUTING"
	}
	return ""
}
func (t fwTableImage) checkAppReferences() error {
	for parent, rows := range t.rows {
		if fwOwnedAppChain(t.table, parent) && !t.declared[parent] {
			return fmt.Errorf("应用链 %s 缺失声明", parent)
		}
		for _, row := range rows {
			name := fwJumpTarget(row)
			if !fwOwnedAppChain(t.table, name) {
				continue
			}
			if !t.declared[name] {
				return fmt.Errorf("应用链 %s 名称不可核验", name)
			}
			if fwOwnedAppChain(t.table, parent) {
				continue
			}
			if !fwExactHook(row, name) || (fwActiveAppParent(name) != parent && !(name == "HNC_APP_LIMIT" && (parent == "FORWARD" || parent == "POSTROUTING"))) {
				return fmt.Errorf("%s 存在外部或条件引用，保留链", name)
			}
		}
	}
	return nil
}

// 只删除完整的、原本就由 HNC 创建的顶层挂点；遇到其他引用时在任何清理前退出。
func (t fwTableImage) pruneAppChains(bin string, active bool, current func() bool) error {
	if err := t.checkAppReferences(); err != nil {
		return err
	}
	var chains []string
	for name := range t.declared {
		if fwOwnedAppChain(t.table, name) && (!active || fwActiveAppParent(name) == "") {
			chains = append(chains, name)
		}
	}
	sort.Strings(chains)
	for _, name := range chains {
		for _, parent := range []string{"FORWARD", "POSTROUTING"} {
			for _, row := range t.rows[parent] {
				if fwExactHook(row, name) {
					if current != nil && !current() {
						return errAppFirewallChanged
					}
					if _, e := runIptWithWaitFallback(bin, "-t", t.table, "-D", parent, "-j", name); e != nil {
						return fmt.Errorf("摘除 %s: %w", name, e)
					}
				}
			}
		}
	}
	for _, op := range []string{"-F", "-X"} {
		for _, name := range chains {
			if current != nil && !current() {
				return errAppFirewallChanged
			}
			if _, e := runIptWithWaitFallback(bin, "-t", t.table, op, name); e != nil {
				return fmt.Errorf("%s %s: %w", op, name, e)
			}
		}
	}
	return nil
}

type appHookPosition struct {
	parent, name       string
	count, at, desired int
	valid              bool
}

func (t fwTableImage) appPositions() []appHookPosition {
	var result []appHookPosition
	for _, name := range []string{"HNC_APP_LIMIT_UP", "HNC_APP_LIMIT_DOWN", "HNC_QUIC_APPLIM"} {
		if !fwOwnedAppChain(t.table, name) {
			continue
		}
		p := appHookPosition{parent: fwActiveAppParent(name), name: name}
		var after, before, prior int
		for _, row := range t.rows[p.parent] {
			if fwExactHook(row, name) {
				p.count++
				p.at = prior + 1
				continue
			}
			target := fwJumpTarget(row)
			prior++
			switch name {
			case "HNC_APP_LIMIT_UP":
				if target == "HNC_MARK" || target == "HNC_STATS" {
					after = prior
				}
			case "HNC_QUIC_APPLIM":
				switch target {
				case "HNC_SCALPEL", "HNC_ISOLATE", "HNC_CTRL", "HNC_WHITELIST", "HNC_QUIC":
					after = prior
				}
			case "HNC_APP_LIMIT_DOWN":
				if target == "HNC_SAVE" && before == 0 {
					before = prior
				}
			}
		}
		p.valid = p.count == 1 && p.at > after && (before == 0 || p.at <= before)
		p.desired = after + 1
		if before != 0 {
			p.desired = before
		}
		result = append(result, p)
	}
	return result
}

func (t fwTableImage) checkAppHooks(active bool) error {
	if err := t.checkAppReferences(); err != nil {
		return err
	}
	for name := range t.declared {
		if fwOwnedAppChain(t.table, name) && (!active || fwActiveAppParent(name) == "") {
			return fmt.Errorf("%s 残留", name)
		}
	}
	if !active {
		return nil
	}
	for _, p := range t.appPositions() {
		if !p.valid || !t.declared[p.name] {
			return fmt.Errorf("%s 入口缺失、重复或顺序不符", p.name)
		}
	}
	return nil
}

func ensureAppLimitTopHooksOnBin(bin string) error {
	return ensureAppLimitHooksLocked(bin, nil)
}

func ensureAppLimitHooksLocked(bin string, current func() bool) error {
	for _, table := range []string{"mangle", "filter"} {
		img, e := fwReadImage(bin, table)
		if e != nil {
			return e
		}
		if e = img.checkAppReferences(); e != nil {
			return e
		}
		for _, p := range img.appPositions() {
			if !img.declared[p.name] {
				return fmt.Errorf("应用链 %s 不存在", p.name)
			}
			if p.valid {
				continue
			}
			for i := 0; i < p.count; i++ {
				if current != nil && !current() {
					return errAppFirewallChanged
				}
				if _, e := runIptWithWaitFallback(bin, "-t", table, "-D", p.parent, "-j", p.name); e != nil {
					return e
				}
			}
			if current != nil && !current() {
				return errAppFirewallChanged
			}
			if _, e := runIptWithWaitFallback(bin, "-t", table, "-I", p.parent, strconv.Itoa(p.desired), "-j", p.name); e != nil {
				return e
			}
		}
	}
	return nil
}

type fwRestoreFamily struct {
	bin, restore string
	device, app  []byte
	hadApp       bool
	current      func() bool
}

func prepareFirewallFamilies(v4, v6, app4, app6 []byte, needV6 bool) ([]fwRestoreFamily, error) {
	var families []fwRestoreFamily
	for _, proto := range []string{"iptables", "ip6tables"} {
		if proto == "ip6tables" && !needV6 {
			continue
		}
		f := fwRestoreFamily{bin: v6ResolveRestoreBinFn(proto), restore: v6ResolveRestoreBinFn(proto + "-restore"), device: v4, app: app4}
		if proto == "ip6tables" {
			f.device, f.app = v6, app6
		}
		if f.bin == "" || f.restore == "" || len(f.device) == 0 {
			return nil, fmt.Errorf("%s 恢复命令或目标规则缺失", proto)
		}
		for _, table := range []string{"mangle", "filter"} {
			img, e := fwReadImage(f.bin, table)
			if e == nil {
				e = img.verifyDeviceHook()
			}
			if e == nil {
				e = img.checkAppReferences()
			}
			if e != nil {
				return nil, fmt.Errorf("%s 预检: %w", proto, e)
			}
			if proto == "ip6tables" {
				for name := range img.declared {
					if fwOwnedAppChain(table, name) {
						f.hadApp = true
						break
					}
				}
			}
		}
		families = append(families, f)
	}
	return families, nil
}
func (f fwRestoreFamily) submit(p []byte) error {
	if f.current != nil && !f.current() {
		return errAppFirewallChanged
	}
	m, filter, _, e := pipeRestoreTablesIsolated(f.restore, p)
	if e != nil || !m || !filter {
		return fmt.Errorf("%s 提交不完整 (mangle=%t filter=%t): %v", f.restore, m, filter, e)
	}
	return nil
}
func (f fwRestoreFamily) apply() error {
	if e := f.submit(f.device); e != nil {
		return e
	}
	active := len(f.app) > 0
	if active {
		if e := f.submit(f.app); e != nil {
			return e
		}
	}
	// 刷新快照再摘旧链。待保留链中不再有跳向旧分槽的旧规则。
	for _, table := range []string{"mangle", "filter"} {
		img, e := fwReadImage(f.bin, table)
		if e == nil {
			e = img.verifyDeviceHook()
		}
		if e == nil {
			e = img.verifyPayload(f.device)
		}
		if e == nil && active {
			e = img.verifyPayload(f.app)
		}
		if e == nil {
			e = img.pruneAppChains(f.bin, active, f.current)
		}
		if e != nil {
			return fmt.Errorf("%s %s: %w", f.bin, table, e)
		}
	}
	if active {
		if e := ensureAppLimitHooksLocked(f.bin, f.current); e != nil {
			return e
		}
	}
	return nil
}
func (f fwRestoreFamily) verify() error {
	for _, table := range []string{"mangle", "filter"} {
		img, e := fwReadImage(f.bin, table)
		if e == nil {
			e = img.verifyDeviceHook()
		}
		if e == nil {
			e = img.verifyPayload(f.device)
		}
		if e == nil && len(f.app) > 0 {
			e = img.verifyPayload(f.app)
		}
		if e == nil {
			e = img.checkAppHooks(len(f.app) > 0)
		}
		if e != nil {
			return fmt.Errorf("%s %s 回读失败: %w", f.bin, table, e)
		}
	}
	return nil
}

package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// 包名是大小写敏感的身份。守护页和本机规则共用完整快照，展示名不能作为授权凭据。
type appPackageCatalog struct {
	source   os.FileInfo
	members  map[int][]string
	profiles map[int]bool
	byName   map[appPackageKey]int
	folded   map[string]string // 旧版小写元数据的唯一匹配；重名时置空
	system   map[int]bool
}

type appPackageKey struct {
	profile int
	name    string
}

func selfHostUID(uid int) int {
	_, id := splitSelfFirewallUID(uid)
	if id >= selfFirewallSandboxMinUID+selfFirewallSandboxOffset && id <= selfFirewallSandboxMaxUID+selfFirewallSandboxOffset {
		return uid - selfFirewallSandboxOffset
	}
	return uid
}

// Android 的全局包表通常只有 appId。若包表明确提供该用户的行，
// 就只接受该用户的完整 UID，不能把其他用户的同号应用并入共享集合。
func (p *appPackageCatalog) key(uid int) int {
	user, id := splitSelfFirewallUID(uid)
	if p != nil && p.profiles[user] {
		return uid
	}
	return id
}

func (p *appPackageCatalog) byUID(uid int) []string {
	if p == nil {
		return nil
	}
	return p.members[p.key(selfHostUID(uid))]
}

// 两份包表各自解析用户和沙盒归属。成员在读表时已排序、去重。
func (p *appPackageCatalog) sameUIDMembers(uid int, other *appPackageCatalog) bool {
	return slices.Equal(p.byUID(uid), other.byUID(uid))
}

func representativePackage(members []string) string {
	var pkg string
	for _, name := range members {
		if pkg == "" || len(name) < len(pkg) {
			pkg = name
		}
	}
	return pkg
}

func readSelfFirewallPackages(path, hncDir string) (*appPackageCatalog, error) {
	if path == "" {
		path = defaultAndroidPackagesListPath
	}
	before, err := statusFileInfo(path, selfFirewallFileMaxBytes)
	if os.IsNotExist(err) && path == defaultAndroidPackagesListPath && runtime.GOOS != "android" && !strings.HasPrefix(filepath.Clean(hncDir), "/data/") {
		return nil, nil
	}
	if err != nil {
		return nil, errSelfFirewallPackages
	}
	data, _, err := readRegularSnapshot(path, before, selfFirewallFileMaxBytes)
	if err != nil {
		return nil, errSelfFirewallPackages
	}
	p := &appPackageCatalog{
		source:   before,
		members:  make(map[int][]string),
		profiles: make(map[int]bool),
		byName:   make(map[appPackageKey]int),
		folded:   make(map[string]string),
		system:   make(map[int]bool),
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) < 2 {
			return nil, errSelfFirewallPackages
		}
		pkg := f[0]
		uid, err := strconv.Atoi(f[1])
		if err != nil || uid < 0 || uid > selfFirewallMaxAppUID || !validPackageToken(pkg) {
			return nil, errSelfFirewallPackages
		}
		user, _ := splitSelfFirewallUID(uid)
		p.profiles[user] = true
		p.members[uid] = append(p.members[uid], pkg)
		k := appPackageKey{user, pkg}
		if prev, ok := p.byName[k]; !ok || uid < prev {
			p.byName[k] = uid
		}
		lower := strings.ToLower(pkg)
		if old, ok := p.folded[lower]; ok && old != pkg {
			p.folded[lower] = ""
		} else {
			p.folded[lower] = pkg
		}
		isSystem := guardianIsSystemAppID(uid)
		if !isSystem && len(f) >= 5 {
			seinfo := strings.ToLower(f[4])
			isSystem = strings.Contains(seinfo, "platform") || strings.Contains(seinfo, "privapp")
		}
		if !isSystem && len(f) >= 4 {
			for _, prefix := range []string{"/system/", "/system_ext/", "/product/", "/vendor/", "/odm/", "/oem/", "/apex/", "/data/user_de/"} {
				if strings.HasPrefix(f[3], prefix) {
					isSystem = true
					break
				}
			}
		}
		if isSystem {
			p.system[uid] = true
		}
	}
	after, err := statusFileInfo(path, selfFirewallFileMaxBytes)
	if sc.Err() != nil || len(p.members) == 0 || err != nil || !sameStatusFile(before, after) {
		return nil, errSelfFirewallPackages
	}
	for uid, names := range p.members {
		slices.Sort(names)
		p.members[uid] = slices.Compact(names)
	}
	return p, nil
}

func changedSelfOwner(uid int) error {
	return &selfFirewallValidationError{Code: "conflict", Detail: "UID " + strconv.Itoa(uid) + " 的应用归属或共享成员已变化，请重新选择"}
}

// 只有旧版落盘记录能做一次大小写迁移。新请求及带有成员快照的记录始终精确匹配。
func (p *appPackageCatalog) firewallOwner(uid int, hint string, expected []string, legacy bool) (string, []string, error) {
	if isProtectedSelfFirewallPkg(hint) {
		return "", nil, &selfFirewallValidationError{Code: "protected_package", Detail: "禁止限制受保护的核心应用 (" + hint + ")"}
	}
	// 仅限没有系统包服务的非 Android 开发环境。
	if p == nil {
		return hint, expected, nil
	}
	members := p.byUID(uid)
	sandbox := sdkSandboxUIDForApp(selfHostUID(uid))
	var sandboxMembers []string
	if sandbox != 0 {
		sandboxMembers = p.members[p.key(sandbox)]
	}
	for _, names := range [][]string{members, sandboxMembers} {
		for _, name := range names {
			if isProtectedSelfFirewallPkg(name) {
				return "", nil, &selfFirewallValidationError{Code: "protected_package", Detail: "UID 归属受保护的核心应用 (" + name + ")"}
			}
		}
	}
	if len(members) == 0 || len(sandboxMembers) > 0 && !slices.Equal(members, sandboxMembers) {
		return "", nil, changedSelfOwner(uid)
	}
	if expected != nil {
		if !slices.Equal(members, expected) {
			return "", nil, changedSelfOwner(uid)
		}
	} else if len(members) != 1 {
		return "", nil, changedSelfOwner(uid)
	}
	if legacy && expected == nil {
		if hint == "" {
			return "", nil, changedSelfOwner(uid)
		}
		if hint == strings.ToLower(hint) {
			if p.folded[hint] != members[0] {
				return "", nil, changedSelfOwner(uid)
			}
			hint = members[0]
		}
	}
	if hint == "" && !legacy {
		hint = representativePackage(members)
	}
	if !slices.Contains(members, hint) {
		return "", nil, changedSelfOwner(uid)
	}
	for _, pkg := range members {
		if !isValidAndroidPkgName(pkg) {
			return "", nil, changedSelfOwner(uid)
		}
	}
	return hint, members, nil
}

// 已确认的换包必须撤下原规则；一次读失败则不得将未知归属误当成换包。
func (e *selfFirewallEngine) bindUIDRulesLocked(p *appPackageCatalog) {
	e.packageSource = nil
	if p != nil {
		e.packageSource = p.source
	}
	for uid, r := range e.uidRules {
		pkg, members, err := p.firewallOwner(uid, r.Pkg, r.Packages, true)
		if err != nil {
			delete(e.uidRules, uid)
			e.reselectUIDs = append(e.reselectUIDs, uid)
			e.bindingRepair = true
			continue
		}
		// 包名已经是小写时，也要把首次核实过的成员落盘，避免下次重启再次宽松匹配。
		if r.Pkg != pkg || !slices.Equal(r.Packages, members) {
			e.bindingRepair = true
		}
		r.Pkg, r.Packages, r.SharedUID = pkg, members, len(members) > 1
		e.uidRules[uid] = r
	}
	if len(e.reselectUIDs) > 0 {
		slices.Sort(e.reselectUIDs)
		e.reselectUIDs = slices.Compact(e.reselectUIDs)
		if len(e.reselectUIDs) > selfFirewallMaxUIDRules {
			e.reselectUIDs = e.reselectUIDs[:selfFirewallMaxUIDRules]
		}
	}
}

func (e *selfFirewallEngine) packageSourceChangedLocked() bool {
	if len(e.uidRules) == 0 {
		return false
	}
	path := e.packagesListPath
	if path == "" {
		path = defaultAndroidPackagesListPath
	}
	st, err := statusFileInfo(path, selfFirewallFileMaxBytes)
	return !sameStatusFile(st, e.packageSource) || err != nil && !os.IsNotExist(err)
}

// 无关安装事件或成员换序只更新包表代次，不能重建防火墙规则。
func (e *selfFirewallEngine) refreshBindingsLocked() {
	if !e.packageSourceChangedLocked() {
		return
	}
	index, err := readSelfFirewallPackages(e.packagesListPath, e.srvHncDir())
	if err != nil {
		e.loadFailedLocked(err)
		return
	}
	e.bindUIDRulesLocked(index)
	if e.bindingRepair {
		e.syncDirty.Store(true)
	}
}

func (e *selfFirewallEngine) confirmUIDSelection(uid int, hint string, expected []string, withdraw bool) (string, []string, error) {
	index, err := e.packages()
	expected = slices.Clone(expected)
	slices.Sort(expected)
	e.mu.Lock()
	prev, exists := e.uidRules[uid]
	stale := false
	if err == nil {
		host := selfHostUID(uid)
		for _, id := range []int{host, sdkSandboxUIDForApp(host)} {
			if r, ok := e.uidRules[id]; ok {
				if _, _, checkErr := index.firewallOwner(id, r.Pkg, r.Packages, true); checkErr != nil {
					stale = true
					break
				}
			}
		}
	}
	e.mu.Unlock()
	if err != nil {
		// 包表暂时不可读时，仍允许按同一份已知记录解除限制。
		if withdraw && exists && (hint == "" || prev.Pkg == hint) && (expected == nil || slices.Equal(expected, prev.Packages)) {
			return prev.Pkg, prev.Packages, nil
		}
		return "", nil, err
	}
	if stale {
		e.syncDirty.Store(true)
		if err := e.syncDataplane(); err != nil {
			return "", nil, err
		}
		return "", nil, changedSelfOwner(uid)
	}
	pkg, members, err := index.firewallOwner(uid, hint, expected, false)
	if guard, ok := err.(*selfFirewallValidationError); ok && guard.Code == "protected_package" {
		e.guardRejects.Add(1)
	}
	return pkg, members, err
}

// 包表可能在配置落盘与实际执行之间变化。已撤下的规则不能回报为生效。
func (e *selfFirewallEngine) sameActiveOwner(rule SelfFirewallUIDRule) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	active, ok := e.uidRules[rule.UID]
	return ok && active.Pkg == rule.Pkg && slices.Equal(active.Packages, rule.Packages)
}

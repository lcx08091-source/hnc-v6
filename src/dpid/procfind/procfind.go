// Package procfind —— HNC 进程检测的唯一权威实现(v5.26 T3)。
//
// 此前有四份各自为政的写法(httpd selfcheck 的 pidof 兜底、power_stats 的
// procTable+findPID、action_v511 runStatusScript 里的 shell pidof、
// bin/rc17_process_health.sh 的 ps -ef 扫描), 数值口径互相不一致, Android
// toybox 的 pidof/ps 还各有坑(带完整路径调用的进程会丢)。本包统一:
//   - 一次 /proc 扫描(Table), 拿到每个进程的 ppid / CPU ticks / starttime / cmdline
//   - 统一的查找语义(FindPID): Self → pidfile(存活+cmdline 校验) → cmdline 扫描
//
// FS 与 httpd 现有测试桩同构(ReadFile/ReadDir 函数字段), 测试可注入假 /proc。
package procfind

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// FS 读 /proc 的入口(测试注入)。
type FS struct {
	ReadFile func(string) ([]byte, error)
	ReadDir  func(string) ([]string, error)
	SelfPID  int
}

// New 返回真实 /proc 的 FS。
func New() FS {
	return FS{
		ReadFile: os.ReadFile,
		ReadDir: func(p string) ([]string, error) {
			ents, err := os.ReadDir(p)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(ents))
			for _, e := range ents {
				out = append(out, e.Name())
			}
			return out, nil
		},
		SelfPID: os.Getpid(),
	}
}

// Row 一次扫描得到的单个进程行。
type Row struct {
	PID, PPID int
	Own       uint64 // utime+stime (ticks)
	Child     uint64 // cutime+cstime (ticks)
	Start     uint64 // starttime (ticks)
	Cmdline   string // argv 以空格连接(NUL→空格)
	State     byte   // /proc/<pid>/stat 进程状态字符 ('S','R','Z','X'...)
	Comm      string // /proc/<pid>/stat 括号内的进程短名
}

func isDeadState(state byte) bool {
	return state == 'Z' || state == 'X' || state == 'x'
}

func parseStat(s string) (comm string, state byte, ppid int, own, child, start uint64, ok bool) {
	l := strings.IndexByte(s, '(')
	r := strings.LastIndexByte(s, ')')
	if l < 0 || r <= l {
		return
	}
	comm = s[l+1 : r]
	f := strings.Fields(s[r+1:])
	// f[0]=state(3) f[1]=ppid(4) f[11]=utime(14) f[12]=stime(15) f[13]=cutime(16) f[14]=cstime(17) f[19]=starttime(22)
	if len(f) < 20 || len(f[0]) == 0 {
		return
	}
	state = f[0][0]
	p, e0 := strconv.Atoi(f[1])
	u, e1 := strconv.ParseUint(f[11], 10, 64)
	st, e2 := strconv.ParseUint(f[12], 10, 64)
	cu, e3 := strconv.ParseInt(f[13], 10, 64) // cutime/cstime 是 long
	cs, e4 := strconv.ParseInt(f[14], 10, 64)
	sv, e5 := strconv.ParseUint(f[19], 10, 64)
	if e0 != nil || e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		return
	}
	if cu < 0 {
		cu = 0
	}
	if cs < 0 {
		cs = 0
	}
	return comm, state, p, u + st, uint64(cu) + uint64(cs), sv, true
}

// StatFields /proc/<pid>/stat → ppid, utime+stime, cutime+cstime, starttime。
// comm 可含空格/括号, 从最后一个 ')' 后切。
func StatFields(s string) (ppid int, own, child, start uint64, ok bool) {
	_, _, ppid, own, child, start, ok = parseStat(s)
	return
}

// Cmdline 读单个进程的 cmdline(NUL→空格, 首尾去空白), 失败返回空串。
func (fs FS) Cmdline(pid int) string {
	b, err := fs.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
}

// Table 一次扫描 /proc: pid → Row(不含 cmdline, 需要时用 Cmdline 单读; 自动过滤 Z/X 僵尸进程)。
func (fs FS) Table() map[int]Row {
	out := map[int]Row{}
	if fs.ReadDir == nil {
		return out
	}
	names, err := fs.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil || pid <= 0 {
			continue
		}
		b, err := fs.ReadFile("/proc/" + n + "/stat")
		if err != nil {
			continue
		}
		if comm, state, pp, own, ch, st, ok := parseStat(string(b)); ok {
			if isDeadState(state) {
				continue
			}
			out[pid] = Row{PID: pid, PPID: pp, Own: own, Child: ch, Start: st, State: state, Comm: comm}
		}
	}
	return out
}

// Def 「找一个 HNC 进程」的定义。
type Def struct {
	daemon   string   // 同一程序也有一次性入口时，完整核验程序名和常驻参数。
	Self     bool     // 是自己(httpd) → 直接返回 SelfPID
	PIDFiles []string // 相对 <hncDir>/run/ 的 pid 文件, 按序尝试
	Key      string   // pidfile 校验: cmdline 必含(cmdline 为空时回退校验 stat comm)
	ScanKey  string   // pidfile 全失效时扫 /proc: cmdline 必含(空则不扫)
}

func (fs FS) matches(d Def, pid int, key, comm string) bool {
	if d.daemon != "" {
		if raw, err := fs.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); err == nil && len(raw) != 0 {
			program, args, _ := strings.Cut(string(raw), "\x00")
			return filepath.Base(program) == d.daemon && DaemonArgs(d.daemon, args)
		}
		return comm == d.daemon
	}
	if cl := fs.Cmdline(pid); cl != "" {
		return strings.Contains(cl, key)
	}
	// 只有 PID 文件路径且 stat 短名匹配时才允许空 cmdline。
	if len(key) > 15 {
		key = key[:15]
	}
	return comm != "" && strings.Contains(comm, key)
}

// FindPID 统一查找: Self → pidfile(存活非僵尸 + cmdline 或 stat comm 含 Key)
// → ScanKey 扫描(升序, cmdline 含 ScanKey, 跳过自己与僵尸进程)。找不到返回 0。
// tab 可为 nil: pidfile 存活改读 /proc/<pid>/stat 判断, 只有走到扫描时才现建进程表
// (selfcheck 这种只查几个进程的调用方, 多数情况下不必扫全部 /proc)。
func (fs FS) FindPID(d Def, hncDir string, tab map[int]Row) int {
	if d.Self && fs.SelfPID > 0 {
		return fs.SelfPID
	}
	for _, f := range d.PIDFiles {
		b, err := fs.ReadFile(hncDir + "/run/" + f)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid <= 0 {
			continue
		}
		var comm string
		if tab != nil {
			row, ok := tab[pid]
			if !ok || isDeadState(row.State) {
				continue
			}
			comm = row.Comm
			if comm == "" && row.State == 0 {
				if sb, serr := fs.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); serr == nil {
					if c, st, _, _, _, _, sok := parseStat(string(sb)); sok {
						if isDeadState(st) {
							continue
						}
						comm = c
					}
				}
			}
		} else {
			sb, serr := fs.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
			if serr != nil {
				continue
			}
			c, st, _, _, _, _, sok := parseStat(string(sb))
			if !sok || isDeadState(st) {
				continue
			}
			comm = c
		}
		if d.Key == "" || fs.matches(d, pid, d.Key, comm) {
			return pid
		}
	}
	if d.ScanKey == "" {
		return 0
	}
	if tab == nil {
		tab = fs.Table()
	}
	pids := make([]int, 0, len(tab))
	for pid := range tab {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	for _, pid := range pids {
		if pid == fs.SelfPID || isDeadState(tab[pid].State) {
			continue
		}
		if fs.matches(d, pid, d.ScanKey, "") {
			return pid
		}
	}
	return 0
}

// specs HNC 进程的唯一定义表(v5.26 T3 审查补齐): pidfile / 校验关键字 / 扫描关键字
// 取自 power_stats 真机验证过的那份。selfcheck、/api/power、/api/run_status 都从这里取,
// 不再各自维护 —— 旧 selfcheck 的扫描关键字是裸 "hnc_dpid", 会把 hnc_dpid_guard.sh /
// hnc_dpid_supervisor 误认成 dpid(dpid 已死却报「在跑」)。
var specs = map[string]Def{
	"hnc_httpd": {Self: true, Key: "httpd"},
	"hotspotd":  {daemon: "hotspotd", PIDFiles: []string{"hotspotd.pid"}, Key: "hotspotd", ScanKey: "bin/hotspotd"},
	"hnc_dpid":  {daemon: "hnc_dpid", PIDFiles: []string{"dpid.child.pid", "dpid.pid"}, Key: "dpid", ScanKey: "bin/hnc_dpid -config"},
	// dpid 守护 = C hnc_launcher(v5.33 起唯一一种; 由它持锁写 dpid_guard.pid,
	// 看门狗拉起时写 launcher.pid)。原来按 shell guard 的名字认, C launcher 一直认不出。
	"dpid_guard": {daemon: "hnc_launcher", PIDFiles: []string{"dpid_guard.pid", "launcher.pid"}, Key: "hnc_launcher", ScanKey: "bin/hnc_launcher"},
	"watchdog":   {daemon: "hnc_watchdog", PIDFiles: []string{"watchdog.pid"}, Key: "watchdog", ScanKey: "hnc_watchdog"},
	// v5.33: offload_guard / clsact_wd 两个 shell 常驻循环已删(Go 看门狗调度)。
}

// Spec 按名字取进程定义(返回副本, 调用方改了不影响表)。未知名字 → 零值(找不到任何进程)。
func Spec(name string) Def {
	d := specs[name]
	d.PIDFiles = append([]string(nil), d.PIDFiles...)
	return d
}

// SpecNames 定义表里的全部名字(排序, 测试用)。
func SpecNames() []string {
	out := make([]string, 0, len(specs))
	for k := range specs {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

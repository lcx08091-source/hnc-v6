// m5.go — v5.30 T2: 迁移 M5, dpid 守护链收缩(4 层 → 2 层)。
//
// v5.29 的做法: service.sh 开机在 C hnc_launcher / shell hnc_dpid_guard.sh /
// Go hnc_dpid_supervisor 里三选一(写 run/dpid_launcher.choice), 外面还有
// service.sh 的哨兵循环(30 秒, shell)和本看门狗各自判 dpid / launcher 死活,
// 「launcher 坏了 → 直拉 dpid」的救命路径在哨兵里。v5.30 起默认走下面的形态,
// v5.33 起只剩这一种(shell guard / Go supervisor、开关 run/wd_m5.disabled 与
// 哨兵里的 dpid 检查都已删):
//   - C hnc_launcher 负责拉起 / 重启 dpid(ColorOS 上 Go 进程起子进程可能被拦,
//     所以 launcher 必须是 C);
//   - 本看门狗只盯 launcher(launcher 也挂了 → 拉 launcher), 以及 choice=direct
//     时直接盯 dpid;
//   - 救命路径搬到这里(行为照抄哨兵: launcher 不在、它的日志末 50 行里有
//     "TLS segment is underaligned" / "Aborted" / "cannot execute" /
//     "error: … executable" → dpid 不在就直拉 dpid, 并把 choice 原子改写为
//     direct)。比哨兵多一个条件: 日志要是最近 rescueLogFresh 内写过的
//     (哨兵注释写的是「最近 60 秒」, 实现只看末 50 行, 几天前的旧 abort 也算);
//     同时看 launcher.log(看门狗拉起的 launcher 写这里)与 dpid_guard.log
//     (service.sh / dpi_rebind 拉起的写这里)。
//   - service.sh 开机只测 C launcher(不能用就 direct), 哨兵循环不判 dpid /
//     launcher(只留看门狗兜底和回滚观察)。
//
// 进程风暴防线(v5.8.8 / v5.28 A3 / v5.40 pidfd):
//   - 若为本看门狗拉起的子进程(*os.Process), 优先通过 Go 1.26+ WithHandle(pidfd)
//     精确校验同一内核进程实例存活, 彻底免疫极端场景下的数字 PID 回绕复用;
//   - 若内核不支持 pidfd 或进程由外部拉起, 回退 pidfile + /proc/<pid>/cmdline
//     (原生程序只认 argv[0]，与 ./bin/hnc_proc.sh 的 pid_matches 一致),
//     pidfile 失效才扫 /proc, 从不调 ps;
//   - 任何「发现没活 → 拉起」都过 spawnGate: 基础冷却 m5SpawnBase, 拉起后
//     m5QuickDeath 内又死 = 一次失败, 冷却按 2^失败次数 翻倍, 封顶 m5SpawnMax;
//     活过 m5QuickDeath 清零。
//   - choice 缺失 / 不认识(含旧版留下的 guard / supervisor): launcher 二进制在
//     就按 launcher, 不在就 direct。
package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/procfind"
	"hnc.io/dpid/runfs"
)

const (
	m5SpawnBase    = 30 * time.Second // 拉起基础冷却(与 dpidRestartCD 同)
	m5SpawnMax     = 8 * time.Minute  // 冷却上限
	m5QuickDeath   = 2 * time.Minute  // 拉起后这么快又死 = 一次失败
	m5MaxBackoff   = 4                // 冷却最多翻 2^4 倍(再封顶 m5SpawnMax)
	rescueLogFresh = 10 * time.Minute // 救命路径: launcher 日志要是最近写过的
	rescueTail     = 50               // 救命路径: 看日志末尾多少行(同哨兵 tail -50)

	m5NameLauncher = "hnc_launcher"
	m5NameDpid     = "hnc_dpid"

	// 记账动作名(进 run/watchdog_actions.json, 自检「看门狗动作」可见)
	m5ActSpawnLauncher = "m5_spawn_launcher"
	m5ActSpawnDpid     = "m5_spawn_dpid"
	m5ActRescue        = "m5_rescue"
)

// 路径根与外部调用点(测试注入; 默认 = 生产)。
var (
	m5RunDir, m5LogDir, m5BinDir, m5EtcDir = runDir, logDir, binDir, hncDir + "/etc"
	m5ProcRoot                             = "/proc"
	m5SpawnFn                              = spawnDaemon
)

// ── 子进程 *os.Process 句柄跟踪(配合 pidfdProcessAlive 防 PID 回绕) ─────

var (
	spawnedProcsMu sync.Mutex
	spawnedProcs   = map[string]*os.Process{}
)

func trackSpawnedProcess(pidFile string, p *os.Process) {
	if pidFile == "" {
		return
	}
	spawnedProcsMu.Lock()
	if p == nil {
		delete(spawnedProcs, pidFile)
	} else {
		spawnedProcs[pidFile] = p
	}
	spawnedProcsMu.Unlock()
}

func lookupSpawnedProcess(pidFile string, pid int) *os.Process {
	if pidFile == "" || pid <= 0 {
		return nil
	}
	spawnedProcsMu.Lock()
	p := spawnedProcs[pidFile]
	spawnedProcsMu.Unlock()
	if p != nil && p.Pid == pid {
		return p
	}
	return nil
}

func untrackSpawnedProcess(pidFile string, p *os.Process) {
	if pidFile == "" || p == nil {
		return
	}
	spawnedProcsMu.Lock()
	if spawnedProcs[pidFile] == p {
		delete(spawnedProcs, pidFile)
	}
	spawnedProcsMu.Unlock()
}

// rescuePatterns 与哨兵 grep -qE 'TLS segment is underaligned|Aborted|cannot execute|error:.*executable' 同。
func rescueLineMatches(line string) bool {
	if strings.Contains(line, "TLS segment is underaligned") || strings.Contains(line, "Aborted") ||
		strings.Contains(line, "cannot execute") {
		return true
	}
	if i := strings.Index(line, "error:"); i >= 0 && strings.Contains(line[i:], "executable") {
		return true
	}
	return false
}

// ── 判活: pidfd 优先, 回退 pidfile + /proc/<pid>/cmdline ────────────────

// 原生程序只认执行文件名。脚本还可由明确的 Shell 解释，不能把
// 校验、复制文件等普通命令的路径参数误认成已经运行的守护进程。
func cmdlineHas(raw []byte, name string) bool {
	if name == "" || len(raw) == 0 {
		return false
	}
	arg0, args, _ := bytes.Cut(raw, []byte{0})
	base := filepath.Base(string(arg0))
	if base == name {
		return procfind.DaemonArgs(base, string(args))
	}
	if !strings.HasSuffix(name, ".sh") || !isShellInterpreterBase(base) {
		return false
	}
	script, rest, _ := bytes.Cut(args, []byte{0})
	if base == "busybox" || base == "toybox" {
		if string(script) != "sh" && string(script) != "ash" {
			return false
		}
		script, _, _ = bytes.Cut(rest, []byte{0})
	}
	return filepath.Base(string(script)) == name
}

func procCmdline(pid int) []byte {
	b, err := readWDFile(filepath.Join(m5ProcRoot, strconv.Itoa(pid), "cmdline"), 64<<10)
	if err != nil {
		return nil
	}
	return b
}

// pidfileAlive pidfile 里的 pid 还活着且确实是 name(pid 被复用成别的进程 → 0)。
// 当持有本看门狗拉起的 *os.Process 句柄时, 优先通过 pidfdProcessAlive 校验内核进程实例。
func pidfileAlive(pidFile, name string) int {
	b, err := runfs.ReadRegular(pidFile, 32)
	if err != nil {
		return 0
	}
	text := strings.TrimSpace(string(b))
	pid, err := strconv.Atoi(text)
	if err != nil || pid <= 0 || text != strconv.Itoa(pid) {
		return 0
	}
	return m5AlivePID(pidFile, name, pid)
}

// 子进程取得锁前可能还没有 PID 文件。此时即使 pid == 0，
// 也可通过进程句柄检查存活状态，无需代写 PID。
func m5AlivePID(path, name string, pid int) int {
	spawnedProcsMu.Lock()
	proc := spawnedProcs[path]
	spawnedProcsMu.Unlock()
	if proc != nil && (pid == 0 || pid == proc.Pid) {
		pid = proc.Pid
		if alive, supported := pidfdProcessAlive(proc); supported {
			if !alive {
				return 0
			}
			if m5ProcRoot == "/proc" {
				return pid
			}
		}
	}
	if pid > 0 && cmdlineHas(procCmdline(pid), name) {
		return pid
	}
	return 0
}

// procScan 扫 /proc 找 cmdline 匹配 name 的进程(排除自己)。
func procScan(name string) int {
	ents, err := os.ReadDir(m5ProcRoot)
	if err != nil {
		return 0
	}
	self := os.Getpid()
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == self {
			continue
		}
		if cmdlineHas(procCmdline(pid), name) {
			return pid
		}
	}
	return 0
}

// dpid.pid 由 dpid.lock 的持有者发布。另两个 C 进程在 PID 文件本身
// 加 flock，看门狗代写或代删会让下一实例锁住不同的 inode。
func workerOwnsPID(bin, path string) bool {
	switch filepath.Base(path) {
	case "dpid.pid", "dpid_guard.pid", "hotspotd.pid":
		return true
	}
	return filepath.Base(bin) == m5NameDpid
}

// m5Alive 只允许修复看门狗自有的 launcher.pid 展示缓存。
func m5Alive(name string, pidFiles ...string) int {
	for _, pf := range pidFiles {
		if pid := pidfileAlive(pf, name); pid > 0 {
			return pid
		}
	}
	for _, pf := range pidFiles {
		if pid := m5AlivePID(pf, name, 0); pid > 0 {
			return pid
		}
	}
	pid := procScan(name)
	if pid > 0 && name == m5NameLauncher && len(pidFiles) > 0 && pidFiles[0] == m5Pid("launcher.pid") {
		if st, err := os.Lstat(pidFiles[0]); os.IsNotExist(err) || (err == nil && runfs.ValidRegular(st)) {
			_ = publishWDNumber(pidFiles[0], int64(pid))
		}
	}
	return pid
}

// 仅在找不到进程时探测锁。读不到 PID 可能是进程正在启动，也可能受 /proc 可见性限制。
// 探测时不创建或替换锁文件，描述符也不能跨 exec 继承。
// 只有守护进程可以取得独占锁。
func m5LeaseFree(path string) bool {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return true
	}
	if err != nil || !runfs.ValidRegular(st) {
		return false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	got, err := f.Stat()
	if err != nil || !runfs.ValidRegular(got) || !os.SameFile(st, got) {
		return false
	}
	return syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) == nil && runfs.StillSource(path, st)
}

func m5LaunchAllowed(name, run string) bool {
	if name == "hotspotd" {
		return m5LeaseFree(filepath.Join(run, "hotspotd.pid"))
	}
	if name != m5NameLauncher && name != m5NameDpid {
		return true
	}
	return m5LeaseFree(filepath.Join(run, "dpid_guard.pid")) &&
		(name != m5NameDpid || m5LeaseFree(filepath.Join(run, "dpid.lock")))
}

// ── 拉起闸门(冷却 + 连续失败退避) ──────────────────────────────────────

type spawnGate struct {
	last    time.Time // 上次拉起
	fails   int       // 连续「拉起后很快又死」次数
	counted bool      // 本次拉起是否已记过失败 / 成功
}

func (g *spawnGate) cooldown() time.Duration {
	n := g.fails
	if n > m5MaxBackoff {
		n = m5MaxBackoff
	}
	cd := m5SpawnBase << uint(n)
	if cd > m5SpawnMax {
		cd = m5SpawnMax
	}
	return cd
}

// observe 每轮先报告进程死活: 拉起后 m5QuickDeath 内死了 → 失败 +1;
// 活过 m5QuickDeath → 清零。
func (g *spawnGate) observe(alive bool, now time.Time) {
	if g.last.IsZero() || g.counted {
		return
	}
	age := now.Sub(g.last)
	switch {
	case !alive && age < m5QuickDeath:
		g.fails++
		g.counted = true
	case alive && age >= m5QuickDeath:
		g.fails = 0
		g.counted = true
	case !alive:
		g.counted = true // 活过了一阵才死, 不算拉起失败
	}
}

// allow 冷却到了才放行(时钟倒退视为到了)。
func (g *spawnGate) allow(now time.Time) bool {
	if g.last.IsZero() {
		return true
	}
	d := now.Sub(g.last)
	return d < 0 || d >= g.cooldown()
}

func (g *spawnGate) spawned(now time.Time) {
	g.last = now
	g.counted = false
}

var m5Gates = map[string]*spawnGate{}

func m5Gate(name string) *spawnGate {
	g := m5Gates[name]
	if g == nil {
		g = &spawnGate{}
		m5Gates[name] = g
	}
	return g
}

// ── 主入口 ────────────────────────────────────────────────────────────

func m5Pid(name string) string { return filepath.Join(m5RunDir, name) }

// superviseDpidM5 每轮的 dpid 守护(mainLoop 调)。
func superviseDpidM5(choice string, now time.Time) {
	if watchdogShouldStop() {
		return
	}
	if choice == "direct" {
		m5EnsureDpid(now)
		return
	}
	// "launcher" / ""(choice 缺失: launcher 二进制在就按 launcher, 不在就 direct)
	if _, err := os.Stat(filepath.Join(m5BinDir, m5NameLauncher)); err != nil && choice == "" {
		m5EnsureDpid(now)
		return
	}
	g := m5Gate(m5NameLauncher)
	alive := m5Alive(m5NameLauncher, m5Pid("launcher.pid"), m5Pid("dpid_guard.pid")) > 0
	g.observe(alive, now)
	if alive || !m5LaunchAllowed(m5NameLauncher, m5RunDir) {
		return
	}
	if m5Rescue(now) {
		return
	}
	bin := filepath.Join(m5BinDir, m5NameLauncher)
	if _, err := os.Stat(bin); err != nil || !g.allow(now) {
		return
	}
	logf("M5: hnc_launcher gone, launching (cooldown=%v fails=%d)", g.cooldown(), g.fails)
	err := m5SpawnFn(bin, nil, filepath.Join(m5LogDir, "launcher.log"), m5Pid("launcher.pid"))
	g.spawned(now)
	m5Record(m5ActSpawnLauncher, err, now)
}

// m5EnsureDpid choice=direct: dpid 不在(且 launcher 也不在 —— 在的话它会拉)就直拉。
func m5EnsureDpid(now time.Time) {
	g := m5Gate(m5NameDpid)
	alive := m5Alive(m5NameDpid, m5Pid("dpid.pid")) > 0
	g.observe(alive, now)
	if alive || m5Alive(m5NameLauncher, m5Pid("launcher.pid"), m5Pid("dpid_guard.pid")) > 0 {
		return
	}
	m5SpawnDpid(now, g)
}

func m5SpawnDpid(now time.Time, g *spawnGate) {
	bin := filepath.Join(m5BinDir, m5NameDpid)
	if _, err := os.Stat(bin); err != nil || !g.allow(now) || !m5LaunchAllowed(m5NameDpid, m5RunDir) {
		return
	}
	logf("M5: hnc_dpid gone (direct mode), launching (cooldown=%v fails=%d)", g.cooldown(), g.fails)
	err := m5SpawnFn(bin, []string{"-config", filepath.Join(m5EtcDir, "dpi_config.json")},
		filepath.Join(m5LogDir, "dpid.log"), m5Pid("dpid.pid"))
	g.spawned(now)
	m5Record(m5ActSpawnDpid, err, now)
}

// launcherBroken launcher 的日志(最近 rescueLogFresh 内写过)末 rescueTail 行有 abort 字样。
func launcherBroken(now time.Time) bool {
	for _, f := range []string{"launcher.log", "dpid_guard.log", "dpid_launcher.log"} {
		p := filepath.Join(m5LogDir, f)
		st, err := os.Lstat(p)
		if err != nil || !runfs.ValidRegular(st) || now.Sub(st.ModTime()) > rescueLogFresh {
			continue
		}
		for _, ln := range tailLines(p, st, rescueTail) {
			if rescueLineMatches(ln) {
				return true
			}
		}
	}
	return false
}

// tailLines 文件末 n 行(只读最后 64 KiB)。
func tailLines(path string, st os.FileInfo, n int) []string {
	const maxTail = 64 << 10
	b, err := runfs.ReadRegularTail(path, st, maxTail)
	if err != nil {
		return nil
	}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), maxTail)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	return lines
}

// m5Rescue 救命路径(从哨兵搬来): launcher 坏了 → dpid 不在就直拉, choice 改写为 direct。
func m5Rescue(now time.Time) bool {
	if !launcherBroken(now) {
		return false
	}
	logf("M5: launcher broken (abort detected), fallback to direct dpid")
	g := m5Gate(m5NameDpid)
	if m5Alive(m5NameDpid, m5Pid("dpid.pid")) == 0 {
		m5SpawnDpid(now, g)
	}
	err := writeLauncherChoice("direct")
	if err != nil {
		logf("M5: write choice=direct: %v", err)
	}
	m5Record(m5ActRescue, err, now)
	return true
}

// writeLauncherChoice 原子改写 run/dpid_launcher.choice(tmp + fsync + rename, 同哨兵)。
func writeLauncherChoice(c string) error {
	return wdWriteAtomic(m5Pid("dpid_launcher.choice"), []byte(c+"\n"), 0o644)
}

func m5Record(name string, err error, now time.Time) {
	rc := 0
	if err != nil {
		rc = 1
		logf("M5: %s failed: %v", name, err)
	}
	runStatsFn(name, rc, err, 0, now)
}

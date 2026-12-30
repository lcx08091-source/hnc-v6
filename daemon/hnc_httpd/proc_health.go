package main

import (
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/procfind"
)

// v5.26 T3: /api/proc_health 的 Go 实现, 取代 bin/rc17_process_health.sh。
// JSON 字段与旧 shell 版完全一致(前端 webroot/js/stats.js 不改)。

type phPidfile struct {
	Pid   string `json:"pid"`
	Alive bool   `json:"alive"`
}

type phCounts struct {
	HncHTTPD      int `json:"hnc_httpd"`
	HncDPID       int `json:"hnc_dpid"`
	Hotspotd      int `json:"hotspotd"`
	WatchdogTotal int `json:"watchdog_total"`
	WatchdogMain  int `json:"watchdog_main"`
	// dpid 守护(v5.33 起只有 C hnc_launcher; 字段名沿用 rc17 的 dpid_guard_*,
	// 前端不用改)。launcher 多由看门狗拉起(父进程不是 1), 所以不按 PPID==1 数。
	GuardTotal int `json:"dpid_guard_total"`
	GuardMain  int `json:"dpid_guard_main"`
}

type phOut struct {
	SchemaVersion int                  `json:"schema_version"`
	Timestamp     int64                `json:"timestamp"`
	Status        string               `json:"status"`
	Detail        string               `json:"detail"`
	Counts        phCounts             `json:"counts"`
	Pidfiles      map[string]phPidfile `json:"pidfiles"`
}

// procHealthRole 只核对真正启动的程序和独立参数。短时版本查询、离线维护、
// 手动重绑等也会运行同一二进制，但不承担常驻职责。
func procHealthRole(raw, hncDir string) string {
	program, args, _ := strings.Cut(raw, "\x00")
	base := filepath.Base(program)
	switch base {
	case "sh", "mksh", "ash", "dash", "bash", "busybox", "toybox":
		script, rest, _ := strings.Cut(args, "\x00")
		if base == "busybox" || base == "toybox" {
			if script != "sh" && script != "ash" {
				return ""
			}
			script, rest, _ = strings.Cut(rest, "\x00")
		}
		op, _, _ := strings.Cut(rest, "\x00")
		if script == hncDir+"/bin/watchdog.sh" && op == "action" {
			return "watchdog-action"
		}
		return ""
	case "hnc_watchdog", "hnc_launcher":
		if args != "" {
			return ""
		}
	case "hnc_httpd", "hnc_dpid", "hotspotd":
		for arg := range strings.SplitSeq(args, "\x00") {
			if !strings.HasPrefix(arg, "-") {
				continue
			}
			key, _, _ := strings.Cut(arg, "=")
			switch strings.TrimLeft(key, "-") {
			case "version", "help", "h", "check-rules", "manual-rebind", "rebind-id",
				"dpi-rules-update", "rescue-run", "cleanup-tun0", "recover-radio", "recover-backup", "rollback-config",
				"internal-radio-control", "internal-radio-bands", "internal-radio-cells":
				return ""
			}
		}
	default:
		return ""
	}
	return base
}

// 主实例可能由 init 以外的 root 管理器收养。Go 看门狗与其当前的
// watchdog.sh action 子进程分开计数，子进程永远不能替代主实例。
func buildProcHealth(fs procfind.FS, hncDir string, now time.Time) phOut {
	tab := fs.Table()
	roles := make(map[int]string)
	for pid, row := range tab {
		// 常驻二进制名称都短于内核 comm 上限。除这些进程和看门狗
		// 直属子进程外，不需要再为后台应用逐个打开 cmdline。
		switch row.Comm {
		case "hnc_watchdog", "hnc_launcher", "hnc_httpd", "hnc_dpid", "hotspotd":
		default:
			if tab[row.PPID].Comm != "hnc_watchdog" {
				continue
			}
		}
		raw, err := fs.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
		if err == nil {
			if role := procHealthRole(string(raw), hncDir); role == "watchdog-action" || role == row.Comm {
				roles[pid] = role
			}
		}
	}
	out := phOut{
		SchemaVersion: 1,
		Timestamp:     now.Unix(),
		Status:        "ok",
		Detail:        "主实例正常",
		Pidfiles:      map[string]phPidfile{},
	}
	c := &out.Counts
	for pid, role := range roles {
		switch role {
		case "hnc_httpd":
			c.HncHTTPD++
		case "hnc_dpid":
			c.HncDPID++
		case "hotspotd":
			c.Hotspotd++
		case "hnc_watchdog":
			c.WatchdogMain++
			c.WatchdogTotal++
		case "watchdog-action":
			if roles[tab[pid].PPID] == "hnc_watchdog" {
				c.WatchdogTotal++
			}
		case "hnc_launcher":
			c.GuardTotal++
			c.GuardMain++
		}
	}
	// PID 复用时保留原登记数字方便定位，但仅在本次扫描确认角色时报告存活。
	pf := func(key, role string) {
		b, _ := fs.ReadFile(hncDir + "/run/" + key + ".pid")
		raw := strings.TrimSpace(string(b))
		pid, err := strconv.Atoi(raw)
		alive := err == nil && pid > 0 && raw == strconv.Itoa(pid) && roles[pid] == role
		out.Pidfiles[key] = phPidfile{Pid: raw, Alive: alive}
	}
	pf("httpd", "hnc_httpd")
	pf("dpid", "hnc_dpid")
	pf("dpid_guard", "hnc_launcher")
	pf("hotspotd", "hotspotd")
	pf("watchdog", "hnc_watchdog")

	// 状态级联(顺序与 rc17 一致, 后命中覆盖)
	warn := func(d string) { out.Status, out.Detail = "warn", d }
	if c.HncHTTPD != 1 {
		warn("hnc_httpd 数量异常")
	}
	if c.HncDPID != 1 {
		warn("hnc_dpid 数量异常")
	}
	if c.Hotspotd != 1 {
		warn("hotspotd 数量异常")
	}
	if c.WatchdogMain > 1 {
		warn("watchdog 主实例重复")
	}
	if c.GuardMain > 1 {
		warn("hnc_launcher 重复")
	}
	if c.WatchdogTotal-c.WatchdogMain > 3 {
		warn("watchdog 子进程偏多")
	}
	if c.GuardMain == 0 {
		choice, _ := fs.ReadFile(hncDir + "/run/dpid_launcher.choice")
		if strings.TrimSpace(string(choice)) == "launcher" {
			warn("hnc_launcher 未运行")
		}
	}
	// rc30.8: dpid_guard pidfile 缺失不升 warn(choice=direct 时没有 launcher)
	if !out.Pidfiles["hotspotd"].Alive {
		warn("hotspotd pidfile 不可用")
	}
	if !out.Pidfiles["watchdog"].Alive {
		warn("watchdog pidfile 不可用")
	}
	return out
}

// apiProcHealth GET /api/proc_health —— Go 实现(旧版透传 rc17_process_health.sh)。
func (s *server) apiProcHealth(w http.ResponseWriter, r *http.Request) {
	out := buildProcHealth(procfind.New(), s.hncDir, time.Now())
	writeJSON(w, http.StatusOK, out)
}

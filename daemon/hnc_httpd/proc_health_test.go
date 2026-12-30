package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/procfind"
)

// v5.26 T3: /api/proc_health Go 实现的单测(与被删的 rc17_process_health.sh
// 字段/级联语义一致)。

type phFake struct {
	files map[string]string
}

func (f phFake) setStat(pid, ppid int, comm string) {
	f.files[fmt.Sprintf("/proc/%d/stat", pid)] =
		fmt.Sprintf("%d (%s) S %d 1 1 0 -1 4194624 0 0 0 0 5 5 0 0 0 0 1 0 100 0 0 0 0 0 0 0 0 0 0", pid, comm, ppid)
}

func (f phFake) setCmd(pid int, cl string) {
	f.files[fmt.Sprintf("/proc/%d/cmdline", pid)] = strings.ReplaceAll(cl, " ", "\x00")
}

func (f phFake) fs() procfind.FS {
	return procfind.FS{
		ReadFile: func(p string) ([]byte, error) {
			if s, ok := f.files[p]; ok {
				return []byte(s), nil
			}
			return nil, fmt.Errorf("no such file: %s", p)
		},
		ReadDir: func(p string) ([]string, error) {
			if p != "/proc" {
				return nil, fmt.Errorf("bad dir %s", p)
			}
			seen := map[string]bool{}
			for k := range f.files {
				if strings.HasPrefix(k, "/proc/") && strings.HasSuffix(k, "/stat") {
					seen[strings.TrimSuffix(strings.TrimPrefix(k, "/proc/"), "/stat")] = true
				}
			}
			out := make([]string, 0, len(seen))
			for n := range seen {
				out = append(out, n)
			}
			return out, nil
		},
		SelfPID: 7,
	}
}

// 正常场景: 单实例各就各位 → status=ok, detail=主实例正常
func TestBuildProcHealthOK(t *testing.T) {
	f := phFake{files: map[string]string{}}
	f.setStat(7, 1, "hnc_httpd") // self
	f.setCmd(7, "/data/local/hnc/daemon/hnc_httpd/hnc_httpd")
	f.setStat(10, 1, "hotspotd") // ppid=1
	f.setCmd(10, "/data/local/hnc/bin/hotspotd")
	f.setStat(11, 1, "hnc_dpid")
	f.setCmd(11, "/data/local/hnc/bin/hnc_dpid -config /data/local/hnc/etc/dpi_config.json")
	f.setStat(12, 1, "hnc_watchdog")
	f.setCmd(12, "/data/local/hnc/bin/hnc_watchdog")
	f.files["/data/local/hnc/run/hotspotd.pid"] = "10\n"
	f.files["/data/local/hnc/run/watchdog.pid"] = "12\n"
	f.files["/data/local/hnc/run/dpid.pid"] = "11\n"

	out := buildProcHealth(f.fs(), "/data/local/hnc", time.Unix(1700000000, 0))
	if out.Status != "ok" || out.Detail != "主实例正常" {
		t.Fatalf("status=%q detail=%q, want ok/主实例正常", out.Status, out.Detail)
	}
	if out.Counts.HncHTTPD != 1 || out.Counts.Hotspotd != 1 || out.Counts.HncDPID != 1 {
		t.Fatalf("counts = %+v", out.Counts)
	}
	if out.Counts.WatchdogMain != 1 {
		t.Fatalf("watchdog_main = %d, want 1(ppid=1 + 完整路径)", out.Counts.WatchdogMain)
	}
	if !out.Pidfiles["hotspotd"].Alive || out.Pidfiles["hotspotd"].Pid != "10" {
		t.Fatalf("hotspotd pidfile = %+v", out.Pidfiles["hotspotd"])
	}
	// JSON 字段快照(与旧 shell 版字段一致)
	b, _ := json.Marshal(out)
	for _, k := range []string{`"schema_version":1`, `"timestamp":1700000000`, `"status":"ok"`,
		`"watchdog_total"`, `"watchdog_main"`, `"dpid_guard_total"`, `"dpid_guard_main"`,
		`"hnc_httpd"`, `"hnc_dpid"`, `"hotspotd"`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("JSON 缺字段 %s: %s", k, b)
		}
	}
}

// watchdog 主实例兜底: PPID≠1 但 pidfile 指向的进程 cmdline 含 watchdog → main=1
func TestBuildProcHealthWatchdogFallback(t *testing.T) {
	f := phFake{files: map[string]string{}}
	f.setStat(7, 1, "hnc_httpd")
	f.setCmd(7, "/data/local/hnc/daemon/hnc_httpd/hnc_httpd")
	f.setStat(10, 1, "hotspotd")
	f.setCmd(10, "hotspotd")
	f.setStat(11, 1, "hnc_dpid")
	f.setCmd(11, "hnc_dpid -config c")
	// watchdog 被 root 方案收养, ppid≠1
	f.setStat(20, 99, "hnc_watchdog")
	f.setCmd(20, "/data/local/hnc/bin/hnc_watchdog")
	f.files["/hnc/run/hotspotd.pid"] = "10\n"
	f.files["/hnc/run/watchdog.pid"] = "20\n"

	out := buildProcHealth(f.fs(), "/hnc", time.Unix(1, 0))
	if out.Counts.WatchdogMain != 1 {
		t.Fatalf("watchdog_main = %d, want 1(pidfile 兜底)", out.Counts.WatchdogMain)
	}
	if out.Status != "ok" {
		t.Fatalf("status = %q (%s), want ok", out.Status, out.Detail)
	}
}

// 级联: hotspotd 双实例 → warn "hotspotd 数量异常"(后面的 pidfile 检查不覆盖它)
func TestBuildProcHealthDupHotspotd(t *testing.T) {
	f := phFake{files: map[string]string{}}
	f.setStat(7, 1, "hnc_httpd")
	f.setCmd(7, "/x/hnc_httpd")
	f.setStat(10, 1, "hotspotd")
	f.setCmd(10, "hotspotd")
	f.setStat(30, 1, "hotspotd")
	f.setCmd(30, "hotspotd")
	f.setStat(11, 1, "hnc_dpid")
	f.setCmd(11, "hnc_dpid -config c")
	f.setStat(12, 1, "hnc_watchdog")
	f.setCmd(12, "/data/local/hnc/bin/hnc_watchdog")
	f.files["/hnc/run/hotspotd.pid"] = "10\n"
	f.files["/hnc/run/watchdog.pid"] = "12\n"

	out := buildProcHealth(f.fs(), "/hnc", time.Unix(1, 0))
	if out.Status != "warn" || out.Detail != "hotspotd 数量异常" {
		t.Fatalf("status=%q detail=%q, want warn/hotspotd 数量异常", out.Status, out.Detail)
	}
}

// shell 守护脚本不计数: "sh xxx.sh hnc_dpid" 这类包装行不进 argv0 计数
func TestBuildProcHealthScriptNotCounted(t *testing.T) {
	f := phFake{files: map[string]string{}}
	f.setStat(7, 1, "hnc_httpd")
	f.setCmd(7, "/x/hnc_httpd")
	f.setStat(10, 1, "hotspotd")
	f.setCmd(10, "hotspotd")
	f.setStat(11, 1, "hnc_dpid")
	f.setCmd(11, "hnc_dpid -config c")
	// 一个 sh 包装进程, cmdline 里带 .sh 与 hnc_dpid 字样
	f.setStat(50, 1, "sh")
	f.setCmd(50, "sh /data/local/hnc/bin/some_helper.sh hnc_dpid")
	f.setStat(12, 1, "hnc_watchdog")
	f.setCmd(12, "/data/local/hnc/bin/hnc_watchdog")
	f.files["/hnc/run/hotspotd.pid"] = "10\n"
	f.files["/hnc/run/watchdog.pid"] = "12\n"

	out := buildProcHealth(f.fs(), "/hnc", time.Unix(1, 0))
	if out.Counts.HncDPID != 1 {
		t.Fatalf("hnc_dpid count = %d, want 1(.sh 包装不计数)", out.Counts.HncDPID)
	}
	if out.Status != "ok" {
		t.Fatalf("status = %q (%s)", out.Status, out.Detail)
	}
}

// v5.33: dpid 守护只剩 C hnc_launcher —— dpid_guard_* 数 launcher(看门狗拉起的
// 父进程不是 1 也算); 两个 launcher → warn。旧版数的是已删的 hnc_dpid_guard.sh,
// launcher 在跑也报 0。
func TestBuildProcHealthLauncherCounted(t *testing.T) {
	f := phFake{files: map[string]string{}}
	f.setStat(7, 1, "hnc_httpd")
	f.setCmd(7, "/hnc/daemon/hnc_httpd/hnc_httpd")
	f.setStat(10, 1, "hotspotd")
	f.setCmd(10, "/hnc/bin/hotspotd")
	f.setStat(12, 1, "hnc_watchdog")
	f.setCmd(12, "/hnc/bin/hnc_watchdog")
	f.setStat(13, 12, "hnc_launcher") // 看门狗拉起
	f.setCmd(13, "/hnc/bin/hnc_launcher")
	f.setStat(11, 13, "hnc_dpid")
	f.setCmd(11, "/hnc/bin/hnc_dpid -config /hnc/etc/dpi_config.json")
	f.files["/hnc/run/hotspotd.pid"] = "10\n"
	f.files["/hnc/run/watchdog.pid"] = "12\n"

	out := buildProcHealth(f.fs(), "/hnc", time.Unix(1, 0))
	if out.Counts.GuardMain != 1 || out.Counts.GuardTotal != 1 {
		t.Fatalf("dpid_guard main/total = %d/%d, want 1/1(launcher 父进程是看门狗)", out.Counts.GuardMain, out.Counts.GuardTotal)
	}
	if out.Status != "ok" {
		t.Fatalf("status = %q (%s), want ok", out.Status, out.Detail)
	}

	f.setStat(14, 1, "hnc_launcher")
	f.setCmd(14, "/hnc/bin/hnc_launcher")
	out = buildProcHealth(f.fs(), "/hnc", time.Unix(1, 0))
	if out.Counts.GuardMain != 2 || out.Status != "warn" || out.Detail != "hnc_launcher 重复" {
		t.Fatalf("两个 launcher: main=%d status=%q detail=%q, want 2/warn/hnc_launcher 重复", out.Counts.GuardMain, out.Status, out.Detail)
	}
}

// 同名辅助任务、被复用的 PID 和被 root 管理器收养的主进程不应混在一起。
func TestProcHealthWatchdogRolesRC2(t *testing.T) {
	f := phFake{files: map[string]string{}}
	for pid, name := range map[int]string{7: "hnc_httpd", 10: "hotspotd", 11: "hnc_dpid", 12: "hnc_watchdog"} {
		f.setStat(pid, 93, name)
		f.setCmd(pid, "/hnc/bin/"+name)
	}
	f.files["/hnc/run/hotspotd.pid"] = "10\n"
	f.files["/hnc/run/watchdog.pid"] = "12\n"
	f.files["/hnc/run/dpid_launcher.choice"] = "direct\n"
	read := func() phOut { return buildProcHealth(f.fs(), "/hnc", time.Unix(1, 0)) }
	if p := read(); p.Status != "ok" || p.Counts.WatchdogMain != 1 || p.Counts.WatchdogTotal != 1 || p.Counts.GuardMain != 0 {
		t.Errorf("direct mode: %+v", p)
	}
	f.files["/hnc/run/dpid_launcher.choice"] = "launcher\n"
	if p := read(); p.Status != "warn" || p.Detail != "hnc_launcher 未运行" {
		t.Errorf("launcher configured but missing: %+v", p)
	}
	f.files["/hnc/run/dpid_launcher.choice"] = "direct\n"
	f.setStat(13, 12, "sh")
	f.setCmd(13, "/system/bin/sh /hnc/bin/watchdog.sh action restore_rules")
	f.setStat(14, 1, "cat")
	f.setCmd(14, "cat /hnc/bin/hnc_watchdog /hnc/bin/watchdog.sh")
	f.setStat(15, 1, "hnc_watchdog")
	f.setCmd(15, "/hnc/bin/hnc_watchdog --version")
	f.setStat(16, 12, "hnc_dpid")
	f.setCmd(16, "/hnc/bin/hnc_dpid -config /hnc/etc/dpi_config.json -manual-rebind auto")
	f.setStat(17, 12, "hnc_httpd")
	f.setCmd(17, "/hnc/bin/hnc_httpd -hnc-dir /hnc -recover-radio")
	f.setStat(19, 1, "sh")
	f.setCmd(19, "sh /hnc/bin/watchdog.sh action full_restore")
	f.setStat(20, 12, "sh")
	f.files["/proc/20/cmdline"] = "sh\x00-c\x00/hnc/bin/watchdog.sh action full_restore\x00"
	f.setStat(21, 12, "hnc_launcher")
	f.setCmd(21, "/hnc/bin/hnc_launcher --version")
	f.setStat(22, 12, "sh")
	f.setCmd(22, "/hnc/bin/hnc_watchdog")
	if p := read(); p.Status != "ok" || p.Counts.WatchdogMain != 1 || p.Counts.WatchdogTotal != 2 || !p.Pidfiles["watchdog"].Alive {
		t.Errorf("temporary operations confused with daemons: %+v", p)
	}
	fs := f.fs()
	readFile := fs.ReadFile
	fs.ReadFile = func(path string) ([]byte, error) {
		if path == "/proc/14/cmdline" || path == "/proc/19/cmdline" {
			t.Errorf("unrelated cmdline read: %s", path)
		}
		return readFile(path)
	}
	buildProcHealth(fs, "/hnc", time.Unix(1, 0))
	f.setStat(18, 48, "hnc_watchdog")
	f.setCmd(18, "/hnc/bin/hnc_watchdog")
	if p := read(); p.Counts.WatchdogMain != 2 || p.Status != "warn" || p.Detail != "watchdog 主实例重复" {
		t.Errorf("two non-init parents: %+v", p)
	}
	delete(f.files, "/proc/18/stat")
	for _, pid := range []string{"13", "14", "15", "broken"} {
		f.files["/hnc/run/watchdog.pid"] = pid
		if p := read(); p.Status != "warn" || p.Pidfiles["watchdog"].Alive || p.Counts.WatchdogMain != 1 {
			t.Errorf("stale PID %s: %+v", pid, p)
		}
	}
	f.files["/hnc/run/watchdog.pid"] = "12"
	f.setStat(12, 1, "system_server")
	f.setCmd(12, "system_server")
	if p := read(); p.Status != "warn" || p.Pidfiles["watchdog"].Alive || p.Counts.WatchdogMain != 0 {
		t.Errorf("missing watchdog with recycled PID: %+v", p)
	}
}

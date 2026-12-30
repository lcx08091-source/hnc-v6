//go:build linux && !android && hnc_capability_netns

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 只能在全新 user + net + mount namespace 中运行，/sys 要映射到该 netns。
// 导出 HNC_HOST_NET=$(readlink /proc/self/ns/net) 后再 unshare，最后执行
// go test -tags=hnc_capability_netns -count=1 -run '^TestCapabilityRefreshNetNS$' .
func TestCapabilityRefreshNetNS(t *testing.T) {
	host := os.Getenv("HNC_HOST_NET")
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil || !strings.HasPrefix(host, "net:[") || current == host || os.Getenv("HNC_SYS_NET") != "" {
		t.Fatal("requires a dedicated network namespace")
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("requires only loopback")
	}
	dirs, err := os.ReadDir("/sys/class/net")
	if err != nil || len(dirs) != 1 || dirs[0].Name() != "lo" {
		t.Fatal("mount an isolated sysfs first")
	}
	s := listingServer620(t, "{}", time.Now())
	d := s.hncDir
	bin := filepath.Join(d, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	// scRealRunner 使用 Android 的 PATH。把当前命名空间实际使用的工具映射到运行目录。
	for _, name := range strings.Fields("sh ip tc mkdir rm rmdir mv chmod cat grep awk sed head tail date stat tr cut tee sleep basename mktemp uname") {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"capability_probe.sh", "hnc_env.sh", "tc_ownership.sh", "hnc_lock.sh", "qdisc_caps.sh", "check_offload.sh"} {
		b, err := os.ReadFile(filepath.Join("../../bin", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, name), b, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := func(name string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		b, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v %v: %s", name, args, err, b)
		}
		return string(b)
	}
	setup := func() int {
		cmd("ip", "link", "add", "dev", "wlan0", "type", "dummy")
		cmd("ip", "addr", "add", "192.168.43.1/24", "dev", "wlan0")
		cmd("ip", "link", "set", "dev", "wlan0", "up")
		_, idx := capabilityTarget(d)
		if idx <= 0 {
			t.Fatal("missing wlan0 index")
		}
		return idx
	}
	writeFileT(t, filepath.Join(d, "run", "hnc_state"), "ACTIVE:wlan0\n")
	writeFileT(t, filepath.Join(d, "run", "iface.cache"), "ap-old\n")
	idx := setup()
	before := cmd("tc", "qdisc", "show", "dev", "wlan0")
	resetSelfcheckState()
	defer resetSelfcheckState()
	get := func(path string, handler http.HandlerFunc) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest("GET", path, nil))
		var m map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &m) != nil {
			t.Fatalf("%s HTTP %d: %s", path, w.Code, w.Body)
		}
		return m
	}
	hub := s.CoreHub()
	defer hub.Close()
	checkIndex := func(want int) {
		t.Helper()
		hub.RefreshSnapshotNow()
		vec, _ := get("/api/vector_sync", s.apiVectorSync)["live"].(map[string]any)
		for source, m := range map[string]map[string]any{
			"vector": vec, "devices": get("/api/devices", s.apiDevices), "live": get("/api/live", s.apiLive),
		} {
			if m["hotspot_ifindex"] != float64(want) || m["hotspot_active"] != (want > 0) ||
				m["hotspot_state_available"] != true ||
				(want > 0 && (m["hotspot_iface"] != "wlan0" || m["hotspot_ip"] != "192.168.43.1")) ||
				(want == 0 && (m["hotspot_iface"] != "" || m["hotspot_ip"] != "")) {
				t.Fatalf("%s interface generation %d: %+v", source, want, m)
			}
		}
	}
	checkIndex(idx)
	// 测试空间不挂 Android tether BPF 映射。独立脚本仍须将实际缺失状态绑定到当前接口。
	s.runOffloadCheck()
	if got := get("/api/offload_status", s.apiOffloadStatus); s.offloadCache.ifindex != idx ||
		got["detail"] != "NOMAP" || got["sample_available"] != false {
		t.Fatalf("unbound offload sample: %+v %+v", s.offloadCache, got)
	}
	refresh := func() scItem {
		t.Helper()
		result := actionSelfcheckRun(d, map[string]string{"reprobe": "1"})
		var r scReport
		if !result.OK || json.Unmarshal([]byte(result.Detail), &r) != nil {
			t.Fatalf("reprobe action failed %+v", result)
		}
		return findItem(t, &r, "shaping", "cap_probe")
	}
	clean := func() {
		t.Helper()
		links, err := net.Interfaces()
		if err != nil || len(links) != 2 || cmd("tc", "qdisc", "show", "dev", "wlan0") != before {
			t.Fatalf("scratch link left behind or qdisc changed: %+v %v", links, err)
		}
		if _, err := os.Stat(filepath.Join(d, "run", "capability_probe.lock")); !os.IsNotExist(err) {
			t.Fatal("probe still locked")
		}
	}
	first := refresh()
	read := capabilityResponseRC2(t, s)
	c, _ := read["capabilities"].(map[string]any)
	q, _ := read["qdisc_caps"].(map[string]any)
	if first.Status != scOK || first.Refresh != "fresh" || first.ProbeID == "" || c["probe_id"] != first.ProbeID ||
		c["probe_iface"] != "wlan0" || c["probe_ifindex"] != float64(idx) || c["tc_htb"] != true ||
		q["probe_id"] != first.ProbeID || q["module_load_attempted"] != false || q["module_probe_deferred"] != true {
		t.Fatalf("report=%+v snapshot=%+v", first, read)
	}
	t.Logf("iface=wlan0 index=%d HTB=%v uplink=%v netem=%v queue=%v refresh=%v", idx, c["tc_htb"], c["uplink_mode"], c["tc_netem"], q["chosen"], first.Refresh)
	clean()
	lock := filepath.Join(d, "run", "capability_probe.lock")
	writeFileT(t, filepath.Join(lock, "pid"), strconv.Itoa(os.Getpid())+"\n")
	if it := refresh(); it.Refresh != "unconfirmed" || it.ProbeID != "" || it.Status != scWarn {
		t.Fatalf("busy probe reported a refresh: %+v", it)
	}
	saved, err := readRuntimeCapabilities(d)
	if err != nil || saved["probe_id"] != first.ProbeID {
		t.Fatalf("busy probe changed the previous snapshot: %+v, %v", saved, err)
	}
	// 释放的持有者进程不再存在，临时目录和实际热点接口均已知归属。
	short := exec.Command("true")
	if err := short.Run(); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, filepath.Join(lock, "pid"), strconv.Itoa(short.Process.Pid)+"\n")
	cmd("ip", "link", "del", "dev", "wlan0")
	next := setup()
	checkIndex(next)
	if got := get("/api/offload_status", s.apiOffloadStatus); got["detail"] != "PENDING" {
		t.Fatalf("old offload cache survived new ifindex: %+v", got)
	}
	if next == idx || capabilityResponseRC2(t, s)["reason"] != "stale" {
		t.Fatal("recreated same-name interface retained the old snapshot")
	}
	second := refresh()
	if second.Refresh != "fresh" || second.ProbeID == first.ProbeID {
		t.Fatalf("new interface not reprobed: %+v", second)
	}
	saved, err = readRuntimeCapabilities(d)
	if err != nil || saved["probe_id"] != second.ProbeID || saved["probe_ifindex"] != json.Number(strconv.Itoa(next)) {
		t.Fatalf("wrong interface after recovery: %+v, %v", saved, err)
	}
	clean()
	s.runOffloadCheck()
	if got := get("/api/offload_status", s.apiOffloadStatus); got["detail"] != "NOMAP" {
		t.Fatalf("new offload sample unavailable: %+v", got)
	}
	// 有些热点重启时保留网卡。看门狗切换状态文件但名称、地址、索引均相同。
	state := filepath.Join(d, "run", "hnc_state")
	writeFileT(t, state, "PENDING\n")
	checkIndex(0)
	writeFileT(t, state+".new", "ACTIVE:wlan0\n")
	if err := os.Rename(state+".new", state); err != nil {
		t.Fatal(err)
	}
	checkIndex(next)
	if got := get("/api/offload_status", s.apiOffloadStatus); got["detail"] != "PENDING" {
		t.Fatalf("old offload cache survived same-index restart: %+v", got)
	}
	cmd("ip", "link", "del", "dev", "wlan0")
}

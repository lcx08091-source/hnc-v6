package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// 流量只来自测试表。双栈标记走正式生成和读回流程，队列与规则表均为内存替身。
const (
	leashTestMAC  = "02:13:44:88:10:01"
	leashPeerMAC  = "02:13:44:88:10:02"
	leashClient4  = "192.168.43.61"
	leashClient6  = "2001:db8:1::61"
	leashServer4  = "198.51.100.13"
	leashServer6  = "2001:db8:2::13"
	leashTestHost = "updates.cdn-apple.com"
	leashMiB      = 1 << 20
)

type leashSessionTest struct {
	t      *testing.T
	dir    string
	srv    *server
	mux    *http.ServeMux
	engine *updateLeashEngine
	fw     *fwLab
}

func newLeashSessionTest(t *testing.T) *leashSessionTest {
	t.Helper()
	dir := setupNativeTierTestEnv(t, "ap13")
	filterStubConn(t, dir)
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "run", "leash.ct"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "run", "leash.acct"))
	ctState.mu.Lock()
	snap, prev, tried := ctState.snap, ctState.prev, ctState.acctTried
	ctState.snap, ctState.prev, ctState.acctTried = nil, nil, true
	ctState.mu.Unlock()
	t.Cleanup(func() {
		ctState.mu.Lock()
		ctState.snap, ctState.prev, ctState.acctTried = snap, prev, tried
		ctState.mu.Unlock()
	})
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(name string) (int, error) {
			if name == "ap13" {
				return 13, nil
			}
			return 0, os.ErrNotExist
		}
	})
	state, addr := ipv6StackStateFn, ifaceHasIPv6AddrFn
	ipv6StackStateFn = func() string { return "enabled" }
	ifaceHasIPv6AddrFn = func(name string) (bool, bool) { return name == "ap13", true }
	t.Cleanup(func() { ipv6StackStateFn, ifaceHasIPv6AddrFn = state, addr })
	l := &leashSessionTest{t: t, dir: dir, fw: installFWLab(t)}
	l.write("data/rules.json", `{"devices":{}}`)
	l.write("data/devices.json", fmt.Sprintf(`{"%s":{"ip":"%s","ipv6":"%s","online":true,"last_seen":%d},"%s":{"ip":"192.168.43.62","online":true,"last_seen":%d}}`, leashTestMAC, leashClient4, leashClient6, time.Now().Unix(), leashPeerMAC, time.Now().Unix()))
	l.boot()
	return l
}

func (l *leashSessionTest) boot() {
	s := newServer(l.dir)
	l.t.Cleanup(func() { s.dnsTK().Shutdown(); v6Registry.Delete(s); waitOffloadGuardAsyncIdle() })
	l.srv, l.mux = s, http.NewServeMux()
	registerV6FeatureRoutes(l.mux, s)
	l.mux.HandleFunc("/api/action", s.handleAction)
	l.engine = s.v6State().leash
	l.engine.activityHook = func() (<-chan struct{}, Activity) {
		return nil, Activity{Known: true, HotspotActive: true, ClientsOnline: 2, HotspotIface: "ap13"}
	}
	l.engine.applyDataplaneFn = func(string, uint32, int) error { return nil }
	l.engine.removeNativeFn = func(string, uint32) error { return nil }
	l.engine.invalidateFn = func(string, string) {}
}
func (l *leashSessionTest) write(path, data string) {
	path = filepath.Join(l.dir, path)
	writeFileT(l.t, path, data)
	if l.srv != nil {
		l.srv.jsonCache.Invalidate(path)
	}
}
func (l *leashSessionTest) action(action, host string) map[string]any {
	l.t.Helper()
	body := fmt.Sprintf(`{"action":"%s","mac":"%s","dst_host":"%s","session_key":"%s|%s"}`, action, leashTestMAC, host, leashTestMAC, host)
	r := doV6JSONReq(l.t, l.mux, http.MethodPost, testLeashPath, body)
	var out map[string]any
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &out) != nil {
		l.t.Fatalf("%s: %d %s", action, r.Code, r.Body.String())
	}
	return out
}
func (l *leashSessionTest) marked(src, dst string) bool {
	table, bits := "iptables mangle", "/32"
	if strings.Contains(src, ":") {
		table, bits = "ip6tables mangle", "/128"
	}
	return strings.Contains(l.fw.tables[table], "-A HNC_V6_LEASH -s "+dst+bits+" -d "+src+bits+" -j MARK")
}
func leashInput(key string, n uint64) UpdateFlowInput {
	return UpdateFlowInput{FlowKey: key, MAC: leashTestMAC, SrcIP: leashClient4, DstIP: leashServer4, DstHost: leashTestHost, DownBytes: n * leashMiB}
}
func (l *leashSessionTest) one(now time.Time, flows ...UpdateFlowInput) UpdateLeashSession {
	l.t.Helper()
	got := l.engine.ObserveFlows(now, flows)
	if len(got) != 1 {
		l.t.Fatal(got)
	}
	return got[0]
}
func leashJSONRow(t *testing.T, s UpdateLeashSession) map[string]any {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err = json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLeashSessionDualStackTargets(t *testing.T) {
	l := newLeashSessionTest(t)
	a, b, c := leashInput("a", 30), leashInput("b", 170), leashInput("c", 201)
	b.SrcIP, b.DstIP = leashClient6, leashServer6
	c.MAC, c.SrcIP, c.DstIP = leashPeerMAC, "192.168.43.62", "198.51.100.15"
	now := time.Now()
	for i, set := range [][]UpdateFlowInput{{a, b, c}, {b, a, c}, {b, c}} {
		got := l.engine.ObserveFlows(now.Add(time.Duration(i)*time.Second), set)
		if len(got) != 2 || l.engine.summary()["applied_count"] != 2 || !l.marked(b.SrcIP, b.DstIP) || l.marked(a.SrcIP, a.DstIP) != (i < 2) || !l.marked(c.SrcIP, c.DstIP) {
			t.Fatal(i, got)
		}
		for _, s := range got {
			r := leashJSONRow(t, s)
			if r["owner_verified"] != true || r["applied_verified"] != true {
				t.Errorf("顺序 %d 归属或核验缺失 %+v", i, r)
			}
		}
	}
	l.write("data/devices.json", fmt.Sprintf(`{"%s":{"ip":"%s","online":true,"last_seen":%d},"%s":{"ip":"%s","ipv6":"%s","online":true,"last_seen":%d}}`, leashTestMAC, a.SrcIP, time.Now().Unix(), leashPeerMAC, c.SrcIP, b.SrcIP, time.Now().Unix()))
	got := l.engine.ObserveFlows(now.Add(5*time.Second), []UpdateFlowInput{c})
	if len(got) != 2 || l.marked(b.SrcIP, b.DstIP) || !l.marked(c.SrcIP, c.DstIP) || l.engine.summary()["applied_count"] != 1 {
		t.Fatal(got)
	}
	for _, s := range got {
		if leashJSONRow(t, s)["owner_verified"] != (s.MAC == leashPeerMAC) {
			t.Error(s)
		}
	}
}
func TestLeashSessionCompleteSampleAndTupleReuse(t *testing.T) {
	l := newLeashSessionTest(t)
	now := time.Now()
	a, b := leashInput("a", 160), leashInput("b", 40)
	b.SrcIP, b.DstIP = leashClient6, leashServer6
	if g := l.one(now, a, b); g.AppliedKbps != 1500 {
		t.Fatal(g)
	}
	if g := l.one(now.Add(time.Second)); g.AppliedKbps != 1500 {
		t.Fatal("仅重算不应清除目标", g)
	}
	other4, other6 := a, b
	other4.FlowKey, other6.FlowKey = "other4", "other6"
	other4.DstHost, other6.DstHost = "notes.example", "media.example"
	if g := l.one(now.Add(5*time.Second), other4, other6); g.DownBytes != 200*leashMiB || g.AppliedKbps != 0 || l.marked(a.SrcIP, a.DstIP) || l.marked(b.SrcIP, b.DstIP) {
		t.Error("非更新服务仍被标记", g)
	}
	if g := l.one(now.Add(6*time.Second), a); g.DownBytes != 360*leashMiB || g.AppliedKbps != 1500 || !l.marked(a.SrcIP, a.DstIP) {
		t.Error("续传未结转", g)
	}
	for _, first := range []uint64{7, 8, 9} {
		now = now.Add(time.Hour)
		l.one(now, leashInput("same", 8))
		for _, sec := range []int{5, 125} {
			l.one(now.Add(time.Duration(sec)*time.Second), []UpdateFlowInput{}...)
		}
		l.one(now.Add(130*time.Second), leashInput("same", first))
		if g := l.one(now.Add(180*time.Second), leashInput("same", 194)); g.DownBytes != 202*leashMiB || g.AppliedKbps != 1500 {
			t.Errorf("复用 %d MiB %+v", first, g)
		}
	}
}
func TestLeashSessionClassificationGap(t *testing.T) {
	for _, kind := range []string{"domain", "ratio"} {
		t.Run(kind, func(t *testing.T) {
			l := newLeashSessionTest(t)
			now := time.Now()
			for i := uint64(0); i < 5; i++ {
				a, b := leashInput("a", 67+i), leashInput("b", 29+i)
				b.DstIP = "198.51.100.14"
				a.UpBytes = a.DownBytes / 4
				want := 96 + 2*i
				if i%2 == 1 {
					want--
					if kind == "domain" {
						a.DstHost = ""
					} else {
						a.UpBytes++
					}
				}
				g := l.one(now.Add(time.Duration(i)*time.Second), a, b)
				if g.DownBytes != want*leashMiB || g.AppliedKbps != 0 {
					t.Errorf("第 %d 轮期望 %d MiB，实际 %+v", i, want, g)
				}
			}
			// 同一个键的可信计数回退，上一实例只结算一次。
			if g := l.one(now.Add(6*time.Second), leashInput("a", 3)); g.DownBytes != 107*leashMiB {
				t.Fatal(g)
			}
		})
	}
}
func TestLeashSessionExpiryBeforeMerge(t *testing.T) {
	for _, bypass := range []bool{false, true} {
		for _, delta := range []time.Duration{-1, 0, time.Second} {
			t.Run(fmt.Sprint(bypass, "/", delta), func(t *testing.T) {
				l := newLeashSessionTest(t)
				now := time.Now()
				first, second := uint64(195), uint64(5)
				if bypass {
					first, second = 204, 201
				}
				l.one(now, leashInput("a", first))
				if bypass {
					l.action("bypass_once", leashTestHost)
				}
				if _, armed := l.engine.evalNoClientsRelease(now.Add(time.Second)); armed {
					t.Fatal("空闲时不应开启轮询")
				}
				g := l.one(now.Add(10*time.Minute+delta), leashInput("b", second))
				want := second
				if delta < 0 {
					want += first
				}
				if g.DownBytes != want*leashMiB || g.BypassOnce != (bypass && delta < 0) || (g.AppliedKbps > 0) != (want >= 200 && !g.BypassOnce) {
					t.Fatal(g)
				}
			})
		}
	}
}

func TestLeashSessionAccountingAndReadGaps(t *testing.T) {
	l := newLeashSessionTest(t)
	now := time.Now().Unix()
	l.write("run/dpi_ipname.json", fmt.Sprintf(`{"entries":{"%s":{"name":"%s","client":"%s","ts":%d,"exp":%d}}}`, leashServer4, leashTestHost, leashTestMAC, now, now+300))
	row := func(port int, down int64) string {
		upCounter, downCounter := "", ""
		if down >= 0 {
			upCounter = " packets=1 bytes=0"
			downCounter = fmt.Sprintf(" packets=1 bytes=%d", down*leashMiB)
		}
		return fmt.Sprintf("ipv4 2 tcp 6 400 ESTABLISHED src=%s dst=%s sport=%d dport=443%s src=%s dst=%s sport=443 dport=%d%s [ASSURED] mark=0 use=1\n", leashClient4, leashServer4, port, upCounter, leashServer4, leashClient4, port, downCounter)
	}
	sample := func(data, accounting string, want uint64, marked bool) {
		t.Helper()
		if data == "missing" {
			if err := os.Remove(os.Getenv("HNC_CONNTRACK_PATH")); err != nil {
				t.Fatal(err)
			}
		} else {
			l.write("run/leash.ct", data)
		}
		ctState.mu.Lock()
		ctState.snap, ctState.prev = nil, nil
		ctState.mu.Unlock()
		out := l.engine.snapshot(true)
		sessions := out["sessions"].([]UpdateLeashSession)
		if len(sessions) != 1 {
			t.Fatalf("期望一组更新 %+v", out)
		}
		s := sessions[0]
		r := leashJSONRow(t, s)
		if r["accounting"] != accounting || s.DownBytes != want*leashMiB || l.marked(leashClient4, leashServer4) != marked || r["rate_available"] != false {
			t.Errorf("计量状态应为 %s、%d MiB、标记 %t，实际 %+v", accounting, want, marked, r)
		}
	}
	sample(row(4001, -1), "unavailable", 0, false)
	sample(row(4001, 0), "available", 0, false)
	sample(row(4001, -1)+row(4002, 196), "partial", 196, false)
	sample(row(4001, 2)+row(4002, 198), "available", 200, true)
	sample(row(4001, 2)+row(4002, -1), "partial", 200, true)
	sample(row(4001, 2)+row(4002, 199), "available", 201, true)
	sample("missing", "partial", 201, true)
	sample(row(4001, 3)+"bad row\n", "partial", 202, true)
	sample(row(4001, 4)+row(4002, 200), "available", 204, true)
	sample("", "available", 204, false)
	sample(row(4001, 5), "available", 209, true)
	sample(row(4001, -1), "partial", 209, true)
	sample("", "partial", 209, false)
}

func TestLeashSessionPauseOwnership(t *testing.T) {
	l := newLeashSessionTest(t)
	l.action("pause_update", leashTestHost)
	l.boot()
	check := func(available, paused bool) {
		t.Helper()
		out := l.engine.ReadOnlySnapshot()
		rows := out["sessions"].([]UpdateLeashSession)
		if out["pause_available"] != available || (len(rows) == 1 && rows[0].Paused) != paused {
			t.Errorf("期望可读 %t 暂停 %t，实际 %+v", available, paused, out)
		}
	}
	check(true, true)
	old := filterRead(t, connBlocksPath(l.dir))
	l.write("data/conn_blocks.json", "{")
	l.engine.ReloadFromDisk()
	check(false, true)
	l.write("data/conn_blocks.json", old)
	l.engine.ReloadFromDisk()
	check(true, true)
	body := fmt.Sprintf(`{"action":"conn_block_del","params":{"kind":"domain","mac":"%s","value":"%s"}}`, leashTestMAC, leashTestHost)
	r := doV6JSONReq(t, l.mux, http.MethodPost, "/api/action", body)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	check(true, false)
	if g := l.one(time.Now(), leashInput("a", 205)); g.Paused || g.AppliedKbps != 1500 {
		t.Error(g)
	}
	if r := actionConnBlockAdd(l.srv, map[string]string{"kind": "domain", "value": leashTestHost, "mac": leashTestMAC, "label": "UpdateLeash 暂停更新"}); !r.OK {
		t.Fatal(r)
	}
	l.engine.ReloadFromDisk()
	check(true, false)
	if got := readConnBlocks(l.dir).Items; len(got) != 1 || got[0].Owner != "" {
		t.Fatal(got)
	}
}
func TestLeashSessionResumeCoverage(t *testing.T) {
	const parent = "windowsupdate.com"
	const child = "fg.ds.b1.download.windowsupdate.com"
	for _, first := range []string{child, parent} {
		t.Run(first, func(t *testing.T) {
			l := newLeashSessionTest(t)
			l.action("pause_update", parent)
			l.action("pause_update", child)
			out := l.action("resume_update", first)
			rules, ok := out["covering_rules"].([]any)
			dns := l.srv.dnsTK()
			if !ok || out["pause_changed"] != true || out["coverage_known"] != true || out["paused"] != false || !dns.blocked(leashTestMAC, child) || dns.blocked(leashPeerMAC, child) || dns.blocked(leashTestMAC, "sibling."+parent) != (first == child) {
				t.Error(out)
			}
			second := child
			if first == child {
				if len(rules) != 1 || rules[0].(map[string]any)["value"] != parent || rules[0].(map[string]any)["owner"] != ownerLeash {
					t.Error(rules)
				}
				second = parent
			} else if len(rules) != 0 {
				t.Error(rules)
			}
			l.action("resume_update", second)
			if dns.blocked(leashTestMAC, child) || len(readConnBlocks(l.dir).Items) != 0 {
				t.Error("解除未完成")
			}
		})
	}
}
func TestLeashSessionResumeAfterIdle(t *testing.T) {
	for _, age := range []time.Duration{20 * time.Second, 620 * time.Second} {
		t.Run(age.String(), func(t *testing.T) {
			l := newLeashSessionTest(t)
			l.one(time.Now().Add(-age), leashInput("a", 55))
			l.action("pause_update", leashTestHost)
			out := l.action("resume_update", leashTestHost)
			ended := age >= leashFlowIdleExpire
			if out["mac"] != leashTestMAC || out["session_key"] != leashTestMAC+"|"+leashTestHost || out["paused"] != false || out["pause_changed"] != true || out["coverage_known"] != true ||
				(out["session_end_reason"] == "idle_expired") != ended || (len(out["sessions"].([]any)) == 0) != ended || l.srv.dnsTK().blocked(leashTestMAC, leashTestHost) {
				t.Error(out)
			}
		})
	}
}

func TestLeashSessionManualParentAndReadRecovery(t *testing.T) {
	l := newLeashSessionTest(t)
	const child = "fg.ds.b1.download.windowsupdate.com"
	const parent = "windowsupdate.com"
	in := leashInput("a", 22)
	in.DstHost = child
	l.one(time.Now(), in)
	l.action("pause_update", child)
	if r := actionConnBlockAdd(l.srv, map[string]string{"mac": leashTestMAC, "kind": "domain", "value": parent, "label": "UpdateLeash 暂停更新"}); !r.OK {
		t.Fatal(r)
	}
	out := l.action("resume_update", child)
	rules, _ := out["covering_rules"].([]any)
	if out["coverage_known"] != true || len(rules) != 1 || rules[0].(map[string]any)["owner"] != nil || rules[0].(map[string]any)["value"] != parent {
		t.Fatal(out)
	}
	g := l.one(time.Now(), in)
	if g.Paused || !l.srv.dnsTK().blocked(leashTestMAC, child) || !strings.Contains(fmt.Sprint(leashJSONRow(t, g)["covering_rules"]), parent) {
		t.Fatal(g)
	}
	l.action("pause_update", child)
	saved := filterRead(t, connBlocksPath(l.dir))
	l.write("data/conn_blocks.json", "{")
	l.boot()
	if got := l.engine.ReadOnlySnapshot(); got["pause_available"] != false || got["pause_error"] == nil {
		t.Fatal(got)
	}
	l.write("data/conn_blocks.json", saved)
	l.srv.connBlockRefresh()
	got := l.engine.ReadOnlySnapshot()
	rows := got["sessions"].([]UpdateLeashSession)
	if len(rows) != 1 || !rows[0].Paused || rows[0].DstHost != child || got["pause_available"] != true {
		t.Fatal(got)
	}
}

func TestLeashSessionUnattributedFragment(t *testing.T) {
	l := newLeashSessionTest(t)
	now := time.Now()
	a, b := leashInput("a", 101), leashInput("b", 99)
	b.DstIP = "198.51.100.14"
	l.one(now, a, b)
	a.MAC = ""
	g := l.one(now.Add(time.Second), a, b)
	if g.DownBytes != 200*leashMiB || !l.marked(b.SrcIP, b.DstIP) || l.marked(a.SrcIP, a.DstIP) {
		t.Fatal(g)
	}
	a.MAC, a.DownBytes = leashTestMAC, 102*leashMiB
	g = l.one(now.Add(2*time.Second), a, b)
	if g.DownBytes != 201*leashMiB || !l.marked(a.SrcIP, a.DstIP) {
		t.Fatal(g)
	}
}

func TestLeashSessionResumeUnknownDNS(t *testing.T) {
	l := newLeashSessionTest(t)
	// 模拟封锁来源读取失败，DNS 侧没有可用的核对表。配置步骤成功也不能认定覆盖已清除。
	l.srv.dnsTK().blockSources = func(time.Time) *dnsBlockSet { return nil }
	l.action("pause_update", leashTestHost)
	out := l.action("resume_update", leashTestHost)
	if out["pause_changed"] != true || out["coverage_known"] != false {
		t.Fatal(out)
	}
}

func TestLeashSessionUploadOnlyAfterDownload(t *testing.T) {
	l := newLeashSessionTest(t)
	now := time.Now()
	if g := l.one(now, leashInput("download", 200)); g.AppliedKbps != 1500 {
		t.Fatal(g)
	}
	next := leashInput("next", 0)
	next.UpBytes = 120
	if g := l.one(now.Add(time.Second), next); g.DownBytes != 200*leashMiB || g.AppliedKbps != 0 || l.marked(next.SrcIP, next.DstIP) {
		t.Errorf("只有上行、未收到回复的连接仍受下载限幅，累计 %d MiB，限速 %d kbit/s", g.DownBytes/leashMiB, g.AppliedKbps)
	}
	next.DownBytes = 480
	if g := l.one(now.Add(2*time.Second), next); g.DownBytes != 200*leashMiB+480 || g.AppliedKbps != 1500 || !l.marked(next.SrcIP, next.DstIP) {
		t.Fatal("开始下行后未重新计量", g)
	}
}

func TestLeashSessionResumeWhileHotspotOff(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		active      bool
	}{
		{"late_iface", "ACTIVE:ap13", false},
		{"both_off", "INACTIVE", false},
		{"late_activity", "INACTIVE", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLeashSessionTest(t)
			l.one(time.Now(), leashInput("download", 205))
			l.action("pause_update", leashTestHost)
			if l.marked(leashClient4, leashServer4) {
				t.Fatal("暂停未撤下原标记")
			}
			// 活动度和接口文件先后通知关停，后台尚未清理会话。
			l.engine.activityHook = func() (<-chan struct{}, Activity) {
				return nil, Activity{Known: true, HotspotActive: tc.active}
			}
			l.write("run/hnc_state", tc.state+"\n")
			applied := 0
			l.engine.applyDataplaneFn = func(string, uint32, int) error { applied++; return nil }
			out := l.action("resume_update", leashTestHost)
			if out["paused"] != false || out["pause_changed"] != true || len(readConnBlocks(l.dir).Items) != 0 {
				t.Fatal("暂停配置未解除", out)
			}
			if applied != 0 || out["leashed_count"] != float64(0) || out["applied_count"] != float64(0) || l.marked(leashClient4, leashServer4) {
				t.Fatalf("热点关闭后重新下发 %d 次，目标 %v，生效 %v", applied, out["leashed_count"], out["applied_count"])
			}
		})
	}
}

func TestLeashSessionWakeAfterShutdown(t *testing.T) {
	l := newLeashSessionTest(t)
	e := l.engine
	stop := make(chan struct{})
	calls := 0
	e.activityHook = func() (<-chan struct{}, Activity) {
		if calls > 0 {
			close(stop)
			return nil, Activity{Known: true, HotspotActive: false}
		}
		return nil, Activity{Known: true, HotspotActive: true, ClientsOnline: 1}
	}
	e.flowsHook = func() []UpdateFlowInput {
		calls++
		if calls == 1 {
			e.Wake()
		}
		return []UpdateFlowInput{leashInput("download", 201)}
	}
	e.runLoop(stop)
	if calls != 1 || l.marked(leashClient4, leashServer4) {
		t.Fatalf("关停和配置通知交错后采样 %d 次", calls)
	}
}

func TestLeashSessionQuickHotspotRestart(t *testing.T) {
	l := newLeashSessionTest(t)
	e := l.engine
	stop := make(chan struct{})
	turn, calls := 0, 0
	e.activityHook = func() (<-chan struct{}, Activity) {
		turn++
		switch turn {
		case 1:
			e.Wake()
		case 2:
			l.write("run/hnc_state", "INACTIVE\n")
			e.Wake()
		case 3:
			l.write("run/hnc_state", "ACTIVE:ap13\n")
			close(stop)
		}
		// 短暂关闭后又开启，活动度探测尚未刷新。
		return nil, Activity{Known: true, HotspotActive: true, ClientsOnline: 1}
	}
	e.flowsHook = func() []UpdateFlowInput {
		calls++
		if turn == 2 {
			return []UpdateFlowInput{}
		}
		if turn == 3 {
			return []UpdateFlowInput{leashInput("new", 1)}
		}
		return []UpdateFlowInput{leashInput("old", 201)}
	}
	e.runLoop(stop)
	rows := e.leashSnapshot(false, false)["sessions"].([]UpdateLeashSession)
	if len(rows) != 1 || rows[0].DownBytes != leashMiB {
		t.Errorf("重开后应只累计新的 1 MiB 下载，实际 %+v", rows)
	}
	if calls != 2 || e.leashedCount.Load() != 0 || l.marked(leashClient4, leashServer4) {
		t.Fatalf("短暂关停期间共采样 %d 次，重开后 1 MiB 的下载仍有 %d 组限幅", calls, e.leashedCount.Load())
	}
}

func TestLeashSessionReleaseTimerAtShutdown(t *testing.T) {
	for _, off := range []bool{true, false} {
		t.Run(fmt.Sprintf("off_%t", off), func(t *testing.T) {
			l := newLeashSessionTest(t)
			synctest.Test(t, func(t *testing.T) {
				e := newUpdateLeashEngine(l.srv)
				e.mangleApplyFn = func(bool, string) error { return nil }
				e.applyDataplaneFn, e.removeNativeFn, e.invalidateFn = l.engine.applyDataplaneFn, l.engine.removeNativeFn, l.engine.invalidateFn
				e.idleExpire = 10 * time.Minute
				start := time.Now()
				e.ObserveFlows(start.Add(-3*time.Minute), []UpdateFlowInput{leashInput("first", 201)})
				next := leashInput("second", 202)
				next.DstIP, next.DstHost = "198.51.100.14", "dl.delivery.mp.microsoft.com"
				e.observeSample(start, leashFlowSample{rows: []UpdateFlowInput{next}, issue: "连接表不完整"})
				if e.leashedCount.Load() != 2 {
					t.Fatal("未保留两组不同到期时间的下载")
				}
				stop := make(chan struct{})
				e.activityHook = func() (<-chan struct{}, Activity) {
					if time.Since(start) == 0 {
						return nil, Activity{Known: true, HotspotActive: true}
					}
					close(stop)
					return nil, Activity{Known: true, HotspotActive: !off}
				}
				applied := 0
				e.applyDataplaneFn = func(string, uint32, int) error { applied++; return nil }
				e.runLoop(stop)
				want := 1
				if off {
					want = 0
				}
				if applied != want || int(e.leashedCount.Load()) != want {
					t.Fatalf("到期时关停 %t，重新下发 %d 次，剩余 %d 组", off, applied, e.leashedCount.Load())
				}
			})
		})
	}
}

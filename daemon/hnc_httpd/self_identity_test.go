//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// 只用临时包表和执行器替身，隔绝系统命令与真实应用。
func selfIdentityFixture(t *testing.T) *selfFirewallEngine {
	t.Helper()
	t.Setenv("PATH", filepath.Join(t.TempDir(), "empty"))
	e, _ := firewallFixture620(t)
	if _, _, err := e.ClearAll("all"); err != nil {
		t.Fatal(err)
	}
	return e
}

func setSelfIdentity(t *testing.T, e *selfFirewallEngine, uid int, pkg, mode string, members ...string) actionResp {
	t.Helper()
	p := map[string]string{"uid": strconv.Itoa(uid), "pkg": pkg, "mode": mode, "app_name": "Demo"}
	if members != nil {
		b, err := json.Marshal(members)
		if err != nil {
			t.Fatal(err)
		}
		p["packages"] = string(b)
	}
	return dispatchSelfFirewallAction(e.srv, "self_firewall_set", p)
}

func TestSelfAppWithdrawalRetry(t *testing.T) {
	for _, tc := range []struct {
		kind, op string
		busy     [2]bool
	}{
		{"uid", "-D", [2]bool{false, true}},
		{"uid", "-F", [2]bool{true, false}},
		{"uid", "-X", [2]bool{true, true}},
		{"dns", "-D", [2]bool{true, false}},
		{"clear", "-X", [2]bool{true, true}},
	} {
		t.Run(tc.kind+tc.op, func(t *testing.T) {
			e := selfIdentityFixture(t)
			chain := selfFirewallUIDChain
			if tc.kind == "dns" {
				chain = selfFirewallDNSChain
				if _, _, _, err := e.BlockDomain("offline.example", false); err != nil {
					t.Fatal(err)
				}
			} else if r := setSelfIdentity(t, e, 10123, "test.alpha", "block_all"); !r.OK {
				t.Fatal(r)
			}
			// 每个栈独立保留链和重复挂钩，模拟清理途中失败后再执行。
			hooks, live := [2]int{2, 2}, [2]bool{true, true}
			fault := true
			original := e.iptExec
			e.iptExec = func(v6 bool, args ...string) (string, error) {
				if len(args) < 4 || args[len(args)-1] != chain {
					return original(v6, args...)
				}
				i := 0
				if v6 {
					i = 1
				}
				if fault && tc.busy[i] && args[2] == tc.op {
					return "xtables lock busy", errors.New("exit status 4")
				}
				if !live[i] {
					return "No chain/target/match by that name.", errors.New("exit status 1")
				}
				switch args[2] {
				case "-D":
					if hooks[i] == 0 {
						return "Bad rule (does a matching rule exist in that chain?).", errors.New("exit status 1")
					}
					hooks[i]--
				case "-X":
					if hooks[i] > 0 {
						return "chain still in use", errors.New("busy")
					}
					live[i] = false
				}
				return "", nil
			}
			withdraw := func() actionResp {
				switch tc.kind {
				case "dns":
					return dispatchSelfFirewallAction(e.srv, "self_dns_unblock", map[string]string{"domain": "offline.example"})
				case "clear":
					return dispatchSelfFirewallAction(e.srv, "self_firewall_clear", nil)
				default:
					return setSelfIdentity(t, e, 10123, "test.alpha", "allow")
				}
			}
			out := withdraw()
			raw, err := os.ReadFile(e.persistPath())
			var doc selfFirewallPersistDoc
			if err != nil || json.Unmarshal(raw, &doc) != nil || len(doc.UIDRules)+len(doc.BlockedDomains) != 0 {
				t.Fatalf("未保存撤销 %v %s", err, raw)
			}
			if out.OK || out.Status != "partial" || out.Steps["config"] != "applied" || out.Steps["firewall"] != "failed" || !e.IsSyncDirty() || live != tc.busy {
				t.Fatalf("清理失败仍回报成功或丢失重试，回执 %+v 待同步 %v 残留 %v", out, e.IsSyncDirty(), live)
			}
			fault = false
			if applied, err := e.ReconcileIfNeeded(0); err != nil || !applied || e.IsSyncDirty() || live != [2]bool{} || hooks != [2]int{} {
				t.Fatalf("普通对账没有清理两栈 %+v %v %v %v", err, applied, live, hooks)
			}
			if out = withdraw(); !out.OK || e.IsSyncDirty() {
				t.Fatalf("重复撤销失败 %+v", out)
			}
		})
	}
}

func TestSelfAppOwnerChange(t *testing.T) {
	for _, flow := range []string{"submit", "reload", "retry", "clean", "protected", "missing", "sandbox", "target"} {
		t.Run(flow, func(t *testing.T) {
			e := selfIdentityFixture(t)
			uid := 10123
			if flow == "sandbox" {
				uid = 20123
			}
			fail := flow == "retry"
			var bodies []string
			e.restoreExec = func(v6 bool, body string) error {
				bodies = append(bodies, body)
				if v6 && fail {
					return errors.New("busy")
				}
				return nil
			}
			if flow != "submit" && flow != "target" {
				r := setSelfIdentity(t, e, uid, "test.alpha", "block_all")
				if r.OK == fail || fail && !e.IsSyncDirty() {
					t.Fatal(r)
				}
			}
			apps := "test.replacement 10123 0\ntest.alpha 10199 0\n"
			if flow == "protected" {
				apps = "com.android.webview 10123 0\n"
			}
			if flow == "missing" {
				apps = "test.alpha 10199 0\n"
			}
			writeFileT(t, e.packagesListPath, apps)
			fail = false
			bodies = nil
			switch flow {
			case "submit":
				if out := setSelfIdentity(t, e, uid, "test.alpha", "block_all"); out.OK || out.Error != "conflict" || !strings.Contains(out.Detail, "重新选择") {
					t.Fatalf("过期详情未拒绝 %+v", out)
				}
			case "target":
				if _, saved, err := e.AddUIDBlockTarget(uid, "203.0.113.88", "test.alpha", "A"); err == nil || saved {
					t.Fatalf("单 IP 规则沿用旧归属 %v", err)
				}
			case "retry", "clean":
				if applied, err := e.ReconcileIfNeeded(0); err != nil || !applied {
					t.Fatalf("归属变化未对账 %v %v", applied, err)
				}
			default:
				e.ReloadFromDisk()
			}
			for _, id := range []int{10123, 20123, 10199, 20199} {
				if e.IsHostEventBlocked(id, "", "203.0.113.88", 443, "tcp") || strings.Contains(strings.Join(bodies, "\n"), "--uid-owner "+strconv.Itoa(id)+" ") {
					t.Fatalf("错误限制 UID %d %s", id, bodies)
				}
			}
			if e.IsSyncDirty() {
				t.Fatal("清理后仍待同步")
			}
			if flow != "submit" && flow != "target" {
				if !strings.Contains(fmt.Sprint(e.snapshotPayload()["reselect_uids"]), strconv.Itoa(uid)) {
					t.Fatalf("没有重新选择提示 %+v", e.snapshotPayload())
				}
			}
		})
	}
}

func TestSelfAppPackages(t *testing.T) {
	e := selfIdentityFixture(t)
	writeFileT(t, e.packagesListPath, "test.Capital 10123 0\ntest.second 110123 0\n")
	if r := setSelfIdentity(t, e, 10123, "test.Capital", "block_all"); !r.OK || e.uidRules[10123].Pkg != "test.Capital" {
		t.Fatalf("未保留大小写 %+v %+v", r, e.uidRules)
	}
	if r := setSelfIdentity(t, e, 10123, "test.second", "block_all"); r.OK {
		t.Fatal("另一用户包名被接受")
	}
	if r := setSelfIdentity(t, e, 110123, "test.second", "block_all"); !r.OK {
		t.Fatal(r)
	}
	if r := setSelfIdentity(t, e, 10123, "test.Capital", "allow"); !r.OK || e.IsHostEventBlocked(10123, "", "", 443, "tcp") || !e.IsHostEventBlocked(120123, "", "", 443, "tcp") {
		t.Fatalf("用户间撤销串号 %+v", r)
	}
	writeFileT(t, e.persistPath(), `{"version":1,"uid_rules":[{"uid":10123,"pkg":"test.capital","mode":"block_all"}]}`)
	e.ReloadFromDisk()
	if e.uidRules[10123].Pkg != "test.Capital" {
		t.Fatalf("旧小写记录未迁移 %+v", e.uidRules)
	}
	writeFileT(t, e.packagesListPath, "test.Capital 10123 0\ntest.capital 10123 0\n")
	e.ReloadFromDisk()
	if e.IsHostEventBlocked(10123, "", "", 443, "tcp") {
		t.Fatal("歧义包名被当成唯一归属")
	}
}

func TestSelfAppSharedOwners(t *testing.T) {
	e := selfIdentityFixture(t)
	writeFileT(t, e.packagesListPath, "test.sibling 10123 0\ntest.ab 10123 0\n")
	if r := setSelfIdentity(t, e, 10123, "test.ab", "block_all", "test.ab"); r.OK {
		t.Fatal("共享成员增加，沿用单包旧详情")
	}
	if r := setSelfIdentity(t, e, 10123, "test.ab", "block_all", "test.sibling", "test.ab"); !r.OK {
		t.Fatal(r)
	}
	writeFileT(t, e.packagesListPath, "test.ab 10123 0\ntest.sibling 10123 0\ntest.ab 10123 0\n")
	e.ReloadFromDisk()
	if !e.IsHostEventBlocked(20123, "", "", 443, "tcp") {
		t.Fatal("换序或重复行误撤销共享 UID")
	}
	writeFileT(t, e.packagesListPath, "test.ab 10123 0\n")
	e.ReloadFromDisk()
	if e.IsHostEventBlocked(10123, "", "", 443, "tcp") {
		t.Fatal("成员减少后旧限制仍在")
	}
	if r := setSelfIdentity(t, e, 10123, "test.ab", "block_all", "test.ab", "test.sibling"); r.OK {
		t.Fatal("成员已减少，仍可提交旧详情")
	}
}

func TestSelfAppEffectiveMode(t *testing.T) {
	e := selfIdentityFixture(t)
	if r := setSelfIdentity(t, e, 10123, "test.alpha", "block_all"); !r.OK {
		t.Fatal(r)
	}
	for _, mode := range []string{"allow", "block_cleartext", "allow"} {
		r := setSelfIdentity(t, e, 20123, "test.alpha", mode)
		wantBlock := mode == "allow"
		if !r.OK || e.IsHostEventBlocked(20123, "", "", 443, "tcp") != wantBlock || !e.IsHostEventBlocked(10123, "", "", 443, "tcp") {
			t.Fatal(r)
		}
		if wantBlock && (!strings.Contains(r.Detail, "10123") || !strings.Contains(r.Detail, "block_all")) {
			t.Fatalf("放行回执隐瞒继承 %+v", r)
		}
	}
}

func selfGuardianFixture(t *testing.T, apps string) *guardianHostEngine {
	t.Helper()
	s := &server{hncDir: t.TempDir(), jsonCache: newJSONFileCache()}
	h := s.guardianEngine()
	t.Cleanup(func() { s.guardianClose(); guardianRegistry.Delete(s) })
	h.procNetDir = filepath.Join(s.hncDir, "proc")
	writeFileT(t, filepath.Join(h.procNetDir, "tcp"), "header\n")
	h.packagesListPath = filepath.Join(s.hncDir, "packages.list")
	writeFileT(t, h.packagesListPath, apps)
	h.bpfSamplerFactory = func() (guardianBPFSampler, error) { return nil, errors.New("无 BPF 替身") }
	h.vpnActiveFn = func() bool { return false }
	return h
}

func selfGuardianBucket(uid, rx int, at int64) string {
	return fmt.Sprintf("  ident=[{type=MOBILE}] uid=%d set=DEFAULT tag=0x0\n    NetworkStatsHistory: bucketDuration=600\n      st=%d rb=%d rp=1 tb=0 tp=0\n", uid, at, rx)
}

func TestSelfAppTrafficOwners(t *testing.T) {
	for _, first := range []string{"all", "mobile"} {
		t.Run(first, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				synctest.Sleep(time.Until(coreBootEpoch.Add(time.Second)))
				h := selfGuardianFixture(t, "test.alpha 10123 0\n")
				rx := 12000
				h.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader("UID stats:\n  History since boot:\n" + selfGuardianBucket(10123, rx, time.Now().Unix()-1200))), nil
				}
				type row struct {
					Package  string
					Packages []string
					Shared   bool   `json:"shared_uid"`
					Total    uint64 `json:"total_bytes"`
				}
				get := func(net string) row {
					t.Helper()
					raw := getBody(t, h.srv.apiLocalAppsTraffic, "/api/local_apps/traffic?period=boot&net="+net)
					var doc struct{ Apps []row }
					if err := json.Unmarshal([]byte(raw), &doc); err != nil || len(doc.Apps) != 1 {
						t.Fatalf("流量接口 %s %v", raw, err)
					}
					return doc.Apps[0]
				}
				if got := get(first); got.Total != 12000 || got.Package != "test.alpha" {
					t.Fatal(got)
				}
				rx = 80
				synctest.Sleep(16 * time.Second)
				if got := get(first); got.Total != 12000 {
					t.Fatalf("同包归档发生回退 %+v", got)
				}
				writeFileT(t, h.packagesListPath, "test.renewed 10123 0\n")
				synctest.Sleep(16 * time.Second)
				for _, net := range []string{"all", "mobile"} {
					if got := get(net); got.Total != 80 || got.Package != "test.renewed" || got.Shared {
						t.Fatalf("换包后沿用旧累计 %s %+v", net, got)
					}
				}
				for i, apps := range []string{"test.sibling 10123 0\ntest.ab 10123 0\n", "test.ab 10123 0\ntest.sibling 10123 0\n", "test.ab 10123 0\n"} {
					writeFileT(t, h.packagesListPath, apps)
					rx = 40 - i*10
					synctest.Sleep(16 * time.Second)
					want := []string{"test.ab", "test.sibling"}
					wantTotal := uint64(40)
					if i == 2 {
						want = want[:1]
						wantTotal = 20
					}
					if got := get("all"); got.Total != wantTotal || got.Package != "test.ab" || got.Shared != (i < 2) || !slices.Equal(got.Packages, want) {
						t.Fatalf("共享成员或下限错误 %+v", got)
					}
				}
			})
		})
	}
}

func TestSelfAppBackgroundWake(t *testing.T) {
	h := selfGuardianFixture(t, "test.alpha 10123 0\ntest.beta 10124 0\ntest.gamma 10125 0\ntest.delta 10126 0\n")
	h.batterystatsStreamFn = func(context.Context) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`Statistics since last charge:
  Estimated power use (mAh):
    UID u0a123: 2.0 fg: 1.0 bg: 1.0
    UID u0a124: 2.0 fg: 1.0 bg: 1.0
    UID u0a125: 2.0 fg: 1.0 bg: 1.0
    UID u0a126: 2.0 fg: 1.0 bg: 1.0
  u0a123:
    Wake lock Alpha: 2m 30s 0ms partial (1 times) background: 0s 0ms (0 times) realtime
  u0a124:
    Wake lock Beta: 40s 0ms partial (1 times) background: 35s 0ms (1 times) realtime
  u0a125:
    Wake lock Gamma: 30s 0ms partial (1 times) background: 30s 0ms (1 times) realtime
  u0a126:
    Wake lock Delta: 3m 10s 0ms partial (1 times) realtime
`)), nil
	}
	raw := getBody(t, h.srv.apiLocalAppsPower, "/api/local_apps/power?sort=wakelock_ms")
	var doc struct {
		Apps []struct {
			UID   int
			BG    int64 `json:"wakelock_bg_ms"`
			Known bool  `json:"wakelock_bg_available"`
			Total int64 `json:"wakelock_partial_ms"`
		}
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || len(doc.Apps) != 4 {
		t.Fatal(raw, err)
	}
	for i, id := range []int{10124, 10125, 10123, 10126} {
		row := doc.Apps[i]
		if row.UID != id || row.BG != []int64{35000, 30000, 0, 0}[i] || row.Known != (i != 3) || row.Total != []int64{40000, 30000, 150000, 190000}[i] {
			t.Fatalf("后台持锁排序错误 %+v", doc.Apps)
		}
	}
}

func TestSelfAppOwnershipReconcile(t *testing.T) {
	e := selfIdentityFixture(t)
	if out := setSelfIdentity(t, e, 10123, "test.alpha", "block_all"); !out.OK {
		t.Fatal(out)
	}
	calls := 0
	orig := e.iptExec
	e.iptExec = func(v6 bool, args ...string) (string, error) { calls++; return orig(v6, args...) }
	writeFileT(t, e.packagesListPath, "test.unrelated 10125 0\ntest.alpha 10123 0\n")
	if applied, err := e.ReconcileIfNeeded(0); err != nil || applied || calls != 0 {
		t.Fatalf("无关换包重建已有规则 %v %v %d", applied, err, calls)
	}
	writeFileT(t, e.packagesListPath, "test.broken! 10123 0\n")
	if _, err := e.ReconcileIfNeeded(0); err == nil || !e.IsSyncDirty() || calls != 0 || !e.IsHostEventBlocked(10123, "", "", 443, "tcp") {
		t.Fatalf("损坏包表被当成已确认换包 %v %d", err, calls)
	}
	writeFileT(t, e.packagesListPath, "test.new 10123 0\n")
	if applied, err := e.ReconcileIfNeeded(0); err != nil || !applied || calls == 0 || e.IsHostEventBlocked(10123, "", "", 443, "tcp") {
		t.Fatalf("有效换包未撤销 %v %v %d", applied, err, calls)
	}
	writeFileT(t, e.packagesListPath, "test.alpha 10123 0\n")
	e.ReloadFromDisk()
	if e.IsHostEventBlocked(10123, "", "", 443, "tcp") {
		t.Fatal("旧 UID 复用后规则自行复活")
	}
	if out := setSelfIdentity(t, e, 10123, "test.alpha", "block_all"); !out.OK || strings.Contains(fmt.Sprint(e.snapshotPayload()["reselect_uids"]), "10123") {
		t.Fatalf("重新选择后提示未解除 %+v", out)
	}
}

func TestSelfAppChangeBetweenStacks(t *testing.T) {
	e := selfIdentityFixture(t)
	var v6Replayed bool
	e.restoreExec = func(v6 bool, body string) error {
		if strings.Contains(body, "--uid-owner 10123 ") {
			if v6 {
				v6Replayed = true
			} else {
				writeFileT(t, e.packagesListPath, "test.changed 10123 0\n")
			}
		}
		return nil
	}
	if out := setSelfIdentity(t, e, 10123, "test.alpha", "block_all"); out.OK || !e.IsSyncDirty() || v6Replayed {
		t.Fatalf("两栈间换包未中止 %+v", out)
	}
	if applied, err := e.ReconcileIfNeeded(0); err != nil || !applied || e.IsHostEventBlocked(10123, "", "", 443, "tcp") || v6Replayed {
		t.Fatalf("下一轮仍向原 UID 提交 %v %v", applied, err)
	}
}

func TestSelfAppFirewallReadback(t *testing.T) {
	e := selfIdentityFixture(t)
	if out := setSelfIdentity(t, e, 10123, "test.alpha", "block_all"); !out.OK {
		t.Fatal(out)
	}
	for _, method := range []string{"POST", "GET"} {
		var body string
		if method == "POST" {
			body = `{"uid":20123,"pkg":"test.alpha","packages":["test.alpha"],"mode":"allow"}`
		}
		req := httptest.NewRequest(method, "/api/local_apps/firewall?uid=20123", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HNC-CSRF", "1")
		w := httptest.NewRecorder()
		e.srv.apiSelfFirewall(w, req)
		var out struct {
			EffectiveMode string `json:"effective_mode"`
			InheritedFrom int    `json:"inherited_from"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || out.EffectiveMode != "block_all" || out.InheritedFrom != 10123 {
			t.Fatalf("%s 未声明生效来源 %s %v", method, w.Body, err)
		}
	}
}

func TestSelfAppTargetReceipt(t *testing.T) {
	t.Setenv("PATH", filepath.Join(t.TempDir(), "empty"))
	s, mux, dir := newV6TestMux(t)
	e := s.v6State().selfFirewall
	e.packagesListPath = filepath.Join(dir, "packages.list")
	writeFileT(t, e.packagesListPath, "test.Capital 10123 0\ntest.ab 10123 0\n")
	e.forceDataplane = true
	e.restoreExec = func(bool, string) error { return nil }
	busy := false
	e.iptExec = func(v6 bool, args ...string) (string, error) {
		if args[2] == "-D" {
			if busy && v6 && args[len(args)-1] == selfFirewallUIDChain {
				return "locked", errors.New("exit status 4")
			}
			return "Bad rule (does a matching rule exist in that chain?).", errors.New("exit status 1")
		}
		return "", nil
	}
	post := func(act string, pkgs []string, want int) map[string]any {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"action": act, "target_scope": "host", "uid": 10123, "pkg": "test.Capital", "packages": pkgs, "dst_host": "203.0.113.188"})
		if err != nil {
			t.Fatal(err)
		}
		w := doGuardJSONReq(t, mux, "POST", "/api/leakguard/block-domain", string(raw))
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != want {
			t.Fatalf("响应 %d，预期 %d，内容 %s", w.Code, want, w.Body)
		}
		return out
	}
	post("block", []string{"test.Capital"}, 409)
	members := []string{"test.ab", "test.Capital"}
	post("block", members, 200)
	if !e.IsHostEventBlocked(20123, "", "203.0.113.188", 443, "tcp") {
		t.Fatal("共享 UID 目标未生效")
	}
	busy = true
	if out := post("unblock", members, 500); out["status"] != "partial" || !e.IsSyncDirty() {
		t.Fatalf("目标撤销缺少部分成功反馈 %+v", out)
	}
	busy = false
	if applied, err := e.ReconcileIfNeeded(0); err != nil || !applied || e.IsHostEventBlocked(20123, "", "203.0.113.188", 443, "tcp") {
		t.Fatalf("重试失败 %v %v", applied, err)
	}
}

func TestSelfAppLegacyExactAndMissingPackages(t *testing.T) {
	e := selfIdentityFixture(t)
	writeFileT(t, e.persistPath(), `{"version":1,"uid_rules":[{"uid":10123,"pkg":"test.alpha","mode":"block_all"}]}`)
	e.ReloadFromDisk()
	if !e.IsHostEventBlocked(10123, "", "", 443, "tcp") || e.IsSyncDirty() {
		t.Fatalf("合法旧版记录未恢复 %v", e.summary())
	}
	// 已经精确匹配过的小写包也必须完成迁移，重启后不得再次套用旧版宽松匹配。
	writeFileT(t, e.packagesListPath, "test.Alpha 10123 0\n")
	e.ReloadFromDisk()
	if e.IsHostEventBlocked(10123, "", "", 443, "tcp") || e.IsHostEventBlocked(20123, "", "", 443, "tcp") {
		t.Fatal("旧版记录在再次重载时沿用到大小写不同的应用")
	}
	if r := setSelfIdentity(t, e, 10123, "test.Alpha", "block_all"); !r.OK {
		t.Fatal(r)
	}
	if err := os.Remove(e.packagesListPath); err != nil {
		t.Fatal(err)
	}
	e.ReloadFromDisk()
	if r := setSelfIdentity(t, e, 10123, "test.Alpha", "block_cellular"); r.OK || !e.IsSyncDirty() {
		t.Fatalf("包表暂缺仍允许下发新限制 %+v", r)
	}
	if r := setSelfIdentity(t, e, 10123, "test.Alpha", "allow"); !r.OK || e.IsSyncDirty() || e.IsHostEventBlocked(10123, "", "", 443, "tcp") {
		t.Fatalf("包表暂缺时无法撤销已知的最后一条规则 %+v", r)
	}
}

func TestSelfAppIPv6CleanupPermission(t *testing.T) {
	e := selfIdentityFixture(t)
	if r := setSelfIdentity(t, e, 10123, "test.alpha", "block_all"); !r.OK {
		t.Fatal(r)
	}
	orig := e.iptExec
	e.iptExec = func(v6 bool, args ...string) (string, error) {
		if v6 && args[2] == "-D" {
			return "ip6tables: ip6table_filter: Permission denied", errors.New("exit status 1")
		}
		return orig(v6, args...)
	}
	if r := setSelfIdentity(t, e, 10123, "test.alpha", "allow"); r.OK || r.Status != "partial" || !e.IsSyncDirty() {
		t.Fatalf("IPv6 权限错误被误当作内核缺表 %+v", r)
	}
	e.iptExec = orig
	if applied, err := e.ReconcileIfNeeded(0); !applied || err != nil || e.IsSyncDirty() {
		t.Fatalf("恢复权限后未补偿 %v %v", applied, err)
	}
}

func TestSelfAppBackgroundWakeAOSP(t *testing.T) {
	h := selfGuardianFixture(t, "test.short 10123 0\ntest.long 10124 0\ntest.zero 10125 0\ntest.missing 10126 0\ntest.unknown 10127 0\n")
	h.batterystatsStreamFn = func(context.Context) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`Statistics since last charge:
  u0a123:
    Wake lock Short: 5s 0ms partial (1 times) max=5000, 2s 0ms background partial (1 times) max=2000 realtime
  u0a124:
    Wake lock Long: 30s 0ms partial (2 times) max=25000, 28s 0ms background partial (2 times) realtime
    Wake lock Other: 15s 0ms partial (1 times), 15s 0ms background partial (1 times) realtime
    TOTAL wake: 45s 0ms blamed partial, 40s 0ms actual partial, 35s 0ms actual background partial realtime
  u0a125:
    Wake lock Zero: 20s 0ms partial (1 times), 0ms background partial (0 times) realtime
  u0a126:
    Wake lock Missing: 3s partial (1 times) realtime
  u0a127:
    Wake lock Unknown: 4m 0s partial (1 times), unknown background partial (0 times) realtime
`)), nil
	}
	var doc struct{ Apps []LocalAppPowerRow }
	raw := getBody(t, h.srv.apiLocalAppsPower, "/api/local_apps/power?sort=wakelock_ms")
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || len(doc.Apps) != 5 {
		t.Fatal(err, raw)
	}
	for i, want := range []struct {
		uid       int
		total, bg int64
		known     bool
	}{
		{10124, 40000, 35000, true},
		{10123, 5000, 2000, true},
		{10125, 20000, 0, true},
		{10127, 240000, 0, false},
		{10126, 3000, 0, false},
	} {
		app := doc.Apps[i]
		if app.UID != want.uid || app.WakelockPartialMs != want.total || app.WakelockBgMs != want.bg || app.WakelockBgAvailable != want.known {
			t.Errorf("第 %d 位 UID=%d 总持锁=%d 后台=%d 可用=%v，期望 %+v", i+1, app.UID, app.WakelockPartialMs, app.WakelockBgMs, app.WakelockBgAvailable, want)
		}
	}
}

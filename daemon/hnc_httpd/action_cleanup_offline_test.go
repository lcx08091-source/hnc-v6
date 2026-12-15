package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	cleanA = "02:5a:00:00:00:01"
	cleanB = "02:5a:00:00:00:02"
	cleanC = "02:5a:00:00:00:03"
	cleanD = "02:5a:00:00:00:04"
	cleanE = "02:5a:00:00:00:05"
)

type cleanupFixture struct {
	t   *testing.T
	s   *server
	dir string
}

func (f cleanupFixture) write(path, data string) {
	f.t.Helper()
	writeFileT(f.t, filepath.Join(f.dir, path), data)
}
func (f cleanupFixture) read(path string) string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, path))
	if err != nil && !os.IsNotExist(err) {
		f.t.Fatal(err)
	}
	return string(b)
}

// 真实 HTTP 处理器、清理、锁、快照解析和单写者。接口、邻居与两族网络命令只用私有替身。
func newCleanupFixture(t *testing.T) cleanupFixture {
	t.Helper()
	f := cleanupFixture{dir: t.TempDir(), t: t}
	for _, file := range []string{"cleanup_offline_devices.sh", "cleanup_stale_rules.sh", "hnc_json", "json_guard.sh", "hnc_clock.sh", "hnc_rule_seen.sh", "hnc_lock.sh", "tc_ownership.sh", "hnc_iptables_lifecycle.sh", "tc_restore_plan.sh"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "bin", file))
		if err != nil {
			t.Fatal(err)
		}
		f.write("bin/"+file, string(b))
	}
	f.write("bin/hnc_env.sh", `export HNC_SYS_NET="$HNC_DIR/net" HNC_TEST_MODE=1
export IP_BIN="$HNC_DIR/bin/no-neighbors" HNC_IPT="$HNC_DIR/bin/no-marks" HNC_IP6T="$HNC_DIR/bin/no-marks"
`)
	for name, cmd := range map[string]string{"no-neighbors": "exit 0", "no-marks": "echo '-P FORWARD ACCEPT'"} {
		if err := os.WriteFile(filepath.Join(f.dir, "bin", name), []byte("#!/bin/sh\n"+cmd+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	f.write("bin/tc_manager.sh", `echo "tc $HNC_CLIENT_MAC $*" >> "$HNC_DIR/calls"
[ "$1" = remove ] && [ "$2" = lab620 ] || exit 2
echo LIMIT_VERIFY=verified
`)
	f.write("bin/iptables_manager.sh", `echo "marks $*" >> "$HNC_DIR/calls"
[ "$1" = unmark ] && [ "$3" != "$(cat "$HNC_DIR/fail")" ]
`)
	f.write("fail", "-")
	f.write("logs/cleanup_stale.log", "")
	f.write("net/lab620/ifindex", "12\n")
	f.write("run/hnc_state", "ACTIVE:lab620")
	f.write("run/neigh_fallback.disabled", "1")
	t.Setenv("HNC_SYS_NET", f.dir+"/net")
	t.Setenv("HNC_CONNTRACK_PATH", f.dir+"/run/ct")
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", f.dir+"/run/acct")
	f.write("data/rules.json", fmt.Sprintf(`{"devices":{"%s":{"mark_id":5,"limit_enabled":true,"down_mbps" :8},"%s":{"mark_id":6,"down_mbps":7},"%s":{"mark_id":7,"limit_enabled":true,"down_mbps":6,"last_seen_persist":%d},"%s":{"mark_id":8,"up_mbps":4}},"stale_rule_ttl_days":0,"blacklist":["%s"],"whitelist":[]}`, cleanA, cleanB, cleanC, time.Now().Unix()-86400, cleanE, cleanB))
	f.write("data/devices.json", fmt.Sprintf(`{"%s":{"status":"allowed","ip":"192.0.2.1","last_seen":%d},"%s":{"status":"blocked","ip":"192.0.2.2","last_seen":%d}}`, cleanA, time.Now().Unix(), cleanB, time.Now().Unix()))
	f.write("data/device_names.json", fmt.Sprintf(`{"%s":"保留","%s":"只隐藏"}`, cleanC, cleanD))
	f.s = newServer(f.dir)
	t.Cleanup(func() { simStores.Delete(f.dir) })
	return f
}

func (f cleanupFixture) get() (string, map[string]map[string]any) {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.s.apiDevices(w, httptest.NewRequest("GET", "/api/devices", nil))
	var d struct {
		Revision string           `json:"cleanup_revision"`
		Devices  []map[string]any `json:"devices"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil || len(d.Revision) != 64 {
		f.t.Fatal(w.Body.String())
	}
	rows := map[string]map[string]any{}
	for _, v := range d.Devices {
		rows[asString(v["mac"])] = v
	}
	return d.Revision, rows
}

func (f cleanupFixture) post(rev, targets, flag string) actionResp {
	f.t.Helper()
	b, _ := json.Marshal(actionReq{Action: "cleanup_offline_confirmed", Params: map[string]string{"revision": rev, "targets": targets, "include_rules": flag}})
	req := httptest.NewRequest("POST", "/api/action", bytes.NewReader(b))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-HNC-CSRF", "1")
	w := httptest.NewRecorder()
	f.s.handleAction(w, req)
	var res actionResp
	if json.Unmarshal(w.Body.Bytes(), &res) != nil || res.OK != (w.Code == 200) {
		f.t.Fatalf("HTTP %d %s", w.Code, w.Body.String())
	}
	return res
}

func (f cleanupFixture) verified(res actionResp) offlineCleanupResult {
	f.t.Helper()
	var d offlineCleanupResult
	if !res.OK || res.Status != "verified" || res.Steps["cleanup"] != "verified" || json.Unmarshal([]byte(res.Detail), &d) != nil || !d.OK || len(d.Hidden) != d.Removed {
		f.t.Fatalf("未确认 %+v，日志 %s 命令 %s", res, f.read("logs/cleanup_stale.log"), f.read("calls"))
	}
	return d
}

func TestManualCleanup620Mixed(t *testing.T) {
	f := newCleanupFixture(t)
	if legacy := dispatchAction(f.s, "cleanup_offline_devices", map[string]string{"include_rules": "1"}, true); legacy.OK || actionHTTPStatus(legacy) != 400 || legacy.Status != actionStatusFailed || f.read("calls") != "" {
		t.Fatal("旧页面不带确认信息时应拒绝操作", legacy)
	}
	rev, rows := f.get()
	names, devices, rules := f.read("data/device_names.json"), f.read("data/devices.json"), f.read("data/rules.json")
	if rows[cleanA]["online"] != true || rows[cleanB]["online"] != true || rows[cleanD]["cleanup_has_entry"] != false || rows[cleanC]["cleanup_has_entry"] != true {
		t.Fatal(rows)
	}
	targets := strings.Join([]string{cleanA, cleanB, cleanC, cleanD}, ",")
	first := f.verified(f.post(rev, targets, "0"))
	if first.Online != 2 || first.Removed != 1 || first.Hidden[0] != cleanD || first.Kept != 1 || first.RulesRemoved != 0 || f.read("calls") != "" || f.read("data/rules.json") != rules {
		t.Fatal(first)
	}
	second := f.verified(f.post(rev, targets, "1"))
	if second.Online != 2 || second.Removed != 2 || second.RulesRemoved != 1 || !strings.Contains(strings.Join(second.Hidden, ","), cleanC) {
		t.Fatal(second)
	}
	next, after := f.get()
	if named := after[cleanC]; named["delay_enabled"] != false || named["delay_apply_mode"] != "none" ||
		named["delay_pending_sync"] != false || named["limit_pending_sync"] != false {
		t.Fatalf("cannot verify an empty template on a name-only row: %+v", named)
	}
	if rev == next || after[cleanA]["down_mbps"] != float64(8) || after[cleanB]["down_mbps"] != float64(7) || after[cleanB]["status"] != "blocked" ||
		after[cleanC]["hostname"] != "保留" || after[cleanC]["cleanup_has_entry"] != false || after[cleanE]["up_mbps"] != float64(4) ||
		f.read("calls") != "tc "+cleanC+" remove lab620 7\nmarks unmark  "+cleanC+" 7\n" || names != f.read("data/device_names.json") || devices != f.read("data/devices.json") {
		t.Fatalf("%v %q", after, f.read("calls"))
	}
	if stale := f.post(rev, cleanE, "1"); stale.OK || actionHTTPStatus(stale) != 409 {
		t.Fatal("接受了过期确认")
	}
}

func TestManualCleanup620Preserve(t *testing.T) {
	for _, mode := range []string{"old", "none", "unknown", "duplicate", "sim", "badflag", "changed", "broken", "duplicatekey", "missing", "oldhelper", "raced-policy", "blocked", "pending", "nested", "override", "quota", "layer7", "ambiguous", "delay-marker", "live"} {
		t.Run(mode, func(t *testing.T) {
			f := newCleanupFixture(t)
			rev, _ := f.get()
			target, flag := cleanC, "1"
			protected := false
			switch mode {
			case "old":
				rev, target = "", ""
			case "none":
				target = ""
			case "unknown":
				target = "02:5a:00:00:00:09"
			case "duplicate":
				target = cleanC + "," + strings.ToUpper(cleanC)
			case "sim":
				target = "02:5e:00:01:02:03"
			case "badflag":
				flag = "maybe"
			case "changed":
				f.write("data/rules.json", strings.Replace(f.read("data/rules.json"), `"down_mbps":6`, `"down_mbps":3`, 1))
			case "broken":
				f.write("data/rules.json", "{")
			case "duplicatekey":
				f.write("data/rules.json", `{"devices":{"`+cleanC+`":{},"`+cleanC+`":{}}}`)
				// 重名键现在在展示层就被拒绝，页面不能再得到确认凭据。
				w := httptest.NewRecorder()
				f.s.apiDevices(w, httptest.NewRequest("GET", "/api/devices", nil))
				var view map[string]any
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || view["rules_available"] != false || view["cleanup_revision"] != "" {
					t.Fatal("损坏配置仍向页面授权清除", w.Body.String())
				}
				if old := f.post(rev, target, flag); old.OK || f.read("calls") != "" {
					t.Fatal("旧页面凭据不应可用", old)
				}
				// 即使提供与损坏原文匹配的 64 位十六进制凭据，后端也必须独立拒绝。
				rev = offlineRevision([]byte(f.read("data/rules.json")))
				if len(rev) != 64 {
					t.Fatal("未覆盖有效长度的凭据")
				}
			case "missing":
				os.Remove(filepath.Join(f.dir, "data/devices.json"))
			case "oldhelper":
				f.write("bin/cleanup_offline_devices.sh", `echo unsafe >> "$HNC_DIR/calls"`)
			case "raced-policy":
				f.write("data/limit_policies.json", "{")
			case "blocked":
				f.write("data/devices.json", "{}")
				target = cleanB
				protected = true
			case "pending", "nested", "ambiguous":
				extra := map[string]string{"pending": `"limit_pending_sync":true,`, "nested": `"future":{"x":true},`, "ambiguous": `"delay_ms":{} ,`}[mode]
				f.write("data/rules.json", strings.Replace(f.read("data/rules.json"), `"mark_id":7,`, extra+`"mark_id":7,`, 1))
				rev, _ = f.get()
				protected = true
			case "override":
				f.s.limitCtl.st.Devices[cleanC] = &ctlDevState{Adopted: true, Applying: &limitRule{}}
				protected = true
			case "quota":
				f.write("data/limit_policies.json", `{"version":1,"devices":{"`+cleanC+`":{"quota":{"daily_gb":2,"action":"block"}}}}`)
				protected = true
			case "layer7":
				f.write("data/conn_blocks.json", `{"items":[{"mac":"`+cleanC+`","kind":"ip","value":"192.0.2.99","ts":1700000000}]}`)
				protected = true
			case "delay-marker":
				f.write("run/tc_delay_7", "lab620 - 100 0 0 pending\n")
			case "live":
				f.write("data/devices.json", fmt.Sprintf(`{"%s":{"status":"allowed","ip":"192.0.2.3","last_seen":%d}}`, cleanC, time.Now().Unix()))
			}
			saved := f.read("data/rules.json")
			res := f.post(rev, target, flag)
			if protected || mode == "live" {
				d := f.verified(res)
				if d.Removed != 0 || protected && d.Protected != 1 || !protected && d.Online != 1 {
					t.Fatal(d)
				}
			} else if res.OK {
				t.Fatal("误报成功", res)
			}
			if f.read("calls") != "" || saved != f.read("data/rules.json") {
				t.Fatalf("配置或系统被修改 %s", f.read("calls"))
			}
		})
	}
}

func TestManualCleanup620Unverified(t *testing.T) {
	for _, mode := range []string{"missing", "wrong", "duplicated", "unchanged", "nonzero", "second-error"} {
		t.Run(mode, func(t *testing.T) {
			f := newCleanupFixture(t)
			rev, _ := f.get()
			target := cleanC
			if mode == "second-error" {
				target += "," + cleanE
				f.write("fail", cleanE)
			} else {
				receipt := "HNC_OFFLINE_REMOVED=" + cleanC
				cmd := map[string]string{"missing": "true", "wrong": "echo HNC_OFFLINE_REMOVED=" + cleanA, "duplicated": "echo " + receipt + "\necho " + receipt, "unchanged": "echo " + receipt, "nonzero": "echo " + receipt + "\nexit 13"}[mode]
				f.write("bin/cleanup_offline_devices.sh", "#!/system/bin/sh\n# HNC-OFFLINE-V1\n"+cmd+"\n")
			}
			res := f.post(rev, target, "true")
			if res.OK || res.Status != "partial" || res.Steps["cleanup"] != "partial" {
				t.Fatal(res)
			}
			_, after := f.get()
			if after[cleanE]["up_mbps"] != float64(4) {
				t.Fatal("第二台配置丢失")
			}
			if mode == "second-error" {
				if !strings.Contains(res.Detail, "撤销 1 条") || after[cleanC]["cleanup_has_entry"] != false || f.read("run/tc_restore_pending.working") == "" {
					t.Fatal(res, f.read("logs/cleanup_stale.log"))
				}
			} else if after[cleanC]["cleanup_has_entry"] != true {
				t.Fatal("保存结果不一致")
			}
		})
	}
}

func TestManualCleanup620ClearedFields(t *testing.T) {
	f := newCleanupFixture(t)
	// 设备曾开启弱网及封禁。撤销后写者会保留以下确定为空的字段。
	f.write("data/rules.json", strings.Replace(f.read("data/rules.json"), `"mark_id":7,`,
		`"blocked_ip":"","delay_apply_mode":"none","delay_enabled":false,"delay_ms":0,"jitter_ms":0,"loss_pct":0,"delay_pending_sync":false,"sqm_enabled":false,"mark_id":7,`, 1))
	rev, _ := f.get()
	d := f.verified(f.post(rev, cleanC, "1"))
	if d.RulesRemoved != 1 || d.Removed != 1 || d.Hidden[0] != cleanC {
		t.Fatal(d)
	}
}

func TestManualCleanup620OnlySimple(t *testing.T) {
	const head = `{"devices":{"` + cleanC + `":{`
	for _, content := range []string{
		`"mark_id":7,"limit_enabled":true,"down_mbps":3,"up_mbps":"bad"`,
		`"mark_id":7,"limit_enabled":false,"down_mbps":8`,
		`"mark_id":7,"limit_enabled":false,"up_mbps":8`,
		`"mark_id":7,"limit_enabled":true,"down_mbps":0`,
		`"mark_id":"7","limit_enabled":true,"down_mbps":1`,
		`"down_mbps":2`, `"limit_enabled":false,"down_mbps":8`, `"mark_id":8.1`, `"mark_id":101`,
		`"mark_id":4,"up_mbps":0.012`, `"ip":"-"`,
		`"mark_id":7,"limit_enabled":true,"down_mbps":3,"delay_apply_mode":"full"`,
	} {
		f := newCleanupFixture(t)
		p := head + content + "}}}"
		f.write("data/rules.json", p)
		rev, _ := f.get()
		res := f.post(rev, cleanC, "1")
		var d offlineCleanupResult
		if !res.OK || json.Unmarshal([]byte(res.Detail), &d) != nil || d.Protected != 1 || d.Removed != 0 || f.read("calls") != "" || f.read("data/rules.json") != p {
			t.Errorf("不能把 %s 当作可清理规则 %+v", content, res)
		}
	}
}

func TestManualCleanup620Timeout(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprint(committed), func(t *testing.T) {
			f := newCleanupFixture(t)
			rev, _ := f.get()
			cmd := "#!/system/bin/sh\n# HNC-OFFLINE-V1\necho \"$3\" >> \"$HNC_DIR/entered\"\n"
			if committed {
				cmd += "sh \"$HNC_DIR/bin/cleanup_stale_rules.sh\" \"$@\" || exit $?\n"
			}
			f.write("bin/cleanup_offline_devices.sh", cmd+"exit 124\n")
			res := f.post(rev, cleanC+","+cleanE, "1")
			if res.OK || actionHTTPStatus(res) != 500 || res.Status != actionStatusPartial || res.Steps["cleanup"] != actionStepPartial ||
				!strings.Contains(res.Detail, "超时") || !strings.Contains(res.Detail, "已核实撤销 0 条") {
				t.Errorf("单台超时应停止且不把已提交但未收到回执的操作计为成功 %+v", res)
			}
			if got := f.read("entered"); got != cleanC+"\n" {
				t.Fatalf("不可重放或继续下一台 %q", got)
			}
			after, rows := f.get()
			if (rev != after) != committed || rows[cleanC]["cleanup_has_entry"] != !committed || rows[cleanE]["cleanup_has_entry"] != true {
				t.Fatalf("读回与实际配置不符 %s %s %+v", rev, after, rows)
			}
		})
	}
}

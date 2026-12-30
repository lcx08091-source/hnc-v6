package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 只检验 API 契约，真实内核路径另见 TestCapabilityRefreshNetNS。
func capabilityResponseRC2(t *testing.T, s *server) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	s.apiCapabilities(w, httptest.NewRequest("GET", "/api/capabilities", nil))
	var result map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || strings.Contains(asString(result["error"]), s.hncDir) {
		t.Fatalf("invalid capability response %d %s", w.Code, w.Body)
	}
	return result
}

func TestCapabilityReasonsRC2(t *testing.T) {
	d := t.TempDir()
	s := &server{hncDir: d, jsonCache: newJSONFileCache()}
	t.Setenv("HNC_SYS_NET", filepath.Join(d, "net"))
	writeFileT(t, filepath.Join(d, "net", "ap0", "ifindex"), "3\n")
	writeFileT(t, filepath.Join(d, "run", "qdisc_caps.json"), `{"probe_id":"DEMO","chosen":"cake"}`)
	check := func(reason string, queue bool) {
		t.Helper()
		r := capabilityResponseRC2(t, s)
		valid := reason == ""
		if r["available"] != valid || (r["capabilities"] != nil) != valid || asString(r["reason"]) != reason ||
			(r["qdisc_caps"] != nil) != queue {
			t.Fatalf("want reason=%q queue=%v got %+v", reason, queue, r)
		}
	}
	check("unconfirmed", true) // 旧客户端保留独立的队列快照
	path := filepath.Join(d, "run", "capabilities.json")
	sample := func(mark, phase string, age int64) {
		writeFileT(t, path, fmt.Sprintf(`{"schema":2,"probe_id":%q,"probe_complete":true,"probe_iface":"ap0","probe_ifindex":3,"generated_at":%d,"tc_htb":true,"uplink_supported":false,"qdisc_probe":%q,"qdisc_lowlat_chosen":"cake"}`, mark, time.Now().Unix()-age, phase))
	}
	sample("DEMO", "done", 0)
	check("not_active", true)
	writeFileT(t, filepath.Join(d, "run", "hnc_state"), "ACTIVE:ap0\n")
	check("", true)
	sample("DIFFERENT", "done", 0)
	check("", false)
	sample("DEMO", "timeout", 0)
	check("", false)
	sample("DEMO", "pending", 0)
	check("pending", true)
	sample("DEMO", "pending", 21600)
	check("stale", true)
	sample("DEMO", "failed", 0)
	check("unconfirmed", true)
	sample("DEMO", "done", 0)
	writeFileT(t, filepath.Join(d, "net", "ap0", "ifindex"), "4\n")
	check("stale", true)
}

func TestCapabilityRefreshRC2(t *testing.T) {
	for _, tc := range []struct {
		mode, refresh, status string
		id                    bool
	}{
		{"success", "fresh", scOK, true},
		{"cache", "cached", scOK, false},
		{"inactive", "unconfirmed", scWarn, false},
		{"old-report", "unconfirmed", scWarn, false},
		{"same-name-new-index", "unconfirmed", scWarn, false},
		{"lost-queue", "partial", scWarn, true},
		{"queue-timeout", "partial", scWarn, true},
		{"permissions", "partial", scWarn, true},
		{"wrong-snapshot", "unconfirmed", scWarn, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := newFakeSys(t.TempDir())
			f.now = time.Now()
			f.files[f.h("bin", "capability_probe.sh")] = ""
			env := f.scEnv()
			idx := 8
			env.CapabilityTarget = func() (string, int) {
				if tc.mode == "inactive" {
					return "", 0
				}
				return "wlan0", idx
			}
			caps, queues := f.h("run", "capabilities.json"), f.h("run", "qdisc_caps.json")
			publish := func(id, phase string, complete bool) {
				f.files[caps] = fmt.Sprintf(`{"schema":2,"probe_id":%q,"probe_complete":%t,"probe_iface":"wlan0","probe_ifindex":8,"generated_at":%d,"tc_htb":true,"tc_binary_ok":true,"uplink_supported":true,"qdisc_probe":%q,"qdisc_lowlat_chosen":"cake"}`, id, complete, f.now.Unix(), phase)
				f.files[queues] = fmt.Sprintf(`{"probe_id":%q,"chosen":"cake","available":["cake"]}`, id)
			}
			publish("OLD", "done", true)
			var received string
			env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "tc" && len(args) == 1 && args[0] == "-V" {
					return "", fmt.Errorf("version unavailable")
				}
				if name != "sh" || len(args) != 5 || args[0] != f.h("bin", "capability_probe.sh") ||
					args[1] != "--refresh" || args[2] != "wlan0" || args[3] != "8" || args[4] == "" {
					t.Errorf("unexpected command %s %q", name, args)
					return "", fmt.Errorf("unexpected command")
				}
				received = args[4]
				switch tc.mode {
				case "old-report":
					return "", nil // 脚本退出成功，文件却没有更新
				case "same-name-new-index":
					idx++
				case "permissions":
					publish(received, "done", false)
					return "", fmt.Errorf("exit status 75")
				case "queue-timeout":
					publish(received, "timeout", true)
					return "", nil
				case "wrong-snapshot":
					publish("DIFFERENT", "done", true)
					return "", nil
				}
				publish(received, "done", true)
				if tc.mode == "lost-queue" {
					f.files[queues] = `{"probe_id":"OTHER","chosen":"cake"}`
				}
				return "", nil
			}
			r := runSelfcheckDefs(env, scOptions{Reprobe: tc.mode != "cache"}, []scSectionDef{{"shaping", "限速能力", scSectionShaping}})
			it := expectStatus(t, r, "shaping", "cap_probe", tc.status)
			if it.Refresh != tc.refresh || (it.ProbeID != "") != tc.id || tc.id && it.ProbeID != received {
				t.Fatalf("invalid refresh result %+v", it)
			}
			if (tc.mode == "cache" || tc.mode == "inactive") && received != "" {
				t.Fatal("unexpected reprobe")
			}
			if tc.mode == "lost-queue" || tc.mode == "queue-timeout" || tc.mode == "same-name-new-index" {
				q := findItem(t, r, "shaping", "low_latency")
				if q.Status == scOK || q.Value == "cake" {
					t.Fatalf("stale queue %+v", q)
				}
			}
		})
	}
}

func TestCapabilityIngressRC2(t *testing.T) {
	feature := scFeature{ID: "tc_clsact", CapKeys: []string{"tc_clsact_supported", "tc_ingress_supported"}}
	for _, c := range []struct {
		cl, in any
		want   string
	}{
		{false, true, "yes"}, {true, false, "yes"}, {false, nil, "unknown"}, {nil, false, "unknown"}, {false, false, "no"},
	} {
		state, src := scResolveFeature(feature, map[string]any{"tc_clsact_supported": c.cl, "tc_ingress_supported": c.in}, nil, nil, nil)
		if state != c.want {
			t.Errorf("%+v => %s %s", c, state, src)
		}
	}
}

// 快照的 API 契约：police 只补单设备上传，不能据此启用全局 IFB 排队。
func TestCapabilityWithoutIFBRC2(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HNC_SYS_NET", filepath.Join(d, "net"))
	writeFileT(t, filepath.Join(d, "net", "ap0", "ifindex"), "3\n")
	writeFileT(t, filepath.Join(d, "run", "hnc_state"), "ACTIVE:ap0\n")
	for _, tc := range []struct {
		mode   string
		police bool
	}{{"police", true}, {"unsupported", false}} {
		writeFileT(t, filepath.Join(d, "run", "capabilities.json"), fmt.Sprintf(`{"schema":2,"probe_complete":true,"probe_iface":"ap0","probe_ifindex":3,"generated_at":%d,"tc_htb":true,"ifb_supported":false,"uplink_supported":false,"uplink_mode":%q,"uplink_police_supported":%t}`, time.Now().Unix(), tc.mode, tc.police))
		upload, known := readUplinkCapability(d)
		if !known || upload != tc.police || systemSupportsIFB(d) {
			t.Fatalf("mode=%s single-device=%v known=%v global=%v", tc.mode, upload, known, systemSupportsIFB(d))
		}
	}
}

// 两份独立发布的文件在升级时可能一新一旧，两个方向都不能混用。
func TestCapabilityQueuePairRC2(t *testing.T) {
	d := t.TempDir()
	s := &server{hncDir: d, jsonCache: newJSONFileCache()}
	t.Setenv("HNC_SYS_NET", filepath.Join(d, "net"))
	writeFileT(t, filepath.Join(d, "net", "ap0", "ifindex"), "3\n")
	writeFileT(t, filepath.Join(d, "run", "hnc_state"), "ACTIVE:ap0\n")
	const auto = `"probe_id":"AUTOBHDBXCHG",`
	for _, tc := range []struct {
		name, capID, queueID, phase, chosen string
		accept                              bool
	}{
		{"legacy", "", "", "done", "cake", true},
		{"legacy-empty", `"probe_id":"",`, "", "done", "cake", true},
		{"automatic", auto, auto, "done", "cake", true},
		{"old-caps", "", auto, "done", "cake", false},
		{"old-queue", auto, "", "done", "cake", false},
		{"other-round", auto, `"probe_id":"AUTOBHDBXCHH",`, "done", "cake", false},
		{"other-choice", auto, auto, "done", "sfq", false},
		{"skipped", "", "", "skipped", "cake", false},
		{"invalid-id", `"probe_id":5,`, "", "done", "cake", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeSys(d)
			f.now = time.Now()
			f.files[f.h("run", "capabilities.json")] = fmt.Sprintf(`{%s"schema":2,"probe_complete":true,"probe_iface":"ap0","probe_ifindex":3,"generated_at":%d,"tc_htb":true,"uplink_supported":false,"qdisc_probe":%q,"qdisc_lowlat_chosen":"cake"}`, tc.capID, f.now.Unix(), tc.phase)
			f.files[f.h("run", "qdisc_caps.json")] = fmt.Sprintf(`{%s"chosen":%q,"available":[%q]}`, tc.queueID, tc.chosen, tc.chosen)
			for path, value := range f.files {
				writeFileT(t, path, value)
			}
			got := capabilityResponseRC2(t, s)
			if got["available"] != true || (got["qdisc_caps"] != nil) != tc.accept {
				t.Fatalf("queue pair: %+v", got)
			}
			env := f.scEnv()
			env.CapabilityTarget = func() (string, int) { return "ap0", 3 }
			r := runSelfcheckDefs(env, scOptions{}, []scSectionDef{{"shaping", "限速能力", scSectionShaping}})
			q := findItem(t, r, "shaping", "low_latency")
			if tc.accept && (q.Status != scOK || q.Value != "cake") || !tc.accept && (q.Status != scWarn || q.Value != "未确认") {
				t.Fatalf("selfcheck disagrees with API: %+v", q)
			}
		})
	}
}

func TestSelfcheckIPv6GenerationRC2(t *testing.T) {
	for _, tc := range []struct {
		name, state, oper, transition string
	}{
		{"cached", "", "up", ""},
		{"pending", "PENDING", "up", ""},
		{"inactive", "INACTIVE", "up", ""},
		{"down", "ACTIVE:wlan2", "down", ""},
		{"unknown", "ACTIVE:wlan2", "unknown", ""},
		{"changed-index", "ACTIVE:wlan2", "up", "index"},
		{"stopped", "ACTIVE:wlan2", "up", "off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixtureColorOSQualcomm(t.TempDir())
			f.files[f.h("run", "hnc_state")] = tc.state
			f.files[f.h("run", "iface.cache")] = "wlan2"
			f.files[f.h("data", "rules.json")] = `{"hotspot_iface":"wlan2"}`
			f.files["/sys/class/net/wlan2/operstate"] = tc.oper
			f.hooks["tc class show dev ifb0"] = func(f *fakeSys) {
				switch tc.transition {
				case "index":
					f.files["/sys/class/net/wlan2/ifindex"] = "13"
				case "off":
					f.files[f.h("run", "hnc_state")] = "PENDING"
				}
			}
			r := runSelfcheckDefs(f.scEnv(), scOptions{}, []scSectionDef{{"ipv6", "IPv6 覆盖", scSectionIPv6}})
			it := expectStatus(t, r, "ipv6", "v6_neigh", scInfo)
			if (len(f.calls) > 0) != (tc.transition != "") || len(r.Sections[0].Items) != 2 {
				t.Fatalf("inactive or changed hotspot used for coverage: %v %+v", f.calls, r.Sections[0])
			}
			if tc.transition != "" && !strings.Contains(it.Value, "变化") {
				t.Fatalf("interface change not reported: %+v", it)
			}
		})
	}
}

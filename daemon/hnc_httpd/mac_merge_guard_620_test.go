package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMAC620AutoRespectsConflictAndManualAuthorization(t *testing.T) {
	dir, s, ops := mmFixture(t)
	now := time.Now()
	seedAuto620(t, dir, now)
	rules := mmRead(t, dir, "data/rules.json")
	rules["devices"].(map[string]any)[mmNew] = map[string]any{"limit_enabled": true, "down_mbps": 9, "up_mbps": 3, "mark_id": 42}
	mmWrite(t, dir, "data/rules.json", rules)
	before := filterRead(t, rulesFilePath(dir))
	s.rmacReconcile(now)
	if len(ops.calls) != 0 || filterRead(t, rulesFilePath(dir)) != before || loadMACAliases(dir)[mmOld] != "" {
		t.Fatal("automatic inheritance forced a conflict", ops.calls)
	}
	if r := merge620(s); r.OK || !strings.Contains(r.Detail, "force=true") {
		t.Fatal("manual confirmation missing", r)
	}
	if r := dispatchAction(s, "device_merge", map[string]string{"from_mac": mmOld, "to_mac": mmNew, "force": "true"}, false); !r.OK {
		t.Fatal("manual override failed", r)
	}
}

func TestMAC620AutoUnmergeRespectsLaterSettings(t *testing.T) {
	for _, field := range []string{"new_limit", "old_limit", "new_name", "new_block", "new_category", "new_encdns"} {
		t.Run(field, func(t *testing.T) {
			dir, s, ops := mmFixture(t)
			if r := merge620(s); !r.OK {
				t.Fatal(r)
			}
			now := time.Now().Add(time.Second)
			mmWrite(t, dir, "data/devices.json", map[string]any{mmOld: map[string]any{"ip": "192.168.43.20", "last_seen": now.Unix(), "online": true}})
			switch field {
			case "new_limit", "old_limit":
				rules := mmRead(t, dir, "data/rules.json")
				devices := rules["devices"].(map[string]any)
				if field == "new_limit" {
					devices[mmNew].(map[string]any)["down_mbps"] = float64(8)
				} else {
					devices[mmOld] = map[string]any{"mark_id": 42, "down_mbps": 8, "up_mbps": 3, "limit_enabled": true}
				}
				mmWrite(t, dir, "data/rules.json", rules)
			case "new_name":
				mmWrite(t, dir, "data/device_names.json", map[string]string{mmNew: "合并后改名"})
			case "new_block":
				f := readConnBlocks(dir)
				f.Items = append(f.Items, connBlock{MAC: mmNew, Kind: "ip", Value: "192.0.2.2", Ts: now.Unix()})
				mmWrite(t, dir, "data/conn_blocks.json", f)
			case "new_category":
				f := loadAppControls(dir)
				f.CategoryBlocks = append(f.CategoryBlocks, categoryBlock{MAC: mmNew, Category: "video", Ts: now.Unix()})
				mmWrite(t, dir, "data/app_controls.json", f)
			case "new_encdns":
				mmWrite(t, dir, "data/encdns.json", encdnsConf{Policy: "off", Devices: map[string]string{mmNew: "strict"}})
			}
			calls := len(ops.calls)
			s.rmacReconcile(now)
			s.rmacReconcile(now.Add(60 * time.Second))
			if len(ops.calls) != calls || loadMACAliases(dir)[mmOld] != mmNew {
				t.Fatal("automatic unmerge overwrote later edits", ops.calls[calls:])
			}
			alerts := filterRead(t, filepath.Join(dir, "run", "alerts.jsonl"))
			if strings.Count(alerts, "手动核对") != 1 {
				t.Fatal("missing or repeated review prompt", alerts)
			}
		})
	}
}

func TestMAC620TemporaryQuotaDoesNotBlockAutoUnmerge(t *testing.T) {
	dir, s, _ := mmFixture(t)
	if r := merge620(s); !r.OK {
		t.Fatal(r)
	}
	now := time.Now().Add(time.Second)
	mmWrite(t, dir, "data/devices.json", map[string]any{mmOld: map[string]any{"ip": "192.168.43.20", "last_seen": now.Unix(), "online": true}})
	rules := mmRead(t, dir, "data/rules.json")
	current := rules["devices"].(map[string]any)[mmNew].(map[string]any)
	current["down_mbps"], current["up_mbps"] = 1.0, 0.5
	mmWrite(t, dir, "data/rules.json", rules)
	c := s.limitCtl
	c.mu.Lock()
	st := c.st.Devices[mmNew]
	if st == nil || st.Base.DownKbit != 5000 {
		c.mu.Unlock()
		t.Fatal("missing inherited manual baseline")
	}
	st.LastObserved = limitRule{DownKbit: 1000, UpKbit: 500, Blocked: true}
	st.LastDesired = st.LastObserved
	c.mu.Unlock()
	s.rmacReconcile(now)
	if loadMACAliases(dir)[mmOld] != "" {
		t.Fatal("temporary quota was mistaken for a manual user edit")
	}
}

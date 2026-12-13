package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func TestDPIApplicationTargetsArePerDevice(t *testing.T) {
	const a, b, c = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "data/app_limits.json"), `{"version":1,"items":[{"mac":"`+a+`","app_id":"app","down_mbps":1},{"mac":"`+b+`","app_id":"app","down_mbps":1},{"mac":"`+c+`","app_id":"app","down_mbps":1}]}`)
	path := filepath.Join(dir, "run/ip_app_map.flat")
	writeFile(t, path, "203.0.113.100 app\n")
	s := newServer(dir)
	check := func(want [3]int) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.apiAppLimits(rec, httptest.NewRequest(http.MethodGet, "/api/app_limits", nil))
		var got struct {
			Items []appLimitView `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Items) != 3 {
			t.Fatalf("API failed %s %v", rec.Body, err)
		}
		plan := s.PlanAppLimitSlotAssignments(map[string]int{a: 1, b: 2, c: 3})
		if len(plan) != 3 {
			t.Fatalf("slot plan %+v", plan)
		}
		for i, row := range got.Items {
			if row.IPsCandidates != want[i] || row.IPEffectVerified || len(plan[i].IPv4Targets)+len(plan[i].IPv6Targets) != want[i] {
				t.Errorf("app %s candidate %d wanted %d plan %+v", row.MAC, row.IPsCandidates, want[i], plan[i])
			}
		}
	}
	check([3]int{})
	apps := output.NewIPAppMap()
	apps.SetPath(filepath.Join(dir, "run/ip_app_map.json"))
	now := time.Now()
	apps.Record("203.0.113.1", "app", "App", "video", now.Unix(), "tls", a)
	apps.Record("2001:db8::2", "app", "App", "video", now.Unix(), "flow", b)
	apps.Record("203.0.113.2", "app", "App", "video", now.Unix(), "tls", b)
	apps.Record("203.0.113.5", "app", "App", "video", now.Unix(), "tls", "self")
	apps.Record("203.0.113.6", "app", "App", "video", now.Unix(), "tls", "ip:192.168.43.23")
	if err := apps.Flush(now); err != nil {
		t.Fatal(err)
	}
	check([3]int{1, 2, 0})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("writer output %q", raw)
	writeFile(t, filepath.Join(dir, "data/dpi_user_rules.json"), `{"schema":1,"rules":[
	{"id":"ip","kind":"ip","value":"203.0.113.17","app_id":"app","created":1700000100},
	{"id":"port","kind":"ip","value":"203.0.113.18","port":443,"app_id":"app","created":1700000100},
	{"id":"host","kind":"domain","value":"customer.example","app_id":"app","created":1700000100}]}`)
	writeFile(t, filepath.Join(dir, "run/dpi_ipname.json"), `{"entries":{"203.0.113.19":{"client":"`+c+`","name":"customer.example","src":"dns"}}}`)
	check([3]int{2, 3, 2})
	_, ipApps := mergeUserRulesIntoBlockMaps(dir, nil, nil, now)
	if _, ok := ipApps["203.0.113.18"]; ok {
		t.Error("expanded port-specific rule to entire address")
	}
}

func TestDPIBlockExpansionMatchesOnlySourceDevice(t *testing.T) {
	const a, b = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "run/dpi_ipname.json"), `{"entries":{"203.0.113.91":{"client":"`+a+`","name":"demo.example","app":"demo","src":"dns"}}}`)
	s := newServer(dir)
	lines := s.expandConnBlocks(connBlockFile{Items: []connBlock{{MAC: a, Kind: "domain", Value: "demo.example"}, {MAC: b, Kind: "domain", Value: "demo.example"}}})
	if len(lines) != 1 || lines[0] != a+" 203.0.113.91" {
		t.Errorf("cross-client domain expansion %v", lines)
	}
	items := appBlockItems(b, "app_time", "demo", "demo", 1, nil, func(id, category string) bool { return id == "demo" }, s.loadIPNames(), map[string]ipApp{"203.0.113.90": {Client: a, ID: "demo"}}, 8)
	if len(items) != 0 {
		t.Errorf("wrong device blocked %+v", items)
	}
}

func TestDPINativeQoSRefreshOrFail(t *testing.T) {
	const a = "aa:bb:cc:dd:ee:01"
	dir := t.TempDir()
	now := time.Now()
	apps := output.NewIPAppMap()
	apps.SetPath(filepath.Join(dir, "run/ip_app_map.json"))
	apps.Record("203.0.113.1", "app", "App", "game", now.Unix(), "tls", a)
	apps.Record("203.0.113.2", "guess", "Guess", "game", now.Unix(), "udp_sig", a)
	apps.Record("203.0.113.3", "old", "Old", "game", now.Add(-10*time.Second).Unix(), "tls", a)
	apps.Record("203.0.113.3", "new", "New", "game", now.Unix(), "tls", a)
	if err := apps.Flush(now); err != nil {
		t.Fatal(err)
	}
	root := map[string]any{"devices": map[string]any{a: map[string]any{"app_qos": true, "mark_id": 1}}}
	plan := filepath.Join(dir, "run/app_qos.plan")
	write := func() error {
		return writeNativeRestoreAppQoSPlan(dir, "wlan2", root, map[string]string{a: "192.168.43.22"})
	}
	if err := write(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(plan); err != nil || string(data) != "iface wlan2\ndev 1 "+a+" 192.168.43.22\nip 1 203.0.113.1\n" {
		t.Fatalf("unsafe restore plan %s %v", data, err)
	}
	lock, err := os.Create(filepath.Join(dir, "run/dpid.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ marker, want string }{
		{"HNC1 ready 1797218550000000000\n", "epoch 1797218550000000000\nip 1 203.0.113.1\n"},
		{"HNC1 reset 1797218550000000001\n", ""},
		{"", ""},
	} {
		if err := os.WriteFile(filepath.Join(dir, "run/dpid.lock"), []byte(tc.marker), 0600); err != nil {
			t.Fatal(err)
		}
		if err := write(); err != nil {
			t.Fatal(err)
		}
		if data, err := os.ReadFile(plan); err != nil || string(data) != "iface wlan2\ndev 1 "+a+" 192.168.43.22\n"+tc.want {
			t.Errorf("marker=%q plan=%q err=%v", tc.marker, data, err)
		}
	}
	delete(root, "devices")
	if err := write(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(plan); err != nil || len(data) > 0 {
		t.Fatalf("stale plan remained %s %v", data, err)
	}
	if err := os.Remove(plan); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(plan, 0700); err != nil {
		t.Fatal(err)
	}
	if err := write(); err == nil {
		t.Fatal("failure publishing QoS plan was ignored")
	}
}

func TestDPINativeQoSFailurePreservesRetry(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "run/app_limit.dirty")
	if err := syncNativeAppQoS(dir); err == nil {
		t.Fatal("missing script reported success")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal("missing script not queued", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	writeStub(t, dir, "apply_app_qos.sh", "exit 5\n")
	if err := syncNativeAppQoS(dir); err == nil {
		t.Fatal("failed script reported success")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal("lost notification on failure", err)
	}
	writeStub(t, dir, "apply_app_qos.sh", "exit 0\n")
	if err := syncNativeAppQoS(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("unnecessary retry after success")
	}
}

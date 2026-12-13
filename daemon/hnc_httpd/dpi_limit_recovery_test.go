package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDPIApplicationLimitRejectsDamagedConfiguration(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:01"
	p := map[string]string{"mac": mac, "app_id": "demo", "down_mbps": "3"}
	for _, body := range []string{
		`{"items":[`, `null`, `{"version":2,"items":[]}`,
		`{"items":[{"mac":"aa:bb:cc:dd:ee:01","app_id":"a","down_mbps":1},{"mac":"AA-BB-CC-DD-EE-01","app_id":"a","down_mbps":2}]}`,
		`{"version":1,"items":[{"app_id":"bad","mac":"bad","down_mbps":0.5}]}`,
		`{"version":1,"items":[{"app_id":"bad","mac":"aa:bb:cc:dd:ee:01","down_mbps":-1}]}`,
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, appLimitsJSONRelPath)
		writeFile(t, path, body)
		for _, apply := range []func(string, map[string]string) actionResp{actionAppLimitSet, actionAppLimitClear} {
			r := apply(dir, p)
			if got, err := os.ReadFile(path); r.OK || err != nil || string(got) != body {
				t.Errorf("overwrote invalid configuration %q with %s result %+v err %v", body, got, r, err)
			}
		}
	}
}
func TestDPIApplicationLimitCommitFailures(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:01"
	p := map[string]string{"mac": mac, "app_id": "demo", "down_mbps": "3"}
	for _, withOld := range []bool{true, false} {
		dir := t.TempDir()
		path := filepath.Join(dir, appLimitsJSONRelPath)
		orig := `{"version":1,"items":[{"mac":"aa:bb:cc:dd:ee:01","app_id":"old","down_mbps":1}]}`
		if withOld {
			writeFile(t, path, orig)
		}
		if err := os.MkdirAll(filepath.Join(dir, appLimitsFlatRelPath), 0700); err != nil {
			t.Fatal(err)
		}
		if r := actionAppLimitSet(dir, p); r.OK {
			t.Fatal("flat write reported success")
		}
		got, err := os.ReadFile(path)
		if withOld && (err != nil || string(got) != orig) || !withOld && !os.IsNotExist(err) {
			t.Errorf("flat rename changed original JSON %+v %s", err, got)
		}
	}
}
func TestDPIApplicationLimitNotifiesAndRecovers(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:01"
	dir := t.TempDir()
	path := filepath.Join(dir, appLimitsJSONRelPath)
	writeFile(t, path, `{"items":[{"mac":"AA-BB-CC-DD-EE-01","app_id":"demo","down_mbps":1}]}`)
	marker := filepath.Join(dir, "run/app_limit.dirty")
	if err := os.MkdirAll(marker, 0700); err != nil {
		t.Fatal(err)
	}
	p := map[string]string{"mac": mac, "app_id": "demo", "down_mbps": "3"}
	if r := actionAppLimitSet(dir, p); r.OK || r.Status != "partial" || r.stepState("watchdog") != "failed" {
		t.Errorf("marker failure hidden %+v", r)
	}
	if got := loadAppLimits(dir); len(got.Items) != 1 || got.Items[0].MAC != mac || got.Items[0].DownMbps != 3 {
		t.Errorf("lost or duplicated config %+v", got)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	for _, apply := range []func(string, map[string]string) actionResp{actionAppLimitSet, actionAppLimitClear} {
		if r := apply(dir, p); !r.OK || r.Status != "pending_sync" || r.stepState("watchdog") != "pending" {
			t.Errorf("unverified apply %+v", r)
		}
		if err := os.Remove(marker); err != nil {
			t.Errorf("synchronous notification missing: %v", err)
		}
	}
}
func TestDPIApplicationLimitConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	const n = 16
	results := make(chan actionResp, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			results <- actionAppLimitSet(dir, map[string]string{"mac": "aa:bb:cc:dd:ee:01", "app_id": fmt.Sprintf("app%02d", i), "down_mbps": "2.5"})
		}(i)
	}
	for i := 0; i < n; i++ {
		if r := <-results; !r.OK {
			t.Errorf("save failed %+v", r)
		}
	}
	flat, err := os.ReadFile(filepath.Join(dir, appLimitsFlatRelPath))
	if f := loadAppLimits(dir); len(f.Items) != n || strings.Count(string(flat), "\n") != n || err != nil {
		t.Fatalf("inconsistent saves %+v %q %v", f, flat, err)
	}
}

func TestDPIApplicationLimitBootRepair(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, appLimitsJSONRelPath)
	flat := filepath.Join(dir, appLimitsFlatRelPath)
	marker := filepath.Join(dir, "run/app_limit.dirty")
	writeFile(t, flat, "legacy\n")
	if err := repairAppLimitFlat(dir); err != nil || readFileStr(flat) != "legacy\n" {
		t.Fatalf("unrequested migration %v", err)
	}
	writeFile(t, path, "broken")
	if err := repairAppLimitFlat(dir); err == nil || readFileStr(flat) != "legacy\n" {
		t.Fatalf("overrode damaged configuration %v", err)
	}
	writeFile(t, path, `{"version":1,"items":[{"mac":"aa:bb:cc:dd:ee:01","app_id":"demo","down_mbps":1.5}]}`)
	if err := repairAppLimitFlat(dir); err != nil || readFileStr(flat) != "aa:bb:cc:dd:ee:01 demo 1.5\n" {
		t.Fatalf("boot did not recover current configuration %v", err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := repairAppLimitFlat(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("redundant sync on identical configuration")
	}
}
func TestDPIApplicationLimitMergePreservesInvalidOriginal(t *testing.T) {
	dir, s, ops := mmFixture(t)
	path := filepath.Join(dir, appLimitsJSONRelPath)
	writeFile(t, path, "{")
	r := dispatchAction(s, "device_merge", map[string]string{"from_mac": mmOld, "to_mac": mmNew}, false)
	if r.OK || ops.appSyncs != 0 || len(ops.calls) != 0 || readFileStr(path) != "{" {
		t.Fatalf("merge changed invalid configuration %+v %+v", r, ops.calls)
	}
}

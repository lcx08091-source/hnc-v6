package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHotspotConfigRoundTrip620(t *testing.T) {
	for _, tc := range []struct {
		raw       string
		want      int
		autostart bool
		status    int
	}{
		{`{}`, 60, false, 200},
		{`{"hotspot_delay":0,"hotspot_delay_sec":90,"hotspot_pass":"secret-pass"}`, 0, false, 200},
		{`{"hotspot_delay_sec":"0","hotspot_autostart":"true"}`, 0, true, 200},
		{`{"hotspot_delay":"3600","hotspot_auto":false,"hotspot_autostart":true}`, 3600, false, 200},
		{`{"hotspot_delay":false}`, 0, false, 503},
		{`{"hotspot_delay":3601}`, 0, false, 503},
		{`{"hotspot_auto":1}`, 0, false, 503},
	} {
		d := t.TempDir()
		writeFileT(t, filepath.Join(d, "data/rules.json"), tc.raw)
		got := configHTTP(t, newServer(d).apiConfig, "/api/config", tc.status)
		if tc.status == 200 && (got["hotspot_delay_sec"] != float64(tc.want) || got["hotspot_autostart"] != tc.autostart) {
			t.Errorf("incorrect delay or auto: delay=%v auto=%v", got["hotspot_delay_sec"], got["hotspot_autostart"])
		}
		b, _ := json.Marshal(got)
		if strings.Contains(string(b), "secret-pass") || got["hotspot_pass"] != nil {
			t.Error("password exposed")
		}
	}
}

func TestHotspotSaveAtomic620(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "data/rules.json")
	writeFileT(t, p, `{"hotspot_ssid":"old","hotspot_pass":"old-secret","other":true}`)
	writeFileT(t, filepath.Join(d, "run/native_dp.disabled"), "")
	// Emulate a legacy per-key writer committing one field and then failing on the password.
	writeFileT(t, filepath.Join(d, "bin/json_set.sh"), `echo "$2" >> "$HNC_DIR/run/args"
 if [ "$2" = hotspot_ssid ]; then
   echo '{"hotspot_ssid":"12345","hotspot_pass":"old-secret","other":true}' > "$HNC_DIR/data/rules.json"
   exit 0
 fi
 echo "$3"; exit 23
 `)
	params := map[string]string{"ssid": "12345", "password": "123456789", "delay_sec": "0", "autostart": "true"}
	got := actionHotspotSave(d, params)
	if strings.Contains(got.Detail, params["password"]) {
		t.Error("password leaked to response")
	}
	if !got.OK {
		t.Error("atomic write failed")
	}
	if _, err := os.Stat(filepath.Join(d, "run/args")); !os.IsNotExist(err) {
		t.Error("settings passed via subprocess argv")
	}
	m, err := readControlRules(d, nil)
	if err != nil || m["hotspot_ssid"] != "12345" || m["hotspot_pass"] != "123456789" || m["hotspot_auto"] != true || m["other"] != true || m["hotspot_delay"] != json.Number("0") {
		t.Errorf("not a typed full update, err=%v", err)
	}
	if got := actionHotspotSave(d, map[string]string{"ssid": "新热点 <&>", "password": ""}); !got.OK {
		t.Error("ssid only")
	}
	m, err = readControlRules(d, nil)
	if err != nil || m["hotspot_pass"] != "123456789" || m["hotspot_ssid"] != "新热点 <&>" {
		t.Error("blank password must leave existing credential untouched")
	}
	if actionHotspotSave(d, nil).OK || actionHotspotSave(d, map[string]string{"password": "1234567\u007f"}).OK {
		t.Error("empty / control input accepted")
	}
	writeFileT(t, p, `{"broken":`)
	if actionHotspotSave(d, params).OK {
		t.Error("accepted corrupt rules")
	}
	if b, _ := os.ReadFile(p); string(b) != `{"broken":` {
		t.Error("corrupt file overwritten")
	}
}

func TestHotspotRequestAcknowledgement620(t *testing.T) {
	d := t.TempDir()
	writeFileT(t, filepath.Join(d, "data/rules.json"), "{}")
	if actionHotspotStart(d).OK {
		t.Error("missing script queued")
	}
	script := filepath.Join(d, "bin/hotspot_autostart.sh")
	writeFileT(t, script, `echo "$1" > "$HNC_DIR/issued"`)
	got := actionHotspotStart(d)
	if !got.OK || got.Status != "queued" {
		t.Error("launch not identified as async")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if b, _ := os.ReadFile(filepath.Join(d, "issued")); string(b) == "start-now\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker not called")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := actionHotspotStop(d); !got.OK || got.Status != "requested" {
		t.Error("stop command not labeled as request")
	}
	writeFileT(t, script, `echo "secret-pass"; exit 1`)
	if got := actionHotspotStop(d); got.OK || strings.Contains(got.Detail, "secret-pass") {
		t.Error("failed stop or raw output leaked")
	}
	writeFileT(t, filepath.Join(d, "data/hnc.paused"), "1")
	if actionHotspotStart(d).OK {
		t.Error("started while paused")
	}
}

func TestHotspotQueuedGeneration620(t *testing.T) {
	d := t.TempDir()
	writeFileT(t, filepath.Join(d, "data/rules.json"), "{}")
	cancel := filepath.Join(d, "run/hotspot.cancel")
	const token = "1234567890123456abcdef0123456789"
	writeFileT(t, cancel, token+"\n")
	writeFileT(t, filepath.Join(d, "bin/hotspot_autostart.sh"), `echo "${4:-missing}" > "$HNC_DIR/request"`)
	if got := actionHotspotStart(d); !got.OK || got.Status != "queued" {
		t.Fatal("valid generation was not queued")
	}
	deadline := time.Now().Add(time.Second)
	for {
		if b, _ := os.ReadFile(filepath.Join(d, "request")); len(b) > 0 {
			if string(b) != token+"\n" {
				t.Error("queued worker has no generation")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker did not run")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.Remove(cancel); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(d, "data/rules.json"), cancel); err != nil {
		t.Fatal(err)
	}
	if actionHotspotStart(d).OK {
		t.Error("queued with invalid marker")
	}
}

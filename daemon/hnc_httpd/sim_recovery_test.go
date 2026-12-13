package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSimPersistencePrecedesVisibility(t *testing.T) {
	for _, operation := range []string{"disable", "delete", "update", "add", "rule_set", "clear", "preset"} {
		t.Run(operation, func(t *testing.T) {
			s, marker := simTestEnv(t)
			mustOK(t, actionSimSet(s, map[string]string{"enabled": "true"}), "enable")
			mac := simAddOne(t, s, map[string]string{"name": "first"})
			simAddOne(t, s, map[string]string{"name": "second"})
			st := simFor(s.hncDir)
			st.mu.Lock()
			acc := &simAcc{}
			st.acc[mac] = acc
			before, e := json.Marshal(st.f)
			st.mu.Unlock()
			if e != nil {
				t.Fatal(e)
			}
			path := simPath(s.hncDir)
			if e := os.Rename(path, path+".bak"); e != nil {
				t.Fatal(e)
			}
			if e := os.Mkdir(path, 0700); e != nil {
				t.Fatal(e)
			}
			var resp actionResp
			switch operation {
			case "disable":
				resp = actionSimSet(s, map[string]string{"enabled": "false"})
			case "delete":
				resp = actionSimDeviceDel(s, map[string]string{"mac": mac})
			case "update":
				resp = actionSimDeviceUpdate(s, map[string]string{"mac": mac, "name": "changed"})
			case "add":
				resp = actionSimDeviceAdd(s, map[string]string{"type": "phone"})
			case "rule_set":
				resp = dispatchAction(s, "rule_set", map[string]string{"mac": mac, "rate_down": "8mbit"}, false)
			case "clear":
				resp = actionSimClear(s)
			case "preset":
				resp = actionSimPreset(s, map[string]string{"preset": "busy"})
			}
			if resp.OK || resp.Error != "write failed" {
				t.Fatalf("unreported write failure %+v", resp)
			}
			st.mu.Lock()
			after, e := json.Marshal(st.f)
			intact := st.acc[mac] == acc && st.on.Load() && st.hasDev.Load()
			st.mu.Unlock()
			if e != nil || !bytes.Equal(before, after) || !intact {
				t.Errorf("uncommitted %s visible after failure", operation)
			}
			if e := os.Remove(path); e != nil {
				t.Fatal(e)
			}
			if e := os.Rename(path+".bak", path); e != nil {
				t.Fatal(e)
			}
			if ok := actionSimDeviceUpdate(s, map[string]string{"mac": mac, "name": "saved"}); !ok.OK {
				t.Errorf("recovery failed %+v", ok)
			}
			if log := execLog(marker); log != "" {
				t.Errorf("system command during simulation %q", log)
			}
		})
	}
}
func TestSimCorruptionCannotDispatch(t *testing.T) {
	s, marker := simTestEnv(t)
	p := filepath.Join(s.hncDir, "data", "sim.json")
	bad := []byte(`{"enabled":true,"devices":"bad"}`)
	if e := os.WriteFile(p, bad, 0600); e != nil {
		t.Fatal(e)
	}
	if s.simOn() {
		t.Error("partially decoded file published as enabled")
	}
	if r := actionSimSet(s, map[string]string{"enabled": "true"}); r.OK {
		t.Error("overwrote damaged file")
	}
	got, e := os.ReadFile(p)
	if e != nil || !bytes.Equal(bad, got) {
		t.Error("corrupt file not preserved")
	}
	r := dispatchAction(s, "rule_set", map[string]string{"mac": "02:5e:00:01:02:03", "rate_down": "1mbit"}, false)
	if r.OK || execLog(marker) != "" {
		t.Error("unknown sim target reached system")
	}
	if err := os.WriteFile(p, []byte(`{"enabled":false,"devices":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	mustOK(t, actionSimSet(s, map[string]string{"enabled": "true"}), "retry after repair")
	if !s.simOn() {
		t.Fatal("missing after correction")
	}
}

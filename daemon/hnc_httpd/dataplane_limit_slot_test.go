//go:build linux || android

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	slotMAC1 = "aa:bb:cc:dd:ee:04"
	slotMAC2 = "02:5a:00:00:00:04"
)

// 使用真实目录锁、flock（可用时）、JSON 解析器和原子替换，完全不加载网络脚本。
func limitSlotEnv(t *testing.T, raw string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"run", "data"} {
		if e := os.Mkdir(filepath.Join(dir, sub), 0700); e != nil {
			t.Fatal(e)
		}
	}
	t.Setenv("HNC", dir)
	t.Setenv("HNC_DIR", dir)
	t.Setenv("MODDIR", dir)
	t.Setenv("HNC_TEST_MODE", "1")
	t.Setenv("JSON_BACKUP_DIR", filepath.Join(dir, "data", ".backups"))
	path := filepath.Join(dir, "data", "rules.json")
	if e := os.WriteFile(path, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	return dir, path
}

func limitSlotCommand(t *testing.T, path, cmd string, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	return exec.CommandContext(ctx, "sh", append([]string{"../../bin/hnc_json", cmd, path}, args...)...)
}
func TestLimitSlotConcurrentCommit(t *testing.T) {
	for _, mode := range []string{"set-device", "set-device-batch"} {
		t.Run(mode, func(t *testing.T) {
			dir, path := limitSlotEnv(t, `{"devices":{}}`)
			args := []string{slotMAC2, "mark_id", "5", "auto"}
			if mode == "set-device-batch" {
				args = append(args, "down_mbps", "5", "auto")
			}
			cmd := limitSlotCommand(t, path, mode, args...)
			var report bytes.Buffer
			cmd.Stderr = &report
			// Shell 已按旧快照选择 5；Go 先持有写锁并提交同槽。
			err := rulesStore.Mutate(dir, func(root map[string]any) error {
				id, e := allocMarkIDFromRootLocked(dir, root, slotMAC1)
				if e != nil || id != 5 {
					return fmt.Errorf("alloc %d: %v", id, e)
				}
				return cmd.Start()
			})
			if err != nil {
				if cmd.Process != nil {
					_ = cmd.Wait()
				}
				t.Fatal(err)
			}
			if err := cmd.Wait(); err == nil || !strings.Contains(report.String(), "mark_id") {
				t.Fatalf("conflicting write not refused as ownership conflict: %v %s", err, report.String())
			}
			b, err := os.ReadFile(path)
			if err != nil || !json.Valid(b) || strings.Contains(string(b), slotMAC2) {
				t.Fatalf("partially committed: %v %s", err, b)
			}
			if id, e := rulesStore.AllocMarkID(dir, slotMAC2); e != nil || id != 6 {
				t.Fatalf("second allocation: %d %v", id, e)
			}
			if id, e := rulesStore.AllocMarkID(dir, slotMAC1); e != nil || id != 5 {
				t.Fatalf("lost old holder: %d %v", id, e)
			}
		})
	}
}

func TestLimitSlotAlreadyInUse(t *testing.T) {
	raw := fmt.Sprintf(`{"devices":{%q:{"mark_id":"5"},%q:{"mark_id":5}}}`, slotMAC1, slotMAC2)
	dir, path := limitSlotEnv(t, raw)
	if id, e := rulesStore.AllocMarkID(dir, slotMAC1); e == nil || id != 0 {
		t.Fatalf("reused conflicted slot: %d %v", id, e)
	}
	if b, e := os.ReadFile(path); e != nil || string(b) != raw {
		t.Fatalf("existing holders changed: %s %v", b, e)
	}
}

func TestLimitSlotCaseReuseAndCollision(t *testing.T) {
	raw := fmt.Sprintf(`{"devices":{%q:{"note":"keep","mark_id":"5","nested":{"mark_id":6}}}}`, strings.ToUpper(slotMAC1))
	dir, path := limitSlotEnv(t, raw)
	for _, f := range []struct {
		mac, id string
		ok      bool
	}{
		{slotMAC1, "5", true}, {slotMAC1, "9", false}, {slotMAC2, "5", false}, {slotMAC2, "6", true},
	} {
		out, e := limitSlotCommand(t, path, "set-device", f.mac, "mark_id", f.id, "auto").CombinedOutput()
		if (e == nil) != f.ok {
			t.Errorf("mark %s/%s: %s %v", f.mac, f.id, out, e)
		}
	}
	b, e := os.ReadFile(path)
	if e != nil || strings.Count(strings.ToLower(string(b)), slotMAC1) != 1 || !strings.Contains(string(b), "keep") {
		t.Fatalf("case alias or data loss: %s %v", b, e)
	}
	if id, e := rulesStore.AllocMarkID(dir, slotMAC1); e != nil || id != 5 {
		t.Fatalf("Go and shell disagree about owner: %v %v", id, e)
	}
}

func TestLimitSlotConflictsBlockKernelWrites(t *testing.T) {
	for _, mode := range []string{"set", "clear"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			if e := rulesStore.SetDeviceField(dir, slotMAC2, "mark_id", 9); e != nil {
				t.Fatal(e)
			}
			trace := hnc08Script(t, dir, 0)
			var r actionResp
			if mode == "clear" {
				r = actionRuleClear(dir, map[string]string{"mac": hnc08MAC})
			} else {
				r = actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "3mbit"})
			}
			if r.OK || !strings.Contains(r.Detail, "mark_id") || len(k.upserts)+len(k.deletes) > 0 || hnc08ScriptCalls(trace) != "" {
				t.Fatalf("slot conflict mutated device %s: %+v %v %v %v", mode, r, k.upserts, k.deletes, hnc08ScriptCalls(trace))
			}
			if d, u := hnc08Cfg(t, dir); d != "10" || u != "2" {
				t.Fatalf("lost old rule: %s/%s", d, u)
			}
		})
	}
}

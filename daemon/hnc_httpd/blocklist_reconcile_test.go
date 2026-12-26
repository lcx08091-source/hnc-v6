//go:build linux || android

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Simulate the script stopping on either side of the rules.json commit.
// The second invocation must read the current intent, never retry the click.
func TestBlocklistInterrupted630(t *testing.T) {
	for _, tc := range []struct {
		name, action, reply   string
		stored, filter, known bool
		end                   int
	}{
		{"before_add", "bl_add", "bl_del", false, false, true, 124},
		{"after_add", "bl_add", "bl_add", true, true, true, 124},
		{"before_remove", "bl_del", "bl_add", true, true, true, 125},
		{"after_remove", "bl_del", "bl_del", false, false, true, 124},
		{"kernel_conflict", "bl_add", "bl_del", false, true, false, 124},
		{"changed_again", "bl_del", "bl_del", true, false, false, 124},
		{"wrong_receipt", "bl_add", "bl_add", false, false, false, 124},
		{"recovery_timeout", "bl_del", "timeout", true, true, false, 124},
		{"receipt_missing", "bl_add", "missing", false, false, false, 124},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := hnc01Env(t)
			writeFileT(t, filepath.Join(dir, "run", "native_dp.disabled"), "fixture")
			nativeIptCmdRunner = hnc01ReadbackRunner(hnc01MAC, tc.filter)
			list := "[]"
			if tc.stored {
				list = fmt.Sprintf(`[%q]`, hnc01MAC)
			}
			script := fmt.Sprintf(`echo "$*" >> "$HNC_DIR/run/order"
case "$1" in
  %s)
    echo '{"devices":{},"blacklist":%s}' > "$HNC_DIR/data/rules.json"
    exit %d ;;
  bl_reconcile)
    case %s in
      timeout) exit 124 ;;
      missing) exit 0 ;;
    esac
    echo "BLOCKLIST=applied action=%s v6=0";;
  *) exit 1 ;;
esac
`, tc.action, list, tc.end, tc.reply, tc.reply)
			writeFileT(t, filepath.Join(dir, "bin", "apply_device_rule.sh"), script)
			s := newServer(dir)
			code, r := hnc01PostAction(t, s, tc.action, map[string]string{"mac": hnc01MAC})
			if code != http.StatusInternalServerError || r.OK || r.Status != actionStatusPartial || r.Error != "partial" {
				t.Fatalf("must report interrupted operation, HTTP=%d %+v", code, r)
			}
			if b, err := os.ReadFile(filepath.Join(dir, "run", "order")); err != nil || string(b) != tc.action+" "+hnc01MAC+"\nbl_reconcile "+hnc01MAC+"\n" {
				t.Fatalf("unexpected helper calls %q %v", b, err)
			}
			if got, err := storedBlacklistIntent(dir, hnc01MAC); err != nil || got != tc.stored {
				t.Fatalf("changed intent %t %v", got, err)
			}
			state := r.stepState("reconciliation")
			if tc.known {
				want := "未封锁"
				if tc.stored {
					want = "已封锁"
				}
				if state != actionStepVerified || !strings.Contains(r.Detail, want) || r.stepState("rules") != actionStepVerified || r.stepState("v4_block") != actionStepVerified {
					t.Fatalf("no verified outcome: %+v", r)
				}
			} else if state != actionStepUnknown || !strings.Contains(r.Detail, "未确认") {
				t.Fatalf("false confidence: %+v", r)
			}
			if !strings.Contains(hnc01Audit(t, dir), "result=error") {
				t.Fatal("interruption not audited")
			}
		})
	}
}

func TestBlocklistResponseWindow630(t *testing.T) {
	for _, op := range []string{"bl_add", "bl_del"} {
		w := &repairResponse620{ResponseRecorder: httptest.NewRecorder()}
		if !prepareControlResponse(w, op) || time.Until(w.deadline) < 89*time.Second || time.Until(w.deadline) > 90*time.Second {
			t.Fatalf("response deadline %s", op)
		}
	}
	for _, op := range []string{"bl_add", "bl_del", "bl_reconcile"} {
		sec, _ := scriptExecutionLimits("apply_device_rule.sh", op, hnc01MAC)
		if sec != 20 {
			t.Fatalf("helper deadline %s=%d", op, sec)
		}
	}
	if sec, _ := scriptExecutionLimits("apply_device_rule.sh", "limit", hnc01MAC); sec != 15 {
		t.Fatal("unexpected limit budget")
	}
}

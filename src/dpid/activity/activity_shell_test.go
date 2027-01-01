//go:build linux

package activity

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestActivityShellFreshness(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		delta int64
		known string
		ok    bool
	}{
		{"legacy", 0, "", true},
		{"truncated", 0, "", false},
		{"unknown", 0, `,"known":false`, false},
		{"null", 0, `,"known":null`, false},
		{"future", 1, `,"known":true`, false},
		{"recent", -119, `,"known":true`, true},
		{"expired", -120, `,"known":true`, false},
		{"older", -121, `,"known":true`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const now = 1798200000
			raw := []byte(fmt.Sprintf(`{"ts":%d,"level":"no_clients","hotspot_active":true,"clients_online":0,"webui_active":false%s}`+"\n", now+tc.delta, tc.known))
			if tc.name == "truncated" {
				// 模拟在最后一个布尔值中断写入，前面的在线数仍然完整。
				raw = raw[:len(raw)-4]
			}
			if err := os.WriteFile(filepath.Join(dir, "run", FileName), raw, 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-c", `. ../../../bin/hnc_activity.sh; hnc_act_load "$1"; echo "$ACT_OK"`, "sh", strconv.Itoa(now))
			cmd.Env = []string{"HNC_DIR=" + dir, "PATH=/usr/bin:/bin"}
			out, err := cmd.CombinedOutput()
			if err != nil || (string(out) != "1\n" && string(out) != "0\n") || (string(out) == "1\n") != tc.ok {
				t.Errorf("Shell 返回 %q, %v，期望 %t", out, err, tc.ok)
			}
			for _, nsec := range []int64{0, 500000000} {
				if snap := Parse(raw, time.Unix(now, nsec)); snap.OK != tc.ok {
					t.Errorf("Go 纳秒=%d 返回 %+v，期望 %t", nsec, snap, tc.ok)
				}
			}
		})
	}
}

package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
)

// 执行项目的 scan 路径，替换等待函数及邻居来源。所有文件在临时目录。
func TestRefreshObservation(t *testing.T) {
	src, err := os.ReadFile("../../bin/device_detect.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode, status, scan, fallback string
		code                         int
	}{
		{"confirmed", "verified", "verified", "skipped", http.StatusOK},
		{"last_poll", "verified", "verified", "skipped", http.StatusOK},
		{"pending", "pending_sync", "pending", "skipped", http.StatusAccepted},
		{"other", "pending_sync", "pending", "skipped", http.StatusAccepted},
		{"replaced", "pending_sync", "pending", "skipped", http.StatusAccepted},
		{"readonly", "partial", "pending", "verified", http.StatusOK},
		{"read_error", "pending_sync", "pending", "failed", http.StatusAccepted},
		{"publish_error", "failed", "failed", "skipped", http.StatusInternalServerError},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			for _, sub := range []string{"bin", "run", "data", "logs"} {
				if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now()
			dumps := 0
			installNeighTestHooks(t, &now, &sync.Mutex{}, 7, func(_ int) ([]neigh.Entry, error) {
				dumps++
				if tc.mode == "read_error" {
					return nil, syscall.EPERM
				}
				return []neigh.Entry{{IfIndex: 7, IP: net.ParseIP("192.0.2.2"), MAC: "02:00:00:00:00:02", State: neigh.NUDReachable}}, nil
			})
			put := func(name, value string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0700); err != nil {
					t.Fatal(err)
				}
			}
			put("run/hnc_state", "ACTIVE:ap0\n")
			if tc.mode != "readonly" && tc.mode != "read_error" {
				put("run/neigh_fallback.disabled", "1")
			}
			last := now.Unix() - 30
			table := fmt.Sprintf(`{"02:00:00:00:00:01":{"mac":"02:00:00:00:00:01","ip":"192.0.2.1","last_seen":%d}}`, last)
			put("data/devices.json", table)
			hook := ":"
			switch tc.mode {
			case "confirmed":
				hook = `cp "$REFRESH_FILE" "$REFRESH_ACK"`
			case "last_poll":
				hook = `if [ "$i" = 19 ]; then cp "$REFRESH_FILE" "$REFRESH_ACK"; fi`
			case "other":
				hook = `echo old > "$REFRESH_ACK"`
			case "replaced":
				hook = `echo other > "$REFRESH_FILE"; cp "$REFRESH_FILE" "$REFRESH_ACK"`
			case "publish_error":
				if err := os.Mkdir(filepath.Join(dir, "run/devices.refresh"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			put("bin/device_detect.sh", "HNC_TEST_MODE=1\nsleep(){ "+hook+"; }\n"+string(src))
			response := actionRefresh(dir)
			t.Logf("动作回执 %+v", response)
			if response.Status != tc.status || response.stepState("scan") != tc.scan || response.stepState("fallback") != tc.fallback || actionHTTPStatus(response) != tc.code {
				t.Fatal("回执与来源不符")
			}
			if tc.scan != "verified" && response.ObservedAt != last {
				t.Fatal("旧名单的最近观测时间错误", response.ObservedAt)
			}
			if tc.mode == "readonly" {
				rows := mergeNeighReadonlyFallback(dir, "", nil, now.Unix())
				if rows["02:00:00:00:00:02"] == nil || dumps != 1 {
					t.Fatal("后备读取未保留或重复读源", rows, dumps)
				}
			}
			if b, err := os.ReadFile(filepath.Join(dir, "data/devices.json")); err != nil || string(b) != table {
				t.Fatal("动作改写了设备表")
			}
			if tc.mode == "pending" {
				put("bin/device_detect.sh", "HNC_TEST_MODE=1\nsleep(){ cp \"$REFRESH_FILE\" \"$REFRESH_ACK\"; }\n"+string(src))
				if next := actionRefresh(dir); !next.OK || next.Status != "verified" {
					t.Fatal("写者恢复后仍未确认", next)
				}
			}
			entries, _ := os.ReadDir(filepath.Join(dir, "run"))
			for _, e := range entries {
				if strings.Contains(e.Name(), ".tmp.") {
					t.Fatal(e.Name())
				}
			}
		})
	}
}

// 切口后同一设备可在同一秒重连，也可能只取得 IPv6。旧口时间不能遮住新口地址。
func TestRefreshNewInterfaceNeighbor(t *testing.T) {
	const mac = listingMAC620
	for _, tc := range []struct {
		name, iface, ip string
		priorSkew       int64
		online          bool
	}{
		{"切口同秒", "wlan2", "192.0.2.18", 0, true},
		{"切口仅本地IPv6", "wlan2", "fe80::18", -30, true},
		{"切口且旧时间超前", "wlan2", "192.0.2.18", 300, true},
		{"同口明确离线", "ap0", "192.0.2.18", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			roster := fmt.Sprintf(`{"%s":{"mac":"%s","iface":"%s","ip":"192.0.2.17","online":false,"last_seen":%d,"hostname":"Tablet"}}`, mac, mac, tc.iface, now.Unix()+tc.priorSkew)
			s := listingServer620(t, roster, now)
			defer simStores.Delete(s.hncDir)
			run := filepath.Join(s.hncDir, "run")
			if err := os.Remove(filepath.Join(run, "neigh_fallback.disabled")); err != nil {
				t.Fatal(err)
			}
			writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:ap0")
			writeFileT(t, filepath.Join(run, "devices.refresh"), "pending")
			installNeighTestHooks(t, &now, &sync.Mutex{}, 7, func(int) ([]neigh.Entry, error) {
				return []neigh.Entry{{IfIndex: 7, IP: net.ParseIP(tc.ip), MAC: mac, State: neigh.NUDReachable, HasCacheInfo: true}}, nil
			})
			if !observeRefreshAckForNeighFallback(s.hncDir) {
				t.Fatal("未开启只读后备")
			}
			rows := captureGETHandlerJSON(s.apiDevices, "/api/devices")["devices"].([]any)
			if len(rows) != 1 {
				t.Fatal("设备数量异常", rows)
			}
			row := rows[0].(map[string]any)
			vector := buildVectorLiveSummary(s, now)
			if row["hostname"] != "Tablet" || row["mac"] != mac || row["online"] != tc.online || tc.online && row["ip"] != tc.ip ||
				len(vector.Devices) != 1 || vector.Devices[0].Online != tc.online || tc.online && vector.Devices[0].IP != tc.ip {
				t.Errorf("当前口应为 %s 在线=%v，设备页=%v/%v，向量=%+v", tc.ip, tc.online, row["ip"], row["online"], vector.Devices)
			}
			if b, err := os.ReadFile(filepath.Join(s.hncDir, "data/devices.json")); err != nil || string(b) != roster {
				t.Fatal("后备合并更改了设备文件", err)
			}
		})
	}
}

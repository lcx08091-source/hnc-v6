//go:build linux || android

package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTier3LeafInputs620(t *testing.T) {
	for _, src := range []string{"qdisc_caps.json", "tc_leaf_aqm", "rules.json"} {
		for _, state := range []string{"regular", "symlink", "oversized", "pipe"} {
			t.Run(src+"/"+state, func(t *testing.T) {
				dir := t.TempDir()
				for _, sub := range []string{"run", "data"} {
					if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
						t.Fatal(err)
					}
				}
				data := `{"available":["sfq"],"chosen":"sfq"}`
				sub := "run"
				limit := 64 << 10
				if src == "rules.json" {
					sub = "data"
					data = `{"tc_leaf_aqm":"off","devices":{}}`
					limit = int(controlRulesMaxBytes)
				} else {
					writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"tc_leaf_aqm":"auto","devices":{}}`)
					if src == "tc_leaf_aqm" {
						data = "off\n"
					}
				}
				file := filepath.Join(dir, sub, src)
				switch state {
				case "regular":
					writeFileT(t, file, data)
				case "symlink":
					writeFileT(t, file+".alt", data)
					if err := os.Symlink(file+".alt", file); err != nil {
						t.Fatal(err)
					}
				case "oversized":
					writeFileT(t, file, data+strings.Repeat(" ", limit+1))
				case "pipe":
					if err := syscall.Mkfifo(file, 0600); err != nil {
						t.Fatal(err)
					}
				}
				answer := make(chan string, 1)
				go func() { answer <- resolveTier3LeafQdiscSpec(dir, src == "qdisc_caps.json", 1500) }()
				select {
				case got := <-answer:
					want := "fq_codel "
					if state == "regular" {
						if src == "qdisc_caps.json" {
							want = "sfq "
						} else {
							want = "pfifo "
						}
					}
					if !strings.HasPrefix(got, want) {
						t.Fatalf("叶子配置预期 %q，得到 %q", want, got)
					}
				case <-time.After(2 * time.Second):
					// 若旧实现阻塞在管道上，让失败的测试有机会正常回收。
					if state == "pipe" {
						fd, e := syscall.Open(file, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
						if e == nil {
							_ = syscall.Close(fd)
						}
					}
					t.Fatal("叶子配置读取阻塞")
				}
			})
		}
	}
}
func TestCapabilityInputs620(t *testing.T) {
	for _, state := range []string{"regular", "symlink", "oversized", "pipe"} {
		t.Run(state, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "run"), 0700); err != nil {
				t.Fatal(err)
			}
			raw := `{"tc_htb":false,"ifb_supported":false}`
			file := filepath.Join(dir, "run", "capabilities.json")
			switch state {
			case "regular":
				writeFileT(t, file, raw)
			case "symlink":
				writeFileT(t, file+".alt", raw)
				if err := os.Symlink(file+".alt", file); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				writeFileT(t, file, raw+strings.Repeat(" ", (1<<20)+1))
			case "pipe":
				if err := syscall.Mkfifo(file, 0600); err != nil {
					t.Fatal(err)
				}
			}
			check := make(chan [3]bool, 1)
			go func() {
				v, ok := tcHTBSupported(dir)
				check <- [3]bool{v, ok, systemSupportsIFB(dir)}
			}()
			select {
			case got := <-check:
				if state == "regular" && got != [3]bool{false, true, false} || state != "regular" && got != [3]bool{true, false, true} {
					t.Fatalf("设备能力未按可用证据判定 %v", got)
				}
			case <-time.After(2 * time.Second):
				if state == "pipe" {
					fd, e := syscall.Open(file, syscall.O_RDWR|syscall.O_NONBLOCK, 0)
					if e == nil {
						_ = syscall.Close(fd)
						_ = os.Remove(file)
					}
				}
				t.Fatal("能力检查阻塞")
			}
		})
	}
}

// WebUI 和写入口必须同时忽略失效能力，不能让前端在提交前就禁用按钮。
func TestRuntimeTCGeneration(t *testing.T) {
	d := delayHTTPEnv(t)
	s := newServer(d)
	writeFileT(t, filepath.Join(d, "run", "hnc_state"), "ACTIVE:wlan2\n")
	now := time.Now().Unix()
	current := fmt.Sprintf(`{"schema":2,"probe_complete":true,"probe_iface":"wlan2","probe_ifindex":5,"generated_at":%d,"tc_htb":true,"tc_netem":false,"uplink_supported":false,"ifb_supported":false}`, now)
	for name, raw := range map[string]string{
		"current":   current,
		"iface":     strings.Replace(current, "wlan2", "wlan3", 1),
		"index":     strings.Replace(current, `"probe_ifindex":5`, `"probe_ifindex":7`, 1),
		"old":       strings.Replace(current, fmt.Sprint(now), fmt.Sprint(now-21600), 1),
		"future":    strings.Replace(current, fmt.Sprint(now), fmt.Sprint(now+600), 1),
		"partial":   strings.Replace(current, `"probe_complete":true`, `"probe_complete":false`, 1),
		"duplicate": strings.Replace(current, `"schema":2`, `"schema":2,"tc_netem":true`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			writeFileT(t, filepath.Join(d, "run", "capabilities.json"), raw)
			want := name == "current"
			v, known := tcNetemSupported(d)
			if known != want || v == want || systemSupportsIFB(d) == want {
				t.Fatalf("netem=%v known=%v IFB=%v", v, known, systemSupportsIFB(d))
			}
			w := httptest.NewRecorder()
			s.apiCapabilities(w, httptest.NewRequest("GET", "/api/capabilities", nil))
			var resp map[string]any
			if json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp["available"] != want || (resp["capabilities"] != nil) != want {
				t.Errorf("UI: %s", w.Body)
			}
		})
	}
}

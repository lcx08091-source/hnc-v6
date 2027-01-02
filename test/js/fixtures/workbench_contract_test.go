package main

import (
	"bufio"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestWebUIWorkbenchContract(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	prev := actState.ch
	defer func() { actState.ch = prev }()
	synctest.Test(t, func(t *testing.T) {
		actState.ch = make(chan struct{})
		defer func() { studioMu.Lock(); cancelStudioLeaseLocked(); studioMu.Unlock() }()
		input := bufio.NewScanner(os.Stdin)
		output := json.NewEncoder(os.Stdout)
		var s *server
		const mac = "02:00:00:00:19:21"
		for input.Scan() {
			var in struct {
				Op, Method, Path, Body, CSRF, ContentType, Rate string
				Seconds                                         int
			}
			if err := json.Unmarshal(input.Bytes(), &in); err != nil {
				t.Fatal(err)
			}
			out := map[string]any{"contract": true}
			switch in.Op {
			case "reset":
				s = newServer(studioSaveFixture(t).hncDir)
			case "advance":
				time.Sleep(time.Duration(in.Seconds) * time.Second)
				synctest.Wait()
			case "seed":
				mustOK(t, actionAppLimitSet(s.hncDir, map[string]string{"mac": mac, "app_id": "video", "down_mbps": in.Rate}), "外部修改")
			case "quota":
				row := map[string]any{"mac": mac, "status": "allowed", "online": true}
				s.limitCtl.annotateDevices([]map[string]any{row}, true)
				out["row"] = row
			case "read":
				f, err := readAppLimits(s.hncDir)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(filepath.Join(s.hncDir, appLimitsFlatRelPath))
				if err != nil || string(raw) != string(appLimitFlatBytes(f)) {
					t.Fatal(err, string(raw), f)
				}
				out["rate"] = 0
				if len(f.Items) > 0 {
					out["rate"] = f.Items[0].DownMbps
				}
			case "request":
				req := httptest.NewRequest(in.Method, in.Path, strings.NewReader(in.Body))
				req.Header.Set("Content-Type", in.ContentType)
				req.Header.Set("X-HNC-CSRF", in.CSRF)
				req.RemoteAddr = "127.0.0.1:4100"
				w := httptest.NewRecorder()
				switch in.Path {
				case "/api/self/studio":
					s.apiSelfStudio(w, req)
				case "/api/app_limits":
					s.apiAppLimits(w, req)
				case "/api/action":
					var a actionReq
					if err := json.Unmarshal([]byte(in.Body), &a); err != nil {
						t.Fatal(err)
					}
					switch a.Action {
					case "app_limit_set", "app_limit_clear", "self_studio_start", "quota_set", "quota_clear":
					default:
						t.Fatal(in.Body)
					}
					s.handleAction(w, req)
				default:
					t.Fatal(in.Path)
				}
				out["status"], out["body"] = w.Code, w.Body.String()
			default:
				t.Fatal(in.Op)
			}
			if err := output.Encode(out); err != nil {
				t.Fatal(err)
			}
		}
		if err := input.Err(); err != nil {
			t.Fatal(err)
		}
	})
}

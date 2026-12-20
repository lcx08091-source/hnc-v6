// 由 billing_contract.cjs 作为 Go overlay 加入 hnc_httpd 测试进程。
package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebUIBillingContract(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", filepath.Join(dir, "empty"))
	for _, sub := range []string{"etc", "data", "logs", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	s := newServer(dir)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/phone_usage", s.apiPhoneUsage)
	mux.HandleFunc("POST /api/action", s.handleAction)
	const iface = "rmnet_data0"
	phone := puFake{boot: "billing", route: iface, sim: puSIM{Slot: 1, Carrier: "A"},
		ctr: map[string][2]uint64{iface: {1, 0}}}
	e := s.phoneUsage()
	e.env = phone.env()
	if r := actionPhoneUsageSet(dir, map[string]string{"plan_sim1_gb": "5", "warn_percent": "80", "use_netstats": "off"}); !r.OK {
		t.Fatal(r)
	}
	e.sampleAndFlush() // 首次采样只建立网卡基线
	var day string
	var saved []byte
	input, output := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	for input.Scan() {
		var in struct {
			Op, Method, Path, Body, CSRF, ContentType string
			Bytes                                     uint64
		}
		if err := json.Unmarshal(input.Bytes(), &in); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{"contract": true}
		switch in.Op {
		case "sample", "pending":
			phone.ctr[iface] = [2]uint64{phone.ctr[iface][0] + in.Bytes, 0}
			if in.Op == "sample" {
				now := e.sampleAndFlush()
				day = now.Format("20060102")
				if e.checkAlerts(now) > 0 {
					out["alert"] = phone.alrts[len(phone.alrts)-1].Extra["level"]
					out["notice"] = phone.alrts[len(phone.alrts)-1].Detail
				}
			}
		case "corrupt":
			path := puDayPath(dir, day)
			var err error
			if saved, err = os.ReadFile(path); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			// 模拟采样器冷启动，确保读取磁盘而非仍有效的内存快照。
			puEng.Store(newPuEngine(dir, phone.env()))
			out["day"] = day
		case "restore":
			if err := os.WriteFile(puDayPath(dir, day), saved, 0600); err != nil {
				t.Fatal(err)
			}
		case "request":
			if in.Method == http.MethodPost {
				var a actionReq
				if json.Unmarshal([]byte(in.Body), &a) != nil || a.Action != "phone_usage_set" {
					t.Fatal("unexpected action")
				}
			}
			req := httptest.NewRequest(in.Method, in.Path, strings.NewReader(in.Body))
			req.RemoteAddr = "127.0.0.1:4100"
			req.Header.Set("X-HNC-CSRF", in.CSRF)
			req.Header.Set("Content-Type", in.ContentType)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			out["status"], out["body"] = w.Code, w.Body.String()
		default:
			t.Fatal("unexpected operation")
		}
		if err := output.Encode(out); err != nil {
			t.Fatal(err)
		}
	}
	if err := input.Err(); err != nil {
		t.Fatal(err)
	}
}

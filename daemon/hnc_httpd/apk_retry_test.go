package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverAPKStaleAfterFailedScan(t *testing.T) {
	dir := t.TempDir()
	path := apkDomainsPath(dir)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"schema":1,"generated_at":100,"app_count":1,"apps":{"org.example.one":{"label":"缓存"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	s := newServer(dir)
	for _, stale := range []bool{false, true, false} {
		if stale {
			if err := os.WriteFile(path+".retry", []byte("true"), 0600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Remove(path + ".retry"); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		rr := httptest.NewRecorder()
		s.apiDiscover(rr, httptest.NewRequest("GET", "/api/discover", nil))
		var r struct {
			Scan struct {
				At    int64 `json:"generated_at"`
				Apps  int   `json:"app_count"`
				Stale bool  `json:"stale"`
			} `json:"apk_scan"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &r); err != nil || r.Scan.Stale != stale || r.Scan.Apps != 1 || r.Scan.At != 100 {
			t.Fatalf("stale=%t，实际 %+v 错误 %v", stale, r.Scan, err)
		}
	}
}

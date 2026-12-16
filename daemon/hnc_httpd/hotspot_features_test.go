package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func featureResponse630(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestFeatureFlag630(t *testing.T) {
	dir := notifServer621(t).hncDir
	if _, err := loadFeatureFlag(dir, "other"); err == nil {
		t.Fatal("unknown key accepted")
	}
	for _, k := range []string{"usb", "perf"} {
		if on, err := loadFeatureFlag(dir, k); on || err != nil {
			t.Fatal(on, err)
		}
		path := filepath.Join(dir, "data", k+"_enabled")
		for _, bad := range []string{"", "1", "2\n", "1\n0\n"} {
			if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
				t.Fatal(err)
			}
			if on, err := loadFeatureFlag(dir, k); on || err == nil {
				t.Fatal("enabled on malformed flag", bad, on, err)
			}
		}
		for _, on := range []bool{false, true, false} {
			if err := saveFeatureFlag(dir, k, on); err != nil {
				t.Fatal(err)
			}
			if got, err := loadFeatureFlag(dir, k); got != on || err != nil {
				t.Fatal(got, err)
			}
			if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
				t.Fatal(st, err)
			}
		}
		target := path + ".backup"
		if err := os.Rename(path, target); err != nil {
			t.Fatal(err)
		}
		for _, link := range []func(string, string) error{os.Symlink, os.Link} {
			if err := link(target, path); err != nil {
				t.Fatal(err)
			}
			if on, err := loadFeatureFlag(dir, k); on || err == nil {
				t.Fatal("linked config read", on, err)
			}
			if err := saveFeatureFlag(dir, k, true); err == nil {
				t.Fatal("linked config modified")
			}
			if b, err := os.ReadFile(target); err != nil || string(b) != "0\n" {
				t.Fatal("changed unrelated file")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestHotspotFeatureHTTP630(t *testing.T) {
	const path = "/api/hotspot_features"
	s := notifServer621(t)
	var writes int
	s.featureStatusHook = func(k string) featureStatus {
		on, err := loadFeatureFlag(s.hncDir, k)
		if err != nil {
			t.Error(err)
		}
		return featureStatus{Enabled: on, Available: true, State: "waiting"}
	}
	s.featureSetHook = func(k string, on bool) error {
		writes++
		if k == "perf" {
			return nil
		} // command was acknowledged but setting did not change
		return saveFeatureFlag(s.hncDir, k, on)
	}
	h := s.handler()
	read := func() featureView {
		w := featureResponse630(h, notifReq621("GET", path, ""))
		var view featureView
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || !view.OK || !view.Local || view.Revision == "" {
			t.Fatal(w.Code, w.Body)
		}
		return view
	}
	rev := read().Revision
	body := func(k, r string) string { return `{"feature":"` + k + `","revision":"` + r + `","enabled":true}` }
	for _, raw := range []string{"{}", body("bad", rev), strings.Replace(body("usb", rev), "true", "null", 1), strings.Replace(body("usb", rev), "true", `"1"`, 1), strings.Replace(body("usb", rev), "{", `{"enabled":false,`, 1)} {
		if w := featureResponse630(h, notifReq621("POST", path, raw)); w.Code != 400 {
			t.Fatal(w.Code, w.Body)
		}
	}
	var g sync.WaitGroup
	results := make(chan int, 2)
	for range 2 {
		g.Go(func() { results <- featureResponse630(h, notifReq621("POST", path, body("usb", rev))).Code })
	}
	g.Wait()
	a, b := <-results, <-results
	if a+b != 609 || a*b != 200*409 || writes != 1 {
		t.Fatal(a, b, writes)
	}
	next := read()
	if next.Revision == rev || !next.USB.Enabled || next.USB.Active || next.Perf.Enabled {
		t.Fatal(next)
	}
	if w := featureResponse630(h, notifReq621("POST", path, body("perf", next.Revision))); w.Code != 503 || read().Perf.Enabled {
		t.Fatal(w.Code, w.Body)
	}
}

// Read the same endpoint as the sheet's refresh button, without advancing
// either hardware polling loop or triggering writes through the UI.
func readHotspotFeatureView(t *testing.T, s *server) featureView {
	t.Helper()
	w := httptest.NewRecorder()
	s.apiHotspotFeatures(w, notifReq621("GET", "/api/hotspot_features", ""))
	var view featureView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || !view.OK {
		t.Fatalf("feature refresh: %d %s", w.Code, w.Body)
	}
	return view
}

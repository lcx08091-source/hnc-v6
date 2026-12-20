package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Snapshotting may wait for an in-flight queue helper. Mutations cannot use
// an admission check made before that wait.
func TestHotspotFeaturesCancelDuringReadback(t *testing.T) {
	s := notifServer621(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	path := "/api/hotspot_features"
	rev := readHotspotFeatureView(t, s).Revision
	s.featureStatusHook = func(string) featureStatus {
		cancel()
		return featureStatus{}
	}
	calls := 0
	s.featureSetHook = func(string, bool) error { calls++; return nil }
	r := notifReq621("POST", path, `{"feature":"perf","enabled":true,"revision":"`+rev+`"}`).WithContext(ctx)
	w := httptest.NewRecorder()
	s.apiHotspotFeatures(w, r)
	if calls != 0 || w.Code != http.StatusRequestTimeout {
		t.Fatalf("canceled during feature readback: status=%d writes=%d", w.Code, calls)
	}
}

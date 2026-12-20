package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestFeatureLocalOnly630(t *testing.T) {
	s := notifServer621(t)
	h := s.handler()
	for _, tc := range []struct {
		path, body string
		f          http.HandlerFunc
	}{
		{"/api/hotspot_features", `{"feature":"perf","enabled":true,"revision":"test"}`, s.apiHotspotFeatures},
		{"/api/radio/assess", "{}", s.apiRadioAssess},
		{"/api/radio/capabilities", "{}", s.apiRadioCapabilities},
		{"/api/radio/survey", "{\"op\":\"prepare\",\"kind\":\"scan\"}", s.apiRadioSurvey},
		{"/api/radio/preference", `{"op":"state"}`, s.apiRadioPreference},
		{"/api/radio/quality", "{}", s.apiRadioQuality},
	} {
		t.Run(tc.path, func(t *testing.T) {
			for _, header := range []string{"X-HNC-CSRF", "Content-Type", "X-HNC-Local-Admin"} {
				r := notifReq621("POST", tc.path, tc.body)
				r.Header.Del(header)
				if w := featureResponse630(h, r); w.Code < 400 || w.Code >= 500 {
					t.Fatal(header, w.Code, w.Body)
				}
			}
			r := notifReq621("POST", tc.path, tc.body)
			r.RemoteAddr = "192.0.2.2:1234"
			if w := featureResponse630(tc.f, r); w.Code != 403 {
				t.Fatal(w.Code, w.Body)
			}
		})
	}
}

func TestRadioAPI630(t *testing.T) {
	for _, key := range []string{"assess", "quality", "preference"} {
		t.Run(key, func(t *testing.T) {
			s := notifServer621(t)
			h := s.handler()
			path := "/api/radio/" + key
			count := 0
			s.radioAPI.assessHook = func(context.Context) (radioAssessment, error) {
				count++
				a := radioEmpty("wifi", "wifi")
				a.sub = 9837421
				return a, nil
			}
			s.radioAPI.qualityHook = func(context.Context) (radioQualityResult, error) {
				count++
				return radioQualityResult{Detail: "no route"}, nil
			}
			s.radioAPI.preferenceHook = func(_ context.Context, op, token string) (radioPreferenceStatus, error) {
				count++
				if op != "state" {
					return radioPreferenceStatus{}, errors.New("internal reason")
				}
				return radioPreferenceStatus{State: "readonly", Known: true}, nil
			}
			raw := "{}"
			invalid := []string{"null", "[]", `{"slot":1}`, `{"target":"not allowed"}`, "{}{}"}
			if key == "preference" {
				raw = `{"op":"state"}`
				invalid = append(invalid, "{}", `{"op":"keep"}`, `{"op":"settings","token":"stale"}`, `{"op":"state","op":"restore"}`)
			}
			for _, body := range invalid {
				if w := featureResponse630(h, notifReq621("POST", path, body)); w.Code != 400 || count != 0 {
					t.Fatal(body, w.Code, w.Body, count)
				}
			}
			w := featureResponse630(h, notifReq621("POST", path, raw))
			if w.Code != 200 || count != 1 || w.Header().Get("Cache-Control") != "no-store, no-cache, must-revalidate, max-age=0" || !strings.Contains(w.Body.String(), `"ok":true`) || strings.Contains(w.Body.String(), "9837421") {
				t.Fatal(w.Code, w.Header(), w.Body, count)
			}
			if key == "preference" {
				w = featureResponse630(h, notifReq621("POST", path, `{"op":"keep","token":"unknown"}`))
				if w.Code != 409 || count != 2 || strings.Contains(w.Body.String(), "internal reason") {
					t.Fatal(w.Code, w.Body, count)
				}
			} else if w = featureResponse630(h, notifReq621("POST", path, raw)); w.Code != 429 || count != 1 {
				t.Fatal(w.Code, w.Body, count)
			}
		})
	}
}

func TestRadioQualityPreventsChanges630(t *testing.T) {
	s := notifServer621(t)
	h := s.handler()
	s.radioAPI.qualityHook = func(context.Context) (radioQualityResult, error) {
		w := featureResponse630(h, notifReq621("POST", "/api/radio/preference", `{"op":"settings"}`))
		if w.Code != 409 {
			t.Fatal(w.Code, w.Body)
		}
		return radioQualityResult{}, context.DeadlineExceeded
	}
	if w := featureResponse630(h, notifReq621("POST", "/api/radio/quality", "{}")); w.Code != 503 {
		t.Fatal(w.Code, w.Body)
	}
}

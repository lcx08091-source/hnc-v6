package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

type moduleUpdateTransport func(*http.Request) (*http.Response, error)

func (f moduleUpdateTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestModuleUpdateChannels(t *testing.T) {
	for _, channel := range []string{"stable", "dev"} {
		name := "update.json"
		if channel == "dev" {
			name = "update-dev.json"
		}
		b, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		var m moduleManifest
		if json.Unmarshal(b, &m) != nil || !m.valid(channel) {
			t.Fatalf("%s 无效", name)
		}
		if channel == "dev" && (m.Version != readModulePropField("../..", "version") || m.Code == 0 || readModulePropField("../..", "versionCode") != strconv.Itoa(m.Code)) {
			t.Fatal("Dev 清单必须匹配 module.prop")
		}
		if !strings.HasSuffix(m.packageURL("arm"), "-armv7.zip") || m.packageURL("amd64") != "" {
			t.Fatal("ABI 选择错误")
		}
	}
}

func TestModuleUpdateFetch(t *testing.T) {
	v := "v6.2.0-rc.1"
	m := moduleManifest{Version: v, Code: 6019301, Changelog: hncUpdateRaw + v + "/CHANGELOG.md"}
	m.Zip = m.packageURL("arm64")
	b, _ := json.Marshal(m)
	for _, tc := range []struct {
		channel string
		code    int
		body    string
		ok      bool
	}{
		{"dev", 200, string(b), true}, {"stable", 200, string(b), false}, {"stable", 200, "{}", false},
		{"dev", 200, strings.Replace(string(b), "github.com/", "github.com.example/", 1), false},
		{"dev", 200, string(b) + strings.Repeat(" ", hncManifestMax), false}, {"dev", 302, string(b), false},
		{"https://example.org", 200, string(b), false},
	} {
		calls := 0
		transport := moduleUpdateTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls > 1 || r.URL.String() != moduleManifestURL(tc.channel) || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Fatal("unexpected request")
			}
			return &http.Response{StatusCode: tc.code, Header: http.Header{"Location": []string{"https://example.org"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})
		_, err := fetchModuleManifest(context.Background(), tc.channel, transport)
		if (err == nil) != tc.ok || (moduleManifestURL(tc.channel) == "" && calls != 0) {
			t.Fatalf("%s %d ok=%v err=%v", tc.channel, tc.code, tc.ok, err)
		}
	}
}

func TestModuleUpdateRejectsOtherInputs(t *testing.T) {
	if !isSensitiveReadPath("/api/module_update") || isPublicPath("/api/module_update") {
		t.Fatal("authenticated read required")
	}
	for _, tc := range []struct {
		method string
		want   int
	}{{"POST", 405}, {"GET", 400}} {
		rec := httptest.NewRecorder()
		(&server{}).apiModuleUpdate(rec, httptest.NewRequest(tc.method, "/api/module_update?channel=anything", nil))
		if rec.Code != tc.want {
			t.Fatal(rec.Code)
		}
	}
}

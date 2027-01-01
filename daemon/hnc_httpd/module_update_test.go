package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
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

// 使用版本脚本中保留的区间，兼容旧版的补丁、hotfix 和多段候选标签。
func TestModuleUpdateVersionPairs(t *testing.T) {
	for _, tc := range []struct {
		tag         string
		code        int
		stable, dev bool
	}{
		{"v6.1.1", 6010001, true, true},
		{"v6.1.1", 6020000, false, false},
		{"v6.1.1", 6010002, false, false},
		{"v6.1.1", 6019100, false, false},
		{"v6.1.0-alpha.1", 6009101, false, true},
		{"v6.1.0-beta.2", 6009202, false, true},
		{"v6.1.0-rc.12", 6009312, false, true},
		{"v6.2.0-rc.1", 6019301, false, true},
		{"v6.2.0-rc.2", 6019302, false, true},
		{"v6.2.0-rc.3", 6019303, false, true},
		{"v6.2.0-rc.4", 6019304, false, true},
		{"v6.2.0-rc.5", 6019305, false, true},
		{"v6.2.0", 6020000, true, true},
		{"v6.2.1", 6020001, true, true},
		{"v6.2.1", 6020000, false, false},
		{"v6.3.0-rc.4", 6029304, false, true},
		{"v6.5.0-rc.1", 6049301, false, true},
		{"v6.5.0-rc.2", 6049302, false, true},
		{"v6.5.0-rc.2", 6049301, false, false},
		{"v6.5.0-rc.2", 6050000, false, false},
		{"v6.2.0-rc.1", 6009301, false, false},
		{"v6.2.0-rc.1", 6019101, false, false},
		{"v6.2.0-rc.1", 6019200, false, false},
		{"v6.2.0-rc.1", 6019300, false, false},
		{"v6.2.0-beta.1", 6019301, false, false},
		{"v6.2.0-alpha.1", 6019201, false, false},
		{"v6.2.0-alpha.1", 6019200, false, false},
		{"v6.2.0-rc.2", 6019301, false, false},
		{"v6.2.0-rc.3", 6019302, false, false},
		{"v6.2.0-rc.4", 6019303, false, false},
		{"v6.2.0-rc.5", 6019304, false, false},
		{"v6.2.0-rc.699", 6019999, false, true},
		{"v6.2.0-rc.700", 6020000, false, false},
		{"v6.1.1-hf1", 6010002, true, true},
		{"v6.2.0-rc.1-hotfix2", 6019303, false, true},
		{"v5.40.3", 5400300, true, true},
		{"v5.40.3-hf1", 5400301, true, true},
		{"v5.40.3", 6020000, false, false},
		{"v5.3.0-rc30.12.28-hf1", 530147, false, false}, // 历史六位码本来就不在 OTA 支持范围
		{"v9999999999999999999.1.0", 6010000, false, false},
		{"v5.101.1", 6010001, false, false},
		{"v6.1.4294967297", 6010001, false, false},
	} {
		m := moduleManifest{Version: tc.tag, Code: tc.code, Changelog: hncUpdateRaw + tc.tag + "/CHANGELOG.md"}
		m.Zip = m.packageURL("arm64")
		for channel, want := range map[string]bool{"stable": tc.stable, "dev": tc.dev} {
			if got := m.valid(channel); got != want {
				t.Errorf("%s %s (%d) valid=%v, want %v", channel, tc.tag, tc.code, got, want)
			}
		}
	}
}

// 同一个处理函数读取旧稳定版与新候选清单。网络完全由本地 transport 替代。
func TestModuleUpdateReadback(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(dir+"/module.prop", []byte("version=v6.1.1\nversionCode=6010001\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{hncDir: dir}
	prior, oldV, oldCode := http.DefaultTransport, version, versionCode
	defer func() { http.DefaultTransport, version, versionCode = prior, oldV, oldCode }()
	stable := "{\"version\":\"v6.1.1\",\"versionCode\":6010001,\"zipUrl\":\"" + hncReleases + "download/v6.1.1/HNC-v6_1_1-arm64.zip\",\"changelog\":\"" + hncUpdateRaw + "v6.1.1/CHANGELOG.md\"}"
	dev := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(stable, "v6.1.1", "v6.2.0-rc.1"), "6010001", "6019301"), "v6_1_1", "v6_2_0-rc_1")
	rc2 := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(dev, "v6.2.0-rc.1", "v6.2.0-rc.2"), "6019301", "6019302"), "v6_2_0-rc_1", "v6_2_0-rc_2")
	rc3 := strings.NewReplacer("v6.2.0-rc.1", "v6.2.0-rc.3", "6019301", "6019303", "v6_2_0-rc_1", "v6_2_0-rc_3").Replace(dev)
	rc4 := strings.NewReplacer("v6.2.0-rc.1", "v6.2.0-rc.4", "6019301", "6019304", "v6_2_0-rc_1", "v6_2_0-rc_4").Replace(dev)
	rc5 := strings.NewReplacer("v6.2.0-rc.1", "v6.2.0-rc.5", "6019301", "6019305", "v6_2_0-rc_1", "v6_2_0-rc_5").Replace(dev)
	final := strings.NewReplacer("v6.1.1", "v6.2.0", "6010001", "6020000", "v6_1_1", "v6_2_0").Replace(stable)
	for tag, filename := range map[string]string{"v6.2.0": "HNC-v6_2_0", "v6.2.0-rc.4": "HNC-v6_2_0-rc_4", "v6.2.0-rc.5": "HNC-v6_2_0-rc_5"} {
		for arch, suffix := range map[string]string{"arm": "armv7", "arm64": "arm64"} {
			got := (moduleManifest{Version: tag}).packageURL(arch)
			if got != hncReleases+"download/"+tag+"/"+filename+"-"+suffix+".zip" {
				t.Fatalf("%s %s 安装包路径错误 %q", tag, arch, got)
			}
		}
	}
	for _, tc := range []struct {
		channel, body string
		status        int
		current, tag  string
		code, remote  int
	}{
		{"stable", final, 200, "v6.1.1", "v6.2.0", 6010001, 6020000},
		{"stable", final, 200, "v6.2.0-rc.1", "v6.2.0", 6019301, 6020000},
		{"stable", final, 200, "v6.2.0-rc.2", "v6.2.0", 6019302, 6020000},
		{"stable", final, 200, "v6.2.0-rc.3", "v6.2.0", 6019303, 6020000},
		{"stable", final, 200, "v6.2.0-rc.4", "v6.2.0", 6019304, 6020000},
		{"stable", final, 200, "v6.2.0-rc.5", "v6.2.0", 6019305, 6020000},
		{"stable", final, 200, "v6.2.0", "v6.2.0", 6020000, 6020000},
		{"dev", final, 200, "v6.1.1", "v6.2.0", 6010001, 6020000},
		{"dev", final, 200, "v6.2.0-rc.1", "v6.2.0", 6019301, 6020000},
		{"dev", final, 200, "v6.2.0-rc.2", "v6.2.0", 6019302, 6020000},
		{"dev", final, 200, "v6.2.0-rc.3", "v6.2.0", 6019303, 6020000},
		{"dev", final, 200, "v6.2.0-rc.4", "v6.2.0", 6019304, 6020000},
		{"dev", final, 200, "v6.2.0-rc.5", "v6.2.0", 6019305, 6020000},
		{"dev", final, 200, "v6.2.0", "v6.2.0", 6020000, 6020000},
		{"dev", dev, 200, "v6.1.1", "v6.2.0-rc.1", 6010001, 6019301},
		{"dev", rc2, 200, "v6.1.1", "v6.2.0-rc.2", 6010001, 6019302},
		{"dev", rc2, 200, "v6.2.0-rc.1", "v6.2.0-rc.2", 6019301, 6019302},
		{"dev", rc2, 200, "v6.2.0-rc.2", "v6.2.0-rc.2", 6019302, 6019302},
		{"stable", stable, 200, "v6.2.0-rc.2", "v6.1.1", 6019302, 6010001},
		{"stable", rc2, 502, "", "", 0, 0},
		{"dev", rc3, 200, "v6.1.1", "v6.2.0-rc.3", 6010001, 6019303},
		{"dev", rc3, 200, "v6.2.0-rc.1", "v6.2.0-rc.3", 6019301, 6019303},
		{"dev", rc3, 200, "v6.2.0-rc.2", "v6.2.0-rc.3", 6019302, 6019303},
		{"dev", rc3, 200, "v6.2.0-rc.3", "v6.2.0-rc.3", 6019303, 6019303},
		{"stable", stable, 200, "v6.2.0-rc.3", "v6.1.1", 6019303, 6010001},
		{"stable", rc3, 502, "", "", 0, 0},
		{"dev", rc4, 200, "v6.1.1", "v6.2.0-rc.4", 6010001, 6019304},
		{"dev", rc4, 200, "v6.2.0-rc.1", "v6.2.0-rc.4", 6019301, 6019304},
		{"dev", rc4, 200, "v6.2.0-rc.2", "v6.2.0-rc.4", 6019302, 6019304},
		{"dev", rc4, 200, "v6.2.0-rc.3", "v6.2.0-rc.4", 6019303, 6019304},
		{"dev", rc4, 200, "v6.2.0-rc.4", "v6.2.0-rc.4", 6019304, 6019304},
		{"stable", stable, 200, "v6.2.0-rc.4", "v6.1.1", 6019304, 6010001},
		{"stable", rc4, 502, "", "", 0, 0},
		{"dev", strings.Replace(rc4, "6019304", "6019303", 1), 502, "", "", 0, 0},
		{"dev", rc5, 200, "v6.1.1", "v6.2.0-rc.5", 6010001, 6019305},
		{"dev", rc5, 200, "v6.2.0-rc.1", "v6.2.0-rc.5", 6019301, 6019305},
		{"dev", rc5, 200, "v6.2.0-rc.2", "v6.2.0-rc.5", 6019302, 6019305},
		{"dev", rc5, 200, "v6.2.0-rc.3", "v6.2.0-rc.5", 6019303, 6019305},
		{"dev", rc5, 200, "v6.2.0-rc.4", "v6.2.0-rc.5", 6019304, 6019305},
		{"dev", rc5, 200, "v6.2.0-rc.5", "v6.2.0-rc.5", 6019305, 6019305},
		{"stable", stable, 200, "v6.2.0-rc.5", "v6.1.1", 6019305, 6010001},
		{"stable", rc5, 502, "", "", 0, 0},
		{"dev", strings.Replace(rc5, "6019305", "6019304", 1), 502, "", "", 0, 0},
		{"dev", strings.Replace(rc5, "v6_2_0-rc_5", "v6_2_0-rc_4", 1), 502, "", "", 0, 0},
		{"stable", stable, 200, "v6.2.0-rc.1", "v6.1.1", 6019301, 6010001},
		{"dev", stable, 200, "v6.2.0-rc.1", "v6.1.1", 6019301, 6010001},
		{"stable", dev, 502, "", "", 0, 0},
		{"stable", strings.Replace(stable, "6010001", "6020000", 1), 502, "", "", 0, 0},
		{"stable", strings.Replace(stable, "6010001", "6010001,\"versionCode\":6010001", 1), 502, "", "", 0, 0},
		{"dev", strings.Replace(dev, "6019301", "6019301,\"version\\u0043ode\":6019301", 1), 502, "", "", 0, 0},
	} {
		version, versionCode = "v6.2.0-rc.1", "6019301"
		if tc.code == 6010001 {
			version, versionCode = "dev", "0"
		} else if tc.code == 6019302 {
			version, versionCode = "v6.2.0-rc.2", "6019302"
		} else if tc.code == 6019303 {
			version, versionCode = "v6.2.0-rc.3", "6019303"
		} else if tc.code == 6019304 {
			version, versionCode = "v6.2.0-rc.4", "6019304"
		} else if tc.code == 6019305 {
			version, versionCode = "v6.2.0-rc.5", "6019305"
		} else if tc.code == 6020000 {
			version, versionCode = "v6.2.0", "6020000"
		}
		source := hncUpdateRaw + "main/update.json"
		if tc.channel == "dev" {
			source = hncUpdateRaw + "dev/update-dev.json"
		}
		calls := 0
		http.DefaultTransport = moduleUpdateTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Method != "GET" || r.URL.String() != source {
				t.Fatalf("unexpected request %s %s", r.Method, r.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})
		rec := httptest.NewRecorder()
		s.apiModuleUpdate(rec, httptest.NewRequest("GET", "/api/module_update?channel="+tc.channel, nil))
		if rec.Code != tc.status || calls != 1 {
			t.Errorf("%s status %d, requests %d, body %s", tc.channel, rec.Code, calls, rec.Body.String())
			continue
		}
		var got struct {
			Current, Version string
			CurrentCode      int `json:"current_code"`
			Code             int `json:"version_code"`
			Preview          bool
			Download         string `json:"download_url"`
			Release          string `json:"release_url"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Current != tc.current || got.CurrentCode != tc.code || got.Version != tc.tag || got.Code != tc.remote || got.Preview != strings.HasPrefix(tc.tag, "v6.2.0-rc.") {
			t.Errorf("unexpected response %s (err %v)", rec.Body.String(), err)
		}
		if tc.status == http.StatusOK && (got.Download != (moduleManifest{Version: tc.tag}).packageURL(runtime.GOARCH) || got.Release != hncReleases+"tag/"+tc.tag) {
			t.Errorf("%s 更新链接错误 %q %q", tc.tag, got.Download, got.Release)
		}
	}
}

func TestModuleUpdatePinnedFailure(t *testing.T) {
	s := notifServer621(t)
	oldTransport, oldVersion, oldCode := http.DefaultTransport, version, versionCode
	t.Cleanup(func() { http.DefaultTransport, version, versionCode = oldTransport, oldVersion, oldCode })
	version, versionCode = "v6.5.0-rc.1", "6049301"
	manifest := moduleManifest{Version: "v6.5.0-rc.2", Code: 6049302}
	http.DefaultTransport = moduleUpdateTransport(func(*http.Request) (*http.Response, error) {
		manifest.Zip = manifest.packageURL("arm64")
		manifest.Changelog = hncUpdateRaw + manifest.Version + "/CHANGELOG.md"
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})
	write := func(file, body string) { writeFileT(t, s.hncDir+"/data/"+file, body) }
	write("runtime_version", "6049301")
	write("rollback.json", `{"record_id":"current","action":"rolled_back","from":"6049302","to":"6049301","at":1}`)
	check := func(blocked bool) {
		t.Helper()
		w := httptest.NewRecorder()
		s.apiModuleUpdate(w, httptest.NewRequest("GET", "/api/module_update?channel=dev", nil))
		var out struct {
			Rollback *rollbackOut
			Download string `json:"download_url"`
			Release  string `json:"release_url"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal(w.Body.String())
		}
		if blocked {
			if out.Rollback == nil || !out.Rollback.Pinned || out.Release != "" || out.Download != "" {
				t.Fatalf("仍在推荐钉住的失败包 %s", w.Body.String())
			}
		} else if out.Release != hncReleases+"tag/"+manifest.Version || out.Download != manifest.packageURL(runtime.GOARCH) {
			t.Fatalf("误伤可用包 %s", w.Body.String())
		}
	}
	check(false)
	write("rollback.pinned", "6049302")
	check(true)
	write("rollback.ack", "current\n")
	check(true)
	manifest.Version, manifest.Code = "v6.5.0-rc.3", 6049303
	check(false)
	manifest.Version, manifest.Code = "v6.5.0-rc.2", 6049302
	write("runtime_version", "6049302")
	check(false)
	write("runtime_version", "6049301")
	version, versionCode = "v6.4.0", "6040000"
	check(false)
	version, versionCode = "v6.5.0-rc.1", "6049301"
	write("rollback.pinned", "6049303")
	check(false)
}

package main

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// v5.22: WebUI 拆分后的 /css/*.css、/js/*.js —— 免鉴权、类型正确、nosniff、
// Cache-Control: no-cache + Last-Modified(304 回源校验); 未登记的文件 404。
func TestWebUIAssetsServed(t *testing.T) {
	dir := t.TempDir()
	old := webrootDiskDir
	webrootDiskDir = dir + "/"
	t.Cleanup(func() { webrootDiskDir = old })
	for _, a := range webuiAssets {
		p := filepath.Join(dir, a)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("/* "+a+" */\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h := newServer(t.TempDir()).handler()
	get := func(path string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "192.168.43.9:1234" // 远程、无 cookie
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	cases := map[string]string{"/js/core.js": "application/javascript", "/css/base.css": "text/css"}
	for _, a := range webuiAssets {
		if strings.HasSuffix(a, ".js") {
			cases["/"+a] = "application/javascript"
		} else {
			cases["/"+a] = "text/css"
		}
	}
	for path, want := range cases {
		rec := get(path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d (want 200 without auth)", path, rec.Code)
		}
		hd := rec.Header()
		if ct := hd.Get("Content-Type"); !strings.HasPrefix(ct, want) {
			t.Errorf("%s: Content-Type %q, want %s", path, ct, want)
		}
		if hd.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: missing nosniff", path)
		}
		if hd.Get("Cache-Control") != "no-cache" || hd.Get("Last-Modified") == "" {
			t.Errorf("%s: Cache-Control=%q Last-Modified=%q", path, hd.Get("Cache-Control"), hd.Get("Last-Modified"))
		}
		if !strings.Contains(rec.Body.String(), strings.TrimPrefix(path, "/")) {
			t.Errorf("%s: unexpected body %q", path, rec.Body.String())
		}
		if rec2 := get(path, map[string]string{"If-Modified-Since": hd.Get("Last-Modified")}); rec2.Code != http.StatusNotModified {
			t.Errorf("%s: revalidation status %d, want 304", path, rec2.Code)
		}
	}
	for _, path := range []string{"/js/evil.js", "/css/x.css", "/js/../index.html"} {
		if rec := get(path, nil); rec.Code == http.StatusOK {
			t.Errorf("%s: unregistered asset served", path)
		}
	}
}

// webuiAssets 与 webroot/index.html 实际引用的文件一致, 且都在仓库里。
func TestWebUIAssetsMatchIndex(t *testing.T) {
	idx, err := os.ReadFile("../../webroot/index.html")
	if err != nil {
		t.Skip("webroot/index.html not found: ", err)
	}
	re := regexp.MustCompile(`<(?:link rel="stylesheet" href|script src)="((?:css|js)/[^"]+)"`)
	var refs []string
	for _, m := range re.FindAllStringSubmatch(string(idx), -1) {
		refs = append(refs, m[1])
	}
	if strings.Join(refs, " ") != strings.Join(webuiAssets, " ") {
		t.Fatalf("index.html references %v, webuiAssets %v", refs, webuiAssets)
	}
	for _, a := range webuiAssets {
		if _, err := os.Stat(filepath.Join("../../webroot", a)); err != nil {
			t.Errorf("webroot/%s missing", a)
		}
	}
}

// Chromium 会用 304 的响应头更新已缓存的页面。刷新时仍应允许原页面的
// 本站脚本和内联启动脚本，即使重新校验请求由重启后的服务处理。
func TestWebUIHTMLRevalidationKeepsScriptPolicy(t *testing.T) {
	dir := t.TempDir()
	const boot = "window.hncBoot = true;"
	const doc = `<!doctype html><html><script>` + boot + `</script><script src="js/core.js"></script></html>`
	for _, page := range []string{"index.html", "json-health.html", "changelog.html"} {
		writeFileT(t, filepath.Join(dir, "webroot", page), doc)
	}
	writeFileT(t, filepath.Join(dir, "webroot", "js", "core.js"), "/* external */")
	digest := sha256.Sum256([]byte(boot))
	want := "script-src 'self' 'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "';"
	get := func(h http.Handler, path, encoding, etag string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("Accept-Encoding", encoding)
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	first, restarted := newServer(dir).handler(), newServer(dir).handler()
	for _, path := range []string{"/", "/json-health.html", "/changelog.html"} {
		for _, encoding := range []string{"identity", "gzip"} {
			t.Run(path+"-"+encoding, func(t *testing.T) {
				full := get(first, path, encoding, "")
				tag := full.Header().Get("ETag")
				if full.Code != 200 || tag == "" || (encoding == "gzip") != (full.Header().Get("Content-Encoding") == "gzip") {
					t.Fatalf("initial response %d etag=%q", full.Code, tag)
				}
				policy := full.Header().Get("Content-Security-Policy")
				if !strings.Contains(policy, want) {
					t.Errorf("missing page script policy on 200: %s", policy)
				}
				if !strings.Contains(policy, "font-src 'self' data:") {
					t.Errorf("embedded WebUI fonts blocked: %s", policy)
				}
				for _, h := range []http.Handler{first, restarted} {
					cached := get(h, path, encoding, tag)
					if cached.Code != 304 || cached.Body.Len() != 0 || cached.Header().Get("ETag") != tag {
						t.Fatalf("invalid revalidation: code=%d bytes=%d", cached.Code, cached.Body.Len())
					}
					if got := cached.Header().Get("Content-Security-Policy"); got != policy {
						t.Errorf("304 overwrote the cached page policy: %s", got)
					}
				}
			})
		}
	}
}

func TestWebUIHTTPCompressionAndVersionedAssets(t *testing.T) {
	dir := t.TempDir()
	corePath := filepath.Join(dir, "webroot", "js", "core.js")
	if err := os.MkdirAll(filepath.Dir(corePath), 0755); err != nil {
		t.Fatal(err)
	}
	for path, contents := range map[string]string{
		corePath: "test content",
		filepath.Join(dir, "webroot", "js", "vector_v6.js"):      "var vector = true;",
		filepath.Join(dir, "webroot", "js", "settings_panel.js"): "var panel = true;",
		filepath.Join(dir, "webroot", "js", "radio.js"):          "var radio = true;",
		filepath.Join(dir, "webroot", "index.html"):              `<script src="js/core.js"></script><script src="js/settings_panel.js"></script><script src="js/radio.js"></script><script src="js/vector_v6.js"></script>`,
	} {
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	h := newServer(dir).handler()
	get := func(url, encoding, etag string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, url, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("Accept-Encoding", encoding)
		req.Header.Set("If-None-Match", etag)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	index := get("/", "gzip", "")
	if index.Code != 200 || index.Header().Get("Content-Encoding") != "gzip" ||
		!strings.Contains(index.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("index: %v %v", index.Code, index.Header())
	}
	zr, err := gzip.NewReader(index.Body)
	if err != nil {
		t.Fatal(err)
	}
	html, err := io.ReadAll(zr)
	zr.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), `data-hnc-src="js/vector_v6.js?v=`) ||
		strings.Contains(string(html), `<script src="js/vector_v6.js`) {
		t.Fatalf("vector script was not deferred: %s", html)
	}
	radio := regexp.MustCompile(`data-hnc-src="(js/radio\.js\?v=[a-f0-9]+)"`).FindSubmatch(html)
	if len(radio) != 2 || strings.Contains(string(html), `<script src="js/radio.js`) {
		t.Fatalf("蜂窝面板应按需加载且附资源版本: %s", html)
	}
	if r := get("/"+string(radio[1]), "", ""); r.Code != 200 || r.Body.String() != "var radio = true;" {
		t.Fatalf("蜂窝面板资源无法按版本加载: %v %s", r.Code, r.Body)
	}
	panel := regexp.MustCompile(`data-hnc-src="(js/settings_panel\.js\?v=[a-f0-9]+)"`).FindSubmatch(html)
	if len(panel) != 2 || strings.Contains(string(html), `<script src="js/settings_panel.js`) {
		t.Fatalf("设置面板必须按需加载且附资源版本: %s", html)
	}
	resp := get("/"+string(panel[1]), "", "")
	if resp.Code != http.StatusOK || resp.Body.String() != "var panel = true;" || !strings.Contains(resp.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("设置面板资源无法按索引版本加载: %v %s", resp.Code, resp.Body)
	}
	gzipAsset := get("/", "gzip", "")
	if expected := fmt.Sprintf(`"%x"`, sha256.Sum256(gzipAsset.Body.Bytes())); gzipAsset.Header().Get("ETag") != expected {
		t.Fatalf("gzip ETag does not describe the compressed bytes: %q", gzipAsset.Header().Get("ETag"))
	}
	if got := get("/", "gzip", index.Header().Get("ETag")); got.Code != 304 {
		t.Fatalf("index revalidation returned %d", got.Code)
	}
	match := regexp.MustCompile(`src="(js/core\.js\?v=[0-9a-f]{64})"`).FindSubmatch(html)
	if len(match) != 2 {
		t.Fatalf("missing content version: %s", html)
	}
	assetPath := "/" + string(match[1])
	asset := get(assetPath, "br, gzip;q=0", "")
	if asset.Code != 200 || asset.Header().Get("Content-Encoding") != "" ||
		!strings.Contains(asset.Header().Get("Cache-Control"), "immutable") ||
		asset.Body.String() != "test content" {
		t.Fatalf("versioned asset: %v %v %q", asset.Code, asset.Header(), asset.Body.String())
	}
	if err := os.WriteFile(corePath, []byte("new source"), 0644); err != nil {
		t.Fatal(err)
	}
	updated := get(assetPath, "gzip", asset.Header().Get("ETag"))
	if updated.Code != 200 || updated.Header().Get("Cache-Control") != "no-cache" ||
		updated.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("stale asset revision: %v %v", updated.Code, updated.Header())
	}
}

package webasset

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Cache struct {
	mu        sync.Mutex
	files     map[string]cachedFile
	index     *Asset
	indexKey  string
	indexRefs []indexRef
}

type cachedFile struct {
	info  os.FileInfo
	asset *Asset
}

type Asset struct {
	body       []byte
	revision   string
	modified   time.Time
	gzipOnce   sync.Once
	compressed []byte
	gzipETag   string
}

func newAsset(body []byte, modified time.Time) *Asset {
	digest := sha256.Sum256(body)
	return &Asset{body: body, revision: hex.EncodeToString(digest[:]), modified: modified}
}

func (c *Cache) Read(path string) (*Asset, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return nil, os.ErrNotExist
	}
	if cached, ok := c.files[path]; ok && os.SameFile(st, cached.info) &&
		st.Size() == cached.info.Size() && st.ModTime() == cached.info.ModTime() {
		return cached.asset, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	st, err = file.Stat()
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, os.ErrNotExist
	}
	asset := newAsset(body, st.ModTime())
	if c.files == nil {
		c.files = make(map[string]cachedFile)
	}
	c.files[path] = cachedFile{info: st, asset: asset}
	return asset, nil
}

func (a *Asset) Revision() string {
	return a.revision
}

// 即使同一文件内容出现在不同路径，也应分别标记实际引用。
type indexRef struct {
	name     string
	revision string
	deferred bool
}

// Index 只在 HTTP 入口加版本参数，磁盘上的管理器和离线入口保持原样。
func (c *Cache) Index(index *Asset, names []string, deferredScripts []string, lookup func(string) (*Asset, error)) *Asset {
	// lookup 也会进入 Cache.Read，不能在锁内调用。
	refs := make([]indexRef, 0, len(names))
	for _, name := range names {
		if asset, err := lookup(name); err == nil {
			refs = append(refs, indexRef{name, asset.revision, slices.Contains(deferredScripts, name)})
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.index != nil && c.indexKey == index.revision && slices.Equal(c.indexRefs, refs) {
		return c.index
	}

	// 热读命中时不再逐个拼接 src、href 及延迟加载的替换字符串。
	replacements := make([]string, 0, len(refs)*4)
	for _, ref := range refs {
		for _, attr := range []string{"href", "src"} {
			prefix := attr + "=\"" + ref.name
			stamped := prefix + "?v=" + ref.revision + "\""
			if attr == "src" && ref.deferred {
				replacements = append(replacements, "<script "+prefix+"\"", "<script data-hnc-"+stamped)
			} else {
				replacements = append(replacements, prefix+"\"", stamped)
			}
		}
	}
	body := strings.NewReplacer(replacements...).Replace(string(index.body))
	c.index = newAsset([]byte(body), time.Time{})
	c.indexKey = index.revision
	c.indexRefs = refs
	return c.index
}

// ServeHTML derives the script policy from the complete, uncompressed page.
// ServeContent sends headers before the body and drops Content-Type on a 304.
func (a *Asset) ServeHTML(w http.ResponseWriter, r *http.Request, name, cacheControl string, policy func([]byte) string) {
	w.Header().Set("Content-Security-Policy", policy(a.body))
	a.Serve(w, r, name, "text/html; charset=utf-8", cacheControl)
}

func (a *Asset) Serve(w http.ResponseWriter, r *http.Request, name, contentType, cacheControl string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Add("Vary", "Accept-Encoding")

	gzipQ, identityQ := encodingQualities(r.Header.Values("Accept-Encoding"))
	body := a.body
	etag := a.revision
	if gzipQ > 0 && (identityQ == 0 || gzipQ >= identityQ && r.Header.Get("Range") == "") {
		a.gzipOnce.Do(func() {
			var compressed bytes.Buffer
			zw, _ := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
			_, _ = zw.Write(a.body)
			_ = zw.Close()
			a.compressed = compressed.Bytes()
			digest := sha256.Sum256(a.compressed)
			a.gzipETag = hex.EncodeToString(digest[:])
		})
		body = a.compressed
		etag = a.gzipETag
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	} else if identityQ == 0 {
		http.Error(w, "unsupported content encoding", http.StatusNotAcceptable)
		return
	}
	w.Header().Set("ETag", "\""+etag+"\"")
	http.ServeContent(w, r, name, a.modified, bytes.NewReader(body))
}

func encodingQualities(headers []string) (gzipQ, identityQ float64) {
	gzipQ, identityQ, wildcard := -1.0, -1.0, -1.0
	for _, header := range headers {
		for item := range strings.SplitSeq(header, ",") {
			name, params, _ := strings.Cut(item, ";")
			q := 1.0
			for param := range strings.SplitSeq(params, ";") {
				key, value, found := strings.Cut(param, "=")
				if found && strings.EqualFold(strings.TrimSpace(key), "q") {
					var err error
					q, err = strconv.ParseFloat(strings.TrimSpace(value), 64)
					if err != nil || !(q >= 0 && q <= 1) {
						q = 0
					}
				}
			}
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "gzip":
				gzipQ = q
			case "identity":
				identityQ = q
			case "*":
				wildcard = q
			}
		}
	}
	if gzipQ < 0 {
		gzipQ = max(0, wildcard)
	}
	if identityQ < 0 {
		identityQ = 1
		if wildcard == 0 {
			identityQ = 0
		}
	}
	return gzipQ, identityQ
}

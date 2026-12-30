package webasset

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// 同内容可出现在不同路径。切换延迟加载名单时也必须更新入口标签。
func TestIndexReferenceChanges(t *testing.T) {
	var c Cache
	page := newAsset([]byte(`<script src="a.js"></script><script src="b.js"></script>`), time.Time{})
	script := newAsset([]byte("shared"), time.Time{})
	look := func(string) (*Asset, error) { return script, nil }
	first := c.Index(page, []string{"a.js"}, nil, look)
	if again := c.Index(page, []string{"a.js"}, nil, look); again != first {
		t.Fatal("未复用相同入口")
	}
	next := c.Index(page, []string{"b.js"}, nil, look)
	if !strings.Contains(string(next.body), `src="b.js?v=`+script.Revision()) || strings.Contains(string(next.body), "a.js?v=") {
		t.Fatal(string(next.body))
	}
	lazy := c.Index(page, []string{"b.js"}, []string{"b.js"}, look)
	if !strings.Contains(string(lazy.body), `data-hnc-src="b.js?v=`+script.Revision()) {
		t.Fatal(string(lazy.body))
	}
	missing := c.Index(page, []string{"b.js"}, nil, func(string) (*Asset, error) { return nil, os.ErrNotExist })
	if string(missing.body) != string(page.body) {
		t.Fatal("资源缺失时不应保留旧版本")
	}
	script = newAsset([]byte("updated"), time.Time{})
	changed := c.Index(page, []string{"b.js"}, nil, look)
	if !strings.Contains(string(changed.body), script.Revision()) {
		t.Fatal("资源恢复后未更新版本")
	}
}

func BenchmarkIndexReuse(b *testing.B) {
	for _, n := range []int{16, 32} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			var c Cache
			var markup strings.Builder
			names := make([]string, n)
			refs := make(map[string]*Asset, n)
			for i := range names {
				name := fmt.Sprintf("js/p%d.js", i)
				names[i] = name
				fmt.Fprintf(&markup, `<script src="%s"></script>`, name)
				refs[name] = newAsset([]byte(name), time.Time{})
			}
			page := newAsset([]byte(markup.String()), time.Time{})
			lookup := func(s string) (*Asset, error) { return refs[s], nil }
			first := c.Index(page, names, names[:3], lookup)
			b.ReportAllocs()
			for b.Loop() {
				if c.Index(page, names, names[:3], lookup) != first {
					b.Fatal("热读发生重建")
				}
			}
		})
	}
}

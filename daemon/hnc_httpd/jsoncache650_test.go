package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// 固定时间并原地覆写，确保测试不依赖两次写入能否落在同一时钟刻度。
func rewriteJSON650(t *testing.T, path, body string, at time.Time) os.FileInfo {
	t.Helper()
	writeFileT(t, path, body)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestJSONCacheOwner650(t *testing.T) {
	dir := t.TempDir()
	s := &server{hncDir: dir, jsonCache: newJSONFileCache()}
	defer simStores.Delete(dir)
	path := filepath.Join(dir, "data", "devices.json")
	at := time.Unix(1757800000, 0)
	// 首尾相同，只有文件中间的地址归属发生变化。
	pad := strings.Repeat(" ", 64<<10)
	var before os.FileInfo
	for _, mac := range []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"} {
		st := rewriteJSON650(t, path, pad+`{"`+mac+`":{"ip":"192.0.2.11","online":true}}`+pad, at)
		if before != nil && !sameStatusFile(before, st) {
			t.Fatal("未能保持同一文件、长度和时间")
		}
		before = st
		got := s.currentDeviceIPs(at)
		if len(got) != 1 || len(got[mac]) != 1 || got[mac][0] != "192.0.2.11" {
			t.Fatalf("地址应属于 %s，实际 %v", mac, got)
		}
	}
}

func TestJSONCacheSnapshot650(t *testing.T) {
	c := newJSONFileCache()
	path := filepath.Join(t.TempDir(), "data", "rules.json")
	at := time.Unix(1757800000, 0)
	const body = `{"counter":9007199254740993}`
	rewriteJSON650(t, path, body, at)
	var rev string
	check := func(exact bool) any {
		t.Helper()
		v, st, err := c.readSnapshotVersion(path, exact, &rev)
		if err != nil || !st.ModTime().Equal(at) {
			t.Fatalf("快照时间与内容不符 %v %v", st, err)
		}
		n := v.(map[string]any)["counter"]
		if exact {
			if n != json.Number("9007199254740993") || rev != "" {
				t.Fatalf("计费解码失真或沿用清理确认值 %T %v %q", n, n, rev)
			}
		} else if n != float64(9007199254740993) || rev != offlineRevision([]byte(body)) {
			t.Fatalf("展示解码或清理确认值不符 %T %v %q", n, n, rev)
		}
		return v
	}
	for _, exact := range []bool{false, true, false} {
		first := check(exact)
		at = at.Add(time.Minute)
		rewriteJSON650(t, path, body, at)
		if reflect.ValueOf(first).Pointer() != reflect.ValueOf(check(exact)).Pointer() {
			t.Fatalf("同一解码方式未复用结果，exact=%t", exact)
		}
	}
	// 等长的损坏内容不能沿用旧规则或旧确认值，修复后应立即恢复。
	rewriteJSON650(t, path, body[:len(body)-1]+"!", at)
	if v, st, err := c.readSnapshotVersion(path, false, &rev); err == nil || v != nil || st != nil || rev != "" {
		t.Fatalf("损坏的快照被接受 %v %v %v %q", v, st, err, rev)
	}
	rewriteJSON650(t, path, body, at)
	check(false)
}

func TestJSONCacheConcurrent650(t *testing.T) {
	c := newJSONFileCache()
	path := filepath.Join(t.TempDir(), "data", "devices.json")
	writeFileT(t, path, `{"bytes":9007199254740993}`)
	for _, tc := range []struct {
		name  string
		exact bool
		want  any
	}{
		{"展示", false, float64(9007199254740993)},
		{"计费", true, json.Number("9007199254740993")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for range 32 {
				v, _, err := c.readSnapshot(path, tc.exact)
				if err != nil || v.(map[string]any)["bytes"] != tc.want {
					t.Fatalf("并发读取错误 %v %v", v, err)
				}
			}
		})
	}
}

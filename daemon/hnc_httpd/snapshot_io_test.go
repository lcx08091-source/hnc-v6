package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotReadBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot")
	for _, n := range []int{0, 32, 511, 512, 513, 256 << 10} {
		want := bytes.Repeat([]byte{'x'}, n)
		if err := os.WriteFile(path, want, 0600); err != nil {
			t.Fatal(err)
		}
		st, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		got, mode, err := readRegularSnapshot(path, st, int64(n))
		if err != nil || mode != 0600 || !bytes.Equal(got, want) {
			t.Fatalf("边界 %d 的数据或权限不符，%v", n, err)
		}
		if err = os.WriteFile(path, append(want, 'y'), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err = readRegularSnapshot(path, st, int64(n)); err == nil {
			t.Fatalf("未拒绝读取时增大的文件 %d", n)
		}
	}
}

func BenchmarkJSONSnapshotRead(b *testing.B) {
	for _, size := range []int{4 << 10, 256 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "state.json")
			body := append([]byte(`{"active":true}`), bytes.Repeat([]byte{' '}, size-15)...)
			if err := os.WriteFile(path, body, 0600); err != nil {
				b.Fatal(err)
			}
			c := newJSONFileCache()
			if _, err := c.read(path); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				v, err := c.read(path)
				if err != nil || v.(map[string]any)["active"] != true {
					b.Fatal("快照不可用", err)
				}
			}
		})
	}
}

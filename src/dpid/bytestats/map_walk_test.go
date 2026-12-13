package bytestats

import (
	"syscall"
	"testing"
	"unsafe"
)

func TestMapWalkBoundedAndDistinct(t *testing.T) {
	for _, tc := range []struct {
		name      string
		keys      []uint32
		end, want error
		accepted  int
	}{
		{"正常结束", []uint32{0, 1, 2}, syscall.ENOENT, nil, 3},
		{"删除后从头开始", []uint32{1, 2, 1}, syscall.ENOENT, errRepeatedKey, 2},
		{"部分读取失败", []uint32{1}, syscall.EIO, syscall.EIO, 1},
		{"持续变化", nil, nil, errScanBudget, maxScanKeys},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var key, next uint32
			w := newMapWalk(1, &key, &next)
			n := 0
			w.getNext = func(_ int, prev, result unsafe.Pointer) error {
				if n == 0 && prev != nil || n > 0 && (prev == nil || *(*uint32)(prev) != next) {
					t.Fatal("上一枚键不一致")
				}
				if tc.end == nil {
					*(*uint32)(result) = uint32(n)
					return nil
				}
				if n >= len(tc.keys) {
					return tc.end
				}
				*(*uint32)(result) = tc.keys[n]
				return nil
			}
			for w.advance() {
				n++
				if n > tc.accepted {
					t.Fatal("读取越界或重复累计")
				}
			}
			if n != tc.accepted || w.err != tc.want {
				t.Fatalf("读取 %d 条, err=%v", n, w.err)
			}
		})
	}
}

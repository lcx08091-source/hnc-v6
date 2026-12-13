package bytestats

import (
	"errors"
	"syscall"
	"unsafe"
)

// netd 轮换统计表时，上一个键可能已删除，GET_NEXT_KEY 会从头开始。
// 遇到重复键立即丢弃本轮快照，防止重复累计流量。即使键持续变化也要有扫描上限。
const maxScanKeys = 65536

var (
	errRepeatedKey = errors.New("netd 统计表在读取时发生变化，已丢弃本轮重复快照")
	errScanBudget  = errors.New("netd 统计表超过单轮读取上限")
)

// 键缓冲仍沿用采样器内的堆上字段，交给系统调用的地址不会因扩栈而失效。
type mapWalk[K comparable] struct {
	fd        int
	key, next *K
	seen      map[K]struct{}
	getNext   func(int, unsafe.Pointer, unsafe.Pointer) error
	err       error
}

func newMapWalk[K comparable](fd int, key, next *K) mapWalk[K] {
	var zero K
	*key, *next = zero, zero
	return mapWalk[K]{fd: fd, key: key, next: next, seen: make(map[K]struct{}), getNext: bpfMapGetNextKeyCall}
}

func (w *mapWalk[K]) advance() bool {
	var prev unsafe.Pointer
	if len(w.seen) > 0 {
		*w.key = *w.next
		prev = unsafe.Pointer(w.key)
	}
	err := w.getNext(w.fd, prev, unsafe.Pointer(w.next))
	if err != nil {
		if err != syscall.ENOENT {
			w.err = err
		}
		return false
	}
	if _, dup := w.seen[*w.next]; dup {
		w.err = errRepeatedKey
		return false
	}
	if len(w.seen) >= maxScanKeys {
		w.err = errScanBudget
		return false
	}
	w.seen[*w.next] = struct{}{}
	return true
}

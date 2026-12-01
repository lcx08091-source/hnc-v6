//go:build linux || android

package runfs

import "testing"

func TestTmpfsWriteReservesSpaceForControlFiles(t *testing.T) {
	const block = 4096
	const total = (32 << 20) / block
	const free = (5 << 20) / block
	if !hasHeadroom(total, free, 1<<20/block, block) {
		t.Fatal("write that leaves 4 MiB free was refused")
	}
	if hasHeadroom(total, free, 1<<20/block+1, block) {
		t.Fatal("write that would cross the tmpfs reserve was accepted")
	}
}

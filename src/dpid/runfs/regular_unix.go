//go:build unix

package runfs

import (
	"os"
	"syscall"
)

const regularFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func singleLink(st os.FileInfo) bool {
	raw, ok := st.Sys().(*syscall.Stat_t)
	return ok && raw.Nlink == 1
}

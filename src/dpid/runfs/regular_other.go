//go:build !unix

package runfs

import "os"

const regularFlags = os.O_RDONLY

// 缺少等价的无跟随、非阻塞和链接数检查时，不迁移或清理未知对象。
func singleLink(os.FileInfo) bool { return false }
